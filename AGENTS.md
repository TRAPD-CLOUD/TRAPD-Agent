# TRAPD-Agent Repo Guide

This repository contains the Linux TRAPD telemetry and response agent. Use this file as the working context for future Codex/agent sessions and as the backend API contract reference.

## Repository Overview

- Language/runtime: Rust 2021, Tokio async runtime.
- Workspace members: `agent`, `crates/trapd-schema`, `crates/trapd-detection`, `crates/trapd-platform`, `crates/trapd-command`, `crates/trapd-response`, `xtask`.
- Standalone crate: `trapd-agent-ebpf` is intentionally outside the root workspace because it targets `bpfel-unknown-none`.
- Main binary: `agent/src/main.rs` builds `trapd-agent`.
- Current package version: `trapd-agent` `0.2.0`.
- Primary output: structured JSON events, written locally as NDJSON and/or sent to the backend.
- Platform focus: Linux and Windows x64. Windows sensing in `agent/src/collectors/windows/` includes process polling (native creation FILETIME), IPv4/IPv6 owner-PID TCP tables, ReadDirectoryChangesW file events and bounded SHA256 FIM, persisted Security/System/Application event-log cursors, native WTS sessions and file honeytokens (legacy registry decoys are only cleaned up). `winsvc/run.rs` wires the shared detection engine, enrollment, signed config, heartbeat, inventory, persistent queue and ingest. Windows inventory uses sysinfo, native adapters and both installed-software registry views. Linux-only eBPF, packet capture, TLS fingerprinting, Linux rootkit and procfs memory scanning, session forensics and prevention enforcement remain gated out; polling has documented short-event gaps. `deploy/windows/Package.wxs` and `build-msi.ps1` build the native MSVC x64 MSI; Windows CI installs it and verifies telemetry, TLS/backend contracts, ACLs, repair, upgrade/rollback and removal. MSI manages the automatic LocalSystem service, protected ProgramFiles binary and ProgramData directories; config/state/logs survive removal. Use MSI uninstall for MSI installations; its `cleanup` verb removes all TRAPD-owned containment firewall rules and revokes decoys after service stop, without independently managing SCM. See `deploy/README-windows.md` for the coverage matrix and build/install instructions.

## Important Paths

- `crates/trapd-platform/src/{lib.rs,paths/,procstart.rs,winacl.rs}`: filesystem layout, atomic/bounded file I/O, the process start-time stamp (`procstart`, re-exported as `telemetry::identity::process_start_time`) and Windows ACL helpers (`paths`, `winacl`; the agent aliases them at its crate root so `crate::paths` / `crate::winacl` still resolve).
- `agent/src/telemetry/boot_session.rs`: persisted UUID per Windows boot (decision logic pure, off with `TRAPD_PERSISTED_BOOT_ID=0`); see *Process identity on Windows*.
- `crates/trapd-schema/src/lib.rs`: primary telemetry event envelope and event payload schemas.
- `agent/src/enrollment/mod.rs`: first-run enrollment request/response and persisted credentials.
- `agent/src/heartbeat/mod.rs`: heartbeat payload schema; `process_identity.rs`: unit and scope of the emitted process identities.
- `agent/src/inventory/mod.rs`: asset inventory payload schema.
- `agent/src/config/mod.rs`: backend-delivered agent config schema.
- `crates/trapd-command/src/commands.rs`: signed response command schema, Ed25519 verification, nonce/replay store (re-exported as `prevention::commands`).
- `crates/trapd-command/src/policy.rs`: IoC policy/rule schema and matching (re-exported as `prevention::policy`).
- `crates/trapd-command/src/ioc_authorization.rs`: how long an indicator may block, a pure decision over type, origin, start and `TimeTrust`. Every matcher takes `TimeTrust` and turns an unauthorized `Block` into `Alert` with `Match::withheld`. `prevention::current_time_trust()` is always `Uncertain` until a signed time response exists, so `ip`, `cidr`, `domain` and untrusted `sha256` rules only monitor. `agent/src/prevention/ioc_blocks.rs` + `engine/ioc_blocks.rs`: record of installed drops (`<state>/ioc_blocks.json`) and their lifting. See `docs/ioc-blocking-authorization.md`.
- `crates/trapd-response/src/`: OS response primitives, no agent config and no audit: `process.rs` (kill/freeze/thaw by process generation, `is_kernel_thread`), `winproc.rs` + `winguard.rs` + `winmem.rs` (Windows process control, protected-process guard, memory-region facts), `quarantine.rs` + `linuxpin.rs` + `winquarantine.rs` (quarantine vault, `quarantine_dir`/`quarantine_index`), `firewall.rs` + `winfirewall.rs` + `network.rs` (block/isolate backends; `network::test_support` is the mock firewall, enabled for agent tests by the `test-support` feature), `isolation_state.rs`, `response.rs` (acting process of a finding, protected paths), `local_prevention.rs` (pure decision which detector class may act), `rtr.rs` (RTR helpers, bounded script runner). The agent re-exports them as `prevention::<module>`; `prevention/process.rs` (exec policy enforcement + audit), `prevention/rtr.rs` (`dumpable_regions`, `/proc/<pid>/maps`) and `prevention/software.rs` stay in the agent. Native ignored tests: `cargo test -p trapd-response native_windows_firewall_ / native_quarantine_ -- --ignored`, `linuxpin::tests::ownership_roundtrip_under_service_capabilities` (`agent/tests/native_linux_quarantine.sh`).
- `agent/src/deception/ deception subsystem — `profiler.rs` (deterministic recon profile / token candidates), `registry.rs` (deployed-token register at `<state>/honeytokens.json`, incl. out-of-band canary records), `validate.rs` (bait-content + out-of-band-canary validation and anti-fingerprinting guards), `mod.rs` (camouflaged deploy + safe revoke). Step 1 places and manages tokens; the on-host detection path lives in `detection/honeytoken.rs`.
- `agent/src/collectors/linux/sensitive_files.rs`: sensitive credential-file read sensor (GAP T9). A fixed built-in list (`/etc/shadow`, `/etc/gshadow`, `/etc/security/opasswd`, `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/krb5.keytab`, `/etc/ssh/ssh_host_*_key`, `/root/.ssh/id_*` without `.pub`) is resolved to `(dev, ino)` into the `SENSITIVE_INODES` BPF map and re-resolved on inotify changes of the parent directories plus a 30 s tick (rename-over by `passwd`/`useradd` gives a new inode). The file system reuses the freed inode number at once, so a hit counts only when the path still names that inode, or was replaced after the open (change time of the new file; every doubt reports); replaced inodes stay attributable for 10 s. The `vfs_open` kprobe checks the map after the honeytoken lookup, so ordinary opens never leave the kernel. Hits arrive on `SENSITIVE_READ_EVENTS` and become `filesystem`/`open` `FileOpenData` with `exe`, `process_start_time` (only when provably older than the open), `sensitive_class` and `suppressed_repeats`. Legitimate readers are not filtered; identical `(exe, path)` events are limited to 3 per 60 s and 120/min overall, every suppressed event counted as `rate_limit_applied`, with a 5 min log summary. Kernel ring-buffer drops use `DROPPED` slot `sensitive_read`. Coverage: `ebpf_sensitive_file_read`. Home directories (`/home/<user>`, at most 32, and `/root`) add `~/.ssh/id_*` without `.pub` (at most 8 per home, class `user_ssh_private_key`; root's keys stay `ssh_private_key`) and `.aws/credentials`, `.kube/config`, `.config/gcloud/application_default_credentials.json`, `.git-credentials`, `.netrc` (class `user_credential`). They are listed after the system stores, so they never take their place in the map; a path with a symbolic link in any component is not armed (the owner of the home directory would choose the inode); they have their own rate-limit budget (their owner can read them at will); they are picked up by the 30 s tick only, not by inotify, and their scan runs on the blocking pool with a 2 s wait per round (a home directory on a network filesystem that does not answer never delays the system stores; the last result stands until the scan returns). `/etc/passwd` is out of scope.
- `agent/src/collectors/linux/writer_image.rs`: names the program behind eBPF file events (write opens, unlink, rename, chmod, chown; issue #306). The kernel appends `mm->exe_file` device and inode after `start_ns` (`task::current_image_into`, an out-of-line call that keeps every intermediate pointer in the record). The consumer loop never waits: `ImageNames::name` answers from a table keyed by (device, inode) (at most 512) and queues a lookup (at most 256 queued, 4 running, 50 ms each on the blocking pool) for an unknown program, so the first event of a new program has no `exe`. A path is kept only while `stat` reports that device and inode, re-checked after 60 s; btrfs/overlayfs and other mount namespaces leave `exe` unset. Path buffers of the path-syscall programs are per-program per-CPU maps with an in-use flag (`trapd-agent-ebpf/src/scratch.rs`); a nested or preempted run that finds it set skips and counts `DROPPED` slot `scratch_busy`. Kernel cost: `scripts/bench_file_hot_path.sh`, see `docs/ebpf-file-hot-path-benchmark.md`.
- `agent/src/collectors/linux/mount_view.rs`: decides whether a path in an eBPF record names the file the agent finds there, so that an inotify change can name its writer (`actor`, `actor_evidence: kernel`). The kernel appends the mount of the caller's root directory after the call time (`task::current_root_mount_into`); it must be the root of the agent or of PID 1, and for PID 1 the two mount tables must agree on the path. Other files of containers, chroots and private mount namespaces and refused opens (`REFUSED_OPENS`) name nobody and leave a change of that file name undecided (`file_actor::record_unplaced`). Lab: `file_writer_lab.rs`.
- `agent/src/collectors/linux/watched_dirs.rs`: the same for relative paths. The kernel appends the directory the path starts from, the current one or the dirfd (`task::start_of_path`, `START_LAYOUT`): mount id, device, inode and generation. The inotify watch goes to an opened directory (`filesystem::watch_dir`), so its identity is known too, and writer and change meet on (directory, name) without a path. `dir/x` needs both directories to be watched. The mount must be one of the agent or of PID 1. `..`, a symbolic link on the way, an unwatched start directory and file systems other than ext4, XFS and tmpfs name nobody.
- `agent/src/collectors/linux/file_encryption/`: names the process that encrypts documents (`ransomware.file_encryption`, the only rule of the local prevention class `ransomware`). Fed by the file-open, unlink, rename and fork records of `ebpf_syscalls.rs`, which end with `dirfd` and the call time; a worker thread behind a bounded queue looks at the files; it restarts after a panic, and its state and counters are the detector `file-encryption` in the heartbeat. Every path access goes through `Place::folder` and `Place::find` (`mounts.rs`), which enter it folder by folder and refuse network and FUSE mounts, because a hung one would keep the agent from stopping. `content.rs` judges content, `proof.rs` with `trapd-agent-ebpf/src/file_proof.rs` proves who wrote, `accounting.rs` decides who is charged. A start time goes into the evidence only with that proof. The proof is attached, and its maps allocated (`tracepoint_layout::load_with_proof`), only if `RELEASED` has an entry for the class on this system. Never decide by a program name what is encryption; installed programs that are never stopped are listed in `crates/trapd-response/src/process.rs`. Any change to its conditions raises the class revision and ends the release (`crates/trapd-response/src/local_prevention.rs`). Lab run: `prevention/engine/ransomware_lab_tests.rs`, see `docs/local-prevention.md`.
- `trapd-agent-ebpf/src/fork.rs`: the fork sensor is a raw tracepoint on `sched_process_fork` that reads parent and child from their tasks (`TASK_LAYOUT`, `task_layout::enable_fork`); the classic tracepoint is the fallback.
- `agent/src/collectors/linux/tracepoint_layout.rs` + `trapd-agent-ebpf/src/tp.rs`: tracepoint record offsets. The eBPF programs read `sched_process_exec`, `sched_process_fork`, `module_load` fields and the syscall-tracepoint argument base through read-only globals (`TP_*`, upstream offsets as defaults); the agent parses `/sys/kernel/tracing/events/<sys>/<event>/format` (fallback `/sys/kernel/debug/tracing`) and sets them with `EbpfLoader::set_global` before load (`tracepoint_layout::load`, used by every loader of the object). Needed on RHEL 9, whose trace header carries `common_preempt_lazy_count` and moves those fields by 4 bytes. An event whose format is unreadable or unexpected keeps the upstream offsets. Fixtures: `agent/tests/fixtures/tracefs/`.
- `agent/src/collectors/logs/`: shared log collector — `LogSource → Reader → Framing → Parser → Normalizer → Canonical Event`. File (inode/rotation/truncation/glob), systemd journal, syslog UDP/unix. Parsers for syslog, json, nginx, apache, postgresql, mysql, docker, sshd, sudo, auditd. Checkpoints at `<state>/log_offsets.json`.
- `agent/src/rootkit/`: cross-view rootkit and host-manipulation detection — `hidden_process.rs` (`/proc` listing vs. direct `/proc/<pid>` vs. `kill(pid,0)` liveness vs. eBPF PIDs), `hidden_socket.rs` (`/proc/net/*` vs. `sock_diag` netlink vs. eBPF binds), `hidden_file.rs` (libc `readdir` vs. raw `getdents64` vs. directory `st_nlink` vs. names harvested from eBPF writes/unlinks/renames, `/proc/<pid>/fd` and `/proc/<pid>/maps`), `hidden_mount.rs` (`/proc/mounts` vs. `/proc/self/mountinfo` vs. `/proc/self/mountstats`, plus file-level mounts that shadow a system file), `hidden_login.rs` (`/var/run/utmp` vs. login sessions rebuilt from `/proc`), `modules.rs` (`/proc/modules` vs. `/sys/module` vs. eBPF module loads vs. `/lib/modules/<release>`), `binaries.rs` (on-disk digest vs. the distribution package database, over a `PATH`-resolved tool set), `kernel_view.rs` (bounded registry of eBPF sightings), `mod.rs` (finding model, corroboration, `diagnostics rootkit`). Driven by `collectors/linux/rootkit.rs`.
- `agent/src/forensics/`: response forensics (issue #32, point 5) — `session.rs` (login/TTY/container/namespace/cgroup context from `/proc`), `snapshot.rs` (point-in-time process capture for the freeze response), `recorder.rs` (bounded flight recorder of recent pid-bearing telemetry + remote-IP correlation).
- `agent/src/collectors/supervisor.rs`: both runtimes run every collector through `supervise()`. An error or a panic of `run()` marks the collector failed and runs it again on the same value, with a backoff that doubles up to a cap. So state that must survive a failure stays in `self` (never moved out across an `.await`), and what `run()` starts must end when it is dropped. An error marked `Permanent` (missing capability, kernel without eBPF; `linux/host_limits.rs` decides) is logged once and not retried. `Ok(())` means switched off or closed pipeline, never a failure. Linux FIM and memscan follow the signed config while running; FIM drops its baseline when it is switched off, so what changed meanwhile is not reported.
- `agent/src/selfprotect/maintenance.rs`: maintenance tokens (phase 08 WP4). Ed25519 token (`base64url(payload).base64url(sig)`, domain-separated, agent-bound, purpose `stop|upgrade|uninstall`, <= 1 h, 128-bit nonce) verified offline against the dedicated `maintenance_signing.pub` (release key dir: `/etc/trapd-release` on Linux, `config\` on Windows). Single use via atomic `create_new` records in `<state>/maintenance/consumed/`; uses are reported to `POST /api/v1/agents/:id/maintenance-token/consume` and retried until acknowledged. CLI: `trapd-agent maintenance --purpose stop --token-file <path>` (token from a file only, never argv/env). `authorize_uninstall` is the check every removal goes through: MSI custom action, deb `prerm`, and `trapd-agent uninstall` (`agent/src/uninstall.rs`) for `install.sh` hosts. Windows: the service DACL denies Administrators `SERVICE_STOP`, so the `maintenance` verb only pre-checks the token (read-only), drops it into `<state>/maintenance/requests/` (add-only for Administrators) and sends the user-defined control 128; the SYSTEM service re-verifies, claims the nonce and stops itself (`StopSource::MaintenanceToken`). Windows MSI uninstall requires `msiexec /x ... MAINTENANCE_TOKEN_FILE=<path>` (deferred CA `RequireUninstallToken` -> `trapd-agent.exe uninstall-gate`, Return=check, only for REMOVE=ALL outside a major upgrade; only devices that are not enrolled are not gated: an enrolled device without `maintenance_signing.pub` is denied, fail closed; the consumption is reported to the backend synchronously, <= 5 s, before the uninstall continues). Planned stops (MSI upgrade/uninstall, signed self-update incl. its rollback, Linux maintenance stop) write a <= 5 min single-use marker `<state>/maintenance/authorized_stop.json` (`selfprotect/stop_marker.rs`); the agent consumes it on stop and sends informational `selfprotect.service_stop_authorized` instead of the high `selfprotect.service_stop_requested`. On Windows the service-side token stop reports `selfprotect.service_stop_authorized` directly from `StopSource::MaintenanceToken` (no marker). `trapd-agent stop-marker` is SYSTEM/root only. On Linux the deb's postinst runs `stop-marker upgrade` right before it restarts the service for a package upgrade; the backend accepts the claim only if a higher version follows.
- `agent/src/selfprotect/acl_policy.rs` / `acl_guard.rs`: self-protection WP2/WP3. `acl_policy` (portable, unit-tested) holds the expected SDDL for the service (`SERVICE_DACL_SDDL`, legacy variant), the service and agent registry keys, the directories and the add-only request dir, an SDDL reader and the drift comparison, plus the findings `selfprotect.service_acl_changed` and `selfprotect.service_registry_changed` (high, T1562.001). `acl_guard` (Windows) checks and re-applies them at start and every 10 min, watches `Services\trapd-agent` and its `Security` subkey with `RegNotifyChangeKeyValue`, and implements the MSI verbs `acl apply` / `acl legacy`. `TRAPD_LEGACY_ACLS=1` (MSI) installs the previous ACLs and writes `HKLM\SOFTWARE\TRAPD\Agent\LegacyAcls=1`, which switches the DACL drift check off. Every descriptor carries an `OWNER RIGHTS` ACE (objects created by SYSTEM are owned by Administrators, whose implicit WRITE_DAC would otherwise defeat the DACL). Detection, not prevention: take-ownership / SeDebugPrivilege still bypass.
- `agent/src/collectors/registry_watch.rs` + `registry_notify.rs` + `registry_writer.rs` (pure) and `windows/{regwatch,regnotify,regwriter}.rs`: Windows registry persistence sensor. `registry_watch` holds the watch table (`SPECS`: Run keys, services, IFEO, Winlogon, AppInit, Defender, per-user COM servers, UAC shell handlers, scheduled tasks), snapshot, diff, persisted baseline and the per-category storm budget (40 events / 60 s, the rest as one `storm` summary); `registry_notify` wakes the 10 s poll early through `RegNotifyChangeKeyValue`. `registry_writer` + `windows/regwriter.rs` add the writing process and short-lived values from an own ETW session `TRAPD-Agent-Registry` on Microsoft-Windows-Kernel-Registry (keywords SetValueKey, DeleteValueKey, CreateKey, OpenKey) plus Kernel-Process starts/stops for writers that exit early. The callback parses the raw payload, follows key objects to names (at most 8192, cleared when full or when the session loses events) and keeps only writes to watched values; those wait in a queue of at most 2048, limited to 20/s (burst 200), and each poll reconciles them with the diff (`plan_with_writers`). The session stops itself after 5000 lost events and is retried after 15 minutes. Switch: `registry_writer_etw_enabled` in the signed config (and `etw_enabled`). State and counters: coverage `registry_writer_sensor` (`etw|off|unavailable|shed`) and `registry_writer_counters`. Event ids, field names and keyword masks are checked against the published manifest only; behaviour and CPU cost are **not verified on a Windows host**, see the module notes in `registry_writer.rs`.
- `agent/src/collectors/process_baseline.rs`: one `snapshot` event per process that ran before the agent. On Windows it leaves without image hashes; `emit_late_hashes` then hashes one image at a time in the background and repeats the snapshot, with its original timestamp, once the hash is known. A file changed since the process started gets no hash.
- `agent/src/collectors/win_api_integrity.rs` (rules, jump decoding, hook trust, findings), `win_api_check.rs` (comparison over the traits `Target` and `Files`, cache, counters) and `win_scan_trigger.rs` (queue and schedule of single-process scans), all pure; `windows/memscan.rs` does the I/O: AMSI/ETW entry points of other processes against the files on disk (issue #304). Findings `evasion.amsi_patched` / `evasion.etw_patched`, each function once per process generation (a context signal and a later alert count separately). Module paths come from the kernel (`ProcessReader::image_at`), never from the loader list of the process; modules missing from that list are found through the memory map. A damaged header or export table of `amsi.dll`/`ntdll.dll` is a finding itself (`patch` `header_damaged`, `export_table_damaged`). A process is bounded to 16 system and 8 other copies and 2 s; triggered scans run between the processes of a sweep. A collector asks for scans of one process with `win_scan_trigger::request_scan(pid, start_time, reason)`: bounded (64 processes), folded per generation, 4 scans per second, repeated after 3, 10 and 30 s because a trigger usually precedes the patch. Counters: coverage `api_integrity_counters`. Limits: `docs/telemetry-coverage-gaps.md`. Native behaviour and cost are **not verified on a Windows host** outside CI tests.
- `agent/src/collectors/file_artifact.rs` (pure) + `windows/etw.rs` (`EtwFileActorCollector`): dump and hive files by content (G17, issue #305). The file-actor Kernel-File session (own session `TRAPD-Agent-File`, enabled only with `TRAPD_ETW_FILE_ACTOR=1`) queues every file it sees created/overwritten or written by a process other than System (pid > 4) on a drive-letter path (no UNC, named pipes or unmapped devices); after 2 s without a further write (at most 10 s after the first, or at once on handle cleanup) the first 8 bytes are read (share read/write/delete, reparse points not followed, offline/cloud placeholders skipped), at most 50 files per second, at most 512 pending (overflow counted as `state_capacity_dropped`). `MDMP` with version `0xA793` and `regf` become a `filesystem`/`create` event with `content_kind` `minidump`/`registry_hive`, whatever the name or path, with the writer as `actor` (`pid`, `process_start_time`, `exe`; evidence `kernel`), once per path and kind per 10 min. Rules on these events live in the backend. Timing against `MiniDumpWriteDump`/`RegSaveKey`, delivery of Cleanup records under the session's keywords and the CPU cost are **not verified on a Windows host**; a file deleted within the settle window is missed.
- `agent/src/collectors/process_access.rs` (pure) + `windows/procaccess.rs`: process access and remote threads (issue #302). Own ETW session `TRAPD-Agent-ProcAccess` on Kernel-Audit-API-Calls and Kernel-Process, only with `TRAPD_ETW_PROCESS_ACCESS=1` in `agent.env` and `etw_enabled`. The callback parses, filters, folds and queues (at most 1024); a worker thread reads live processes, waits up to 1.2 s for start records that arrive late, and sends `ProcessAccessData` events. Identities (pid + creation time + image) come from start/stop records plus a list of the running processes, renewed after event loss. Limits by role of the target: protected (the agent, and the oldest process of each `System32` image in `SENSITIVE` that runs as SYSTEM, or in session 0 if its account cannot be read) and remote threads 10/s each (burst 100); same name otherwise, unknown image (reported with the same rights as lsass) and other targets 5/s each (burst 50). One caller gets at most half of a limit, and from the fifth mask on a target only a new right is an event of its own. A caller above 2000 events/s, or the one causing most events when more than 5000 are lost within a minute, has its harmless opens ignored for the rest of the second or for 60 s (never remote threads, rights that are enough to inject, or reads of a target that is or could be protected); if that does not help, the session pauses for 30, 60, 120, then 240 s. Coverage: `process_access_sensor` (`etw|off|unavailable|shed`; `etw` only while both providers deliver), `process_access_counters` (kept when the sensor fails) and `process_access_loudest` (the caller that was ignored or caused the pause). Every remote thread also asks `win_scan_trigger` to scan its target. **Not measured on a real host**: `docs/process-access-validation-windows.md`.
- `crates/trapd-sig/src/policy_trust.rs`: types, content hash and pure decisions of policy statements, command bindings, signed time and recovery. `tests/policy-trust-vectors.json` is shared with the backend.
- `crates/trapd-command/src/trust/`: the policy trust record (`record`, atomic `store`), the signed lower time bound (`time`) and the service that decides on both (`service`, `protocol`). Platform neutral.
- `agent/src/trust/`: where that service runs: `helper.rs` (Linux root helper and its client), `owner.rs` + `windows.rs` (in-process owner and status pipe on Windows, gated off), `host.rs` (keys, clocks, config format), `installation_root.rs` (pin of the recovery root, Linux), `recovery.rs` (runs and reports offline recoveries, Linux), `mod.rs` (what the rest of the agent calls).
- `agent/src/transport/mod.rs`: event ingest transport.
- `agent/src/output/mod.rs`: local stdout/file NDJSON output.
- `agent/src/http/mod.rs`: shared HTTP client, TLS pinning, mTLS, timeouts.
- `trapd-agent-ebpf/src/*.rs`: eBPF kernel-side event structs.
- `xtask/src/main.rs`: helper command for eBPF builds.
- `deploy/`: install script, systemd unit, logrotate config.
- `target/`: build artifacts; do not edit.

## Build And Test

- Build agent: `cargo build --release --manifest-path agent/Cargo.toml`
- Test agent: `cargo test --manifest-path agent/Cargo.toml`
- Clippy: `cargo clippy --manifest-path agent/Cargo.toml -- -D warnings`
- Build eBPF programs: `cargo xtask build-ebpf --release`
- `#[ignore]`d tests: every one is listed in `scripts/ignored-tests.txt` with the place where it runs (`python3 scripts/test-ignored-tests.py`). The privileged ones run weekly in `privileged-linux.yml`, by hand with `agent/tests/native_linux_privileged.sh LANE`.
- eBPF prerequisites: `bpf-linker`, pinned nightly toolchain from `trapd-agent-ebpf/rust-toolchain.toml`, `rust-src`.

## Runtime Modes

- Online mode requires `TRAPD_BACKEND_URL`; first run uses device pairing or a protected `enrollment.token` file in the config directory. Windows MSI can stage the token with `ENROLLTOKENFILE`.
- Offline mode is enabled by `TRAPD_OFFLINE=1` or by missing `TRAPD_BACKEND_URL`.
- Offline mode skips enrollment, ingest, heartbeat, config pull, and command pull; telemetry is emitted locally.
- Output mode is controlled by `TRAPD_OUTPUT`: `file` writes to `<log_dir>/events.ndjson`, `stdout` prints, `off` writes nothing locally. Unset: stdout on a terminal, otherwise off.

## Filesystem Layout

- State dir: default `/var/lib/trapd`, override `TRAPD_STATE_DIR`; contains `device_id`, `credentials.json`, nonces (`command_nonces.json`), `config_issued_at.json` (signed-config `issued_at` high-water mark, `0600`), `agent_config.json` (last verified config, kept across restarts, `0600`), baselines, `honeytokens.json` (deployed-honeytoken register, `0600`), `memscan_reported.json` (Windows: allocator-context findings already reported, per process generation; anything doubtful about it means report again, `0600`), `run_state` and `run_identity.json` (how the last run ended and which process it was: pid, start time, path; `0600`), `log_offsets.json` (log-collector inode/offset/journal-cursor store, `0600`), `spool/queue.journal` (persistent event queue, `0600`, dir `0700`), `telemetry.json` (diagnostics report, `0600`), `validation/` (detection validation: `journal.json` crash journal of the running run, `outbox.json` undelivered run reports, `schedule.json` last scheduled run; files `0600`).
- Trust dir (Linux): `/var/lib/trapd-trust` (`0700` root), read-only for the agent. Besides the update chain's floors it holds the policy trust record `policy-trust-<id>.json`, written only by `trapd-agent trust-helper` (see *Policy trust record*). Once a record exists, `config_issued_at.json` and `command_nonces.json` in the state dir decide nothing.
- Config dir: default `/etc/trapd`, override `TRAPD_CONFIG_DIR`; contains `agent.env`, `policy.json`, `ca.crt`, `agent.crt`, `agent.key`, `command_signing.pub`.
- Log dir: default `/var/log/trapd`, override `TRAPD_LOG_DIR`; contains `events.ndjson`.
- State dir is hardened to `0700`; credentials are atomically written as `0600`.

## Telemetry Pipeline: Loss Transparency

The path `eBPF → collector → enrichment → detection → persistent queue →
transport → acknowledgement` does **not** promise that no event is ever lost.
Under a burst that promise could only be kept by blocking a ring-buffer
consumer, which pushes the loss into the kernel where it is far less
observable. The promise it does make: **nothing is lost silently.** For every
event the agent accepted, exactly one of these is true and provable —

1. the backend acknowledged it,
2. it is still in the persistent queue, or
3. it was dropped with a named reason and a counter to prove it.

### Drop reasons

Every discard names one of these; they are stable metric-label values.

```text
kernel_ringbuffer_full      userspace_channel_full     event_too_large
enrichment_timeout          serialization_failed       persistent_queue_full
persistent_queue_corrupt    backend_rejected           unsupported_event_version
rate_limit_applied          exec_repeat_folded         prevention_queue_full
internal_error
```

Two of them describe the event's sequence number, which the backend's delivery
report (`pipeline-reconcile.py`) relies on:

- `exec_repeat_folded`: an identical exec folded under pressure. The event was
  built, so its number is missing at the backend. `rate_limit_applied` sheds
  input before an event exists and leaves no gap.
- `prevention_queue_full`: prevention missed its copy. The event itself is
  delivered, so there is no gap. Before this reason existed it was counted as
  `userspace_channel_full`.

Numbered events withheld on purpose are not drops. They are counted in
`pipeline.filtered_by_reason` as `shadow_rule:detection:detected` (shadow-mode
finding) and `merged_report:process:create` (second sensor report of one process
start), `merged_report:process:fork` and `merged_report:thread:fork` (fork told by
another event, see `ForkData`) and `merged_report:filesystem:open` (counted, see
`FileOpenData`). All other keys there are file events filtered before they get a number.

`internal_error` is the catch-all so an unattributed failure is still counted;
a sustained non-zero value there is a bug. The agent checks the invariant
`sum(per-reason) == total dropped` and escalates a mismatch to
`recovery_required`.

### Persistent queue

`<state>/spool/queue.journal`, `0600` in a `0700` directory, append-only, one
framed record per line:

```text
TRAPD-SPOOL v1\n
<crc32:8hex> <len:dec> <payload-json>\n
```

A checksum **and** a length are both carried because they fail differently: a
short payload with no terminator is a record cut short by a crash mid-append
(expected after an unclean stop, counted separately, not an alarm), while a
checksum mismatch is content altered on disk (real loss → `recovery_required`).
Declared lengths are validated against a hard ceiling *before* any allocation,
and journal lines are read with a bounded reader, so a corrupt or hostile length
prefix cannot drive an unbounded allocation during recovery.

The durable spool retains at most 16,384 events and 16 MiB of serialized
payload. Operators can lower either ceiling with `TRAPD_SPOOL_MAX` or
`TRAPD_SPOOL_MAX_BYTES`. On overflow the **oldest bulk** event goes first
(`pipeline::is_bulk`), wherever it is in the queue. Without bulk events, a source
that holds more than a quarter of the queue gives up its oldest event
(`pipeline/fairness.rs`: the program and user of an event, the rule of a finding,
the directory of a file change), and without such a flood the oldest event goes.
It is counted as `persistent_queue_full`: during an outage an operator
investigating a live incident needs the last few minutes, and refusing new events
would blind the agent for the rest of the outage. No class of events is protected
for good, see `docs/adr/0001-spool-disk-overflow.md`.

### Lanes: what survives overload

The collector channel holds 64 events. `pipeline::try_emit` never blocks a sensor;
what finds no slot waits in `pipeline/overflow.rs`, on Linux and Windows, in one
queue per `pipeline::Lane`, each bounded in bytes:

| Lane | Events | Bytes |
|---|---|---|
| `Evidence` | findings, prevention, tampering, honeytokens, watched files, writes to protected paths, privileges gained | 4 MiB |
| `Activity` | program starts, connections, permissions, paths that cannot be resolved | 8 MiB |
| `Bulk` | `is_bulk`: other file events, forks | 8 MiB |

- The consumer takes evidence first, then the channel, then activity, then bulk.
  Activity and bulk keep four of the 32 places of a batch each.
- A full lane drops from the source that holds most of it, so a flood displaces
  itself and not the attack hidden in it. A flood by the same program and user as
  the attack is the same source and is not told apart.
- Order holds within the activity lane, exits included. Between lanes, and against
  collectors that use `Sender::send`, it does not: use the time and the process
  start time of an event, not its position.
- Captured DNS and TLS never wait, and exits only behind a waiting start.
- New sensors send with `try_emit`, not `try_send`, which bypasses the lanes.

Dropped events count as `userspace_channel_full`. `security_dropped` in the
heartbeat's `pipeline` block (`security_events_dropped_total` in the diagnostics
report) counts those of all full-queue drops that were **not** bulk: above zero the
agent was overloaded beyond the noise it can shed, and an attack may be missing.
What the kernel's ring buffers lose is `kernel_ringbuffer_full`; nobody knows what
that was, so it is not in `security_dropped`.

The gate is `pipeline/attack_load.rs`: the chain of issue #335 inside ten times the
load the consumer takes. It runs with the normal tests.

A full disk or read-only mount does not stop the agent: the journal is marked
degraded, collection continues in memory, and the lost durability is logged and
surfaced rather than silently accepted.

### Health states

Derived purely from the metrics, evaluated most-severe-first:

```text
recovery_required   corrupt journal records, or a drop with no reason recorded
collector_failed    every process collector failed to start
queue_full          queue at capacity; events are being evicted
queue_near_capacity queue over 80 % full
backpressured       events being shed for capacity reasons
offline             no backend acknowledgement for 30 s (suppressed offline)
degraded            losses or failures recorded that do not threaten delivery
healthy             nominal
```

Enrichment failures degrade health only when they exceed **half** of all
attempts. Some failures are unavoidable — short-lived processes exit before
`/proc` can be read — so alarming on any failure would pin health at `degraded`
permanently and make the signal worthless; a majority failing instead means
`hidepid` or missing capabilities.

### `trapdctl status | version | help`

The administrator's short view (`agent/src/trapdctl.rs`, `trapd-agent ctl …`):
service, enrollment, backend, waiting events, health, from the same report as
`diagnostics telemetry`. Read-only; exit code 1 unless the agent runs. On Windows
the MSI puts `bin\trapdctl.cmd`, a launcher for `trapd-agent.exe ctl`, on `PATH`.

### `trapd-agent diagnostics telemetry`

Reports collector mode, events received, kernel and userspace drops (broken down
by reason), queue depth and utilization, retry count, last backend
acknowledgement and end-to-end latency percentiles.

The running agent publishes `<state>/telemetry.json` every 10 s (atomically,
`0600`) and the command renders it, since it runs in a separate process. A
missing report is reported as such rather than as zeroes — all-zero counters are
indistinguishable from a healthy idle agent, which is the most dangerous
possible output.

## HTTP Conventions

- Backend base URL is normalized by trimming whitespace and trailing slashes.
- Online authenticated endpoints use `Authorization: Bearer <agent_secret>`.
- HTTP client uses rustls, bounded timeouts, **fail-closed** CA pinning from `<config>/ca.crt`, optional mTLS from `<config>/agent.crt` + `<config>/agent.key`.
- TLS pinning is mandatory for the control channel: with no `<config>/ca.crt` provisioned the agent **refuses to build any backend client** (enrollment, ingest, heartbeat, config-pull, command-pull all fail) rather than trusting the host system root store — a remote-control agent receiving `kill_pid`/`isolate_network`/`install_package` must not be MITM-able by any host-trusted CA. A present-but-unreadable/unparseable `ca.crt` is also a hard error (never a silent system-root fall-back), and a TLS build error fails closed (no plain-client fall-back).
- Opt-out: set `TRAPD_TLS_ALLOW_SYSTEM_ROOTS=1` (`true`/`yes`/`on`) to deliberately accept the host system trust store when the backend is fronted by a publicly-trusted CA. Logged as a loud warning on every client build. Offline mode never builds a control-channel client, so it is unaffected by pinning.
- Control-plane timeout: 30s total, 10s connect.
- Streaming ingest timeout: 60s total, 10s connect.
- User-Agent: `trapd-agent/<package_version>`.

## Backend API Endpoints

### `POST /api/v1/agents/enroll`

- Auth: none.
- Request body: `EnrollRequest`.
- Response body on 2xx: `EnrollResponse`.
- Transient errors retried: network/timeouts, 5xx, 408, 425, 429, invalid transient 2xx bodies.
- Permanent errors: other 4xx statuses.

### `POST /api/v1/ingest/events`

- Auth: bearer `agent_secret`.
- Request body: JSON array of `AgentEvent`.
- Batch size: up to 500 events, or 4 MiB, whichever comes first. Up to 100 until
  the backend has advertised gzip, and for the delivery at shutdown. A batch never
  waits to fill. A 413 halves the next batches until the queue is empty; an event
  refused alone with 413 is dropped (`backend_rejected`).
- Flush interval: every 1 second (catch-up mode sends the next batch 25 ms after
  a success while 200+ events are queued), plus jittered exponential backoff
  (1 s → 5 min) after a failed batch.
- Delivery is **at-least-once** — see "Idempotent ingest" below.

**Response handling.** The three outcomes map to different queue actions, so the
status code matters:

| Response | Agent behaviour |
|---|---|
| 2xx | events acknowledged and removed from the queue |
| 5xx, 408, 425, 429, timeout, connection error | events stay queued, retried with backoff |
| other 4xx | events **removed** and counted as `backend_rejected` |

A permanent 4xx is treated as unrecoverable on purpose: retrying it forever
would block every event behind it. The events are dropped, but loudly — they are
counted under the `backend_rejected` drop reason and shown by
`trapd-agent diagnostics telemetry` as permanent loss. Do not return a 4xx for a
transient condition.

**Optional per-event acknowledgement.** A 2xx body may report which events were
accepted:

```json
{ "accepted": ["<event_id>", "…"], "rejected": ["<event_id>", "…"] }
```

- `accepted` — durably stored; the agent removes them.
- `rejected` — permanently refused; removed and counted as `backend_rejected`.
- **Not mentioned in either list → the agent keeps the event queued** and
  retries it. Silence is not consent: assuming acceptance would lose events.
- Unknown ids in the response are ignored; duplicates are harmless.
- A 2xx with an absent, empty or unparseable body means "the whole batch was
  accepted", which is the pre-existing contract.

### `POST /api/v1/agents/{agent_id}/heartbeat`

- Auth: bearer `agent_secret`.
- Request body: `HeartbeatPayload`.
- Cadence: `heartbeat_interval_secs` (default 30, floored at 5); the first beat happens immediately at startup.
- Any non-2xx is logged and ignored by the agent.
- `detectors` (ADR B-0030 D4, `agent/src/telemetry/detectors.rs`, always present): `catalog_version`, `build`, `detectors[]` (`id`, `capability`, `state` = `enabled|disabled_by_policy|disabled_fault|throttled|shed`, optional `cause`, `counters` `starts`/`faults`) and `capabilities{}` (`state` = `running|degraded|unavailable|disabled_by_policy`, `affected_detectors`). Built from collector lifecycle (`supervise()`/SensorSupervisor), the live config through `POLICY_GATES`/`FEATURE_GATES` (a new switch that silences a still-running loop goes there), coverage sensor labels, failed event-log channels and eBPF programs, failed and stalled components. Tests fail when a production `impl Collector` is missing from `capability_of` or its `run()` is called outside the registration points. Additive; the backend schema strips it until it reads it. No applied policy revision yet (#612 has no agent-side revision).
- Response (optional JSON, at most 32 KiB): `signed_time`, an envelope in context `trapd/time/v1` that answers the `time_nonce` of this very request. A command that waits for a newer signed time triggers an extra heartbeat, at most every 4 seconds. On Linux a maintenance command, which is another process, asks for it with the empty file `<state>/time_wanted`; the agent looks every 5 seconds and removes it.

### `GET /api/v1/agents/{agent_id}/config`

- Auth: bearer `agent_secret`.
- Request headers: optional `If-None-Match` with previous ETag.
- Success responses: `200` with a **`SignedConfig`** (a signed `ConfigEnvelope`), or `304`.
- The config is security-critical (it toggles `prevention_enabled`, `local_prevention`, `fim_paths`, `honeytoken_response`, `isolation_allowlist_ips`), so it is signed and verified exactly like a response command — the two channels share one verify routine (`load_verifying_key` / `verify_canonical` in `trapd-command` `commands.rs`). The agent **rejects any unsigned/invalid/mis-addressed/rolled-back config** and keeps its last-known-good config.
- Signature: base64 Ed25519 over `canonical_json(ConfigEnvelope)`, verified with the same raw 32-byte key as commands (`<config>/command_signing.pub`).
- Envelope is rejected when: signature invalid, `agent_id` is not this agent, `issued_at` is more than 5 minutes in the future, or `issued_at` is not strictly greater than the last applied config's (replay/rollback protection). The high-water mark is persisted to `<state>/config_issued_at.json`, so rollback is refused across restarts too.
- With a policy trust record these rules move into it, and a v2 config may carry a `policy` statement; see *Policy trust record*.
- The `ETag` is cached **only after a config is successfully verified+applied**, so a rejected (unsigned/tampered) payload is re-fetched and re-evaluated rather than masked behind a later `304`.
- Poll cadence: `config_poll_interval_secs` (default 60, floored at 10); the first pull happens immediately at startup. The accepted config is persisted to `<state>/agent_config.json` and reloaded on the next start, so the agent keeps working from last-known-good when the backend is unreachable.
- The agent now **requires** the body to be a signed `SignedConfig` envelope —
  a bare `AgentConfig` is rejected and the last-known-good config is kept. The
  backend MUST emit `SignedConfig`. See *Backend Implementation Notes* →
  "Signed config delivery".

### `GET /api/v1/agents/{agent_id}/commands`

- Auth: bearer `agent_secret`.
- Response body: JSON array of `SignedCommand`.
- Poll cadence: `command_poll_interval_secs`, minimum 2 seconds.
- Every command must verify against raw 32-byte Ed25519 public key `<config>/command_signing.pub`.
- Control key rotation (B-0020): a delegation of the *installation* root
  (`crates/trapd-command/src/trust/control_keys.rs`, `control-keys-<id>.{json,floor}`
  in the trust dir) replaces that file for good and ends v1. It arrives as
  `control_delegation` in the heartbeat response; the heartbeat field `control_keys`
  acknowledges it and must name only what is stored durably. Damaged state trusts no
  control key; it never falls back to the file.
- Signature input is canonical JSON serialization of `CommandEnvelope`.
- Accepted command nonces are stored in `<state>/command_nonces.json`; replayed nonces are rejected. With a policy trust record the nonces live there instead.

### `POST /api/v1/agents/{agent_id}/validation/runs`

Detection validation ("Proven Coverage", spec TRAPD
`docs/superpowers/specs/2026-12-09-proven-coverage-design.md`, ADR
`docs/adr/0002-validation-runner.md`).

- Auth: bearer `agent_secret`.
- Body: `RunMessage` from `crates/trapd-validation/src/report.rs`, tagged by
  `phase`.
  - `start`: sent before anything runs. Only a `2xx` answer lets the run
    start (fail closed). It is sent once, with one retry after a `401`, and
    has a 10 s timeout.
  - `finish`: the run report, written to `<state>/validation/outbox.json` and
    retried every 30 s. `400`, `404`, `409` and `413` are final.
- Runs start from three places:
  - the signed command `run_validation { run_id, scenarios?, reason? }`;
  - the scheduler (window from the signed config field `validation`);
  - an interrupted run, which is reported as `interrupted` after a restart.

  At most 4 runs per hour, one at a time.
- Marker contract: `AgentEvent.validation = {run_id, scenario, step}` is set
  only in `consume_batch_with` by `validation::registry::stamp`, from the exact
  `(pid, start_time)` of children the runner forked, and their descendants.
  Marks on incoming events are stripped. Marked events:
  - still go to the backend;
  - bypass local shadow and suppression, which the backend evaluates;
  - trigger no automatic response; only exec policy still applies;
  - reach SIEM sinks only with `validation.siem_forward`.
- CLI: `trapd-agent validation list [--json]`; `trapd-agent validation run
  --offline [--scenario ID]...` (root only, runs the runner without a
  backend; no marking).

### `POST /api/v1/agents/{agent_id}/inventory`

- Auth: bearer `agent_secret`.
- Request body: `InventorySnapshot`.
- Cadence: once 15 seconds after startup, then every 6 hours.
- Offline behavior: writes `<state>/inventory.json` instead of POSTing.

## Serialization Rules

- Rust field names serialize as snake_case unless explicitly noted.
- `DateTime<Utc>` serializes as RFC3339 timestamp strings.
- `Uuid` serializes as UUID strings.
- `EventClass` serializes lowercase.
- `EventAction`, `Severity`, `RuleAction`, `CommandPayload.kind`, and `IocRule.type` use snake_case.
- `EventData` is `serde(untagged)`: the payload is not wrapped with a discriminator. Use `class` + `action` from `AgentEvent` to route it on the backend.
- Fields annotated with `skip_serializing_if = "Option::is_none"` are omitted when null.
- `serde_json::Value` fields using `skip_serializing_if = "serde_json::Value::is_null"` are omitted when null/default.

## Policy trust record

B-0041; wire contract: `docs/architecture/policy-trust-wire-contract.md` in the
backend repo. One file per agent identity holds the accepted policy revision
with its content, membership epoch, trust generation, consumed commands, the
open time challenge, the time bound and a counter. Every change is one atomic,
fsynced replacement. An unreadable record is an error, never "empty".

- **Owner.** `trapd-trust.service` (root, no network, no capabilities), started
  by `trapd-trust.socket` (`/var/lib/trapd-trust/helper.sock`, `0600` root). The agent sends
  the received message; the helper verifies the signature itself, decides,
  commits and only then answers. No answer means: not applied, not executed.
- **Which rules apply** follows from the record alone. No record and no helper:
  the previous behaviour with the replay files in the state dir. A record and
  no helper: every config and command is refused. First contact copies the old
  replay files into the record, once.
- **After the first accepted statement** configs without a statement and
  commands without a matching `binding` are refused. Commands live at most 24 h,
  destructive ones 15 min; destructive and time-critical ones also need a signed
  time newer than their issue time, else `rejected_time_uncertain`. The same holds
  for maintenance tokens. De-isolation and other releases need no signed time.
- **Offline recovery** (contract §7, runbook `deploy/OFFLINE-RECOVERY.md`):
  `trapdctl recovery challenge|apply` (`agent/src/trapdctl.rs`, a link to this
  binary, also `trapd-agent ctl`). The helper verifies against the pinned
  installation root and consumes challenge and authorisation in one commit, with
  a raised generation in the same commit. `trapdctl` then runs a de-isolation
  through `isolation_state::release`. An entry left open by a crash is reported
  as interrupted and never run again. The root is
  `/var/lib/trapd-trust/installation-root.json`, copied once from
  `/etc/trapd-release/`; without it every recovery is refused. `trapdctl` runs as
  root outside the sandbox: it must not read `agent.env` or judge a file itself.
- **Uncertain time** (boot, clock jump, stale signed time): suppressions with an
  end date count as expired. Findings that only surface for that reason raise an
  alert but never reach prevention (`Disposition::AlertOnly`).
- **Interrupted commands.** A command consumed but not finished before a crash is
  reported as `interrupted_unknown` at the next start and never run again.
- **Windows** has the same record, owned by the agent service itself, but it is
  switched off until its VM acceptance passed (`WINDOWS_TRUST_VERIFIED_ON_VM` in
  `agent/src/trust/mod.rs`, a constant). Until then it advertises no statements
  and keeps the previous behaviour. Design, limits and acceptance:
  `deploy/README-windows.md`, *Policy trust record*.
- `agent/tests/trust_helper.rs` runs the real helper (needs root).

## Core Event Schema

### `AgentEvent`

```json
{
  "event_id": "uuid",
  "agent_id": "string",
  "hostname": "string",
  "timestamp": "RFC3339 UTC datetime",
  "class": "process|network|system|user|filesystem|memory|kernel|ipc|prevention|detection|log|registry",
  "action": "EventAction",
  "severity": "info|low|medium|high|critical",
  "origin": "EventOrigin, optional",
  "validation": "{run_id, scenario, step}, optional: only on telemetry of a detection-validation scenario",
  "membership_epoch": "integer >= 1, optional: epoch of the policy held at capture",
  "data": "EventData"
}
```

`membership_epoch` is stamped once, in `AgentEvent::new`, and stays with the
event in the spool: an event captured before an epoch change is delivered with
the old epoch. It is absent while the agent holds no policy statement. In OCSF
it is `unmapped.trapd.membership_epoch`.

`event_id` is assigned **once**, when the event is created, and is never
regenerated — not on retry, not on queue recovery, not across an agent restart.
Delivery is **at-least-once**, so the backend MUST deduplicate on `event_id`
idempotently; see *Backend Implementation Notes* → "Idempotent ingest".

### `EventOrigin`

Provenance for gap detection and clock-independent ordering. Optional, so
events from older agents (and journals written by them) still parse.

```json
{
  "boot_id": "string (system boot; stable across agent restarts, changes on reboot)",
  "boot_id_scope": "\"agent_process\", optional (boot_id only covers this agent process; absent = host boot, or an older agent)",
  "sequence_number": "u64 (1-based, +1 per event within one agent run)",
  "monotonic_timestamp_ns": "u64 (CLOCK_MONOTONIC on Linux — same base as bpf_ktime_get_ns)",
  "source": "string, optional (producing collector, e.g. ebpf_exec)"
}
```

- **`sequence_number`** is issued from one process-wide counter, so the stream a
  backend receives is totally ordered and a **gap is direct evidence of loss** —
  `(boot_id, sequence_number)` identifies exactly which events went missing.
  It resets on agent restart; `boot_id` does not, so use the pair.
- The whole block is written when the event is captured and is part of the
  journal record. An event replayed after an agent restart or a reboot keeps the
  `boot_id`, `run_id` and start times of its capture, never the current ones.
- **`monotonic_timestamp_ns`** is immune to NTP steps and manual clock changes,
  which can make `timestamp` non-monotonic or even run it backwards. Use it for
  ordering and latency arithmetic; use `timestamp` for display.

### `EventAction`

```text
create, terminate, exec, connection, snapshot, logon, logon_failed,
session_open, session_close, delete, modify, open, bind, accept, fork,
unlink, rename, chmod, chown, mmap, ptrace, process_access, module_load, shmget, shmat,
ns_change, dns_query, integrity_violation, ransomware_indicator,
agent_tamper, write_rate_anomaly, kill_attempt, process_blocked,
network_isolated, network_deisolated, ip_blocked, ip_unblocked,
file_quarantined, file_restored, policy_updated, command_rejected,
command_accepted, detected, package_installed, package_removed,
package_upgraded, honeytoken_deployed, honeytoken_revoked, honeytoken_access,
log
```

## EventData Schemas

### `ProcessCreateData`

```json
{
  "pid": "i32",
  "ppid": "i32",
  "name": "string",
  "exe": "string",
  "cmdline": "string",
  "uid": "u32",
  "username": "string",
  "exe_sha256": "string, optional",
  "process_start_time": "u64, optional",
  "parent_start_time": "u64, optional",
  "parent_exe": "string, optional",
  "logical_parent": {
    "kind": "service|scheduled_task",
    "name": "string",
    "account": "string, optional",
    "logon_id": "string, optional",
    "registered_at": "RFC 3339",
    "source": "string (e.g. Security:4698)"
  },
  "signature": "valid_embedded|unverified, optional",
  "enrichment_status": "complete|partial|failed, optional",
  "enrichment_errors": "object, optional",
  "truncated_fields": "object, optional"
}
```

`signature` (Windows, optional) is the Authenticode verdict on the image that
`exe_sha256` names, verified without network access. It is present only for
local images outside the system and program folders. `unverified` is not
"unsigned" (a catalog signature lands here too), and `valid_embedded` says that
a trusted publisher signed the file, not that the file is harmless: a rule may
lower a severity with it, not skip a detection.

`logical_parent` (Windows, optional) names the registration that caused a
process whose technical parent is a broker: `services.exe` (Security 4697 /
System 7045) or the Task Scheduler `svchost.exe` / `taskeng.exe` (Security
4698 / 4702; 4699 forgets the task). It is set by `pipeline::logical_parent`
only when the parent image is the broker at `%SystemRoot%\System32`, the
registration predates the child (services 24 h, tasks 7 days), the image
matches, a task's arguments equal the child's argument part exactly (tasks
without arguments are never linked), and exactly one registration fits. `ppid` stays the technical parent.
The creator is identified by account and logon session, not by process: the
records carry no creator pid. WMI starts under `WmiPrvSE.exe` are not linked
yet.

### Process identity: never key on PID alone

On Linux `process_start_time` is the value of field 22 of `/proc/<pid>/stat` —
the process's start time in clock ticks since boot, assigned by the kernel and
immutable for the life of the process. A tick is `1 / sysconf(_SC_CLK_TCK)` s of
the host, never an assumed 10 ms; the heartbeat states the unit
(`process_identity`). Start times from eBPF records are nanoseconds and are
converted to the same ticks before they are emitted. The stable identity of a process is the triple
**`(origin.boot_id, pid, process_start_time)`**, and the backend must correlate
on that, not on `pid`.

The kernel recycles PIDs aggressively. Two events with the same `pid` and
different `process_start_time` are **different processes**; joining them would
fabricate a process lineage that never existed. Identity here is three-valued:
same (both start times known and equal), different (both known and unequal), or
*unknown* (either missing). Treat unknown as "cannot correlate" rather than
guessing either way.

Two processes can share a PID *and* a tick; root provokes it with
`kernel.ns_last_pid`. Kernel records carry nanoseconds, and
`agent/src/telemetry/generation.rs` compares them: from the second process of a
tick on, `process_start_time` and `parent_start_time` are absent for that PID and
tick (`enrichment_errors.process_start_time = "unsupported"` on `exec`). Every
start time that goes into an event therefore comes from
`telemetry::identity::process_start_time` or `recent_exec::start_ticks`, not from
`trapd_platform::procstart`. A process that no kernel record named (polling
without eBPF) is not covered. Response actions check their target with
`procstart` as before; an action that takes its target from an event without a
start time is refused.

The agent applies the same rule internally: its `/proc` poller reports a
recycled PID as a termination followed by a creation, rather than seeing the
PID in two consecutive polls and emitting neither. The termination carries the
name and start time of the process that exited, never those of the process that
took over its PID, and no start time when that was never read.

An `exec` event takes `process_start_time` from the kernel's exec record and
falls back to `/proc` only when the record has none. `ppid` is `0` with an
`enrichment_errors.ppid` entry when the process was gone or `/proc` already showed
another owner of the PID. `parent_start_time` is set when the parent provably still held `ppid`
after its start time was read, or is older than the child; otherwise it is
absent.

**Time namespaces.** Newer kernels shift `/proc` start times by the boot-time
offset of the *reading* process's time namespace; older ones that have time
namespaces do not (seen on 5.10 and EL 8's 4.18). eBPF ones are never shifted.
The agent determines its own offset once, from `/proc/self/ns/time` and
`/proc/self/timens_offsets`, measures with a new thread whether the kernel adds
it, and subtracts it only then, so every start time is in the host's ticks and matches across
sensors and agent runs. If the offset cannot be determined or is not a whole
number of ticks, start times read from `/proc` are absent rather than wrong, and
actions that need one are refused; the heartbeat then says `unknown`. Every reader of field 22 must therefore go
through `trapd_platform::procstart`. The namespace of the *observed* process does
not matter. Containerised agents remain out of scope (ADR B-0025).

The other eBPF events carry the start time of their acting process the same way:
`setuid`, `mmap`, `ptrace`, `shmget`/`shmat`, `ns_change`, `dns_query`,
`write_rate_anomaly`, `kill_attempt` (the sender), `memfd_create` and the eBPF
`module_load`. `fork` names both sides, see `ForkData`. Without the kernel's BTF,
with an older eBPF object, or for two processes in one tick the field is absent.

`user` / `logon` and `logon_failed` read from the journal carry the start time of the
sshd that wrote the record. journald attests the PID, the kernel stamped when the
record was sent, and whoever holds the PID now is the writer only if its start tick
ended before that. The field is absent when that sshd is gone, after a suspend that
the two clocks count differently, for a record of an earlier boot, and always when
the logon was read from an auth log file, where the PID is text.

These events name a process but carry no start time: `dns_response` (the packet is
matched to a PID after the fact), the ancestors of a honeytoken alert, and `log`,
whose PID is a claim of whoever wrote the record. Treat their process as unknown
identity.

**Time of `exec` and `fork`.** Both are dated to the kernel's record
(`AgentEvent::observed_at`), not to the end of enrichment: hashing a program can
take longer than the program runs, and what it did meanwhile would sort before its
own exec. `sequence_number` stays the order of delivery, so it can disagree
with `timestamp`.

On Windows, `process_start_time` is the native process-creation FILETIME.
Network connections, honeytoken accessor lineage and ransomware indicators
also carry an optional observed `process_start_time`. Automatic process control
requires that generation and compares it against the action handle (Windows)
or a PID-stable pidfd (Linux); missing identity only permits an alert.

`kill_pid`, `freeze_pid`, `thaw_pid` and `collect_process_memory` commands can
also carry a signed `process_start_time`. Windows requires that exact observed
creation FILETIME on the action or memory-read handle; missing, zero or stale
generations are refused without an action, snapshot or memory artifact.
Legacy commands still decode and verify. Both platforms require an observed generation for process signals and memory collection.
Command producers must preserve the observed u64 exactly when signing, rather
than rounding it through a floating-point representation.

At start both process collectors emit the already-running processes once as
`process` / `snapshot` events with a `ProcessCreateData` payload (cap 4096,
64 events per 50 ms, overflow counted as `rate_limit_applied` /
`userspace_channel_full`, no start time = not emitted). `parent_start_time` is
set only when the parent's start time is provably older than the child's. The
backend must treat `snapshot` as lineage only, not as a process creation.

On Windows the first `snapshot` has no `exe_sha256`. When the image could be
hashed later, a second `snapshot` follows with its own `event_id` and
`sequence_number`, the same `timestamp` and process fields, and `exe_sha256`
added. It is the same observation, not a restart of the process.

Linux honeytoken kernel events append their original `bpf_ktime_get_ns` timestamp.
Older kernel objects still decode as access telemetry but lack an identity that
can authorize automatic process control. Attribution requires the end of the
observed `/proc` creation tick to precede that timestamp and a stable start time
across enrichment. Creation-tick ambiguity, and processes started after host
suspend whose boottime starts exceed the monotonic event time, conservatively
remain unattributed; the detection is retained and destructive control is denied.

### Process identity on Windows

`process_start_time` and `parent_start_time` are the creation FILETIME (100 ns
since 1601), from the ETW process record (`CreateTime`) or `GetProcessTimes`,
which were bit-identical in the lab probe (TRAPD#668; one build so far). WMI
truncates it to 1 µs and is never a source. A value that is zero, negative or not
64 bits wide is treated as unknown.

`process.terminate` carries the start time of the process that exited, never its
exit time:

- ETW: `CreateTime` of the ProcessStop record. If a record has none, the start
  time cached from the ProcessStart record is used only while the PID still
  reads the same creation time, because then its holder is the process that
  stopped. Otherwise the field is absent.
- Poller: the start time read while the process lived; for a reused PID that of
  the previous occupant. Absent when it could not be read or falls outside the
  start second listed for the process, because the PID may have changed hands.
  Name and start time come from two calls, so a PID reused between them within
  milliseconds can pair the old name with the new start time.
- A stop waiting behind a held create (`pipeline::process_merge`) is attached
  only to the generation it names.

`parent_start_time` of an ETW start is the creation time a live parent reads, else
that of the parent's own start record, matched by `ParentProcessSequenceNumber`
(`etw_map::SeenStarts`). Number and PID must agree and the parent must be older.
Without the numbers (older builds), or when the parent's start record was lost or
predates the agent, a parent that is gone stays unknown.

ETW network, named-pipe, DNS and AMSI records are read up to about a second late, so
a short-lived process is often gone by then. Their start time is the creation time
the PID reads now, if it is not younger than the record. Otherwise it comes from the
stop record of the PID (`etw_map::EndedProcesses`): that names the creation time and
is written before the PID is released, so a record between the two times belongs to
that process, whatever else was lost. An event whose process started in this session
and is gone waits up to 2 s for the stop record (`etw_map::AwaitingStop`, at most
512), then goes out without a start time. A start record alone is no proof.

A PowerShell script block (4104) carries the start time of the process Windows names
in the record while that process still runs and is not younger than the record.

User-space `module_load` events (DLLs) carry the start time of the loading
process; driver loads belong to System (pid 4) and carry none. These name a
process without a start time, so treat it as unknown identity: `process.create`
derived from Security 4688 / Sysmon 1 (the records have only a PID) that no sensor
report completed, typically of a process that ended before the agent's ETW session
started, the PID of any other event-log record, ETW events whose process was gone
and whose stop record never came, and registry changes without a proven writer.

**`boot_id`.** Windows has no boot UUID, so the agent keeps one UUID per boot in
`<state>/boot_identity.json` (`telemetry::boot_session`); `boot_id` survives agent
restart, update and rollback, and `boot_id_scope` is absent. With
`TRAPD_PERSISTED_BOOT_ID=0` (`agent.env`) it mints a random one per process instead
and marks it `boot_id_scope = "agent_process"`.

- The record is valid for the running boot only when the prefetcher boot counter
  (`PrefetchParameters\BootId`) is equal *and* the boot start time agrees within
  2 s, so a stuck or reset counter does not join two boots. A missing, corrupt,
  oversized or unknown-version file, or another boot, gives a new UUID.
- When a marker is unreadable, the boot start lies before 2026 (a clock that lost
  its time starts every boot alike) or the file cannot be written, `boot_id` falls back
  to the marked per-process one. Every doubt loses a correlation; none may
  invent one.
- Only the agent writes the file. The guard and CLI verbs read it.
- A restored VM snapshot replays the earlier boot, including its UUID and
  sequence numbers. No OS source can detect that; `run_id` tells the runs apart.
- `monotonic_timestamp_ns` counts from the start of the agent process on
  Windows, so order by it only within one `run_id`.

It is on by default by decision of the owner (2026-12-28), ahead of the hardware
validation that ADR B-0025 D2 asks for: standby, hibernate and Fast Startup are
unmeasured. Procedure for that: `docs/process-identity-validation-windows.md`.

### Partial enrichment

`/proc` enrichment happens *after* the kernel event, so a short-lived process —
exactly the kind the eBPF tracer exists to catch — may already be gone. The raw
kernel record always ships; fields that could not be resolved are reported
instead of being silently emitted as empty:

```json
{
  "pid": 1234,
  "exe": "/usr/bin/bash",
  "cmdline": "",
  "enrichment_status": "partial",
  "enrichment_errors": { "cmdline": "process_exited" }
}
```

- `enrichment_status` — `partial` (some fields resolved) or `failed` (none did,
  which points at `hidepid`/missing capabilities rather than a process race).
  **Omitted entirely when enrichment was complete**, so fully-enriched events
  carry no overhead.
- `enrichment_errors` — `field -> cause`, one of `process_exited`,
  `permission_denied`, `timeout`, `parse_failed`, `unsupported`, `io_error`.
  `process_exited` is expected and benign; `permission_denied` is a deployment
  problem.
- An empty `cmdline` with no error means the command line really was empty.
- Windows: an ETW process start whose record names no image, for a process
  that is already gone, ships with `name == ""`, `exe == ""` and
  `enrichment_errors.exe = "io_error"`. Such a start has no command line
  either and is held for the merge grace; a Security 4688 record of the same
  process that arrives in that time fills name and image.

### Truncation

Fields with a size ceiling are cut on a UTF-8 boundary and marked, so a
consumer can tell a complete value from a prefix:

```json
{
  "cmdline": "…16384 bytes…",
  "truncated_fields": {
    "cmdline": { "truncated": true, "original_length": 131072, "captured_length": 16384 }
  }
}
```

Ceilings: command line 16 KiB, single event 256 KiB, ingest batch 4 MiB / 500
events. An event still over the event limit after field truncation is dropped
as `event_too_large` rather than being allowed to wedge the batch.

### Redaction

A command line is evidence and ships as observed, with one exception: an
argument that is a credential by the syntax of the program it is passed to.
Today that is the password of `net user <name> <password> [/add ...]` (also
`net1`, `net users`, a full image path, and the command inside a quoted
argument such as `cmd /c "..."`). It is replaced by `***redacted***`; program,
verb, account name and switches stay, so `net user <name> ***redacted*** /add`
remains matchable. `net user <name>`, `net user <name> *` and
`net user <name> /delete` are unchanged.

Applied on Windows to `ProcessCreateData.cmdline` (ETW, poller, and the event
derived from Security 4688 / Sysmon 1), to the forensic snapshot, and to the
`CommandLine` / `ParentCommandLine` fields and the `message` of the raw 4688 /
Sysmon 1 log record. Implemented in `trapd_schema::redact`, together with the
credential arguments of other tools (`--password=`, `curl -u`, `Authorization`
headers, URL userinfo, secret assignments). The command behind `cmd /c` is read
by cmd's own rules: the first and the last quote are dropped and text behind the
last one is kept, and `set NAME=value` with a secret name loses the whole value
up to the end of that command. Credentials in a syntax not listed here are not
recognised.

### `ProcessTerminateData`

```json
{
  "pid": "i32",
  "name": "string",
  "process_start_time": "u64, optional (start, never exit, time of the process that exited)"
}
```

### `ExecEventData`

```json
{
  "pid": "i32",
  "ppid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "exe": "string",
  "cmdline": "string",
  "cwd": "string",
  "container_id": "string, optional",
  "process_start_time": "u64, optional",
  "parent_start_time": "u64, optional",
  "enrichment_status": "complete|partial|failed, optional",
  "enrichment_errors": "object, optional",
  "truncated_fields": "object, optional"
}
```

`parent_start_time` makes the parent→child link survive PID reuse as well: a
`ppid` on its own is subject to exactly the same recycling problem as `pid`.

### `NetworkConnectionData`

```json
{
  "protocol": "string",
  "src_addr": "string",
  "src_port": "u16",
  "dst_addr": "string",
  "dst_port": "u16",
  "state": "string",
  "pid": "i32, optional",
  "process": "string, optional"
}
```

### `SystemSnapshotData`

```json
{
  "os": "string",
  "kernel": "string",
  "distro": "string",
  "cpu_count": "usize",
  "cpu_usage_pct": "f32",
  "memory_total_mb": "u64",
  "memory_used_mb": "u64",
  "memory_free_mb": "u64",
  "uptime_secs": "u64",
  "load_avg": ["f64", "f64", "f64"]
}
```

### `UserLogonData`

```json
{
  "username": "string",
  "src_addr": "string, optional",
  "src_port": "u16, optional",
  "auth_method": "string, optional",
  "success": "bool",
  "pid": "i32, optional (Linux: the sshd that reported the logon)",
  "process_start_time": "u64, optional (start time of pid; journal records only)"
}
```

### `UserSessionData`

```json
{
  "username": "string"
}
```

### `RegistryEventData`

`class=registry` with `action=create|modify|delete` routes to this
payload. Snapshot polling reports persistence-location value changes; native
Security/Sysmon records can also report key operations and renames.

```json
{
  "key_path": "string (hive-prefixed destination path)",
  "value_name": "string",
  "category": "run_key|service|ifeo|winlogon|appinit|defender|com_hijack|uac_hijack|scheduled_task|startup_env|native_registry|storm",
  "user_sid": "string, optional",
  "old_value": "string, optional",
  "new_value": "string, optional",
  "rename_from": {
    "key_path": "string (hive-prefixed source path)",
    "value_name": "string, optional"
  },
  "suppressed": "u32, optional",
  "pid": "i32, optional (writing process)",
  "process_start_time": "u64, optional (creation FILETIME of that process)"
}
```

- `key_path` identifies the destination key, for example
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. `value_name` is
  `(Default)` for an unnamed value and `(Key)` for a key operation.
- `user_sid` identifies the owning user hive, not the writing process or actor.
- `pid` and `process_start_time` name the process that wrote the value. They
  are set only when the Kernel-Registry ETW sensor
  (`registry_writer_etw_enabled`) saw the write itself, never inferred, and are
  the same identity process events carry (`pid` + creation FILETIME).
  `process_start_time` is omitted when the generation could not be proven (a
  writer that started before the sensor and exited before its write was
  delivered); `pid` alone must then not be joined to a process. Both are
  omitted on changes only the snapshot diff found.
- `origin.source` is `windows_registry_snapshot` for a change found by the
  snapshot diff (with or without writer; the event id is the same either way)
  and `windows_registry_etw` for a write only ETW saw: a value set and removed,
  or changed and changed back, between two snapshots. One event per change:
  a write reported from ETW is not repeated by a later snapshot.
- `category=uac_hijack` covers the per-user shell handlers auto-elevating
  binaries resolve (`ms-settings`, `mscfile`, `exefile`, `Folder`, each
  `\shell\open\command`, unnamed value and `DelegateExecute`) under
  `HKU\<sid>_Classes`.
- `old_value` and `new_value` contain value data only when known; omitted data
  must not be interpreted as an empty string. Captured registry value data is
  truncated to 1024 characters; the raw native log remains separate evidence.
- Native renames use `action=modify` with `rename_from`; `rename_from` is
  optional and appears only for observed name changes. Its
  `key_path` identifies the source key; an omitted `value_name` means a key
  rename, while a present `value_name` identifies the source value. The outer
  `key_path`/`value_name` identify the destination. Both `old_value` and
  `new_value` are omitted for renames whose value data is unknown; names must
  not be stored as value data.
- `category=storm`, `action=modify` is a rate-limit summary. `suppressed` is the
  number of changes suppressed and `new_value` names the affected watch
  category; the empty key/value names do not describe a registry mutation.

### `FileEventData`

```json
{
  "path": "string"
}
```

### `FileOpenData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "path": "string",
  "flags": "u64",
  "argv_sha256": "string, optional (sensitive-file sensor only)"
}
```

`argv_sha256` is the SHA-256 of the argument vector the kernel captured at the exec before the open:
the arguments, each followed by a NUL, as in `/proc/<pid>/cmdline`. It names exactly one argv, also
when an argument contains white space and `cmdline_evidence` is therefore absent. It is left out when the argv was not captured whole or a
credential in it was redacted, because the credential could be guessed from the hash. To compute one:
`printf 'perl\0-e\0code\0' | sha256sum`.

**Counting (`TRAPD_FOLD_OPENS=1` in `agent.env`, off by default,
`pipeline::reduce::open`).** An open stays a single event when it has `sensitive_class`,
belongs to a validation run, or `open::stands_alone` keeps its path: every path a shipped rule
names, program, library and web directories, start-up and credential files, hidden
files, common script types, system logs, and paths that are relative, not normalised or possibly
cut. The rest is counted per process, program, user, directory and file type until the calendar
minute ends. The newest of these events is sent with `suppressed_repeats` (the number of others).
Opens of `/dev/null` and the like and of a process's bookkeeping files in `/proc` are counted per
program and user. Withheld opens are counted as `merged_report:filesystem:open`.
`TRAPD_FOLD_OPENS_KEEP=/a:/b/c` adds path prefixes that stay single; nothing removes a built-in one.

Limits: the agent does not know rules a customer wrote. A rule on one file name, or on the number
of *different* files, needs its directory in `TRAPD_FOLD_OPENS_KEEP`; there is no setting for a name
in any directory. The names of counted files are gone, except the newest: a program written to
`/tmp/x` is seen when it runs, not always when it is written. This also holds behind a symbolic
link to a kept directory. The SIEM forwarder and the local mirror get the reduced events too. A crash
loses up to one minute of counts. When a shipped rule on file access is added, its paths belong
into `stands_alone` and its test.

### `NetworkSocketData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "op": "string",
  "family": "string",
  "addr": "string",
  "port": "u16"
}
```

### `ForkData`

```json
{
  "parent_pid": "i32",
  "child_pid": "i32",
  "parent_comm": "string",
  "child_comm": "string",
  "process_start_time": "u64, optional (start time of the child)",
  "parent_start_time": "u64, optional (start time of the parent)",
  "thread": "bool, optional (true: child_pid is a thread of parent_pid, not a process)",
  "suppressed_repeats": "u64, optional (forks this event stands for beside its own)"
}
```

`parent_pid` is the process that called fork. With `CLONE_PARENT`, or once the
creator exited, `/proc` names another parent. The poller's `create` of a process
whose fork record was read names the creator too (`telemetry::generation::creator`),
so `fork` and `create` of one process agree. `exec` and `snapshot` name the parent
at that moment, which can be the process that adopted an orphan.
**Folding (`TRAPD_FOLD_FORKS=1` in `agent.env`, off by default,
`pipeline::reduce::fork`).** A fork is held for up to 3 s. If the same process
(PID and known start time) execs before it does anything else, and the exec names
the same parent, the `exec` carries `fork {forked_at, parent_pid, parent_start_time,
parent_comm}` and the fork is withheld. Otherwise it is sent: always when the child acts, and
up to 300 per minute when it does not. Quiet forks beyond that (held 12 s longer), and all new
threads, are sent as one event per parent process and minute with `suppressed_repeats`. Withheld forks are
counted as `merged_report:process:fork` and `merged_report:thread:fork`. Host detections,
prevention and the local audit log run before the stage. At a crash up to 15 s of forks and one
minute of sums are lost; forks withheld in the last 3 s before an orderly stop are not in a
heartbeat any more. When a calendar minute ends, sums and waiting forks are sent before the
first event of the next, because the backend counts events per minute. In a storm of more than 4096
waiting forks the oldest are summed up without the longer wait, so a child that acts after that
and is gone before the next poll has no process event of its own. Before switching it on read
`docs/investigations/event-volume.md`.

The kernel reports new threads as forks too. Those carry `thread: true` and no
`process_start_time`. `parent_pid` is the process, also when one of its threads
forked. Without BTF the classic tracepoint is used: then `parent_pid` is the id of
the forking *thread* and the three optional fields are absent. That tracepoint yields
nothing on kernels whose record stores the names as `__data_loc` (seen on 6.18);
`ebpf_telemetry_programs["sched/sched_process_fork"]` is `false` then. Every fork of a
process costs the agent two look-ups in the table of `telemetry::generation`; that
table holds 16384 processes and forgets the older half, marks of ambiguous ones included.

### `FileUnlinkData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "path": "string"
}
```

### `FileRenameData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "old_path": "string",
  "new_path": "string"
}
```

### `FileChmodData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "path": "string",
  "mode": "u32"
}
```

### `FileChownData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "path": "string",
  "new_uid": "u32",
  "new_gid": "u32"
}
```

### `MmapData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "addr": "u64",
  "len": "u64",
  "prot": "u32",
  "flags": "u32",
  "description": "string",
  "process_start_time": "u64, optional"
}
```

### `PtraceData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "request": "u32",
  "target_pid": "i32",
  "process_start_time": "u64, optional"
}
```

### `ProcessAccessData`

Windows, `process/process_access`. Only calls that succeeded. Unknown fields are
omitted.

```json
{
  "kind": "open_process|open_thread|remote_thread",
  "source_pid": "u32",
  "source_exe": "string, optional",
  "source_start_time": "u64, optional (creation FILETIME)",
  "source_user": "string, optional",
  "target_pid": "u32",
  "target_exe": "string, optional",
  "target_start_time": "u64, optional (creation FILETIME)",
  "granted_access": "string, optional, e.g. 0x1010; absent for remote_thread",
  "access_classes": ["vm_read|vm_write|vm_operation|create_thread|dup_handle|create_process|all_access|maximum_allowed|generic_all|set_context|get_context|suspend_resume"],
  "target_tid": "u32, optional",
  "repeats": "u32"
}
```

- `granted_access` is the mask the caller *asked for*; ETW does not report the
  granted one.
- `set_context`, `get_context` and `suspend_resume` occur on `open_thread` only.
- `repeats` counts identical accesses (kind, both processes, mask) folded since
  the previous event for them. An event sent when a folding window ends stands
  for the latest access (its time and thread) and counts the earlier ones.
- **Rollout order:** OCSF maps this action to 1007/3. A backend whose pinned
  `trapd-schema` does not know it rejects the event ("OCSF fields contradict
  source evidence"), so update the backend before switching the sensor on.

### `ModuleLoadData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "name": "string",
  "taints": "u32",
  "process_start_time": "u64, optional (start time of the loading process)"
}
```

### `ShmData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "op": "string",
  "key": "i32",
  "size": "u64",
  "flags": "i32",
  "process_start_time": "u64, optional"
}
```

### `NsChangeData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "op": "string",
  "namespaces": "string",
  "flags": "u64",
  "process_start_time": "u64, optional"
}
```

### `DnsData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "dst_addr": "string",
  "dst_port": "u16",
  "process_start_time": "u64, optional"
}
```

### `IntegrityViolationData`

```json
{
  "path": "string",
  "expected_hash": "string",
  "actual_hash": "string",
  "size_delta": "i64"
}
```

### `RansomwareIndicatorData`

```json
{
  "indicator_type": "string",
  "path": "string, optional",
  "pid": "i32, optional",
  "comm": "string, optional",
  "entropy": "f64, optional",
  "write_rate": "u64, optional",
  "details": "string"
}
```

### `AgentTamperData`

```json
{
  "path": "string",
  "action": "string"
}
```

### `WriteRateAnomalyData`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "write_count": "u64",
  "burst_threshold": "u64",
  "process_start_time": "u64, optional"
}
```

### `KillAttemptData`

```json
{
  "sender_pid": "u32",
  "sender_uid": "u32",
  "sender_gid": "u32",
  "sender_comm": "string",
  "target_pid": "i32",
  "signal": "i32",
  "signal_name": "string",
  "process_start_time": "u64, optional"
}
```

### `PreventionEventData`

```json
{
  "kind": "string",
  "target": "string",
  "success": "bool",
  "reason": "string",
  "rule_id": "string, optional",
  "command_id": "string, optional",
  "details": "object|array|string|number|bool|null, optional"
}
```

Known `kind` values include `process_block`, `network_isolate`, `network_deisolate`, `ip_block`, `ip_unblock`, `quarantine`, `restore`, `policy_update`, `command_rejected`, `command_accepted`, `honeytoken_deploy`, `honeytoken_revoke`, `honeytoken_response`, `process_freeze`, `process_thaw`, `deception_escalation`, `network_block`, `network_alert`, `process_alert`, `ioc_protection_state`, `ioc_block_record_damaged`. A rule match that may not block carries `details.block_withheld` (`time_uncertain`, `ioc_expired`, `ioc_start_unknown`); equal matches are reported once a minute with `details.suppressed_repeats`.

### `HoneytokenAccessData`

Emitted (`class=detection`, `action=honeytoken_access`, severity `critical`) when a
deployed honeytoken is opened. By construction no legitimate workflow reads a
honeytoken, so `confidence` is always `100`. The payload binds the access to the
accessor's full process lineage (the "flight recorder" idea) so the backend can
reconstruct how the touching process came to exist.

```json
{
  "token_id": "string (matches HoneytokenRecord.id)",
  "path": "string (absolute path opened)",
  "kind": "string (token family)",
  "open_flags": "u64 (read-only access still fires)",
  "confidence": "u8 (always 100)",
  "mitre_tactic": "string",
  "mitre_technique": "string",
  "accessor": "ProcessLineage",
  "session": "SessionContext, optional (issue #32 point 5)"
}
```

### `SessionContext` (issue #32, point 5)

Captured from `/proc` at detection time and attached to `HoneytokenAccessData`
(and echoed, with the remote IP correlated, into the `honeytoken_response`
event). Binds the access to *who* and *where*: the login session, controlling
terminal, the originating remote IP, and the container/namespace/cgroup. All
fields are optional and omitted when unresolved.

```json
{
  "loginuid": "u32, optional",
  "login_user": "string, optional (resolved from loginuid)",
  "audit_session_id": "u32, optional",
  "tty": "string, optional (e.g. pts/3)",
  "cwd": "string, optional",
  "cgroup": "string, optional (most specific cgroup path)",
  "container_id": "string, optional (parsed from cgroup)",
  "container_runtime": "string, optional (docker|containerd|cri-o|podman|kubepods)",
  "namespaces": { "pid": "u64?", "net": "u64?", "mnt": "u64?", "user": "u64?", "cgroup": "u64?", "ipc": "u64?", "uts": "u64?" },
  "remote_addr": "string, optional (correlated from auth.log logons)",
  "remote_port": "u16, optional"
}
```

### `ProcessLineage` / `ProcessAncestor`

```json
{
  "pid": "i32",
  "uid": "u32",
  "gid": "u32",
  "username": "string",
  "comm": "string",
  "exe": "string, optional",
  "cmdline": "string, optional",
  "ancestors": ["ProcessAncestor"]
}
```

```json
{
  "pid": "i32",
  "comm": "string",
  "exe": "string, optional",
  "cmdline": "string, optional"
}
```

`ancestors` lists the parent chain nearest-first, walking up toward PID 1
(bounded depth). The `honeytoken_response` prevention event (above) records the
policy-driven reaction (`alert`/`freeze`/`kill`/`isolate`) taken for each access,
and its `details` bundle the point-5 forensics: `frozen`, the `snapshot`
(process state / exe / cwd / cmdline / open files when frozen), the correlated
`session`, the `flight_recorder` pre-history (recent pid-bearing telemetry for
the accessor + its ancestry), and `escalation_triggered`. The `freeze` level
sends SIGSTOP and snapshots instead of killing — "freeze, snapshot, then
decide"; an operator then issues `freeze_pid`/`thaw_pid`/`kill_pid`.

### `DetectionData`

```json
{
  "rule_id": "string",
  "title": "string",
  "category": "string",
  "mitre_tactic": "string, optional",
  "mitre_technique": "string, optional",
  "confidence": "u8, 0-100",
  "subject": "string",
  "detail": "string",
  "evidence": "object|array|string|number|bool|null, optional"
}
```

### `LogEventData`

Canonical record from the generic log collector (`class=log`, `action=log`).
Every source (plain file, rotated file, systemd journal, syslog listener)
emits this shape so the backend, Sigma engine and SIEM forwarder do not need
a per-product decoder. The field is `source_path` rather than `path` so
untagged `EventData` cannot collide with the legacy `{path}` FileEvent payload.

```json
{
  "source": "string (configured name, e.g. nginx)",
  "source_type": "file|journal|syslog",
  "source_path": "string (absolute path, journal unit, or listen address)",
  "parser": "string (nginx_access|json|syslog|auditd|…)",
  "message": "string (original, possibly multiline; truncated and marked)",
  "category": "authentication|web|database|audit|container|syslog|application",
  "log_timestamp": "RFC3339, optional (parsed from the line)",
  "facility": "string, optional",
  "log_severity": "string, optional (emerg..debug)",
  "proc": "string, optional",
  "pid": "i32, optional",
  "process_start_time": "u64, optional (AMSI and PowerShell script blocks only; see process identity)",
  "uid": "u32, optional",
  "username": "string, optional",
  "log_host": "string, optional",
  "fields": "object (parser-extracted: status, uri, syscall, src_addr, …)",
  "mitre_tactic": "string, optional",
  "mitre_technique": "string, optional",
  "offset": "u64, optional",
  "inode": "u64, optional",
  "truncated_fields": "object, optional"
}
```

#### Rootkit findings (`category: "rootkit"`)

Cross-view rootkit and host-manipulation detections arrive as ordinary
`class=detection` / `action=detected` events with `origin.source = "rootkit"`,
so no new routing is required. They are distinguished only by
`category: "rootkit"` and their `rule_id`:

```text
rootkit.process_hidden_from_listing      rootkit.process_hidden_from_procfs
rootkit.socket_hidden_from_procfs        rootkit.listener_hidden_from_host_views
rootkit.module_hidden_from_proc_modules  rootkit.module_hidden_after_load
rootkit.module_not_in_module_tree        rootkit.module_unsigned
rootkit.module_unloaded                  rootkit.known_rootkit_module
rootkit.module_file_changed              rootkit.module_tree_bulk_change
rootkit.file_hidden_from_listing         rootkit.dir_entry_hidden_from_libc
rootkit.subdirectory_hidden_from_listing rootkit.file_listing_inconsistent
rootkit.mount_hidden_from_interface      rootkit.file_shadowed_by_mount
rootkit.login_session_hidden_from_utmp
rootkit.system_binary_tampered           rootkit.system_binary_changed
rootkit.system_binary_shadowed           rootkit.system_binaries_bulk_change
rootkit.ld_preload_configured
```

`evidence` carries a `views` object naming which interfaces agreed and which
did not (e.g. `{"netlink": true, "procfs": false}`), which is the substance of
the finding — the backend should surface it rather than only the `detail`
string, because *which* view lied narrows down what was hooked.

`rootkit.listener_hidden_from_host_views` also carries
`evidence.network_namespace`: `host` (the agent's own namespace),
`not_listed` (another namespace whose tables do not list the socket either),
`listed_outside_container` (listed in a separate namespace, but the process
belongs to no container) or `unreadable`. A container's port that its own
namespace lists is not a finding.

Two things matter when triaging these on the backend:

- **`confidence` is calibrated, not decorative.** A digest that disagrees with
  the distribution's own package database is 95; an unsigned module — which a
  locally built DKMS driver produces legitimately — is 45. Treating the
  category as uniformly critical throws that away.
- **A `*_bulk_change` finding is the agent saying "this was probably a package
  upgrade".** It is emitted at `Low` *instead of* the individual findings, so
  escalating it defeats the noise suppression it exists to provide.
  `rootkit.file_listing_inconsistent` is the same shape for the hidden-file
  check: at that scale the comparison itself is the likelier explanation, so it
  replaces the individual `rootkit.file_hidden_from_listing` findings.
- **The concealment findings name *where* the lie lives, and that is the
  actionable part.** `rootkit.dir_entry_hidden_from_libc` means the C library
  disagrees with the `getdents64` syscall, so the compromise is in userspace
  (an `/etc/ld.so.preload` library) and pairs with
  `rootkit.ld_preload_configured`. `rootkit.file_hidden_from_listing` and
  `rootkit.subdirectory_hidden_from_listing` mean the syscall itself is lying,
  which is a kernel-level implant. `evidence.name_source` records how the agent
  learned the name at all (`ebpf`, `proc_fd`, `proc_maps`), since a filtered
  listing cannot supply it.
- **An absent view is reported as absent, never as agreement.** A kernel
  without `/proc/self/mountstats`, a filesystem whose `st_nlink` is not a
  subdirectory count, a `utmp` whose record layout is not the assumed one, or a
  `utmp` recording no live session at all: each disables its check rather than
  producing a finding. `trapd-agent diagnostics rootkit` prints the size of
  every view for exactly this reason.

The rootkit sweeps are configured by environment variables on the host, not
over the signed config channel: adding `AgentConfig` fields changes the
canonical byte sequence the backend must sign, which would make every agent
reject config from a backend that had not been updated in lockstep. See
`CAPABILITIES.md` §2b for the variables.


## Enrollment Schemas

### `EnrollRequest`

```json
{
  "enrollment_token": "string",
  "device_id": "string",
  "hostname": "string",
  "os_version": "string",
  "arch": "string",
  "agent_version": "string"
}
```

### `EnrollResponse`

```json
{
  "agent_id": "string",
  "agent_secret": "string",
  "project_id": "string"
}
```

### `Credentials`

Persisted locally in `credentials.json`.

```json
{
  "agent_id": "string",
  "agent_secret": "string",
  "project_id": "string"
}
```

## Heartbeat Schemas

### `HeartbeatPayload`

```json
{
  "agent_id": "string",
  "hostname": "string",
  "agent_version": "string",
  "timestamp": "RFC3339 UTC datetime",
  "metrics": "Metrics"
}
```

Every beat also carries `process_identity`, which says how to read the process
identities in this agent's events. All four fields are always present; a missing
block means an older agent.

```json
{
  "start_time_unit": "clock_ticks|filetime_100ns",
  "ticks_per_second": "u64|null (null: the system does not say)",
  "boot_id_scope": "host_boot|agent_process",
  "time_namespace": "host|offset|unknown|not_applicable"
}
```

`time_namespace` is `offset` when start times from `/proc` were converted to host
values, `host` when they are host values already (also inside a time namespace
whose offset the kernel does not add), `unknown` when they could not be and are absent (see *Process
identity*), and `not_applicable` outside Linux.

The heartbeat also carries `agent_uptime_seconds`, `agent_last_restart`,
`previous_shutdown`, and process-local `pipeline` counters. Valid startup
journal records are counted in `pipeline.replayed_from_disk`, including records
subsequently evicted while enforcing recovery capacity. They are not included
in `produced` or `spooled`.

For a quiescent delivery queue:
`spooled + replayed_from_disk == acked + queued + queue_drops`, where
`queue_drops` is the sum of `dropped_by_reason.persistent_queue_full` and
`dropped_by_reason.backend_rejected` (absent reasons mean zero).
Do not substitute `dropped_total`: it includes pre-queue losses and corrupt or
unsupported journal records that were never successfully replayed. Live
snapshots read independent counters, so a single heartbeat is not an atomic
balance check. Compare counters within the same `agent_last_restart` cohort.

Policy trust fields (absent on installs without a working trust helper):

- `policy_statement: 1`: this install can honour signed policy statements.
- `local_prevention`: `{v, classes: [{class, revision, actions}]}`, always sent.
  `actions` maps each action of this OS to `none`, `pilot` or `general`; see
  `docs/local-prevention.md`.
- `trust_state`: `{control_epoch, revision, content_sha256, membership_epoch,
  trust_generation, counter, conflict?}` of the accepted statement.
- `time_nonce`: single-use request for a signed time, only after the first
  accepted statement.

### `Metrics`

```json
{
  "cpu_usage_pct": "f32",
  "cpu_logical_cores": "usize",
  "memory_total_mb": "u64",
  "memory_used_mb": "u64",
  "memory_used_pct": "f32",
  "swap_total_mb": "u64",
  "swap_used_mb": "u64",
  "disk_total_mb": "u64",
  "disk_used_mb": "u64",
  "disk_used_pct": "f32",
  "load_avg": ["f64", "f64", "f64"],
  "uptime_secs": "u64",
  "process_count": "usize",
  "agent_cpu_pct": "f32",
  "agent_rss_mb": "u64"
}
```

`agent_cpu_pct` is the agent's own CPU since the previous beat as a share of the
whole machine (0 on the first beat); `agent_rss_mb` is its resident memory.

## Inventory Schemas

### `InventorySnapshot`

Current `schema_version` is `2` (v2 added `recon_profile`).

```json
{
  "schema_version": "u32",
  "agent_id": "string",
  "device_id": "string",
  "hostname": "string",
  "agent_version": "string",
  "collected_at": "RFC3339 UTC datetime",
  "os": "OsInfo",
  "hardware": "HardwareInfo",
  "network": ["NetInterface"],
  "software": "SoftwareInventory",
  "users": ["UserAccount"],
  "recon_profile": "ReconProfile"
}
```

### `ReconProfile`

Deception recon profile: deterministic honeytoken candidates derived on-agent
from the observed context (users + installed software + cheap on-host
existence checks). Sent to the backend so it can generate believable content
and rank placements. Candidates are pre-sorted by descending `score`.

The candidate set follows the attacker playbook (MITRE **T1552** Unsecured
Credentials / **T1083** File & Directory Discovery). The governing rule: a
candidate is only proposed where the genuine artefact is plausible (e.g. no
`~/.aws/credentials` unless `awscli` is installed), so the placement does not
reveal the trap.

```json
{
  "schema_version": "u32",
  "candidates": ["TokenCandidate"]
}
```

### `TokenCandidate`

```json
{
  "kind": "string (ssh_private_key|aws_credentials|pgpass|my_cnf|docker_config|kube_config|webroot_env|root_backup_keys|passwords_kdbx|shell_history)",
  "path": "string (absolute path where the genuine artefact would live)",
  "mitre_technique": "string (e.g. T1552.004)",
  "rationale": "string (which observed evidence justified this candidate)",
  "context": ["string (tags: user:<name>, pkg:<name>, dir:<path>, …)"],
  "score": "u8 (0-100, context strength × attacker attractiveness)",
  "mode": "u32 (octal file mode, e.g. 384 = 0o600)",
  "mimic_neighbor": "bool"
}
```

Backend responsibilities for the recon profile:

- **Content generation (LLM):** turn each chosen candidate into believable,
  host-specific bait — a `.env` matching the detected app stack, fake secrets
  in the correct format (AWS `AKIA…` layout, JWT structure, DB connection
  strings with plausible internal hostnames).
- **Out-of-band canary (issue #32, point 2):** where the artefact supports it,
  mint a *second-channel* canary on monitored honeypot infra and pass it back in
  the `deploy_honeytoken` command's `out_of_band` block (a fake AWS key whose use
  trips CloudTrail; a Canarytokens-style tracking DNS/HTTP domain; a kube-config
  or SSH key aimed at honeypot infra). The agent validates and registers it; the
  backend ingests the resulting deploy `details` (channel + `tracking_id` +
  `markers` + host) so an inbound foreign signal can be attributed to the token,
  host and attacker — a detection path fully independent of the on-host eBPF gate.
- **Placement ranking:** decide which candidates to deploy first. Start with
  the deterministic `score` the agent already computed; a trained model
  replaces it in step 2 once hit/miss telemetry exists.
- Issue chosen candidates back as signed `deploy_honeytoken` commands.

## Deception Step 2: Access Detection, Response & ML Feedback Loop

### On-agent detection (eBPF + userspace)

- eBPF (`trapd-agent-ebpf/src/file_open.rs`): two new maps ride the existing
  `sys_enter_openat` program — `HONEYTOKEN_PATHS` (absolute path, NUL-padded to
  256 bytes → token id) and the dedicated `HONEYTOKEN_ACCESS_EVENTS` ring
  buffer. On an open whose path is in the table the program emits an access
  event **regardless of open flags** (the read-only detection fix), while the
  general read-only suppression on `FILE_OPEN_EVENTS` is unchanged.
- **Design note (path-gate + userspace inode verification):** matching is by
  exact path in the kernel rather than by inode. The codebase deliberately
  avoids dereferencing kernel structs in BPF (CO-RE is fragile across kernels —
  see `process_block.rs`), and `sys_enter_openat` exposes only the user path
  pointer. The userspace consumer re-verifies identity against the token's
  recorded device+inode, so the authoritative check is inode-based even though
  the cheap in-kernel gate is path-based. A future hardening is a BTF/CO-RE
  inode read to also catch relative-path / symlink opens at the kernel layer.
- Userspace (`agent/src/collectors/linux/ebpf_syscalls.rs` +
  `crates/trapd-detection/src/honeytoken.rs`): a reconciler arms `HONEYTOKEN_PATHS`
  from the on-disk register (`<state>/honeytokens.json`) every 15s; a consumer
  enriches each hit with full `/proc` lineage, applies the false-positive
  allowlist + agent self-exclusion, and emits a `HoneytokenAccess` detection.
- The prevention engine reacts per `honeytoken_response` policy
  (`alert`/`freeze`/`kill`/`isolate`) and audits the decision as a
  `honeytoken_response` prevention event. Beyond alert/kill/isolate (issue #32,
  point 5): `freeze` suspends the accessor (SIGSTOP) and captures a forensic
  `snapshot` instead of killing; every response bundles the accessor's
  `session` context and the `flight_recorder` pre-history; and when
  `honeytoken_deception_escalation` is enabled the hit also emits a
  `deception_escalation` signal for the backend to deploy more bait / redirect
  into a honeypot / tarpit. Operators drive the post-freeze decision with the
  signed `freeze_pid` / `thaw_pid` / `kill_pid` commands.

### Backend feedback loop (ML)

This is where real training data first exists — a token is either touched (by
whom, how soon after deployment) or never touched over N days. The backend
should:

- **Hit telemetry:** persist every `HoneytokenAccess` event and pair it with the
  originating `deploy_honeytoken` (via `token_id`) to derive the per-token
  signal (touched vs. dormant, latency-to-touch, accessor lineage).
- **Re-ranking:** feed that signal fleet-wide into the placement ranker from
  step 1b, learning which token archetypes & paths actually catch attackers vs.
  which are dead weight — closing the loop back onto candidate selection.
- **Rotation / aging:** rotate stale tokens (regenerate content, vary path) via
  `revoke_honeytoken` + `deploy_honeytoken` so a returning attacker cannot
  memorise them.
- **Drift:** when a host's `recon_profile` changes (new package → new plausible
  location), propose new placements.

### `OsInfo`

```json
{
  "family": "string",
  "name": "string",
  "version": "string",
  "pretty_name": "string",
  "kernel": "string",
  "arch": "string",
  "machine_id": "string, optional",
  "timezone": "string, optional",
  "boot_time_unix": "u64",
  "uptime_secs": "u64"
}
```

### `HardwareInfo`

```json
{
  "vendor": "string, optional",
  "product": "string, optional",
  "serial": "string, optional",
  "bios_vendor": "string, optional",
  "bios_version": "string, optional",
  "chassis": "string, optional",
  "virtualization": "string, optional",
  "cpu_model": "string",
  "cpu_physical_cores": "usize",
  "cpu_logical_cores": "usize",
  "memory_total_mb": "u64",
  "swap_total_mb": "u64",
  "disks": ["DiskInfo"]
}
```

### `DiskInfo`

```json
{
  "device": "string",
  "mount_point": "string",
  "fs_type": "string",
  "total_mb": "u64",
  "available_mb": "u64",
  "removable": "bool"
}
```

### `NetInterface`

```json
{
  "name": "string",
  "mac": "string, optional",
  "ipv4": ["string"],
  "ipv6": ["string"],
  "up": "bool"
}
```

### `SoftwareInventory`

```json
{
  "source": "string",
  "package_count": "usize",
  "packages": ["SoftwarePackage"]
}
```

### `SoftwarePackage`

```json
{
  "name": "string",
  "version": "string",
  "architecture": "string, optional"
}
```

### `UserAccount`

```json
{
  "username": "string",
  "uid": "u32",
  "gid": "u32",
  "home": "string",
  "shell": "string",
  "is_human": "bool"
}
```

## Config Schema

### `SignedConfig` / `ConfigEnvelope`

The config-pull endpoint returns the `AgentConfig` wrapped in a signed envelope.
The agent verifies it with `<config>/command_signing.pub` (the response-command
key) and rejects anything unsigned, tampered, mis-addressed, future-dated, or
older than the last applied config.

```json
{
  "envelope": {
    "agent_id":  "this-agent",
    "issued_at": "RFC3339",
    "config":    { "...AgentConfig..." }
  },
  "signature": "base64(ed25519(canonical_json(envelope)))"
}
```

### `AgentConfig`

```json
{
  "poll_interval_secs": "u64, default 60",
  "heartbeat_interval_secs": "u64, default 30 (floored at 5)",
  "config_poll_interval_secs": "u64, default 60 (floored at 10)",
  "enabled_collectors": ["string, default process/network/system/authlog/filesystem/logs"],
  "fs_watch_paths": ["string, default /etc,/bin,/tmp"],
  "prevention_enabled": "bool, default true",
  "command_poll_interval_secs": "u64, default 10",
  "isolation_allowlist_ips": ["string"],
  "inventory_enabled": "bool, default true",
  "honeytoken_detection_enabled": "bool, default true",
  "sensitive_file_read_enabled": "bool, default true (Linux; omitted from the signed canonical form while true — the backend canonicalConfig must emit it, as a trailing field, when false)",
  "registry_writer_etw_enabled": "bool, default true (Windows; needs etw_enabled; omitted from the signed canonical form while true — the backend canonicalConfig must emit it as the last field, after validation, when false, and only to agents that know it)",
  "honeytoken_response": "string, default \"alert\" (none|alert|freeze|kill|isolate)",
  "honeytoken_accessor_allowlist": ["string (extra benign accessor comms)"],
  "honeytoken_deception_escalation": "bool, default false",
  "honeytoken_paths": ["string — Windows decoy files chosen by the operator; empty by default (no decoys are planted unless listed)"],
  "logs_enabled": "bool, default true (omitted when true — signed-config compatible)",
  "logs_include_builtins": "bool, default false (when logs is non-empty, also arm the built-in catalogue)",
  "logs": ["LogSourceConfig — empty means auto-discover the built-in Linux security catalogue"]
}
```

`honeytoken_response` escalates: `none` (detection only, no engine action) <
`alert` (critical prevention event) < `freeze` (alias `jail`: SIGSTOP the
accessor and snapshot it — "freeze, snapshot, then decide") < `kill` (SIGKILL
the accessor) < `isolate` (also full host network isolation).
`honeytoken_accessor_allowlist` extends the built-in sweeper allowlist
(mlocate/updatedb, AV scanners, backup tools, and the agent itself) used to
suppress false positives. `honeytoken_deception_escalation` (default `false`)
opts in to emitting a `deception_escalation` signal on each confirmed hit.
`honeytoken_paths` drives the **Windows** filesystem decoys and is **empty by
default**: the operator chooses every path (location and file name). Each
listed file is planted (never over an existing file), replanted when deleted
and watched for read/modify/rename/delete; Linux agents ignore it — their
tokens arrive over the signed command channel. A decoy the agent planted that
leaves the list is retired: deleted only while its identity and content still
match what was planted (a modified file is preserved and ownership dropped),
reported as `prevention.honeytoken_revoked` (`success=false` when preserved).
A path that cannot be planted (existing file, unwritable directory) is reported
once as `prevention.honeytoken_deployed` with `success=false`. Bait content is
generated per decoy (`deception/windows_bait.rs`) from the OS CSPRNG and the
host's identity (hostname prefix, DNS domain): no two decoys share a secret,
server name or date. Binary-container extensions (`.xlsx`, `.kdbx`, `.docx`, …)
are refused rather than filled with text. Registry decoys are **retired**: the
former fixed values under `HKLM\SOFTWARE\TRAPD\Honeytokens` named the product
and were identical on every host. The agent no longer plants them, ignores an
`HKLM\` entry in the list, and removes the values it recorded as its own (only
while unchanged), reporting each as `prevention.honeytoken_revoked`. Decoy
files report the same `HoneytokenAccess` detection event as Linux.

`logs_enabled` (default `true`) is the master switch for the generic log
collector. An empty `logs` list auto-discovers the built-in catalogue
(sshd/sudo via auth.log or journal, auditd, nginx, apache, postgres, mysql,
docker, cron) and only arms sources whose paths exist. An explicit `logs`
list is exclusive unless `logs_include_builtins` is set.

### `LogSourceConfig`

```json
{
  "name": "string",
  "type": "file|journal|syslog",
  "path": "string (file path or glob; syslog listen addr; unused for journal)",
  "parser": "string, default auto (raw|json|syslog|nginx_access|nginx_error|apache_access|apache_error|postgresql|mysql|docker|sshd|sudo|auditd|kv|cef)",
  "multiline": { "start": "regex", "max_lines": 500, "max_bytes": 65536, "timeout_ms": 1000, "negate": false },
  "read_from": "end|beginning, default end",
  "max_eps": "u32, default 2000 (0 = unlimited; excess dropped as rate_limit_applied)",
  "max_line_bytes": "usize, default 65536",
  "units": ["string — systemd units for type=journal"],
  "exclude": ["string — filename globs skipped when path is a glob"]
}
```

Example:

```yaml
logs:
  - name: nginx
    type: file
    path: /var/log/nginx/access.log
    parser: nginx_access
  - name: app
    type: file
    path: /var/log/myapp/*.log
    parser: json
  - name: ssh
    type: journal
    units: [ssh.service, sshd.service]
    parser: sshd
```

The pipeline is `LogSource → Reader → Framing/Multiline → Parser → Normalizer
→ Canonical Event`. File tails track `(dev, inode, fingerprint, offset)` so
logrotate rename, copytruncate, and in-place rewrite are distinguishable across
restarts. Delivery of log records is at-least-once (checkpoint is debounced);
consumers that need exactly-once should key on
`(agent_id, source, source_path, inode, offset)`.

## Command Schemas

### `SignedCommand`

```json
{
  "envelope": "CommandEnvelope",
  "signature": "base64 string; 64-byte Ed25519 signature over canonical_json(envelope)"
}
```

### `CommandEnvelope`

```json
{
  "command_id": "uuid",
  "issued_at": "RFC3339 UTC datetime",
  "expires_at": "RFC3339 UTC datetime",
  "agent_id": "string",
  "nonce": "uuid",
  "payload": "CommandPayload"
}
```

### `CommandPayload`

Discriminated by `kind`.

```json
{ "kind": "kill_pid", "pid": "i32" }
{ "kind": "freeze_pid", "pid": "i32" }
{ "kind": "thaw_pid", "pid": "i32" }
{ "kind": "isolate_network", "allowlist_ips": ["IP address string"] }
{ "kind": "deisolate_network" }
{ "kind": "quarantine_file", "path": "string" }
{ "kind": "restore_file", "quarantine_id": "string" }
{ "kind": "block_ip", "ip": "string", "ttl_secs": "u64, optional" }
{ "kind": "unblock_ip", "ip": "string" }
{ "kind": "update_policy", "rules": ["IocRule"] }
{ "kind": "install_package", "name": "string" }
{ "kind": "remove_package", "name": "string" }
{ "kind": "upgrade_package", "name": "string, optional" }
{ "kind": "deploy_honeytoken", "path": "string", "content_b64": "base64 string", "mode": "u32 octal, optional, default 0", "mimic_neighbor": "bool, optional, default false", "canary_marker": "string, optional", "out_of_band": { "channel": "aws_cloudtrail|dns|http|kube_api|ssh_honeypot", "tracking_id": "string", "markers": ["string"] }, "token_kind": "string, optional", "breadcrumbs": [ { "path": "string", "content_b64": "base64 string", "mode": "u32 octal, optional", "append": "bool, optional" } ] }
{ "kind": "revoke_honeytoken", "path": "string" }
{ "kind": "selftest_honeytoken", "path": "string" }
{ "kind": "freeze_pid", "pid": "i32" }
{ "kind": "thaw_pid", "pid": "i32" }
```

#### `freeze_pid` / `thaw_pid` semantics (issue #32, point 5)

- `freeze_pid` sends **SIGSTOP** to suspend a process without killing it, then
  captures and audits a forensic `snapshot` (state, exe, cwd, cmdline, open
  files) while it is frozen and cannot react — the operator-driven half of
  "freeze, snapshot, then decide". Resume with `thaw_pid` (SIGCONT) or terminate
  with `kill_pid`. Both are best-effort: a process that already exited audits
  `success=false` rather than erroring.

#### Living decoys (`honeytoken_living_enabled`)

- Opt-in (signed config, default off). The agent moves only the **access time** of its
  own registered tokens now and then, to a plausible moment (about once a day per token,
  jittered, most days nothing), so a decoy does not stand out as a file nobody ever
  opened. Content and modification time stay as deployed; the integrity digest is
  unaffected. It never follows a symlink and skips a file whose size changed. Each touch is announced to the token-FIM watcher (`trapd_detection::self_touch`, 3 s, exact path, attribute changes only) so it is not reported as tamper. The agent's
  own process is excluded from the honeytoken sensor, so this raises no alert. Reads no
  user data. See `agent/src/deception/living.rs`.

#### `selftest_honeytoken` semantics

- Proves the alarm path of one deployed token end to end. A child process of the
  agent (a plain `sh`/`cmd` that waits for one input byte, then opens the file)
  touches the token; the sensor reports it through the normal pipeline. The
  access carries `selftest: true` because the sensor asks
  `trapd_detection::selftest`, which only `deception::selftest` arms, for exactly
  that child pid and path. Nothing a monitored process does can set the mark.
- A self-test never freezes, kills or isolates (`respond_honeytoken` skips it) and
  raises no alert in the backend (`honeytoken_selftest_record` honours it).
- Only a path in the agent's own register is tested. If the file is gone the
  report says `file_missing`; if the agent's own sensor does not report the child's
  access within 10 s the report says `sensor_silent`. A pass needs no report of its
  own: the marked access reaching the backend is the proof.
- Failures are reported as a `prevention.honeytoken_health` event whose
  `details.selftest = { ok, reason, latency_ms }`; the file-status fields are not
  touched by it.
- A finished test stays attributable (same pid and path) for 120 s, so delayed sensor events of the child are still marked.
- The agent also runs the test itself for every token: first within 10 minutes to
  6 hours after start (jittered), then every `honeytoken_selftest_interval_secs`
  (config; `0` = one week; clamped to 1 hour .. 90 days) with ±10 % jitter, one
  token at a time. Windows uses `cmd /C "pause & type <path>"` and needs the audit
  sensor (`windows_audit`); a decoy without it reports `sensor_silent`.

#### `deploy_honeytoken` / `revoke_honeytoken` semantics

- `content_b64` is base64 of the **fully-formed** bait content the backend
  generated (the LLM content-generation job). The agent never generates
  content and no LLM runs on the endpoint.
- `mode` is an octal file mode encoded as an integer (e.g. `384` = `0o600`).
  `0` means "adopt the mimicked neighbour's mode"; if there is no neighbour the
  agent falls back to `0o600`.
- `mimic_neighbor=true` makes the agent copy owner/group and atime/mtime from a
  sibling file in the same directory so the token blends in.
- `canary_marker` is the legacy single-string out-of-band tracking marker
  embedded in `content_b64` by the backend (e.g. a fake AWS key id tied to a
  monitored honeypot account, or a tracking domain). It is recorded locally for
  correlation; the agent does not parse it back out of the content.
- `out_of_band` is the **structured** out-of-band canary (issue #32, point 2):
  the *second, independent* signal channel that fires when the bait is **used**
  off-host, on infrastructure the agent does not control. `channel` is one of
  `aws_cloudtrail` (fake AWS key → CloudTrail alarm), `dns`/`http`
  (Canarytokens-style tracking domain / web-bug URL), `kube_api` (kube-config to
  a honeypot API server) or `ssh_honeypot` (SSH key whose use logs a login).
  `tracking_id` is the backend-assigned correlation key echoed back in the
  foreign signal; `markers` are the *attacker-facing* identifiers embedded in the
  bait (the fake key id, tracking FQDN/URL, key fingerprint, endpoint). The agent
  **validates** the descriptor before placement (known channel; non-empty
  `tracking_id`; ≥1 marker; channel↔marker shape; no shared TRAPD watermark) and
  refuses to share any marker across tokens. It does **not** observe the channel
  itself — it publishes the registration (see audit `details` below) so the
  backend can correlate an inbound foreign signal back to this token and host
  (Token ↔ Host ↔ attacker). Backend ingestion of the foreign signal lives in
  the backend repo.
- `token_kind` is the recon candidate family echoed back (`ssh_private_key`,
  `aws_credentials`, …); recorded in the register for attribution.
- `breadcrumbs` are cross-linking artefacts placed alongside the token to make
  it discoverable (issue #32, point 3); `append:true` safely appends to an
  existing file (e.g. shell history) without truncation.
- Safety invariants enforced on the agent: the target path must be **absolute**
  with no `..` component; the agent **refuses to overwrite** an existing file
  (so real user data is never clobbered); `revoke_honeytoken` only removes a
  path that is present in the local register (`<state>/honeytokens.json`), so a
  command can never make the agent delete a file it did not plant.
- Outcomes are reported as `class=prevention` audit events with
  `action=honeytoken_deployed` / `honeytoken_revoked` and `kind`
  `honeytoken_deploy` / `honeytoken_revoke`. The audit `details` carry only
  safe metadata (id, kind, mode, size, sha256, mimic info, `has_canary`,
  breadcrumb count) — never the bait content itself. When the token has an
  `out_of_band` canary, the deploy `details` also carry an `out_of_band` block
  (`channel`, `tracking_id`, `markers`) — this is the agent's **registration** of
  the second channel, and together with the event's `agent_id`/`hostname` it is
  the Token ↔ Host ↔ marker correlation key the backend ingests to attribute a
  foreign signal. The revoke `details` echo `out_of_band.tracking_id` so the
  backend can retire that registration. Markers are the fake attacker-facing
  identifiers, never the bait content, so they are safe to publish.

## Policy Schemas

### `PolicyFile`

Local file path: `<config>/policy.json`.

```json
{
  "rules": ["IocRule"]
}
```

### `RuleAction`

```text
block, alert
```

`block` on `ip`, `cidr`, `domain` and, outside the local file, `sha256` currently only monitors: see `docs/ioc-blocking-authorization.md`.

### `IocRule`

Discriminated by `type`.

```json
{ "type": "sha256", "id": "string", "value": "lowercase sha256 hex string", "action": "block|alert" }
{ "type": "path_glob", "id": "string", "value": "glob string", "action": "block|alert" }
{ "type": "comm", "id": "string", "value": "string", "action": "block|alert" }
{ "type": "parent_child", "id": "string", "parent": "string", "child": "string", "action": "block|alert" }
{ "type": "ip", "id": "string", "value": "IPv4 or IPv6 address string", "action": "block|alert" }
{ "type": "cidr", "id": "string", "value": "CIDR string", "action": "block|alert" }
{ "type": "port", "id": "string", "value": "u16", "action": "block|alert" }
{ "type": "domain", "id": "string", "value": "FQDN string", "action": "block|alert" }
```

## Backend Implementation Notes

### Idempotent ingest (required)

The agent guarantees **at-least-once** delivery, not exactly-once. Duplicates
are produced by design in two places: a crash between "batch shipped" and
"journal compacted" replays the batch on the next start, and a response lost in
flight is retried. The backend **must** therefore deduplicate on `event_id`,
which is stable across every retry, queue recovery and agent restart.

This is a deliberate trade. Suppressing duplicates on the agent would require an
fsync per acknowledged batch (a large throughput cost) and still could not be
made exactly-once without distributed consensus. Deduplicating on a stable id is
cheap on the backend and cannot lose events; the alternative can.

Practically: make ingest an upsert keyed on `event_id`, and treat a re-delivered
event as a no-op rather than an error — returning a 4xx for a duplicate would
make the agent count it as permanent loss.

### Detecting loss from the wire

`origin.sequence_number` increments by exactly one per event within one agent
run, scoped by `origin.boot_id`. A gap in the sequence for a given
`(agent_id, boot_id)` means events were lost between the agent and the backend,
and names precisely which ones. A restart of the agent resets the sequence while
keeping `boot_id`, so treat a reset to 1 as a new run rather than as loss.

- Event ingest must accept an array, not NDJSON, for `/api/v1/ingest/events`.
- Local file output is NDJSON: one serialized `AgentEvent` per line.
- Treat unknown `EventAction`/payload combinations defensively; the agent evolves with new eBPF and prevention actions.
- Because `EventData` is untagged, route and validate by `class` and `action`. Example mappings: `class=process, action=create` -> `ProcessCreateData`; `class=registry, action=create|modify|delete` -> `RegistryEventData` (typed `rename_from` source names, optional value data); `class=prevention` -> `PreventionEventData` (incl. `action=process_frozen`/`process_thawed`/`deception_escalation`); `class=detection, action=detected` -> `DetectionData`; `class=detection, action=honeytoken_access` -> `HoneytokenAccessData` (carries the optional `session` forensics); `class=log, action=log` -> `LogEventData`.
- For command responses, return `[]` when no commands are pending.
- Do not return unsigned commands. The agent rejects commands without a valid Ed25519 signature, matching `agent_id`, unexpired window, and fresh nonce.
- Config endpoint must return a `SignedConfig`: wrap the `AgentConfig` in a `ConfigEnvelope` (`agent_id`, `issued_at`, `config`) and sign `canonical_json(envelope)` with the same Ed25519 key used for response commands (`command_signing.pub`). Do not return unsigned config — the agent rejects it. Bump `issued_at` monotonically so the agent's rollback guard accepts updates.
- Config endpoint should support `ETag` and `304 Not Modified`.
- Enrollment should never return empty `agent_id` or `agent_secret` on 2xx.

### Signed config delivery

`GET /api/v1/agents/{agent_id}/config` returns a **signed** config envelope
instead of a bare `AgentConfig`, closing the gap that an attacker able to
impersonate the control plane (e.g. via a TLS-stripping proxy or a compromised
intermediate) could push a permissive config to weaken the agent. The
**agent already enforces this** (`agent/src/config/mod.rs`: `ConfigVerifier`);
the backend MUST emit `SignedConfig`. Two requirements:

1. **Sign the envelope with the command-signing key.** The backend wraps the
   config in a `SignedConfig` and signs it with the **same** operator-held
   Ed25519 key the agent already pins for commands — the raw 32-byte public
   key at `<config>/command_signing.pub`. No new key material is introduced.
   The agent verifies the signature exactly as it does for `SignedCommand`
   (re-serialise the deserialised envelope with `serde_json::to_vec` to the
   canonical byte sequence and `verify_strict` against the pinned key) and
   **rejects an unsigned or badly-signed config**, keeping its last-known-good
   config. If no signing key is provisioned the agent ignores config updates
   entirely (fail-closed).
2. **`issued_at` must increase monotonically.** Each issued envelope carries
   an `issued_at` that is strictly greater than the previous one for that
   agent. The agent persists the highest `issued_at` it has accepted (in
   `<state>/config_issued_at.json`) and refuses any envelope whose `issued_at`
   is not greater, which defeats replay and rollback (re-serving a stale,
   more-permissive config) — even across restarts. This is the config-channel
   analogue of the command nonce store.

The `ETag` / `304 Not Modified` flow is unchanged, except the agent caches the
returned `ETag` **only after the body verifies**, so a bad/unsigned response
cannot latch it into `304`s and block a later good update.

**Backend TLS pins in the signed config.** `backend_spki_pins` and
`tls_inspection_ca_pins` (base64 SHA-256 SPKI, exactly 32 bytes, at most 8 each,
inspection pins only with backend pins) and `tls_pinning_disabled` are trailing
config fields, in this order, each omitted while empty/false so older agents keep
verifying. A config that carries invalid pins is rejected as a whole. Signed pins
replace `TRAPD_BACKEND_SPKI_PINS` / `network_guard.json`; the local inspection CA
pins only add. The last signed set is kept in `<state>/tls_pins_high_water.json`:
a later config without pins (and without `tls_pinning_disabled: true`) does not
switch pinning off, the agent keeps enforcing the last set and reports
`selfprotect.tls_pin_mismatch` with reason `pins_removed` once. Only a signed
`tls_pinning_disabled: true` clears it. Details and limits (a local admin can still
wipe the state dir) in `agent/src/selfprotect/network_guard/signed_pins.rs`.

**Pin enforcement mode (decision dec1).** What a pin mismatch *does* is a
separate switch: `pin_mode` in `network_guard.json` or `TRAPD_TLS_PIN_MODE`,
`report_only` or `enforce`. Report-only means: a mismatch is logged (`warn`,
once per host/chain) and reported as `selfprotect.tls_pin_mismatch` with
`evidence.enforced: false`, and the connection proceeds. Normal WebPKI
validation is never relaxed. The effective mode (`effective_mode` in
`agent/src/http/tls_pin/mod.rs`) never quietly downgrades a host that blocks
today:
- **Signed pins** (`backend_spki_pins`): `enforce`, unless `report_only` is
  set explicitly.
- **Signed anti-tamper paths** (`pins_removed`, i.e. the last signed set kept
  after the signed config dropped it, and an unreadable high-water file):
  **always `enforce`**, whatever `pin_mode` says.
- **Local pins** (env / `network_guard.json`): the explicit mode; otherwise
  `enforce` if pins were already configured the first time this version ran
  (recorded once in `<state>/tls_pin_mode_baseline.json`; unreadable fails
  closed to `enforce`); otherwise `DEFAULT_ENFORCEMENT` (`report_only`). So only
  pins first configured with this version start report-only.
- An unreadable settings file or an unknown `pin_mode` value enforces.
Changing the mode drops pooled connections. **Plan:** after one release cycle
of fleet mismatch telemetry, flip `DEFAULT_ENFORCEMENT` to `Enforce`;
`report_only` then stays only as an explicit opt-out.

**Post-quantum key exchange.** The backend channel (rustls on aws-lc-rs,
`agent/src/http/mod.rs`) offers the hybrid X25519MLKEM768 first, then X25519,
P-256, P-384. `require_pq_kex: true` (trailing field after
`honeytoken_living_enabled`, omitted while false) restricts it to
X25519MLKEM768 and TLS 1.3: a backend path without it (an old proxy, a
TLS-inspection appliance) then refuses the connection, and the agent cannot
fetch a config that switches it back off. Agents that predate the field reject
a config that carries it (canonical bytes differ) and keep their last-known-good
config, so switch it on only after the fleet runs a version that knows it.
Backend connections are pooled; a change of the pins or of `require_pq_kex`
drops the pool (`BackendClient`), so no request after the change rides a
connection whose handshake saw the old policy.

This is independent of, and must not be conflated with, **#30**
(release-artifact / `install.sh` supply-chain signing): #30 anchors trust in
the *binary* shipped to a host, whereas this note anchors trust in the
*runtime configuration* delivered to an already-running agent. They use
different trust roots and protect different stages.

#### `SignedConfig`

Mirrors `SignedCommand`:

```json
{
  "envelope": "ConfigEnvelope",
  "signature": "base64 string; 64-byte Ed25519 signature over canonical_json(envelope)"
}
```

#### `ConfigEnvelope`

Field order is significant — the canonical signing bytes are
`serde_json::to_vec` of this struct in declaration order:

```json
{
  "issued_at": "RFC3339 UTC datetime (strictly increasing per agent)",
  "agent_id": "string (must match this agent)",
  "config": "AgentConfig"
}
```
