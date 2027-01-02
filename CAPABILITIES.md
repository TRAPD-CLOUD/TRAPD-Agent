# TRAPD-Agent — Capabilities & Roadmap

**Single source of truth** for what the Linux TRAPD agent does today and what is
still planned. Supersedes the former `FALCON_READINESS_TODOS.md` and
`TELEMETRY_DEPTH.md`. For build/run/API-contract details see `AGENTS.md`; for a
project overview see `README.md`.

Legend: ✅ implemented · 🟡 partial · ⏳ planned · 🧪 feature-gated/kernel-bound

---

## 0. Platform matrix: Linux vs. Windows

Windows is a first-class platform. Status below is what the **code** does; items
marked "CI" are exercised by native Windows tests on the CI runner, everything
else on Windows is type-checked and unit-tested on shared logic only.

| Capability | Linux | Windows |
|---|---|---|
| Process / network / DNS telemetry | ✅ eBPF | ✅ ETW (+ poller fallback), CI |
| Authentication / security events | ✅ auth.log, auditd | ✅ Security / System / Application event logs. Every Security record is forwarded as a raw log record with its named fields; there is no event-id filter. Windows only writes account-management records when the audit subcategory is on: "Audit User Account Management: Success" for 4720 / 4722 / 4724 / 4726, "Audit Security Group Management: Success" for 4728 / 4732 / 4756. The agent does not change either; it reports their state in heartbeat coverage (`audit_user_account_management`, `audit_security_group_management`). The policy query is not yet verified on a host |
| Generic log collector (file tail, rotation, parsers) | ✅ | ✅ IIS / http.sys (W3C), nginx, Apache, PostgreSQL, MySQL; real file identity for rotation. No journal / syslog-socket sources |
| Rule matching (behavioural, IOC, Sigma, IOA, baseline) | ➡️ backend | ➡️ backend (agent sends raw telemetry; see `docs/telemetry-coverage-gaps.md`) |
| Honeytokens (deploy / detect / respond) | ✅ | ✅ file + registry decoys, 4663 audit |
| Detection validation ("Proven Coverage": catalogued harmless simulations, exact-identity marking, run reports) | 🟡 runner, marking, command, config, scheduler and reports are implemented and unit-tested (runner exercised in a container as root). Not yet tested end to end with eBPF on a real host; seccomp/Landlock for scenario children still missing | ⏳ runner reports `unsupported` |
| Registry persistence changes | n/a | ✅ snapshot and diff of a fixed table (Run keys, services, IFEO, Winlogon, AppInit, Defender exclusions, per-user COM servers, scheduled tasks, UAC shell handlers `ms-settings` / `mscfile` / `exefile` / `Folder`), woken by change notifications, per-category storm budget. The UAC handler keys do not exist on a clean profile, so no notification can be armed for them: without the writer sensor they are found by the 10 s poll only, and a hijack that is planted and removed faster is missed |
| Registry: writing process and short-lived values | n/a | 🟡 own ETW session on Microsoft-Windows-Kernel-Registry, filtered in the callback by the watch table; adds `pid` + `process_start_time` of the writer to registry events and reports values set and removed between two snapshots (one event per change). On by default, `registry_writer_etw_enabled` in the signed config switches it off; without it the row above is unchanged. **Not verified on a Windows host:** parsing, key tracking and reconciliation are unit-tested on shared logic, the Windows code is only type-checked; event ids, keyword masks and field order come from the published manifest (Windows 10), the meaning of several fields is assumed (list in `registry_writer.rs`), CPU cost is unmeasured. Known gap: a write through a key handle opened before the session started (a long-running shell's `HKCU`) cannot be named and stays unattributed (counted as `unresolved_base`) |
| Ransomware indicators (entropy, mass-write, extension, backup deletion) | ✅ | ✅ shared heuristics over registered local profile paths (including relocated/Entra profiles), plus the default Users tree; remote redirected folders need separate coverage |
| Agent / binary tamper detection | 🟡 `/etc/trapd` (config) watched by `FilesystemCollector`; state dir not watched; `agent_protect` watches only `$HOME/.trapd` | ✅ config/install directories and their replacement; parent watches rearm protected paths, independent of generic scope changes; integrity-file changes reported immediately; update-aware |
| FIM (periodic hashing) | ✅ | ✅ |
| Process-memory injection scan | ✅ maps: RWX, memfd, deleted exec | ✅ `VirtualQueryEx`: thread started in unbacked executable memory (alert), injected PE (alert), RWX alone (context). 🧪 AMSI/ETW patch check (`evasion.amsi_patched`, `evasion.etw_patched`): first bytes of `AmsiScanBuffer`, `EtwEventWrite` (16) and `NtTraceEvent` (24) vs. the image on disk with relocations applied, 64- and 32-bit modules, in processes that loaded `amsi.dll`; every sweep. Jumps are followed to where they end: hooks into signed modules in write-protected program directories or `TRAPD_API_HOOK_ALLOW` directories are excused, jumps into Windows files are a context signal, early returns, jumps into unbacked memory and damaged headers of the two modules always alert (also product hooks that run through private stubs; the backend keeps both rules in shadow until measured). Processes and functions that could not be compared are counted in coverage (`api_integrity_counters`). PowerShell that starts `csc.exe`, and the target of a remote thread while the process access sensor is on, get a full scan at once and after 3, 10 and 30 s. Limits: deeper patches, hardware breakpoints, patches undone between scans (see docs/telemetry-coverage-gaps.md) |
| Process access and remote threads (LSASS access, injection) | 🟡 `ptrace`, `process_vm_writev` | 🧪 **off by default** (`TRAPD_ETW_PROCESS_ACCESS=1` in `agent.env`, needs `etw_enabled`; update the backend first, an older one rejects the events): own user-mode ETW session, no driver; `process/process_access` events for handles with memory, thread, duplication or clone rights on LSASS, other core processes and the agent, injection-capable handles on any process, and remote threads. Repeats are folded, every drop is counted, the heartbeat says `etw` only while both providers deliver. An administrator can stop the session; inherited and duplicated handles are not seen. Unit-tested on shared logic and covered by a native CI test; cost and reliability on real hosts are **not measured** (`docs/process-access-validation-windows.md`) |
| Rootkit cross-view detection | ✅ | ⏳ not planned: depends on `/proc`, `getdents`, `sock_diag` |
| Process kill / freeze (with PID-reuse guard) | ✅ automatic `SIGKILL` / `SIGSTOP` through a generation-checked pidfd | ✅ `TerminateProcess` / idempotent `NtSuspendProcess` bound to creation time; manual kill/freeze/thaw require the signed observed generation; core system processes are never targets |
| Network containment (block IP, isolate) | ✅ nftables / iptables, current backend DNS/config allowances | ✅ native `INetFwPolicy2` / `INetFwRule`, current backend DNS/config allowances, requires every active profile to enforce local rules; preserves profile defaults; native CI |
| File quarantine + restore | ✅ move + `chmod 000` + `chattr +i` | ✅ SYSTEM ownership + protected DACL, original owner/DACL restored; pins paths and copies into a fresh protected object, preserving NTFS data streams; native CI |
| Signed command channel, RTR | ✅ | ✅ PowerShell via `-EncodedCommand`; memory collection via `ReadProcessMemory` requires the signed observed process generation (LSASS and other protected processes refused) |
| Kernel-side exec blocking | 🟡 SIGKILL from the `sched_process_exec` tracepoint, comm rules only (not LSM) | ⏳ none: post-creation kill only (needs a driver) |
| Signed self-update with rollback | ✅ systemd path unit, authenticated recovery targets, resumable completion cleanup | ✅ copied apply helper with staged-launch retries, recovery checks at guard expiry, verified SCM stop, durable recovery and completion cleanup |
| Command lines of short-lived processes | ✅ eBPF at exec | ⚠️ ETW reads the live process and misses ones that exit first; event 4688 is complete. The MSI turns on "Audit Process Creation: Success", `ProcessCreationIncludeCmdLine_Enabled` and "Audit File System: Success" (the last one makes honeytoken reads name the accessor through event 4663; it only logs objects that carry a SACL, i.e. our decoys). `AUDITBASELINE=0` opts out and, on removal, reverts only what it enabled. The running agent never edits audit policy. Verified natively on one host; the MSI path itself is not yet exercised |
| Secrets in command lines | ⏳ command lines ship as observed (only the process environment is redacted, by variable name) | 🟡 the password argument of `net user <name> <password>` (also `net1`, `net users`, a full image path, and the command nested in a quoted argument such as `cmd /c "..."`) is replaced by `***redacted***`; program, verb, account name and switches stay. Applied to process events (ETW, poller), the forensic snapshot and Security 4688 / Sysmon 1 records (`CommandLine`, `ParentCommandLine`, and the rendered XML). Not a general secret scanner: other tools that take a password on the command line (`net use`, `schtasks /rp`, `cmdkey /pass`, `psexec -p`), PowerShell script-block text and WMI consumer text ship as observed. Unit-tested on the shared logic; not yet verified on a host |
| Binary self-integrity | ✅ | ✅ strict hash check; MSI resets the baseline within its installer transaction, signed updates refresh it with rollback |
| Inventory (hardware, software, ports) | ✅ | ✅ registry software, native TCP table |
| Hardening assessment | ✅ CIS-style (sysctl, SSH) | ✅ `WIN-*` checks (UAC, firewall, Defender policy, WDigest, LSA PPL, NTLM, SMB1, RDP NLA, LLMNR, script-block logging, Secure Boot) |
| Kernel module / driver inventory | ✅ | ✅ loaded drivers (signature `signed` / `unknown`) |
| Package operations (install / remove / upgrade) | ✅ apt-get / dnf / yum / zypper | ⏳ not supported |
| SIEM forwarding | ✅ | ✅ |
| Forensic snapshot on freeze | ✅ `/proc` incl. open files | ✅ exe, cwd, cmdline, logon session; open handles not enumerated |

Known Windows limits: hostname-based isolation requires all active remote DNS
resolvers in `isolation_allowlist_ips` or the signed command allowlist. The agent
rejects isolation when that prerequisite cannot be established, including local
DNS forwarders with unknown upstreams. Literal backend addresses need no DNS.
The check covers active adapter resolvers; additional NRPT/DoH/VPN routing
targets require explicit configuration. Address changes during existing
isolation are not automatically reconciled.
DHCP still requires explicit allowances; isolation and IP blocks persist across a reboot
(they are persistent firewall rules, removed by `deisolate` / `unblock_ip` or explicit uninstall). Windows IP blocks with a TTL store their deadline in each rule and are reconciled before enrollment and every five seconds, including offline and pending-pairing modes; upgrades preserve containment.
Isolation reads current signed-config allowances at action time, alongside backend management IPs and explicit command allowances.
Windows quarantine refuses multiply-linked files, files larger than 1 GiB
including their data streams, and filesystems that cannot enumerate those
streams safely.

---

## 1. Kernel & userspace telemetry (eBPF)

The agent ships **19 eBPF program sources** (47 attach points: 42 tracepoints, 2 kprobes and 3 raw tracepoints; optional hooks attach only where the running kernel supports them, the 2 of `file_proof` only for a released action), all ring-buffer based and consumed by the
userspace collectors (`agent/src/collectors/linux/ebpf_*.rs`), with a per-program
drop counter exported as `EbpfDrops` events:

| Domain | Programs | Status |
|--------|----------|--------|
| Process | `exec`, `fork`, `setuid` | ✅ |
| File | `file_open`, `file_manip` (unlink/rename/chmod/chown), `write` (rate anomaly) | ✅ |
| Memory | `mmap`, `memfd`, `ptrace`, `shm` | ✅ |
| Network | `network` (connect/bind/accept), `dns` | ✅ |
| Kernel/NS | `module_load`, `namespace` | ✅ |
| Agent protection | `kill` (`kill_attempt`: signals sent to the agent's PID) | ✅ |
| Proof of who wrote a file | `file_proof` (x86_64; raw tracepoints `sys_enter` and `writeback_dirty_folio`). Attached only where a local action is released for ransomware; none is, so it does not run | 🟡 |
| Syscall fast path | `raw_syscalls` (x86_64; path-argument syscalls, replacing the per-syscall programs when present) | ✅ |
| Response | `process_block` (`bpf_send_signal`), `dropcount` | ✅ / 🟡 |

Kernel-configuration-dependent hooks (`module_load`, SysV `shm*`, the
`udp_sendmsg` kprobe, …) attach best-effort: a missing hook disables only its
own events, and per-hook results are reported in the heartbeat coverage
(`ebpf_telemetry_programs`).

Userspace enrichment: image SHA-256 per exec (cached), loaded-library inventory,
curated env + interpreter-script decode, container/K8s context, DNS responses
(AF_PACKET), netflow depth (INET_DIAG: bytes/packets/RTT), TLS SNI/JA3.

**Planned:** ⏳ live `dlopen`/`.so`-mmap events · ⏳ CRI/containerd lifecycle
stream · ⏳ JA3S + multi-segment ClientHello reassembly · ⏳ `BPF_MAP_TYPE_RINGBUF`
already used; XDP/TC packet-level visibility.

---

## 2. Detection engine (`crates/trapd-detection/src/`) — REMOVED from the agent

> **Rule matching no longer runs in the agent.** The agent collects and ships
> raw telemetry in the canonical schema; the backend detects. The table below
> describes the **removed** engine and is kept as the migration reference (rule
> catalog: `docs/legacy-agent-rules/`). The crate now only holds sensor-side
> policy (honeytokens, filesystem heuristics, Windows log normalisation, optional
> YARA). Coverage gaps and regressions: `docs/telemetry-coverage-gaps.md`.

Platform-neutral analytics over every event; findings are first-class events fed
back through the pipeline (persist + backend + prevention).

| Capability | Status | Notes |
|------------|--------|-------|
| ATT&CK-mapped behavioural heuristics | ✅ | reverse shell, LOLBin, fileless, creds, persistence, GTFOBins, LD_PRELOAD, LD_AUDIT (shadow mode, see docs/attack-coverage.md) |
| Stateful IOA attack-chain correlation | ✅ | process-tree lineage + sliding-window chains |
| IOC matching (hash / IP / domain) | ✅ | hot-reloaded `<config>/iocs.json` |
| Beaconing / DNS-tunnel / port-scan / lateral / IMDS | ✅ | cadence + windowed analytics |
| Ransomware behaviour | ✅ | Shannon entropy + write-rate anomaly (`filesystem.rs`, eBPF `write`) |
| Ransomware: process that encrypts documents | 🟡 | `file_encryption/`: existing documents replaced by unreadable content, reported only, with the probable process (`attribution: unproven`). The proof of the writer by eBPF is built but does not run. Network shares and FUSE mounts are not watched. Off with `TRAPD_FILE_ENCRYPTION=off`. Lab-tested on one kernel; limits in `docs/local-prevention.md` |
| Privilege escalation (`setuid(0)`) | ✅ | direct + IOA chain |
| **Sigma rule engine** | ✅ **NEW** | `detection/sigma/` — Sigma YAML → in-process rules; logsource gating, field modifiers (`contains`/`startswith`/`endswith`/`re`/`cased`/`all`), value lists, keyword search, full condition grammar (`and`/`or`/`not`, `N of`, `all of them`, wildcards). Loaded from `<config>/sigma/*.yml` **and** inline over the signed config channel. |
| **Statistical anomaly baseline** | ✅ **NEW** | `detection/baseline.rs` — per-user binary novelty + EWMA exec-rate z-score (Poisson std floor), online-learning, bounded, runtime-gated. |
| **Linux command-line rules** | ✅ **NEW** | `detection/linux_rules.rs` — netcat/socat/pipe/FIFO reverse & bind shells, security-service stop + `auditctl -D`, firewall flush, UID-0 / admin-group accounts, timestomping, setuid/capability grants, `chattr` tamper, tunnelling & MitM tools, disk wipe, privileged containers, K8s token / `/proc/*/environ` reads, sudo/pkexec exploit command lines, kernel-thread and daemon-name masquerading. Shell `-c` scripts are parsed into simple commands; the subject key folds a shell's and its child's finding. FP-prone forms start in shadow/signal mode. |
| PAM / udev / `at` / systemd drop-in persistence | ✅ **NEW** | path rules shared by the command-line and eBPF file-write detectors |
| Honeytoken access detection | ✅ | full deploy/detect/respond lifecycle |
| YARA scanning | ✅ | `--features yara` (vendored libyara, no system library; built and tested in CI). Rules from `<config>/rules/*.yar`. **Files**: newly created files. **Process memory**: the regions the memory scanner flags (anonymous executable, memfd-backed, deleted-image mappings) are read from `/proc/<pid>/mem` — ≤ 16 MiB per region, ≤ 64 MiB per process, once per region and process generation — and emitted as `yara_mem.<rule>` findings (T1055). JIT runtimes are excluded, as for `memory.anon_exec`. |
| Threat-intel feeds | 🟡 | JSON IOC feed + CVE feed file. ⏳ STIX/TAXII consumer · ⏳ SQLite IOC store with auto-sync · ⏳ IP/domain reputation lookup. |

---

## 2b. Rootkit & manipulation detection (`agent/src/rootkit/`) — ✅ NEW

Not a signature scanner. Every detector reads the **same fact through
interfaces a rootkit has to hook separately**, and reports the disagreement.
Hiding from one interface is easy; staying consistent across all of them is
the hard part, and that is what is measured.

| Detector | Views compared | Rule ids |
|---|---|---|
| Hidden processes | `/proc` listing · direct `/proc/<pid>` · `kill(pid,0)` liveness · eBPF exec/fork PIDs | `rootkit.process_hidden_from_listing`, `rootkit.process_hidden_from_procfs` |
| Hidden sockets | `/proc/net/{tcp,tcp6,udp,udp6}` · `sock_diag` netlink · eBPF bind sightings, checked in the network namespace of the process | `rootkit.socket_hidden_from_procfs`, `rootkit.listener_hidden_from_host_views` |
| Kernel modules | `/proc/modules` · `/sys/module` · eBPF `module_load` · `/lib/modules/<release>` | `rootkit.module_hidden_from_proc_modules`, `rootkit.module_hidden_after_load`, `rootkit.module_not_in_module_tree`, `rootkit.module_unsigned`, `rootkit.module_unloaded`, `rootkit.known_rootkit_module`, `rootkit.module_file_changed`, `rootkit.module_tree_bulk_change` |
| Hidden files & directories | libc `readdir` · raw `getdents64` · directory `st_nlink` · names from eBPF writes/unlinks/renames, `/proc/<pid>/fd` and `/proc/<pid>/maps` | `rootkit.file_hidden_from_listing`, `rootkit.dir_entry_hidden_from_libc`, `rootkit.subdirectory_hidden_from_listing`, `rootkit.file_listing_inconsistent` |
| Hidden mounts | `/proc/mounts` · `/proc/self/mountinfo` · `/proc/self/mountstats` | `rootkit.mount_hidden_from_interface`, `rootkit.file_shadowed_by_mount` |
| Unrecorded logins | `/var/run/utmp` · login sessions reconstructed from `/proc` | `rootkit.login_session_hidden_from_utmp` |
| System binaries | on-disk digest · the digest the distribution's package database records | `rootkit.system_binary_tampered`, `rootkit.system_binary_changed`, `rootkit.system_binary_shadowed`, `rootkit.system_binaries_bulk_change`, `rootkit.ld_preload_configured` |

Findings are ordinary `class=detection` / `action=detected` events with
`category: "rootkit"`, so SIEM forwarding and the backend
pipeline apply unchanged.

**Nothing is hardcoded to a distribution.** Which binaries are watched is
derived from the host: a set of tool *names* per role (process visibility,
network visibility, module management, authentication, …) resolved through the
host's own `PATH`, plus every setuid/setgid executable discovered in those
directories at runtime. What they should contain comes from the host's own
package database (`dpkg` md5sums, `rpm --verify`) — the only source that can
tell an upgrade from tampering, because after an upgrade the file changed *and*
still matches its package.

**Hiding a file is the most common thing a rootkit does,** and it is done by
filtering directory reads. The file itself is untouched, so three separate
invariants still hold and each catches a different layer of the lie:

* **Directory link count.** `st_nlink` on a directory is `2` plus one per
  subdirectory, maintained by the filesystem as an inode field rather than by
  the code that answers directory reads. A deficit against the listed
  subdirectories finds a hidden *directory* with **no candidate name at all**,
  which is the only check that can find something nobody has touched. Run only
  on ext2/3/4, XFS and tmpfs; btrfs reports `1` for every directory and
  overlayfs does not maintain it, so there it is skipped rather than left to
  fire constantly.
* **libc `readdir` vs. raw `getdents64`.** The same directory, enumerated
  through deliberately different code. A name the syscall returns and libc does
  not localises the compromise to userspace — an `/etc/ld.so.preload` rootkit
  can only interpose the library call.
* **A known name vs. its parent's listing.** `lstat` answers directly and never
  consults the listing, so a file that stats but is absent from its directory
  is hidden. The difficulty is *getting* the name, since a filtered listing
  will not supply it; the names come from eBPF-observed writes, creates,
  unlinks and renames (below anything userspace can hook), from the targets of
  every open descriptor in `/proc/<pid>/fd` (rootkits keep their files open)
  and from file-backed regions in `/proc/<pid>/maps` (a preloaded library is
  mapped even when it is not open).

Overlayfs is treated as comparable for *listings* while being excluded from the
link-count check: it is what a container's root filesystem usually is, so
excluding it outright would disable the detector exactly where containers run.

**False positives are the design constraint,** since the value of a rootkit
alert is that it is worth waking someone for:

| Mechanism | Example |
|---|---|
| Benign-explanation filters | threads are absent from the `/proc` listing by design (`Tgid` check); built-in modules have no `/proc/modules` entry (`initstate` check); dual-stack sockets render identically in both views |
| Corroboration | a standing disagreement must survive consecutive sweeps; transition findings (unload, digest change) report immediately because they exist in exactly one sweep |
| Bulk collapse | a kernel package update or system upgrade becomes one `Low` finding instead of hundreds of `Critical` ones |
| Namespace guard | the eBPF cross-view is dropped when the agent is not in the initial PID namespace, where host PIDs cannot be compared against a namespaced `/proc` |
| Bracketed reads | a candidate file is `lstat`-ed before *and* after its directory listing and must show the same inode both times, so a file created or deleted around the read cannot look concealed |
| Filesystem eligibility | the synthetic trees (`/proc`, `/sys`, cgroup, …) and the filesystems answered by something other than local disk (FUSE, NFS, CIFS) are excluded from listing comparisons they cannot answer |
| Named exclusions | the file-level mounts every container runtime creates (`/etc/hosts`, `/etc/resolv.conf`, projected secrets) are excluded by name; a login session must descend from `sshd`/`login`/`getty`, which is what keeps `tmux` panes and `docker exec` out |

| Capability | Status | Notes |
|------------|--------|-------|
| Hidden-process cross-view | ✅ | four views; works without eBPF (three of them need no kernel programs) |
| Hidden-socket cross-view | ✅ | `sock_diag` dump extended to return socket identity, not just counters |
| Kernel module monitoring | ✅ | load is already real-time via eBPF, so this covers unload, concealment, provenance and the module tree |
| Package-verified binary integrity | ✅ | `dpkg` + `rpm`; falls back to a self-recorded digest baseline, which reports *change* but cannot prove *wrongness* |
| Hidden file & directory cross-view | ✅ | three checks; the link-count one needs no candidate name, so it finds a directory nobody has touched |
| Hidden mount cross-view | ✅ | three renderings of one kernel mount table, plus file-level mounts that shadow a system file while leaving its inode intact |
| Unrecorded login cross-view | ✅ | utmp is a writable file, so sessions are rebuilt from `/proc`; skipped where utmp records nothing, as in a container |
| `diagnostics rootkit` | ✅ | reports view sizes, not just findings — an interface that silently returns nothing is otherwise indistinguishable from a clean host |
| Kernel-layer inode gate for hidden files | 🟡 | the name sources are eBPF write-opens, `/proc/<pid>/fd` and `/proc/<pid>/maps`; a file only ever *read* by a relative path is not yet named, which a BTF/CO-RE inode read in the openat program would close |
| `kill(pid,0)` independence | 🟡 | a rootkit hooking the signal path as well as procfs defeats the liveness view; the eBPF view still names the process |
| utmp ABI | 🟡 | the 384-byte glibc record layout is assumed and refused when it does not match, so the check is inert on a musl host rather than wrong |

Runtime knobs are environment variables rather than signed-config fields on
purpose: the config envelope is signed over its canonical byte sequence, so a
new field changes the bytes the backend must produce and would make every agent
reject config from a backend not updated in lockstep.

| Variable | Default | Purpose |
|---|---|---|
| `TRAPD_ROOTKIT` | on | set to `0`/`off` to disable the sweeps |
| `TRAPD_ROOTKIT_INTERVAL_SECS` | `300` (floor 60) | process/socket/module/mount/login sweep interval |
| `TRAPD_ROOTKIT_INTEGRITY_INTERVAL_SECS` | `3600` (floor 300) | binary-integrity and directory-walk interval |
| `TRAPD_ROOTKIT_PID_SCAN_MAX` | `65536` | highest PID probed for procfs concealment |
| `TRAPD_ROOTKIT_CORROBORATION` | `2` | consecutive sweeps a standing disagreement must survive |
| `TRAPD_ROOTKIT_FILE_ROOTS` | `/etc,/bin,/sbin,/lib,/usr/bin,/usr/sbin,/usr/lib,/usr/local,/boot,/root,/tmp,/var/tmp,/dev/shm` | trees walked for concealed files |
| `TRAPD_ROOTKIT_DIR_SCAN_MAX` | `20000` | directories per file sweep; reaching it is logged, never silent |
| `TRAPD_ROOTKIT_DIR_SCAN_DEPTH` | `8` | how deep below a root the walk descends |

---

## 3. Prevention & active response (`agent/src/prevention/`)

| Capability | Status | Notes |
|------------|--------|-------|
| Process termination | ✅ | userspace SIGKILL + kernel `bpf_send_signal` (comm rules) |
| **Inline network IoC enforcement** | 🟡 | `Port` Block rules drop the destination (nft/iptables) **and** SIGKILL the connecting process on a matching flow. `Ip`/`Cidr`/`Domain` Block rules **monitor only** until the agent can prove the current time; `Sha256` rules block from the local policy file only. See `docs/ioc-blocking-authorization.md`. |
| Network containment / isolation | ✅ | nftables (preferred) + iptables fallback, allow-list carve-outs |
| File quarantine | ✅ | move + `chmod 000` + `chattr +i`, restore by id |
| Local prevention per detector class | 🟡 | implemented, no class released: every class only reports (`docs/local-prevention.md`) |
| Signed command channel | ✅ | Ed25519, nonce + monotonic replay protection; a corrupt/unreadable nonce store fails closed for commands issued before the loss |
| RTR (script exec, file/dir/memory collection) | ✅ | `rtr_enabled`-gated, signed, size-capped; Windows memory requests require an exact observed `process_start_time` FILETIME. Script output is capped while it streams (not after), a timeout kills the script's whole process group, and `collect_file` reads regular files only, up to the cap (no `/dev/zero`, FIFOs or multi-GB reads) |
| Kernel-side hash/inode blocking | 🟡 | SHA-256 rules are enforced in userspace after exec; the kernel program's `BLOCKED_INODES` map is reserved for them. ⏳ resolve SHA-256→inode for the kernel map |
| Real **BPF-LSM** enforcement | ⏳🧪 | replace tracepoint signal-kill with `lsm/bprm_check_security` etc. to close the exec race (kernel ≥5.7, `CONFIG_BPF_LSM`) |
| Memory-injection **prevention** | ⏳🧪 | mmap/memfd/ptrace are detected; LSM-based blocking planned |

---

## 4. Self-protection & transport

| Capability | Status |
|------------|--------|
| Anti-ptrace (userspace poll + eBPF `ptrace`) | ✅ |
| Agent-tamper collector (`agent_protect`) | 🟡 watches `$HOME/.trapd` only when it exists, and applies `chattr +i` to legacy paths (`/etc/trapd/agent.conf`, `credentials`, `enrollment.json`) that the agent no longer writes. Config tamper is covered by `FilesystemCollector` instead. Deleting a rotated generation of the local event log (`events.ndjson.N`, `events.ndjson-DATE[.gz]`) is a **low** agent-tamper event (`action: delete_rotated`). Excluded: the agent's own rotation, and logrotate / systemd-journald when the eBPF unlink attribution resolves a root process (start time checked against the kernel's) whose image, opened through `/proc/<pid>/exe`, has the same device and inode as, and whose view of the log directory has the same device and inode as the agent's, across mount namespaces, `/usr/sbin/logrotate`, `/usr/bin/logrotate`, `/sbin/logrotate` or `/usr/lib/systemd/systemd-journald` / `/lib/systemd/systemd-journald` on a root-owned, non-writable path, resolved from the host root (`/proc/1/root`) or the agent's view. The name/`comm` alone never excludes; any identity that differs or cannot be read is reported. Without eBPF, or when the image cannot be verified, the deletion is reported (see `agent/src/collectors/linux/rotated_log.rs`) |
| Binary integrity (SHA-256 + optional Ed25519) | ✅ |
| Watchdog (survives SIGKILL, re-execs) | ✅ |
| Kernel-hardening audit (sysctl posture) | ✅ |
| TLS with **fail-closed CA pinning** + optional mTLS | ✅ |
| Durable disk-backed spool (offline queue, replay) | ✅ |
| Signed, monotonic config delivery | ✅ |
| **Sigma + anomaly + SIEM + vuln config over signed channel** | ✅ |
| mTLS certificate rotation | ⏳ |

---

## 4b. Telemetry loss transparency (`agent/src/telemetry/`) — ✅ NEW

The pipeline does not promise that no event is ever lost — under a burst that
would mean blocking a kernel ring-buffer consumer, which merely hides the loss.
It promises that **nothing is lost silently**: every accepted event is either
acknowledged, still queued, or dropped with a named, counted reason.

| Capability | Status | Notes |
|------------|--------|-------|
| Stable `event_id` across retry / recovery / restart | ✅ | assigned once; backend dedupes idempotently (at-least-once) |
| Provenance (`boot_id`, `sequence_number`, monotonic clock) | ✅ | a sequence gap is direct evidence of loss; ordering survives NTP steps |
| PID-reuse-safe process identity | ✅ | `(boot_id, pid, start_time)`; the `/proc` poller reports a recycled PID as terminate+create instead of missing both. Windows: `process.terminate` carries the creation FILETIME; ETW network, pipe, DNS and AMSI events of a process that is already gone take it from the stop record; `boot_id` is kept per boot; standby, hibernate and Fast Startup are not validated (`docs/process-identity-validation-windows.md`), `TRAPD_PERSISTED_BOOT_ID=0` switches it off |
| Checksummed, crash-safe persistent queue | ✅ | CRC-32 per record, length validated before allocation, `0600`/`0700`, atomic compaction |
| Torn tail vs. corruption distinguished | ✅ | interrupted append is expected; a checksum mismatch escalates to `recovery_required` |
| Partial / duplicate / out-of-order acknowledgement | ✅ | unconfirmed events stay queued — silence is not consent |
| Exponential backoff with full jitter | ✅ | per-record and per-batch; attempt count persists across restarts |
| Bounded queue (events **and** bytes) with counted eviction | ✅ | `TRAPD_SPOOL_MAX`, `TRAPD_SPOOL_MAX_BYTES` |
| Partial enrichment (never discards the kernel record) | ✅ | `enrichment_status` / `enrichment_errors` per field |
| Explicit truncation markers | ✅ | original vs. captured length, cut on a UTF-8 boundary |
| 11 distinct drop reasons, all counted | ✅ | the sum is asserted against the total; a mismatch is `recovery_required` |
| Derived health state (8 states) | ✅ | pure function of the metrics, so it cannot drift from them |
| `trapd-agent diagnostics telemetry` | ✅ | collector mode, drops by reason, queue, retries, latency percentiles |
| Parser and framing tests | ✅ | unit tests for the log parsers, framing and auditd aggregation; the journal's CRC-32 is tested against every single-bit flip |
| Load profiles (100 / 1 000 / 5 000 eps) | ✅ | ignored tests that print the measured throughput and loss of each run: `cargo test --release --test telemetry_load -- --ignored --nocapture` |
| Prometheus/OTEL metric export | ⏳ | counters exist; only the JSON report is exposed today |
| Multi-day soak profile in CI | ⏳ | bounded load tests gate PRs; long profiles need a reference host |

---

## 5. Inventory, vulnerability & compliance (`agent/src/inventory/`)

| Capability | Status | Notes |
|------------|--------|-------|
| Asset + security-posture baseline | ✅ | SUID/SGID (+SHA-256), file caps, listening ports, kernel modules + signature |
| **CycloneDX SBOM** | ✅ **NEW** | `inventory/compliance.rs`, per-package purls |
| **CVE correlation** | ✅ **NEW** | installed packages vs `<config>/cve_feed.json`, epoch-aware version compare |
| **CIS-style hardening checks** | ✅ **NEW** | ASLR, suid_dumpable, IP-forward, SSH root/password auth, `/etc/passwd|shadow` perms |
| STIX/TAXII / live NVD sync | ⏳ | feed file today; remote sync planned |

Snapshot schema is **v4** (`compliance` block added); gated by `vuln_scan_enabled`
/ `cis_benchmark_enabled`.

---

## 6. SIEM & logging integration (`agent/src/output/siem.rs`) — ✅ NEW

Every event (and detection) can be forwarded, best-effort and non-blocking, in
parallel with native backend ingest:

- **Formats:** CEF (ArcSight), LEEF 2.0 (QRadar), JSON.
- **Transports:** syslog RFC 5424 (`unix:///dev/log` or `udp://host:port`),
  Splunk HEC (HTTP POST).
- **Config:** `siem_enabled`, `siem_format`, `siem_syslog_address`,
  `siem_hec_url`, `siem_hec_token` (off by default).

**Planned:** ⏳ Kafka producer · ⏳ Elastic/OpenSearch bulk · ⏳ OpenTelemetry exporter.

---

## 6b. Generic log collector (`agent/src/collectors/linux/logs/`) — ✅ NEW

Linux security collector: one pipeline, many sources — never a per-product
hard-coded tailer.

```text
LogSource → Reader → Framing / Multiline → Parser → Normalizer → Canonical Event
```

| Capability | Status | Notes |
|------------|--------|-------|
| File tail (plain, JSON, glob) | ✅ | inode + fingerprint; copytruncate; logrotate rename follow |
| systemd journal | ✅ | `journalctl --output=json --follow` + persisted `__CURSOR` |
| Syslog listener | ✅ | UDP / unix datagram; does not steal `:514`/`/dev/log` |
| Multiline | ✅ | start-regex + timeout + max lines/bytes; dedicated auditd event-id grouping |
| Parsers | ✅ | syslog RFC3164/5424, json, nginx/apache access+error, postgres, mysql, docker, sshd, sudo, auditd, kv, cef, auto |
| Persisted offsets | ✅ | `<state>/log_offsets.json` (`0600`); at-least-once across restarts |
| Backpressure | ✅ | log reader `send().await`s (pauses, does not drop into a kernel buffer) |
| Rate limits | ✅ | per-source token bucket; excess counted `rate_limit_applied` |
| Max line size | ✅ | default 64 KiB, UTF-8 cut, `truncated_fields` marker |
| Sigma + detection | ✅ | log events project into Sigma; sudo COMMAND / src_addr feed the engine |
| Built-in catalogue | ✅ | auto-discovers auth, auditd, nginx, apache, postgres, mysql, docker, cron |

Config: `logs_enabled` (default on), `logs: [LogSourceConfig]`, `logs_include_builtins`.
Empty `logs` discovers builtins; an explicit list is exclusive.

---

## 7. Configuration reference (selected)

All fields are delivered over the **signed, monotonic** config channel and
mirrored in the backend signer (`services/web/lib/api/config/sign.ts`).

| Field | Default | Purpose |
|-------|---------|---------|
| `prevention_enabled` | `true` | master switch for active response |
| `local_prevention` | `[]` | mode and permitted actions per detector class |
| `sigma_enabled` / `sigma_rules` | true / `[]` | Sigma engine + inline rules |
| `anomaly_detection_enabled` | `true` | statistical baseline |
| `vuln_scan_enabled` / `cis_benchmark_enabled` | true / true | SBOM+CVE / CIS checks |
| `siem_enabled` / `siem_format` / `siem_syslog_address` / `siem_hec_url` / `siem_hec_token` | off / cef / "" / "" / "" | SIEM forwarding |
| `logs_enabled` / `logs` / `logs_include_builtins` | true / `[]` / false | generic log collector + catalogue |
| `rtr_enabled` / `rtr_max_artifact_bytes` | false / 32768 | real-time response |
| `honeytoken_*` | — | deception lifecycle + escalation |

Provisioned files under `<config>` (default `/etc/trapd`): `ca.crt`, `agent.crt`/
`agent.key` (mTLS), `command_signing.pub`, `policy.json`, `iocs.json`,
`cve_feed.json`, `sigma/*.yml`.

---

## 8. Roadmap (prioritised)

**P0 — close detect→prevent gaps**
- ⏳ Real BPF-LSM enforcement (exec/ptrace/mmap), kernel SHA-256→inode blocking.
- ⏳ Memory-injection prevention (block, not just detect).

**P1 — detection breadth/fidelity**
- ✅ Generic Linux log collector (file / journal / syslog, parsers, rotation).
- ✅ YARA over process memory (flagged regions).
- ⏳ Threat-intel: SQLite IOC store + STIX/TAXII consumer + IP/domain reputation.

**P2 — enterprise ops**
- ⏳ SIEM: Kafka / Elastic / OTEL sinks.
- ⏳ Group/policy templating (per-device today), mTLS cert rotation.
- ⏳ Forensics timeline export (JSONL) as an RTR command.

**P3 — coverage polish**
- ⏳ live `dlopen`/CRI lifecycle events, JA3S, multi-segment TLS reassembly.
- ⏳ Rootkit: cross-view detection of **hidden files** (kernel-layer inode gate
  to catch `getdents` filtering, the one concealment class §2b does not cover).

> Items marked 🧪 are kernel- or feature-gated and validated in a kernel/CI
> environment rather than in unit tests.

---

_Last updated: 2026-12-25 — Linux names the process that encrypts documents. Earlier: 2026-10-22 — corrections after a code review of the Linux agent: eBPF program count and attach points, `kill` and `raw_syscalls` programs, package managers (`yum`, `zypper`, `upgrade`), exec-blocking and hash-blocking wording, tamper-detection coverage (`agent_protect`, state dir), and unverifiable parser and load-test claims. Earlier: 2026-10-08 — adds the platform matrix (§0) and Windows parity work (prevention, containment, quarantine, self-update, memory scan, ransomware heuristics, log collector, hardening). Earlier: 2026-09-08 — adds the generic Linux log collector
(§6b: file/journal/syslog pipeline, inode-aware rotation, parsers for
nginx/apache/postgres/mysql/docker/ssh/sudo/auditd, persisted offsets)
and cross-view rootkit and manipulation detection (§2b: hidden
processes/sockets/files/mounts/logins, kernel modules, package-verified
binary integrity, `diagnostics rootkit`). Previous revision covered the
loss-transparent telemetry pipeline._
