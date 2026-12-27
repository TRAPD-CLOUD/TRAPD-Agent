pub mod enrichment;
pub mod limits;
pub mod ocsf;
mod origin;
pub mod redact;
pub mod redact_blob;
pub mod redact_ps;
pub mod redact_unix;
pub mod runtime;
pub use enrichment::{Enrichment, EnrichmentError, EnrichmentStatus};
pub use limits::Truncation;
pub use origin::{EventOrigin, BOOT_SCOPE_AGENT_PROCESS};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    /// Globally unique, assigned **once** at creation and never regenerated —
    /// not on retry, not on queue recovery, not on restart. That stability is
    /// what lets the backend deduplicate idempotently under at-least-once
    /// delivery.
    pub event_id: Uuid,
    pub agent_id: String,
    pub hostname: String,
    /// Wall-clock creation time; of Linux `exec` and `fork` events, the time of
    /// the kernel's record (`observed_at`). Subject to NTP steps; use
    /// `origin.monotonic_timestamp_ns` when ordering matters.
    pub timestamp: DateTime<Utc>,
    pub class: EventClass,
    pub action: EventAction,
    pub severity: Severity,
    /// Provenance: boot, position in the ordered stream, monotonic clock.
    /// Optional so journals and backends predating it still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<crate::EventOrigin>,
    /// Detection-validation marker. Set only by the agent's own validation
    /// registry for events of a process it started itself (ADR B-0010); never
    /// derived from anything a monitored process controls. Absent on every
    /// other event, so unmarked events serialize exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationMark>,
    /// Membership epoch of the policy the agent held at capture (B-0038). The
    /// backend derives the project from it, so it is stamped once in
    /// [`AgentEvent::new`] and kept through spool and retries. Absent while
    /// the agent holds no policy statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_epoch: Option<u64>,
    pub data: EventData,
}

/// Marks an event as caused by a detection-validation scenario run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationMark {
    pub run_id: Uuid,
    /// Scenario id, `[a-z0-9._]{3,64}`.
    pub scenario: String,
    /// Step index within the scenario's variant.
    pub step: u8,
}

/// The oldest kernel record [`AgentEvent::observed_at`] believes. A ring buffer
/// is drained within milliseconds, under load within seconds.
pub const MAX_KERNEL_AGE_NS: u64 = 60_000_000_000;

impl AgentEvent {
    /// Create an event, stamping a fresh `event_id` and provenance.
    ///
    /// Every event consumes a sequence number from one process-wide counter, so
    /// the numbers a backend receives are totally ordered and a gap in them is
    /// direct evidence that something was lost between here and there.
    pub fn new(
        agent_id: String,
        hostname: String,
        class: EventClass,
        action: EventAction,
        severity: Severity,
        data: EventData,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            agent_id,
            hostname,
            timestamp: Utc::now(),
            class,
            action,
            severity,
            origin: Some(crate::EventOrigin::unsourced()),
            validation: None,
            membership_epoch: runtime::membership_epoch(),
            data,
        }
    }

    /// Name the collector that produced this event.
    pub fn with_source(mut self, source: &str) -> Self {
        if let Some(origin) = self.origin.as_mut() {
            origin.source = Some(source.to_string());
        }
        self
    }

    /// Date the event to when the kernel saw it (`bpf_ktime_get_ns`) instead of
    /// when user space finished describing it. An exec is hashed and enriched
    /// first; dated to the end of that, it sorts after what the new program
    /// already did. The sequence number stays the order of delivery.
    ///
    /// `kernel_ns` is on the clock of `origin.monotonic_timestamp_ns`.
    /// A time of the future, of more than [`MAX_KERNEL_AGE_NS`] ago or `None`
    /// changes nothing.
    pub fn observed_at(mut self, kernel_ns: Option<u64>) -> Self {
        let (Some(at), Some(origin)) = (kernel_ns, self.origin.as_mut()) else {
            return self;
        };
        let Some(age) = origin.monotonic_timestamp_ns.checked_sub(at) else {
            return self;
        };
        if at == 0 || age > MAX_KERNEL_AGE_NS {
            return self;
        }
        origin.monotonic_timestamp_ns = at;
        self.timestamp -= chrono::Duration::nanoseconds(age as i64);
        self
    }

    /// This event's position in the agent's ordered stream, if stamped.
    ///
    /// Read by the schema tests that assert sequence numbers advance; the
    /// backend reads the same value off the wire.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn sequence_number(&self) -> Option<u64> {
        self.origin.as_ref().map(|o| o.sequence_number)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventClass {
    Process,
    Network,
    System,
    User,
    Filesystem,
    /// Windows registry value changes on persistence-relevant keys.
    Registry,
    /// Anonymous/executable memory mappings (fileless malware).
    Memory,
    /// Kernel-level events (module loads).
    Kernel,
    /// Inter-process communication (shared memory).
    Ipc,
    /// Active prevention / response actions taken by the agent.
    Prevention,
    /// A behavioural/IOC detection raised by the local detection engine.
    Detection,
    /// Canonical log record from the generic log collector (file, journal,
    /// syslog). Routed by `class=log` + `action=log`; see [`LogEventData`].
    Log,
    /// Removable / hot-plug device attach (`create`) and detach (`delete`).
    Device,
}

impl EventClass {
    /// Every class, in `index()` order.
    pub const ALL: [EventClass; 13] = [
        EventClass::Process,
        EventClass::Network,
        EventClass::System,
        EventClass::User,
        EventClass::Filesystem,
        EventClass::Memory,
        EventClass::Kernel,
        EventClass::Ipc,
        EventClass::Prevention,
        EventClass::Detection,
        EventClass::Log,
        EventClass::Registry,
        EventClass::Device,
    ];

    /// Stable lowercase label (identical to the serde spelling).
    pub const fn as_str(&self) -> &'static str {
        match self {
            EventClass::Process => "process",
            EventClass::Network => "network",
            EventClass::System => "system",
            EventClass::User => "user",
            EventClass::Filesystem => "filesystem",
            EventClass::Memory => "memory",
            EventClass::Kernel => "kernel",
            EventClass::Ipc => "ipc",
            EventClass::Prevention => "prevention",
            EventClass::Detection => "detection",
            EventClass::Log => "log",
            EventClass::Registry => "registry",
            EventClass::Device => "device",
        }
    }

    pub const fn index(&self) -> usize {
        match self {
            EventClass::Process => 0,
            EventClass::Network => 1,
            EventClass::System => 2,
            EventClass::User => 3,
            EventClass::Filesystem => 4,
            EventClass::Memory => 5,
            EventClass::Kernel => 6,
            EventClass::Ipc => 7,
            EventClass::Prevention => 8,
            EventClass::Detection => 9,
            EventClass::Log => 10,
            EventClass::Registry => 11,
            EventClass::Device => 12,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Create,
    Terminate,
    Exec,
    Connection,
    Snapshot,
    Logon,
    LogonFailed,
    SessionOpen,
    SessionClose,
    Delete,
    Modify,
    // ── New eBPF-sourced actions ─────────────────────────────────────
    Open,
    Bind,
    Accept,
    Fork,
    Unlink,
    Rename,
    Chmod,
    Chown,
    Mmap,
    Ptrace,
    /// Windows: a process obtained a handle that can read or change another
    /// process, or started a thread in it.
    ProcessAccess,
    ModuleLoad,
    Shmget,
    Shmat,
    NsChange,
    DnsQuery,
    /// A DNS *response* observed on the wire (resolved IPs for correlation).
    DnsResponse,
    /// A TLS ClientHello observed on the wire (SNI + JA3 fingerprint).
    TlsHandshake,
    IntegrityViolation,
    RansomwareIndicator,
    AgentTamper,
    WriteRateAnomaly,
    KillAttempt,
    // ── New security-monitoring actions ─────────────────────────────────────────
    Setuid,
    /// A process provably gained effective uid 0 through a uid-changing syscall.
    PrivilegeChange,
    MemfdCreate,
    MemoryAnomaly,
    // ── Prevention actions (active response) ────────────────────────────────────
    /// Process was terminated (SIGKILL) by the prevention engine.
    ProcessBlocked,
    /// Host placed into full network isolation (only management channel reachable).
    NetworkIsolated,
    /// Network isolation lifted.
    NetworkDeisolated,
    /// A specific IP/CIDR was added to the network deny-list.
    IpBlocked,
    /// A previously-blocked IP/CIDR was removed from the deny-list.
    IpUnblocked,
    /// File was quarantined (moved + chmod 000 + chattr +i).
    FileQuarantined,
    /// File was restored from quarantine to its original path.
    FileRestored,
    /// An IoC policy was updated (rules added, removed, reloaded).
    PolicyUpdated,
    /// A signed response command was rejected (bad signature, expired, replay).
    CommandRejected,
    /// A signed response command was accepted and executed.
    CommandAccepted,
    /// Start or finish of a detection-validation run (class `prevention`).
    ValidationRun,
    /// The local detection engine raised a finding (see `DetectionData`).
    Detected,
    // ── Software / asset management actions ─────────────────────────────────
    /// A package was installed via a signed command.
    PackageInstalled,
    /// A package was removed via a signed command.
    PackageRemoved,
    /// A package (or all packages) were upgraded via a signed command.
    PackageUpgraded,
    // ── Deception / honeytoken actions ──────────────────────────────────────
    /// A honeytoken was placed on disk via a signed command.
    HoneytokenDeployed,
    /// A previously-deployed honeytoken was removed via a signed command.
    HoneytokenRevoked,
    /// Periodic on-disk verification of a deployed honeytoken: is the planted
    /// file still present, and does its content digest still match? Lets the
    /// backend distinguish a live token from one deleted/tampered out-of-band.
    HoneytokenHealth,
    /// A honeytoken was *accessed* (opened) — by definition an intrusion signal.
    HoneytokenAccess,
    /// A process was frozen (SIGSTOP) for forensic capture instead of killed
    /// ("freeze, snapshot, then decide" — issue #32, point 5).
    ProcessFrozen,
    /// A previously-frozen process was resumed (SIGCONT).
    ProcessThawed,
    /// Deception escalation triggered by a confirmed honeytoken hit — the agent's
    /// signal for the backend to deploy more bait / redirect into a honeypot /
    /// tarpit (issue #32, point 5).
    DeceptionEscalation,
    // ── Observability ────────────────────────────────────────────────────────
    /// Periodic report of eBPF ring-buffer drops (events lost because a kernel
    /// ring buffer was full). A non-zero count is a detection blind-spot under
    /// load (issue #52).
    EbpfDrops,
    /// A framed, parsed, normalised log record from the generic log collector.
    Log,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EventData {
    // Must precede the legacy path-only FileEvent: journal/replay recovery must
    // preserve the attribution and assessment of honeytoken evidence.
    HoneytokenAccess(Box<HoneytokenAccessData>),
    // Early for the same reason; its required `source_pid` + `target_pid` +
    // `access_classes` keep it from swallowing any other payload.
    ProcessAccess(Box<ProcessAccessData>),
    ProcessCreate(ProcessCreateData),
    ProcessTerminate(ProcessTerminateData),
    // Boxed: with the P1 telemetry-depth fields (image hash, library inventory,
    // env, decoded scripts, K8s context) this is by far the largest variant;
    // boxing keeps `EventData` compact (clippy::large_enum_variant).
    ProcessExec(Box<ExecEventData>),
    NetworkConnection(NetworkConnectionData),
    SystemSnapshot(SystemSnapshotData),
    UserLogon(UserLogonData),
    // Logs with a username must be tried before the minimal {username}
    // session payload, or recovery would silently discard the log fields.
    Log(Box<LogEventData>),
    UserSession(UserSessionData),
    /// Canonical filesystem notification. Both the real-time watcher and the
    /// periodic integrity scanner emit this shape so consumers do not need
    /// separate pipelines for FIM and ordinary filesystem activity.
    Filesystem(FilesystemEventData),
    /// Windows registry change on a watched persistence location.
    Registry(RegistryEventData),
    /// Legacy journal compatibility only. New collectors emit `Filesystem`.
    FileEvent(FileEventData),
    // ── eBPF-sourced event data ──────────────────────────────────────
    FileOpen(FileOpenData),
    NetworkSocket(NetworkSocketData),
    Fork(ForkData),
    FileUnlink(FileUnlinkData),
    FileRename(FileRenameData),
    FileChmod(FileChmodData),
    FileChown(FileChownData),
    Mmap(MmapData),
    Ptrace(PtraceData),
    ModuleLoad(ModuleLoadData),
    Shm(ShmData),
    NsChange(NsChangeData),
    Dns(DnsData),
    DnsResolution(DnsResolutionData),
    TlsHandshake(TlsHandshakeData),
    /// Legacy journal compatibility only. New collectors emit `Filesystem`.
    IntegrityViolation(IntegrityViolationData),
    RansomwareIndicator(RansomwareIndicatorData),
    AgentTamper(AgentTamperData),
    WriteRateAnomaly(WriteRateAnomalyData),
    KillAttempt(KillAttemptData),
    // Must precede `Setuid`: its fields are a superset of `SetuidData`, and an
    // untagged enum would otherwise decode it as the weaker variant.
    PrivilegeChange(PrivilegeChangeData),
    Setuid(SetuidData),
    MemfdCreate(MemfdCreateData),
    MemoryAnomaly(MemoryAnomalyData),
    // ── Prevention event payload ────────────────────────────────────────
    Prevention(PreventionEventData),
    // ── Detection engine payload ────────────────────────────────────────
    // Boxed: correlation keys and gate metadata make this a large variant.
    Detection(Box<DetectionData>),
    /// Device attach/detach. Its `subsystem` + `device_id` are required, so it
    /// cannot swallow another untagged payload on journal replay.
    Device(DeviceEventData),
    // ── Observability ────────────────────────────────────────────────────────
    EbpfDrops(EbpfDropsData),
}

/// A removable / hot-plug device appearing (`device/create`) or going away
/// (`device/delete`). Identity fields are what the device reports about
/// itself, so they are evidence of what it claims to be, not proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEventData {
    /// `usb` or `block` (Linux uevent subsystem); `usb` / `usbstor` (Windows
    /// enumerator).
    pub subsystem: String,
    /// Stable id of the device node: sysfs `DEVPATH` on Linux, the PnP device
    /// instance id on Windows.
    pub device_id: String,
    /// `usb_device`, `usb_interface`, `disk`; Windows: setup class name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    /// USB vendor id, four lower-case hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<String>,
    /// USB product id, four lower-case hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    /// USB class code, two hex digits (`03` HID, `08` mass storage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
    /// Serial number as reported by the device; absent when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    /// Device node or kernel name (`sdb`, `bus/usb/001/005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devnode: Option<String>,
    /// `netlink_uevent` or `setupapi`.
    pub source: String,
}

// ── Existing data structs ────────────────────────────────────────────────────────────────────────

/// Periodic eBPF ring-buffer drop report (issue #52).
///
/// Each event-emitting eBPF program submits into its own ring buffer; when that
/// buffer is full the event is dropped in-kernel. The kernel side counts those
/// drops per program in a shared per-CPU map, and the userspace collector reads
/// and exports them here so a detection blind-spot under load is observable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfDropsData {
    /// Cumulative drop count per program since agent start (only programs with a
    /// non-zero count are included), keyed by program name (e.g. "exec", "dns").
    pub per_program: std::collections::BTreeMap<String, u64>,
    /// Total drops across all programs since agent start.
    pub total: u64,
    /// New drops since the previous report (delta over the report interval).
    pub delta: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessCreateData {
    pub pid: i32,
    pub ppid: i32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub uid: u32,
    pub username: String,
    /// SHA256 of the executable image, hashed at collection time.  `None` when
    /// hashing is disabled or the image is not a hashable regular file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    /// Process start time in clock ticks since boot (`/proc/<pid>/stat` field
    /// 22) — the discriminator that makes this process distinguishable from a
    /// later one that reused its PID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Observed parent's creation identity; absent when it cannot be bound to
    /// a generation that already existed when this child was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_start_time: Option<u64>,
    /// Image path of the parent process when it is known for the generation
    /// that created this child. Lets the backend match parent/child rules
    /// (Office -> shell, web server -> shell) without its own process table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    /// Who caused this process when its technical parent is a Windows broker
    /// (`services.exe` for a service, the Task Scheduler `svchost.exe` for a
    /// task): the registration that the agent saw earlier. Stored next to the
    /// technical parent, never in place of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_parent: Option<LogicalParent>,
    /// Windows, images outside the system and program folders only:
    /// `valid_embedded` (the image `exe_sha256` names carries a valid
    /// Authenticode signature of a trusted publisher) or `unverified`. As for
    /// driver loads, `unverified` is not "unsigned". Absent when not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Which `/proc` reads failed or were truncated while building this event.
    #[serde(default, flatten)]
    pub enrichment: crate::Enrichment,
}

/// How a broker-started process was caused (see `ProcessCreateData::logical_parent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalParentKind {
    /// Service installed (Security 4697 / System 7045), started by `services.exe`.
    Service,
    /// Task registered (Security 4698), run by the Task Scheduler.
    ScheduledTask,
}

/// The registration a broker-started process belongs to. Only filled when
/// exactly one recent registration names the child's image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalParent {
    pub kind: LogicalParentKind,
    /// Service name or task path.
    pub name: String,
    /// Account that registered it (`DOMAIN\user`), when the record names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Logon session of that account (`SubjectLogonId`, e.g. `0x3e7`), so the
    /// backend can join it to the session's processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_id: Option<String>,
    /// Time of the registration record.
    pub registered_at: DateTime<Utc>,
    /// Source record, e.g. `Security:4698`.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTerminateData {
    pub pid: i32,
    pub name: String,
    /// Start time of the process that exited, in the unit of
    /// [`ProcessCreateData::process_start_time`]. Absent when it is not known;
    /// the exit time is never put here. Absent on events from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecEventData {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub cwd: String,
    /// Process start time in clock ticks since boot (`/proc/<pid>/stat` field
    /// 22). Together with `pid` and `origin.boot_id` this is the process's
    /// stable identity — a bare PID is not one, because the kernel reuses PIDs
    /// and correlating on PID alone fabricates lineages that never existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Parent's start time, so parent→child links survive PID reuse too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_start_time: Option<u64>,
    /// Which `/proc` reads failed or were truncated. Flattened, so a partially
    /// enriched event carries `enrichment_status` / `enrichment_errors` /
    /// `truncated_fields` alongside the fields they describe.
    #[serde(default, flatten)]
    pub enrichment: crate::Enrichment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ld_preload: Option<String>,
    /// SHA256 of the executed binary image, hashed at collection time.  `None`
    /// when hashing is disabled or the image is not a hashable regular file
    /// (memfd, deleted, too large). Anchors IOC / reputation matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    /// Identical execs (same exe, command line, parent pid and uid) the agent
    /// aggregated under channel pressure since the previous event for the same
    /// key. Absent when nothing was aggregated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_repeats: Option<u64>,
    /// Present when this event stands for the fork of the process as well
    /// (`TRAPD_FOLD_FORKS`). In rare cases the fork is sent after all, behind
    /// this event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<ForkOrigin>,
    // ── Telemetry-depth enrichment (P1) ──────────────────────────────────────
    /// Shared objects mapped into the process (the Linux "loaded module"
    /// inventory; the DLL-equivalent), from `/proc/<pid>/maps`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loaded_libraries: Vec<String>,
    /// Curated, secret-redacted environment of the process.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
    /// Decoded interpreter script context (`python -c`, base64 chains, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<InterpreterContext>,
    /// Container runtime (`docker`/`containerd`/`crio`/`podman`/`kubepods`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_runtime: Option<String>,
    /// Container image reference (`registry/name:tag`), from the runtime state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// Container image content digest (`sha256:…`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_image_digest: Option<String>,
    /// Kubernetes pod context, when the process runs in a pod.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s: Option<K8sContext>,
}

/// Aggregated process-enrichment payload produced by
/// the agent process enricher; flattened into [`ExecEventData`].
#[derive(Debug, Clone, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // built by the Linux proc-enrich collector
pub struct ExecEnrichment {
    pub loaded_libraries: Vec<String>,
    pub interpreter: Option<InterpreterContext>,
    pub env: std::collections::BTreeMap<String, String>,
    pub container_id: Option<String>,
    pub container_runtime: Option<String>,
    pub container_image: Option<String>,
    pub container_image_digest: Option<String>,
    pub k8s: Option<K8sContext>,
}

/// Decoded view of a script interpreter invocation — the inline program body
/// and any base64 payloads recovered from the command line, tagged with
/// suspicious-pattern indicators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterpreterContext {
    /// Interpreter language (`python`/`bash`/`perl`/`node`/…).
    pub lang: String,
    /// Inline script passed via `-c`/`-e`, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_script: Option<String>,
    /// Base64 blobs decoded out of the command line (obfuscation chains).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoded_payloads: Vec<String>,
    /// Matched suspicious-pattern tags (`base64_decode`, `reverse_shell`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indicators: Vec<String>,
}

/// Kubernetes pod context for a process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Orchestration labels (`io.kubernetes.*`, custom pod labels).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnectionData {
    pub protocol: String,
    pub src_addr: String,
    pub src_port: u16,
    pub dst_addr: String,
    pub dst_port: u16,
    /// `established` / `open` on flow start; `closed` on the flow-end record.
    pub state: String,
    pub pid: Option<i32>,
    /// Observed process generation: native creation FILETIME on Windows,
    /// /proc start ticks on Linux. Missing identity never authorizes automatic control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub process: Option<String>,
    /// Flow lifetime in milliseconds, measured from first observation to the
    /// flow-close record (set only on the `closed` event).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    // ── Netflow depth (INET_DIAG / tcp_info) ─────────────────────────────────
    /// Bytes acknowledged as sent on the connection (`tcpi_bytes_acked`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    /// Bytes received on the connection (`tcpi_bytes_received`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_recv: Option<u64>,
    /// Segments sent (`tcpi_segs_out`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_sent: Option<u64>,
    /// Segments received (`tcpi_segs_in`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_recv: Option<u64>,
    /// Smoothed round-trip time in microseconds (`tcpi_rtt`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshotData {
    pub os: String,
    pub kernel: String,
    pub distro: String,
    pub cpu_count: usize,
    pub cpu_usage_pct: f32,
    pub memory_total_mb: u64,
    pub memory_used_mb: u64,
    pub memory_free_mb: u64,
    pub uptime_secs: u64,
    pub load_avg: [f64; 3],
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserLogonData {
    pub username: String,
    pub src_addr: Option<String>,
    pub src_port: Option<u16>,
    pub auth_method: Option<String>,
    pub success: bool,
    /// Windows account domain (`TargetDomainName`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Windows logon type (2 interactive, 3 network, 10 remote interactive...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_type_name: Option<String>,
    /// NTSTATUS of a failed logon (`0xc000006d`) and its sub status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_status: Option<String>,
    /// Human-readable failure reason resolved from status/sub status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// Source workstation name when no source address is logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstation: Option<String>,
    /// Process that requested the logon (`ProcessName`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// The process that reported the logon: on Linux the sshd serving the
    /// connection, whose descendants are the session's processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Start time of `pid`, see [`ProcessCreateData::process_start_time`].
    /// Present only when that process provably wrote the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSessionData {
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemSource {
    Realtime,
    PeriodicScan,
}

/// Provenance of [`FilesystemEventData::actor`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileActorEvidence {
    /// The kernel reported this process writing, creating, deleting or
    /// renaming the path (Linux eBPF syscall tracepoints, Windows ETW
    /// Kernel-File) shortly before the change notification.
    Kernel,
    /// A recent process whose command line names the file: a lead, not proof.
    CommandLine,
}

/// Operation observed for a filesystem object.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemOperation {
    Created,
    Modified,
    Deleted,
}

/// Result of integrity comparison when an event was produced by FIM.
///
/// Real-time notifications deliberately use `NotChecked`: an inotify event is
/// useful immediately, while the scanner supplies the authoritative digest
/// comparison in a later event.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    NotChecked,
    BaselineAdded,
    Violation,
}

/// One canonical filesystem event, emitted by every filesystem monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemEventData {
    pub path: String,
    pub operation: FilesystemOperation,
    pub source: FilesystemSource,
    pub integrity: IntegrityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_delta: Option<i64>,
    /// Process that made the change. inotify and `ReadDirectoryChangesW` carry
    /// no actor, so it is correlated: see [`FileActorEvidence`] for how much it
    /// can be trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ProcessLineage>,
    /// How `actor` was obtained. Absent with an actor means unknown provenance
    /// and is treated like [`FileActorEvidence::CommandLine`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_evidence: Option<FileActorEvidence>,
    /// Human-readable content diff for small critical text files (hosts):
    /// added/removed lines, truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_summary: Option<String>,
    /// File type proven by the leading bytes of the content, independent of
    /// the name or path. Set only by the Windows file-artifact sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_kind: Option<FileContentKind>,
}

/// File type recognised from its magic bytes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FileContentKind {
    /// Windows minidump (`MDMP` signature, version `0xA793`), e.g. a
    /// process memory dump.
    Minidump,
    /// Windows registry hive (`regf` signature), e.g. a saved SAM/SYSTEM.
    RegistryHive,
}

/// Original object identity for a registry rename. The enclosing event's
/// key_path/value_name identify the destination; names are not registry data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRenameSource {
    pub key_path: String,
    /// None for a key rename; Some for a value rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
}

/// Registry observation from snapshot polling or persisted native audit records.
/// `class=registry` uses create/modify/delete; native renames use modify with
/// destination key_path/value_name and explicit rename_from source identity.
/// Rename names are not old/new value data. Native actor evidence remains in
/// the paired raw log. `pid` and `process_start_time` name the writing
/// process only when the kernel registry provider reported the write itself;
/// they are never inferred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryEventData {
    /// Full key path with hive prefix, e.g.
    /// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`.
    pub key_path: String,
    /// Value name; `(Default)` for the unnamed value, `(Key)` for a key object.
    pub value_name: String,
    /// Watch category: `run_key`, `service`, `ifeo`, `winlogon`, `appinit`,
    /// `defender`, `com_hijack`, `uac_hijack`, `scheduled_task`, `startup_env`,
    /// `native_registry`, or `storm`.
    pub category: String,
    /// Owning user SID for per-user hives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Previous data (absent for a created value). Truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value: Option<String>,
    /// New data (absent for a deleted value). Truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value: Option<String>,
    /// Present only for observed name changes, whose value data is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename_from: Option<RegistryRenameSource>,
    /// Set only on a `storm` summary: changes dropped by the rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<u32>,
    /// Process that wrote the value, from Microsoft-Windows-Kernel-Registry.
    /// Absent when the write was only found by the snapshot diff. `user_sid`
    /// stays the owner of the hive, not the account of this process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Creation time of that process (FILETIME ticks), the generation stamp
    /// used by process events. Absent when it could not be proven, for
    /// example a writer that started before the sensor and exited before the
    /// write was delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// `Some(true)` when the event was built from the kernel registry
    /// provider alone: the state it describes existed only between two
    /// snapshots (set and removed, changed and changed back, an intermediate
    /// value, or the delete of a value no snapshot ever showed). Absent on
    /// snapshot changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_lived: Option<bool>,
}

/// Legacy pre-consolidation filesystem notification payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEventData {
    pub path: String,
}

/// Provenance of [`FileOpenData::cmdline`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CmdlineEvidence {
    /// The complete argument vector the kernel captured from the new image at
    /// the exec that preceded the open, before the program ran. The process
    /// cannot have written it. Whoever started the process chose it.
    ///
    /// Set only when the command line stands for exactly one argv: every
    /// argument is non-empty UTF-8 without white space or control characters,
    /// so splitting `cmdline` at its spaces gives the arguments back. A
    /// command line with a quoted argument therefore never has this. The one
    /// exception are empty arguments at the very end, which `cmdline` omits.
    Exec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOpenData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub path: String,
    pub flags: u64,
    /// Opener's executable (`/proc/<pid>/exe`). Set by the sensitive-file
    /// sensor and, for write opens, from the program file the kernel reported
    /// with the event (see `FileUnlinkData::exe`); `None` when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Opener's start time (`/proc/<pid>/stat` field 22). Present only when the
    /// generation is provably older than the open (see AGENTS.md, process
    /// identity); absent means "cannot correlate", never a guess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Opener's command line. Set by the sensitive-file sensor only, and only
    /// when it provably belongs to the process generation and image that
    /// opened the file; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// How `cmdline` was obtained. Absent means it was read from `/proc`
    /// after the open: a process can rewrite that, so it is a lead, not proof,
    /// and must not be the reason to trust a reader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_evidence: Option<CmdlineEvidence>,
    /// SHA-256 (hex) of the argument vector the kernel captured at the exec that
    /// preceded the open, every argument followed by a NUL as in
    /// `/proc/<pid>/cmdline`. It stands for one argv, also where `cmdline` is
    /// ambiguous because an argument contains white space. The process cannot
    /// have written it; whoever started the process chose the argv. Absent when
    /// the argv was not captured whole, or `cmdline` does not show all of it
    /// (a redacted credential could be guessed from the hash).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_sha256: Option<String>,
    /// Present only when `cmdline` was cut: `truncated_fields["cmdline"]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_fields: Option<std::collections::BTreeMap<String, crate::limits::Truncation>>,
    /// Opener's parent PID, under the same condition as `cmdline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<i32>,
    /// Executable of the opener's parent, read while a process that started
    /// no later than the opener held `ppid`. It is the parent's image at the
    /// time of the read, which a later exec of the parent can have changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    /// Credential class of an inode-matched sensitive file (`shadow`,
    /// `sudoers`, `ssh_host_key`, ...). `None` for ordinary opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive_class: Option<String>,
    /// Identical `(exe, path)` opens suppressed by the agent's rate limit since
    /// the previous event for the same key. Absent when nothing was suppressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_repeats: Option<u64>,
}

/// Legacy pre-consolidation FIM payload, retained so queued events written by
/// earlier releases can still be replayed after an upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityViolationData {
    pub path: String,
    pub expected_hash: String,
    pub actual_hash: String,
    pub size_delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSocketData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub op: String,
    pub family: String,
    pub addr: String,
    pub port: u16,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with `pid` it names one process. Absent
    /// without kernel BTF or with an older eBPF object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkData {
    pub parent_pid: i32,
    pub child_pid: i32,
    pub parent_comm: String,
    pub child_comm: String,
    /// Start time of the *child*, in the unit of `ProcessCreateData`; with
    /// `child_pid` it names one process, the same one its `exec` names. Absent
    /// when unknown and when the child is a thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Start time of the parent process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_start_time: Option<u64>,
    /// `true` when the new task is a thread of `parent_pid`: `child_pid` is
    /// then a thread id and names no process. Absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<bool>,
    /// Forks of the same kind and parent process that this event stands for beside
    /// its own; the backend weighs the event with them when it counts. Set only
    /// when the agent sums forks up (`TRAPD_FOLD_FORKS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_repeats: Option<u64>,
}

/// The fork a process came from, on the `exec` that stands for both. The
/// parent is the one at the fork; `ppid` of the exec can already name the
/// process that adopted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkOrigin {
    /// Time of the fork; the exec is dated by `timestamp`.
    pub forked_at: DateTime<Utc>,
    pub parent_pid: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_start_time: Option<u64>,
    pub parent_comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUnlinkData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub path: String,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with `pid` it names one process. Absent
    /// without kernel BTF or with an older eBPF object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Program file of the process (`/proc/<pid>/exe` or a path remembered
    /// for the same file), set only while the path names the file the kernel
    /// reported with the event (device and inode). Absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRenameData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub old_path: String,
    pub new_path: String,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with `pid` it names one process. Absent
    /// without kernel BTF or with an older eBPF object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Program file of the process (`/proc/<pid>/exe` or a path remembered
    /// for the same file), set only while the path names the file the kernel
    /// reported with the event (device and inode). Absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChmodData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub path: String,
    pub mode: u32,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with `pid` it names one process. Absent
    /// without kernel BTF or with an older eBPF object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Program file of the process (`/proc/<pid>/exe` or a path remembered
    /// for the same file), set only while the path names the file the kernel
    /// reported with the event (device and inode). Absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChownData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub path: String,
    pub new_uid: u32,
    pub new_gid: u32,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with `pid` it names one process. Absent
    /// without kernel BTF or with an older eBPF object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Program file of the process (`/proc/<pid>/exe` or a path remembered
    /// for the same file), set only while the path names the file the kernel
    /// reported with the event (device and inode). Absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MmapData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub addr: u64,
    pub len: u64,
    pub prot: u32,
    pub flags: u32,
    pub description: String,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtraceData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub request: u32,
    pub target_pid: i32,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

/// One process gaining access to another on Windows (`process/process_access`).
/// Unknown fields are omitted, never guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessAccessData {
    /// `open_process`, `open_thread` or `remote_thread`.
    pub kind: String,
    pub source_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_exe: Option<String>,
    /// Creation FILETIME, see [`ProcessCreateData::process_start_time`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_start_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_user: Option<String>,
    pub target_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_start_time: Option<u64>,
    /// Access mask the caller asked for in a call that succeeded, as
    /// lower-case hex (`0x1010`). The kernel does not report the granted mask.
    /// Absent for `remote_thread`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_access: Option<String>,
    /// Rights in that mask by name (`vm_read`, `create_thread`, ...). Empty
    /// for `remote_thread`.
    pub access_classes: Vec<String>,
    /// Opened thread, or the new thread of `remote_thread`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tid: Option<u32>,
    /// Accesses folded since the previous event; 0 if none. They are identical,
    /// or, when a caller keeps changing the mask, differ only in mask bits.
    pub repeats: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleLoadData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub name: String,
    pub taints: u32,
    /// Windows: full path of the loaded image (a DLL). Kernel module loads on
    /// Linux carry only `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Windows: image of the process that loaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_exe: Option<String>,
    /// Start time of the loading process, in the unit of
    /// [`ProcessCreateData::process_start_time`], so the load stays
    /// attributable after PID reuse. User-space loads only (`.so`, `.dll`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Windows driver loads: `sha256:<hex>` of the image file, read after the
    /// load notification (the file may have changed or vanished since).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Why `sha256` is absent although a path was known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_error: Option<EnrichmentError>,
    /// Windows driver loads: `valid_embedded` (a valid embedded Authenticode
    /// signature) or `unverified`. `unverified` is not "unsigned": a
    /// catalog-signed driver has no embedded signature and lands here too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Windows driver loads: mapped image size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShmData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub op: String,
    pub key: i32,
    pub size: u64,
    pub flags: i32,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NsChangeData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub op: String,
    pub namespaces: String,
    pub flags: u64,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub dst_addr: String,
    pub dst_port: u16,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

/// A DNS *response* observed on the wire — the resolved answer set that lets the
/// backend correlate a later outbound connection back to the domain that
/// produced its IP (the data the query-only `DnsData` was missing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResolutionData {
    /// Queried name (e.g. `example.com`).
    pub qname: String,
    /// Query type as text (`A`, `AAAA`, `CNAME`, `TXT`, …).
    pub qtype: String,
    /// Resolved A / AAAA addresses from the answer section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<String>,
    /// CNAME chain from the answer section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cnames: Vec<String>,
    /// DNS server that produced the answer.
    pub server_addr: String,
    /// Client that issued the query.
    pub client_addr: String,
    /// DNS transaction id (lets query/response be paired).
    pub transaction_id: u16,
    /// Response code as text (`NOERROR`, `NXDOMAIN`, …).
    pub rcode: String,
    /// Raw Win32/DNS status of the query (Windows ETW `QueryStatus`), kept
    /// beside `rcode` because that maps unknown statuses to `UNKNOWN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_status: Option<u32>,
    /// Requesting process, when the sensor can attribute it (Windows ETW
    /// DNS-Client; the packet-capture path cannot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Image name of the requesting process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// Creation FILETIME of the requesting process (PID-reuse guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

/// A TLS ClientHello observed on the wire — SNI plus the JA3 fingerprint, the
/// pivot for C2-over-TLS and malware-family attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshakeData {
    pub src_addr: String,
    pub dst_addr: String,
    pub dst_port: u16,
    /// Server Name Indication from the ClientHello, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Negotiated/offered TLS version as text (`TLS 1.2`, `TLS 1.3`, …).
    pub tls_version: String,
    /// Raw JA3 string (`version,ciphers,exts,groups,formats`).
    pub ja3: String,
    /// MD5 hash of the JA3 string (the canonical JA3 fingerprint).
    pub ja3_hash: String,
    /// ALPN protocols offered (`h2`, `http/1.1`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// MD5 of the JA3S string: fingerprint of the server's ServerHello
    /// (version, chosen cipher, extension list). Absent when the server reply
    /// was not observed or could not be parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3s_hash: Option<String>,
    /// Raw JA3S string (`version,cipher,extensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3s: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareIndicatorData {
    pub indicator_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Observed process generation: native creation FILETIME on Windows,
    /// /proc start ticks on Linux. Missing identity never authorizes automatic control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_rate: Option<u64>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTamperData {
    pub path: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteRateAnomalyData {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    pub write_count: u64,
    pub burst_threshold: u64,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillAttemptData {
    pub sender_pid: u32,
    pub sender_uid: u32,
    pub sender_gid: u32,
    pub sender_comm: String,
    pub target_pid: i32,
    pub signal: i32,
    pub signal_name: String,
    /// Start time of the sending process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

// ── Prevention event payload ─────────────────────────────────────────────────────────

/// One uniform payload type for every prevention/response action emitted by the
/// agent.  The `kind` field is a stable string discriminator so the backend can
/// route without exhaustively matching on Rust enums:
///
///   "process_block"        — process killed
///   "network_isolate"      — full host isolation enabled
///   "network_deisolate"    — full host isolation lifted
///   "ip_block"/"ip_unblock"
///   "quarantine"/"restore"
///   "policy_update"
///   "command_rejected"/"command_accepted"
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreventionEventData {
    pub kind: String,
    /// The thing being acted on:  PID, IP, file path, command id, …
    pub target: String,
    /// Whether the underlying syscall / shell-out succeeded.
    pub success: bool,
    /// Free-form human-readable reason or error message.
    pub reason: String,
    /// Optional IoC rule id that triggered this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Optional id of the signed command that requested this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    /// Free-form structured details (process metadata, hashes, etc.).
    #[serde(skip_serializing_if = "serde_json::Value::is_null", default)]
    pub details: serde_json::Value,
}

// ── Detection engine payload ──────────────────────────────────────────────────

/// One finding from the local detection engine.  The engine correlates raw
/// telemetry (process exec, network connections, file events) against rules,
/// IOC feeds and behavioural heuristics, and maps each hit to MITRE ATT&CK so
/// the backend can route and prioritise without re-deriving context.
///
/// This type is deliberately platform-neutral: the same engine and schema will
/// back the future Windows agent, only the *collectors* feeding it differ.
///
/// Everything after `evidence` is stamped centrally (catalog, severity policy,
/// correlation, finding gate) rather than by the individual rules, and is
/// optional on the wire so journals and backends predating it still parse.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetectionData {
    /// Stable rule identifier, e.g. `lolbin.shell_spawns_downloader`.
    pub rule_id: String,
    /// Human-readable title of what was detected.
    pub title: String,
    /// Detection family: `ioc`, `lolbin`, `reverse_shell`, `beaconing`, …
    pub category: String,
    /// MITRE ATT&CK tactic (e.g. `TA0011 Command and Control`), if mapped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    /// MITRE ATT&CK technique (e.g. `T1059.004`), if mapped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    /// Confidence 0–100 that this is a true positive.
    pub confidence: u8,
    /// What the detection fired on: pid, ip:port, file path, hash, …
    pub subject: String,
    /// Free-form explanation, including the matched evidence.
    pub detail: String,
    /// Optional structured evidence (matched IOC, observed cadence, …).
    #[serde(skip_serializing_if = "serde_json::Value::is_null", default)]
    pub evidence: serde_json::Value,
    /// `alert` findings stand on their own; `signal` findings are context that
    /// never raises an alert by itself but strengthens correlated ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<DetectionMode>,
    /// Rule-catalog severity before contextual modifiers were applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_severity: Option<Severity>,
    /// Audit trail of the severity decision, e.g. `["base:high", "+root"]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severity_reasons: Vec<String>,
    /// Context the severity policy reasoned over (`root`, `web_lineage`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_flags: Vec<String>,
    /// Entity keys that link this finding to others (process tree, file,
    /// remote endpoint) — what the backend groups incidents and graphs by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<CorrelationKeys>,
    /// Stable key repeats of this finding share; aggregate updates reuse it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    /// Cumulative number of occurrences folded into this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// What the agent's own policy decided (B-0026 D4). Absent means the
    /// finding was forwarded normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<DetectionDisposition>,
    /// Revision of the signed agent config whose policy set `disposition`
    /// (today its `issued_at`). Absent when no signed config was applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

/// Decision of the agent's local policy about a finding (B-0026 D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionDisposition {
    /// An alert suppression matched: shipped as a context signal and as
    /// evidence, never as an alert. Says nothing about prevention.
    Suppressed,
}

/// Whether a finding may raise an alert on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionMode {
    #[default]
    Alert,
    Signal,
    /// Evaluated and counted, never emitted: a new rule proves itself on real
    /// traffic before it may produce findings (counts ride the heartbeat).
    Shadow,
}

/// Correlation keys for a finding. Process keys are `boot_id:pid:start_time`
/// (start time in clock ticks, `0` when unknown), so they survive PID reuse.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationKeys {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_key: Option<String>,
    /// Ancestors of the acting process, nearest first (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage_keys: Vec<String>,
    /// The session root: the topmost ancestor below a system service
    /// (sshd, systemd, cron, init, container shim). Never a system service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_key: Option<String>,
    /// One IOA chain instance; every stage finding of it shares the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

// ── Honeytoken access payload (deception, step 2) ─────────────────────────────

/// Sensor provenance is distinct from the assessment of what it observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenSensor {
    LinuxEbpf,
    WindowsAudit,
    WindowsLastAccess,
    WindowsChange,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenAssessment {
    Metadata,
    ScheduledSweep,
    OwnerInteractive,
    ContentAccess,
    Tamper,
    UnattributedAccess,
    #[serde(other)]
    Unknown,
}

/// A honeytoken file was opened.  By construction no legitimate workflow reads a
/// honeytoken, so this is a high-confidence intrusion signal.  The payload binds
/// the access to its full process lineage (the "flight recorder" idea): the
/// accessor plus its parent chain, so the backend can reconstruct *how* the
/// process that touched the bait came to exist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneytokenAccessData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<HoneytokenSensor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<HoneytokenAssessment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assessment_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<DetectionMode>,
    /// Id of the deployed token (matches `HoneytokenRecord::id`).
    pub token_id: String,
    /// Absolute path of the token that was opened.
    pub path: String,
    /// Token family (`ssh_private_key`, `aws_credentials`, …).
    pub kind: String,
    /// How the token was touched — `open`/`openat2`/`exec`/`stat`/`readlink`/
    /// `hardlink`/`unlink`/`rename`. Lets the backend distinguish a content
    /// read (intrusion) from metadata recon or a tamper/evasion attempt.
    #[serde(default)]
    pub access_kind: String,
    /// open(2) flags the accessor used (read-only access still fires).
    pub open_flags: u64,
    /// Confidence 0–100 that this is a true positive. Content access/execution
    /// scores 100; metadata recon and tamper score below that.
    pub confidence: u8,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    /// The accessing process and its ancestry.
    pub accessor: ProcessLineage,
    /// Session / execution context of the accessor (issue #32, point 5):
    /// login session, TTY, originating remote IP, container/namespace/cgroup.
    /// `None` when `/proc` could not be read (e.g. the process already exited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionContext>,
    /// The accessor's executable is a verified sweeper (indexer, AV scanner,
    /// backup tool). Its content reads are reported rather than suppressed;
    /// outside an interactive session they are scored as info. Omitted when
    /// false so older backends see an unchanged payload.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allowlisted_accessor: bool,
    /// The agent judged this access a scheduled sweep: a verified sweeper, no
    /// controlling terminal, launched by the init system or a job scheduler.
    /// Recorded as info-level evidence; never alerted on or acted upon.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scheduled_sweep: bool,
    /// This access is the agent's own scheduled self-test: a child process of the
    /// agent opened the token to prove the alarm path works. Set only by the
    /// sensor, from the agent's in-process self-test registry — never from the
    /// accessor. Backends must not alert on it; it is omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selftest: bool,
}

/// Session / execution context of a process, captured from `/proc` at detection
/// time (issue #32, point 5). Binds a honeytoken access to *who* and *where*: the
/// login session, controlling terminal, the originating remote IP (correlated
/// from auth.log), and the container / namespace / cgroup it ran in — so the
/// backend can attribute the hit to a real session and attacker.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SessionContext {
    /// Audit login uid (`/proc/<pid>/loginuid`); `u32::MAX` (unset) maps to `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loginuid: Option<u32>,
    /// Username resolved from [`loginuid`](Self::loginuid).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_user: Option<String>,
    /// Kernel audit session id (`/proc/<pid>/sessionid`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_session_id: Option<u32>,
    /// Controlling terminal (e.g. `pts/3`, `tty1`), or `None` when detached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
    /// Current working directory of the accessor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Most specific cgroup path the accessor belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// Container id parsed from the cgroup path, when the process is containerised.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Container runtime inferred from the cgroup path (`docker`/`containerd`/
    /// `podman`/`kubepods`/`libpod`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_runtime: Option<String>,
    /// Namespace inode ids the accessor runs in (distinguishes host vs container).
    #[serde(default, skip_serializing_if = "NamespaceIds::is_empty")]
    pub namespaces: NamespaceIds,
    /// Remote source address of the login session, correlated best-effort from
    /// recent auth.log logons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    /// Remote source port of that login session, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
}

/// Namespace inode ids of a process (`/proc/<pid>/ns/*`). Equal ids across
/// processes mean the same namespace; differing from PID 1's means containerised.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NamespaceIds {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mnt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipc: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uts: Option<u64>,
}

impl NamespaceIds {
    /// True when no namespace id was resolved (used to omit the field entirely).
    pub fn is_empty(&self) -> bool {
        self.pid.is_none()
            && self.net.is_none()
            && self.mnt.is_none()
            && self.user.is_none()
            && self.cgroup.is_none()
            && self.ipc.is_none()
            && self.uts.is_none()
    }
}

/// A process plus its parent chain, resolved from `/proc` at detection time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessLineage {
    pub pid: i32,
    /// Observed process generation: native creation FILETIME on Windows,
    /// /proc start ticks on Linux. Missing identity never authorizes automatic control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Parent chain, nearest parent first, walking up towards PID 1.
    pub ancestors: Vec<ProcessAncestor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessAncestor {
    pub pid: i32,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetuidData {
    pub pid: i32,
    pub old_uid: u32,
    pub new_uid: u32,
    pub comm: String,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

/// A process gained effective uid 0, verified after the syscall completed.
///
/// Identity is `(pid, process_start_time)`; `process_start_time` is only set
/// when it was read before and after verification with the same value.
/// `old_uid` is the real uid before the call (the kernel hook cannot see the
/// old effective uid), so a setuid-root binary that already ran with euid 0
/// is distinguishable only through `setuid_binary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegeChangeData {
    pub pid: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    pub comm: String,
    /// Real uid before the call.
    pub old_uid: u32,
    /// Real uid after the call.
    pub new_uid: u32,
    /// Effective uid after the call (always 0 for emitted events).
    pub new_euid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_suid: Option<u32>,
    /// The program that made the call carries the setuid bit and is owned by
    /// root.
    #[serde(default)]
    pub setuid_binary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemfdCreateData {
    pub pid: i32,
    pub comm: String,
    pub name: String,
    pub flags: u32,
    /// Start time of the process (`/proc/<pid>/stat` field 22) as the kernel
    /// reported it with the event; with the PID it names one process. Absent
    /// when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryAnomalyData {
    pub pid: i32,
    pub region: String,
    pub perms: String,
    /// Start time of the process, in the unit of
    /// [`ProcessCreateData::process_start_time`]; absent when the mappings
    /// could not be tied to one process generation, and on older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
}

/// Canonical log record produced by the generic log collector.
///
/// The pipeline is `LogSource → Reader → Framing → Parser → Normalizer →`
/// this payload. Every source (plain file, rotated file, systemd journal,
/// syslog listener) emits the same shape so the backend, Sigma engine and
/// SIEM forwarder do not need a per-source decoder. The original message is
/// always retained; structured fields are additive.
///
/// Field names avoid a top-level `path` so untagged `EventData`
/// deserialisation cannot collide with the legacy [`FileEventData`]
/// `{path}` variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEventData {
    /// Configured source name (`nginx`, `sshd`, `app`, …).
    pub source: String,
    /// Reader kind: `file`, `journal`, `syslog`, or `windows_eventlog`.
    pub source_type: String,
    /// Absolute file path, journal unit, or syslog listen address.
    pub source_path: String,
    /// Parser that produced this event (`nginx_access`, `json`, `auditd`, …).
    pub parser: String,
    /// Original (possibly multiline) message. Truncated on a UTF-8 boundary
    /// when it exceeded the source's `max_line_bytes`.
    pub message: String,
    /// ECS-ish category: `authentication`, `web`, `database`, `audit`,
    /// `container`, `syslog`, `application`.
    pub category: String,
    /// Timestamp parsed from the log line itself, when the parser could
    /// recover one. Collection time lives on the envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_timestamp: Option<DateTime<Utc>>,
    /// Syslog facility name (`auth`, `daemon`, …) when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facility: Option<String>,
    /// Syslog/journal severity keyword (`emerg`..`debug`) when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_severity: Option<String>,
    /// Process / syslog tag extracted from the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Start time of `pid`, see [`ProcessCreateData::process_start_time`].
    /// Set only where the operating system attests the PID and the process
    /// provably held it when the record was written: AMSI scans and PowerShell
    /// script blocks on Windows. Absent for a PID taken from log text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Host inside the log line (may differ from the agent's hostname).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_host: Option<String>,
    /// Parser-extracted structured fields (status, uri, syscall, …).
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub fields: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    /// Byte offset in the source file after this record was consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Source-file inode at the time of the read (rotation forensics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// Present only when `message` was cut to `max_line_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_fields: Option<std::collections::BTreeMap<String, crate::limits::Truncation>>,
}

#[cfg(test)]
mod tests;
