//! Capability catalog and the heartbeat `detectors` block (ADR B-0030 D2/D4).
//!
//! Every collector the agent starts registers its lifecycle here: running,
//! finished on purpose, failed, or not started because its sensor is missing.
//! Sensors that report a state label in [`Coverage`] (registry writer, process
//! access) and components whose liveness beat stalled are folded in at
//! snapshot time. The heartbeat ships the detector list plus a per-capability
//! roll-up, so a stopped collector shows up as a changed capability state on
//! the next beat instead of as a quiet host.
//!
//! The agent reports facts; the backend derives detection health from them
//! (B-0030 D1: derived, never stored). The roll-up here is a convenience for
//! the next beat and carries no thresholds beyond "all / some / none running".

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;

use super::coverage::Coverage;
use crate::config::AgentConfig;

/// Bump when a catalog entry is added, removed or remapped.
pub const CATALOG_VERSION: u32 = 1;

/// Upper bound on tracked detectors; collector names are static, so this only
/// guards against a bug registering names in a loop.
const MAX_DETECTORS: usize = 128;

/// B-0030 D4 detector states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorState {
    Enabled,
    DisabledByPolicy,
    DisabledFault,
    Throttled,
    Shed,
}

/// Per-capability roll-up of its detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    /// Every detector of the capability is enabled.
    Running,
    /// At least one detector runs, another is faulted, throttled or shed.
    Degraded,
    /// No detector runs and at least one is faulted, throttled or shed.
    Unavailable,
    /// Every detector is off by policy: narrowed scope, not a fault.
    DisabledByPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detector {
    pub id: String,
    pub capability: &'static str,
    pub state: DetectorState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// Lifecycle counters since agent start (`starts`, `faults`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub counters: BTreeMap<&'static str, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityStatus {
    pub state: CapabilityState,
    /// Detectors that are not enabled, so the console can name the cause.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub affected_detectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectorsBlock {
    pub catalog_version: u32,
    /// Agent build that produced the states.
    pub build: &'static str,
    pub detectors: Vec<Detector>,
    pub capabilities: BTreeMap<&'static str, CapabilityStatus>,
}

/// Capability catalog: detector id -> capability. Unknown ids map to `other`
/// so a new collector is still reported before the catalog learns it.
pub fn capability_of(detector: &str) -> &'static str {
    match detector {
        "ProcessCollector" | "WindowsProcessCollector" | "EbpfExecCollector" => "process_execution",
        "WindowsEtwCollector" => "process_execution",
        // Orchestration loop only: its liveness says nothing about whether a
        // process sensor collects, so it must not hold that capability up.
        "WindowsSensorSupervisor" => "sensor_orchestration",
        "EbpfSyscallCollector" => "syscall_activity",
        "FilesystemCollector"
        | "FilesystemWatcher"
        | "WindowsFilesystemCollector"
        | "FimCollector" => "file_activity",
        "WindowsEtwFileActorCollector" => "file_writer_attribution",
        "NetworkCollector" | "WindowsNetworkCollector" | "PacketCaptureCollector" => "network",
        "WindowsRegistryWatchCollector" | "registry_writer" => "registry",
        "process_access" => "process_access",
        "AuthLogCollector" | "UserSessionCollector" | "WindowsEventLogCollector" => {
            "authentication"
        }
        "LogCollector" => "log_sources",
        "DeviceCollector" | "WindowsDeviceCollector" => "device_activity",
        "memscan" | "WindowsMemScanCollector" => "memory_scan",
        "ModScanCollector" | "RootkitCollector" => "kernel_integrity",
        "ContainerWatchCollector" => "container_activity",
        "WindowsHoneytokenCollector" => "deception",
        "AgentProtectCollector"
        | "BinaryIntegrityMonitor"
        | "ProcessIntegrityMonitor"
        | "NetworkGuard" => "agent_self_protection",
        "SystemCollector" => "system_inventory",
        _ => "other",
    }
}

#[derive(Debug, Clone, Default)]
struct Entry {
    state: Option<(DetectorState, Option<&'static str>)>,
    starts: u64,
    faults: u64,
    /// What the detector counts about itself, e.g. what it did not look at.
    counters: BTreeMap<&'static str, u64>,
}

fn registry() -> &'static Mutex<BTreeMap<String, Entry>> {
    static R: std::sync::OnceLock<Mutex<BTreeMap<String, Entry>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn with_entry(name: &str, f: impl FnOnce(&mut Entry)) {
    let Ok(mut r) = registry().lock() else {
        return;
    };
    if !r.contains_key(name) && r.len() >= MAX_DETECTORS {
        super::metrics::metrics().state_capacity_dropped(1);
        return;
    }
    f(r.entry(name.to_string()).or_default());
}

/// A collector (re)started its run loop.
pub fn started(name: &str) {
    with_entry(name, |e| {
        e.starts = e.starts.saturating_add(1);
        e.state = Some((DetectorState::Enabled, None));
    });
}

/// A collector returned without error: it switched itself off (policy,
/// unsupported host). Not a fault; it narrows the protection scope.
pub fn finished(name: &str) {
    with_entry(name, |e| {
        e.state = Some((DetectorState::DisabledByPolicy, Some("stopped")));
    });
}

/// A collector exited with an error or panicked.
pub fn faulted(name: &str, cause: &'static str) {
    with_entry(name, |e| {
        e.faults = e.faults.saturating_add(1);
        e.state = Some((DetectorState::DisabledFault, Some(cause)));
    });
}

/// A running collector loop applied a policy gate: `enabled == false` means
/// it keeps running but does nothing, which is scope, not a fault. Leaves a
/// faulted state alone so a policy tick cannot mask a failure.
pub fn set_policy_enabled(name: &str, enabled: bool) {
    with_entry(name, |e| {
        let next = if enabled {
            (DetectorState::Enabled, None)
        } else {
            (DetectorState::DisabledByPolicy, Some("policy"))
        };
        match e.state {
            Some((DetectorState::DisabledFault, _)) if enabled => {}
            _ => e.state = Some(next),
        }
    });
}

/// Add to a counter of a detector that is reported with its state.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn count(name: &str, counter: &'static str, n: u64) {
    with_entry(name, |e| {
        let sum = e.counters.entry(counter).or_default();
        *sum = sum.saturating_add(n);
    });
}

/// A collector was not started because its sensor is missing on this host.
pub fn unavailable(name: &str, cause: &'static str) {
    with_entry(name, |e| {
        e.state = Some((DetectorState::DisabledFault, Some(cause)));
    });
}

/// Map a coverage sensor label (`etw|off|unavailable|shed`) to a state.
fn sensor_label(label: &str) -> (DetectorState, Option<&'static str>) {
    match label {
        "etw" => (DetectorState::Enabled, None),
        "off" => (DetectorState::DisabledByPolicy, Some("off")),
        "shed" => (DetectorState::Shed, Some("events_lost")),
        _ => (DetectorState::DisabledFault, Some("unavailable")),
    }
}

/// Signed-config switches that silence a collector whose loop stays alive.
/// One table for every such gate, applied at snapshot time, so a hot config
/// change shows up in the next beat whatever the loop does.
type Gate = fn(&AgentConfig) -> bool;
pub(crate) const POLICY_GATES: &[(&str, Gate)] = &[
    // Rechecked every tick: linux/memscan.rs run loop.
    ("memscan", |c| c.memory_scan_enabled),
    // Rechecked every tick: windows/memscan.rs run loop.
    ("WindowsMemScanCollector", |c| c.memory_scan_enabled),
    // Rechecked per reconcile: logs/catalogue.rs resolve() returns no
    // sources and running source tasks are aborted.
    ("LogCollector", |c| c.logs_enabled),
    // Rechecked every poll: windows/eventlog.rs run loop skips all channels.
    ("WindowsEventLogCollector", |c| c.logs_enabled),
    // Rechecked every tick: linux/fim.rs returns Ok on hot-disable, so the
    // lifecycle turns it to stopped as well (no hot re-enable before restart).
    ("FimCollector", |c| c.fim_enabled),
    // Rechecked every watcher pass: windows/honeytokens.rs configured_paths()
    // returns no decoys while disabled.
    ("WindowsHoneytokenCollector", |c| {
        c.honeytoken_detection_enabled
    }),
    // Rechecked every second: windows/sensor_supervisor.rs stops the session.
    ("WindowsEtwCollector", |c| c.etw_enabled),
];

/// Gated features inside a collector that keeps running for other work:
/// (owner, sub-detector id, capability, gate). Reported only while the
/// owner itself runs.
pub(crate) const FEATURE_GATES: &[(&str, &str, &str, Gate)] = &[
    // Rechecked every loop pass: windows/filesystem.rs skips the FIM sweep.
    (
        "WindowsFilesystemCollector",
        "WindowsFilesystemCollector/fim",
        "file_activity",
        |c| c.fim_enabled,
    ),
    // Rechecked every refresh tick: linux/ebpf_syscalls.rs disarms the
    // kernel honeytoken maps (set_kernel_arming_enabled) while disabled.
    (
        "EbpfSyscallCollector",
        "EbpfSyscallCollector/honeytoken",
        "deception",
        |c| c.honeytoken_detection_enabled,
    ),
];

type Probe = fn(&Coverage) -> Option<bool>;
/// Single attach results kept as `Option<bool>` coverage fields:
/// (owner, detector id, capability, result, policy gate). Deliberately not
/// listed: `exec_argv_from_image` (fidelity, argv still captured),
/// `amsi_content_capture` (content policy), `audit_*` (host audit policy, not
/// an agent attach), `binary_integrity` (a tamper finding, not sensor
/// health), `security/sysmon_eventlog_active` (in `eventlog_channels`).
pub(crate) const PROBES: &[(&str, &str, &str, Probe, Option<Gate>)] = &[
    // Gate rechecked every refresh loop: linux/sensitive_files.rs enabled().
    (
        "EbpfSyscallCollector",
        "ebpf_sensitive_file_read",
        "credential_access",
        |c| c.ebpf_sensitive_file_read,
        Some(|c| c.sensitive_file_read_enabled),
    ),
    // Gate rechecked every refresh tick (set_kernel_arming_enabled).
    (
        "EbpfSyscallCollector",
        "ebpf_honeytoken_inode",
        "deception",
        |c| c.ebpf_honeytoken_inode,
        Some(|c| c.honeytoken_detection_enabled),
    ),
    (
        "WindowsEtwCollector",
        "etw:process",
        "process_execution",
        |c| c.etw_process_provider,
        None,
    ),
    (
        "WindowsEtwCollector",
        "etw:driver_load",
        "kernel_integrity",
        |c| c.etw_driver_load,
        None,
    ),
    (
        "WindowsEtwCollector",
        "etw:network",
        "network",
        |c| c.etw_network_provider,
        None,
    ),
    (
        "WindowsEtwCollector",
        "etw:dns",
        "network",
        |c| c.etw_dns_provider,
        None,
    ),
    (
        "WindowsEtwCollector",
        "etw:pipe",
        "process_execution",
        |c| c.etw_pipe_provider,
        None,
    ),
    (
        "WindowsEtwCollector",
        "etw:amsi",
        "script_activity",
        |c| c.etw_amsi_provider,
        None,
    ),
];

/// Current block, from the lifecycle registry and `coverage` only.
pub fn snapshot(coverage: &Coverage) -> DetectorsBlock {
    snapshot_with_policy(coverage, None)
}

/// Current block, with the live config's policy gates applied.
pub fn snapshot_with_policy(coverage: &Coverage, config: Option<&AgentConfig>) -> DetectorsBlock {
    let mut detectors: Vec<Detector> = Vec::new();
    if let Ok(r) = registry().lock() {
        for (name, e) in r.iter() {
            let Some((state, cause)) = e.state else {
                continue;
            };
            let mut counters = e.counters.clone();
            if e.starts > 0 {
                counters.insert("starts", e.starts);
            }
            if e.faults > 0 {
                counters.insert("faults", e.faults);
            }
            detectors.push(Detector {
                id: name.clone(),
                capability: capability_of(name),
                state,
                cause: cause.map(str::to_string),
                counters,
            });
        }
    }
    for (id, label) in [
        (
            "registry_writer",
            coverage.registry_writer_sensor.as_deref(),
        ),
        ("process_access", coverage.process_access_sensor.as_deref()),
    ] {
        if let Some(label) = label {
            let (state, cause) = sensor_label(label);
            detectors.push(Detector {
                id: id.to_string(),
                capability: capability_of(id),
                state,
                cause: cause.map(str::to_string),
                counters: BTreeMap::new(),
            });
        }
    }
    // Health overrides first: probes and features derive their state from
    // the owner, so a stalled or restarting owner must already show it.
    apply_health(&mut detectors, coverage);
    if let Some(cfg) = config {
        for (id, gate) in POLICY_GATES {
            let on = gate(cfg);
            if let Some(d) = detectors.iter_mut().find(|d| d.id == *id) {
                match (on, d.state) {
                    (false, DetectorState::Enabled) => {
                        d.state = DetectorState::DisabledByPolicy;
                        d.cause = Some("policy".into());
                    }
                    (true, DetectorState::DisabledByPolicy)
                        if d.cause.as_deref() == Some("policy") =>
                    {
                        d.state = DetectorState::Enabled;
                        d.cause = None;
                    }
                    _ => {}
                }
            }
        }
        for (owner, id, capability, gate) in FEATURE_GATES {
            let own = if gate(cfg) {
                (DetectorState::Enabled, None)
            } else {
                (DetectorState::DisabledByPolicy, Some("policy".to_string()))
            };
            if let Some(d) = owned(&detectors, owner, id, capability, Some(own)) {
                detectors.push(d);
            }
        }
    }
    // Sub-sources whose read/attach result lives only in coverage: a failed
    // event-log channel or eBPF program is lost telemetry under the owner's
    // capability while the owning loop keeps running.
    let running = |owner: &str| {
        detectors
            .iter()
            .any(|d| d.id == owner && d.state == DetectorState::Enabled)
    };
    let mut sub: Vec<Detector> = Vec::new();
    if running("WindowsEventLogCollector") {
        for (channel, ok) in &coverage.eventlog_channels {
            sub.push(source_detector(
                format!("eventlog:{channel}"),
                "authentication",
                *ok,
                "read_failed",
            ));
        }
    }
    if running("EbpfSyscallCollector") || running("EbpfExecCollector") {
        for (program, ok) in coverage
            .ebpf_telemetry_programs
            .iter()
            .filter(|(p, _)| !is_fallback_program(p))
        {
            sub.push(source_detector(
                format!("ebpf:{program}"),
                "syscall_activity",
                *ok,
                "attach_failed",
            ));
        }
    }
    let honeytoken_on = config.is_none_or(|c| c.honeytoken_detection_enabled);
    if running("EbpfSyscallCollector") && honeytoken_on {
        for (program, ok) in coverage
            .ebpf_honeytoken_programs
            .iter()
            .filter(|(p, _)| !is_fallback_program(p))
        {
            sub.push(source_detector(
                format!("ebpf_honeytoken:{program}"),
                "deception",
                *ok,
                "attach_failed",
            ));
        }
    }
    for (owner, id, capability, result, gate) in PROBES {
        let gated_off = matches!((gate, config), (Some(g), Some(c)) if !g(c));
        let own = if gated_off {
            Some((DetectorState::DisabledByPolicy, Some("policy".to_string())))
        } else {
            result(coverage).map(|ok| {
                let cause = if id.starts_with("etw:") {
                    "provider_failed"
                } else {
                    "attach_failed"
                };
                if ok {
                    (DetectorState::Enabled, None)
                } else {
                    (DetectorState::DisabledFault, Some(cause.to_string()))
                }
            })
        };
        if let Some(d) = owned(&detectors, owner, id, capability, own) {
            sub.push(d);
        }
    }
    // A healthy sub-source is listed only when nothing else represents its
    // capability; otherwise the owner already says it runs.
    let represented: Vec<&'static str> = detectors.iter().map(|d| d.capability).collect();
    detectors.extend(
        sub.into_iter()
            .filter(|d| d.state != DetectorState::Enabled || !represented.contains(&d.capability)),
    );
    // Again for the folded sub-sources, which may themselves be listed.
    apply_health(&mut detectors, coverage);
    // Sub-sources a live collector reports as failed (`log:<source>`,
    // `LogCollector/source-retry`): add them under the owner's capability, so
    // a running loop with failing sources rolls up as degraded or worse.
    for name in &coverage.failed_collectors {
        if detectors.iter().any(|d| d.id == *name) {
            continue;
        }
        let owner = if name.starts_with("log:") {
            "LogCollector"
        } else {
            name.split('/').next().unwrap_or(name)
        };
        detectors.push(Detector {
            id: name.clone(),
            capability: capability_of(owner),
            state: DetectorState::DisabledFault,
            cause: Some("source_failed".into()),
            counters: BTreeMap::new(),
        });
    }
    // Linux: eBPF refused by perf_event_paranoid, process telemetry polls.
    if coverage.process_sensor.as_deref() == Some("polling_perf_paranoid") {
        detectors.push(Detector {
            id: "ebpf_process_sensor".into(),
            capability: "process_execution",
            state: DetectorState::DisabledFault,
            cause: Some("perf_event_paranoid".into()),
            counters: BTreeMap::new(),
        });
    }
    detectors.sort_by(|a, b| a.id.cmp(&b.id));
    let capabilities = roll_up(&detectors);
    DetectorsBlock {
        catalog_version: CATALOG_VERSION,
        build: env!("CARGO_PKG_VERSION"),
        detectors,
        capabilities,
    }
}

/// Programs whose absence has a full fallback: `raw_syscalls/sys_enter` is
/// replaced by per-syscall tracepoints (always so off x86_64), which report
/// their own attach results.
fn is_fallback_program(program: &str) -> bool {
    program == "raw_syscalls/sys_enter"
}

/// A collector between a failure and its restart, or one whose liveness
/// beat stopped, is not running whatever its last lifecycle call said.
fn apply_health(detectors: &mut [Detector], coverage: &Coverage) {
    for d in detectors {
        if coverage.failed_collectors.contains(&d.id) && d.state == DetectorState::Enabled {
            d.state = DetectorState::DisabledFault;
            d.cause = Some("restarting".into());
        }
        if coverage.stalled_components.contains(&d.id) {
            d.state = DetectorState::DisabledFault;
            d.cause = Some("stalled".into());
        }
    }
}

/// One inheritance path for every sub-detector (feature gates and probes):
/// absent owner -> not reported; owner not running -> the owner's state with
/// cause `owner_<cause>`, so the capability stays visible; owner running ->
/// the sub-detector's own state (`None`: no result yet, not reported).
fn owned(
    detectors: &[Detector],
    owner: &str,
    id: &str,
    capability: &'static str,
    own: Option<(DetectorState, Option<String>)>,
) -> Option<Detector> {
    let o = detectors.iter().find(|d| d.id == owner)?;
    let (state, cause) = match o.state {
        DetectorState::Enabled => own?,
        other => (
            other,
            Some(format!("owner_{}", o.cause.as_deref().unwrap_or("down"))),
        ),
    };
    Some(Detector {
        id: id.to_string(),
        capability,
        state,
        cause,
        counters: BTreeMap::new(),
    })
}

fn source_detector(id: String, capability: &'static str, ok: bool, cause: &str) -> Detector {
    Detector {
        id,
        capability,
        state: if ok {
            DetectorState::Enabled
        } else {
            DetectorState::DisabledFault
        },
        cause: (!ok).then(|| cause.to_string()),
        counters: BTreeMap::new(),
    }
}

fn roll_up(detectors: &[Detector]) -> BTreeMap<&'static str, CapabilityStatus> {
    let mut by_cap: BTreeMap<&'static str, Vec<&Detector>> = BTreeMap::new();
    for d in detectors {
        by_cap.entry(d.capability).or_default().push(d);
    }
    by_cap
        .into_iter()
        .map(|(cap, ds)| {
            let running = ds
                .iter()
                .filter(|d| d.state == DetectorState::Enabled)
                .count();
            let policy = ds
                .iter()
                .filter(|d| d.state == DetectorState::DisabledByPolicy)
                .count();
            let impaired = ds.len() - running - policy;
            let state = if impaired == 0 && running > 0 {
                CapabilityState::Running
            } else if impaired == 0 {
                CapabilityState::DisabledByPolicy
            } else if running > 0 {
                CapabilityState::Degraded
            } else {
                CapabilityState::Unavailable
            };
            let affected_detectors = ds
                .iter()
                .filter(|d| d.state != DetectorState::Enabled)
                .map(|d| d.id.clone())
                .collect();
            (
                cap,
                CapabilityStatus {
                    state,
                    affected_detectors,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests that drive the shared registry for the same detector ids.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn cap(block: &DetectorsBlock, name: &str) -> Option<CapabilityState> {
        block.capabilities.get(name).map(|c| c.state)
    }

    #[test]
    fn roll_up_distinguishes_running_degraded_unavailable_and_policy() {
        let d = |id: &str, capability, state| Detector {
            id: id.into(),
            capability,
            state,
            cause: None,
            counters: BTreeMap::new(),
        };
        let caps = roll_up(&[
            d("a", "c_run", DetectorState::Enabled),
            d("b", "c_deg", DetectorState::Enabled),
            d("c", "c_deg", DetectorState::Shed),
            d("e", "c_off", DetectorState::Throttled),
            d("f", "c_pol", DetectorState::DisabledByPolicy),
            d("g", "c_run", DetectorState::DisabledByPolicy),
        ]);
        assert_eq!(caps["c_run"].state, CapabilityState::Running);
        assert_eq!(caps["c_run"].affected_detectors, vec!["g".to_string()]);
        assert_eq!(caps["c_deg"].state, CapabilityState::Degraded);
        assert_eq!(caps["c_off"].state, CapabilityState::Unavailable);
        assert_eq!(caps["c_pol"].state, CapabilityState::DisabledByPolicy);
        assert!(roll_up(&[]).is_empty());
    }

    #[test]
    fn coverage_sensor_labels_and_stalls_become_detector_states() {
        let coverage = Coverage {
            registry_writer_sensor: Some("shed".into()),
            process_access_sensor: Some("garbage".into()),
            process_sensor: Some("polling_perf_paranoid".into()),
            ..Coverage::default()
        };
        let block = snapshot(&coverage);
        let find = |id: &str| block.detectors.iter().find(|d| d.id == id).unwrap();
        assert_eq!(find("registry_writer").state, DetectorState::Shed);
        // An unknown label is a fault, never silently "enabled".
        assert_eq!(find("process_access").state, DetectorState::DisabledFault);
        assert_eq!(
            find("ebpf_process_sensor").cause.as_deref(),
            Some("perf_event_paranoid")
        );
        assert_eq!(cap(&block, "registry"), Some(CapabilityState::Unavailable));
    }

    #[test]
    fn process_access_runs_only_when_its_sensor_says_it_delivers() {
        for (label, state) in [
            (None, None),
            (Some("off"), Some(CapabilityState::DisabledByPolicy)),
            (Some("etw"), Some(CapabilityState::Running)),
            (Some("shed"), Some(CapabilityState::Unavailable)),
            (Some("unavailable"), Some(CapabilityState::Unavailable)),
        ] {
            let coverage = Coverage {
                process_access_sensor: label.map(str::to_string),
                ..Coverage::default()
            };
            assert_eq!(
                cap(&snapshot(&coverage), "process_access"),
                state,
                "{label:?}"
            );
        }
    }

    #[test]
    fn stalled_component_overrides_running_state() {
        started("DetectorsTestStalled");
        let coverage = Coverage {
            stalled_components: vec!["DetectorsTestStalled".into()],
            ..Coverage::default()
        };
        let block = snapshot(&coverage);
        let d = block
            .detectors
            .iter()
            .find(|d| d.id == "DetectorsTestStalled")
            .unwrap();
        assert_eq!(d.state, DetectorState::DisabledFault);
        assert_eq!(d.cause.as_deref(), Some("stalled"));
    }

    #[test]
    fn policy_gate_switches_a_live_loop_between_enabled_and_policy_off() {
        let state = |id: &str| {
            snapshot(&Coverage::default())
                .detectors
                .into_iter()
                .find(|d| d.id == id)
                .map(|d| d.state)
        };
        started("DetectorsTestPolicy");
        set_policy_enabled("DetectorsTestPolicy", false);
        assert_eq!(
            state("DetectorsTestPolicy"),
            Some(DetectorState::DisabledByPolicy)
        );
        set_policy_enabled("DetectorsTestPolicy", true);
        assert_eq!(state("DetectorsTestPolicy"), Some(DetectorState::Enabled));
        // A policy "on" tick never hides a fault.
        faulted("DetectorsTestPolicy", "exited_with_error");
        set_policy_enabled("DetectorsTestPolicy", true);
        assert_eq!(
            state("DetectorsTestPolicy"),
            Some(DetectorState::DisabledFault)
        );
    }

    #[test]
    fn failed_sources_of_a_live_collector_degrade_its_capability() {
        let coverage = Coverage {
            failed_collectors: vec!["log:/var/log/x".into(), "LogCollector/source-retry".into()],
            ..Coverage::default()
        };
        let block = snapshot(&coverage);
        for id in ["log:/var/log/x", "LogCollector/source-retry"] {
            let d = block.detectors.iter().find(|d| d.id == id).unwrap();
            assert_eq!(d.capability, "log_sources");
            assert_eq!(d.state, DetectorState::DisabledFault);
        }
        assert_ne!(cap(&block, "log_sources"), Some(CapabilityState::Running));
    }

    #[test]
    fn unknown_detector_maps_to_other_capability() {
        assert_eq!(capability_of("SomethingNew"), "other");
        assert_eq!(capability_of("EbpfExecCollector"), "process_execution");
        assert_eq!(
            capability_of("WindowsSensorSupervisor"),
            "sensor_orchestration"
        );
    }

    #[test]
    fn block_serialises_with_snake_case_states() {
        unavailable("DetectorsTestMissing", "binary_missing");
        let json = serde_json::to_value(snapshot(&Coverage::default())).unwrap();
        assert_eq!(json["catalog_version"], CATALOG_VERSION);
        let d = json["detectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == "DetectorsTestMissing")
            .unwrap();
        assert_eq!(d["state"], "disabled_fault");
        assert_eq!(d["cause"], "binary_missing");
        assert_eq!(d["capability"], "other");
    }

    /// Every `impl Collector for` in the source tree: (file, reported name).
    fn collector_names() -> Vec<(String, String)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let full = std::fs::read_to_string(&path).unwrap();
                // Test doubles implement Collector too; only production
                // collectors belong in the catalog.
                let full = full.replace("\r\n", "\n");
                let text = full.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
                for (at, _) in text.match_indices("impl Collector for ") {
                    let body = &text[at..];
                    let fn_at = body.find("fn name(").expect("collector without name()");
                    let rest = &body[fn_at..];
                    let open = rest.find('"').unwrap() + 1;
                    let close = open + rest[open..].find('"').unwrap();
                    out.push((path.display().to_string(), rest[open..close].to_string()));
                }
            }
        }
        let mut out = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut out,
        );
        out
    }

    #[test]
    fn every_collector_type_is_in_the_capability_catalog() {
        let names = collector_names();
        assert!(names.len() >= 30, "collector scan found only {names:?}");
        let missing: Vec<_> = names
            .iter()
            .filter(|(_, n)| capability_of(n) == "other")
            .collect();
        assert!(missing.is_empty(), "uncatalogued collectors: {missing:?}");
        let known: Vec<&str> = names.iter().map(|(_, n)| n.as_str()).collect();
        for (id, _) in POLICY_GATES {
            assert!(known.contains(id), "policy gate for unknown collector {id}");
        }
        for (owner, ..) in FEATURE_GATES {
            assert!(
                known.contains(owner),
                "feature gate for unknown collector {owner}"
            );
        }
    }

    /// A collector's `run()` called anywhere but a registration point never
    /// reaches the registry. Allowed: `supervise()`, the spawn macros
    /// (main.rs, winsvc/run.rs) and `SensorSupervisor`'s hooked ETW loops.
    #[test]
    fn collectors_only_run_through_registration_points() {
        let allowed = [
            "collectors/supervisor.rs",
            "main.rs",
            "winsvc/run.rs",
            "collectors/windows/sensor_supervisor.rs",
            // Hooks its nested FimCollector itself (started/finished/report_failure).
            "collectors/linux/filesystem.rs",
            // Compiled for tests only: the lab run needs the real sensor.
            "prevention/engine/ransomware_lab_tests.rs",
            // This test's own pattern literal.
            "telemetry/detectors.rs",
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        fn walk(dir: &std::path::Path, f: &mut dyn FnMut(&std::path::Path)) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, f)
                } else if p.extension().is_some_and(|x| x == "rs") {
                    f(&p)
                }
            }
        }
        walk(&src, &mut |p| {
            let rel = p
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if allowed.contains(&rel.as_str()) {
                return;
            }
            let text = std::fs::read_to_string(p).unwrap().replace("\r\n", "\n");
            // Unit tests drive collectors directly; only production code counts.
            let prod = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
            for line in prod.lines() {
                let l = line.trim();
                // Any `<x>.run(<..>tx..., ...)`: a collector's signature
                // starts with the event sender, nested calls included.
                let nested = l.find(".run(").is_some_and(|at| {
                    let args = &l[at + 5..];
                    args.split(',').next().is_some_and(|a| a.contains("tx"))
                });
                if nested && !l.starts_with("//") {
                    offenders.push(format!("{rel}: {l}"));
                }
            }
        });
        assert!(
            offenders.is_empty(),
            "collector run() outside registration points: {offenders:?}"
        );
    }

    #[test]
    fn policy_gates_apply_to_live_loops_on_every_beat() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("WindowsHoneytokenCollector");
        started("WindowsFilesystemCollector");
        let mut cfg = AgentConfig {
            honeytoken_detection_enabled: false,
            fim_enabled: false,
            ..AgentConfig::default()
        };
        let block = snapshot_with_policy(&Coverage::default(), Some(&cfg));
        let get =
            |b: &DetectorsBlock, id: &str| b.detectors.iter().find(|d| d.id == id).map(|d| d.state);
        assert_eq!(
            get(&block, "WindowsHoneytokenCollector"),
            Some(DetectorState::DisabledByPolicy)
        );
        assert_eq!(
            cap(&block, "deception"),
            Some(CapabilityState::DisabledByPolicy)
        );
        assert_eq!(
            get(&block, "WindowsFilesystemCollector/fim"),
            Some(DetectorState::DisabledByPolicy)
        );
        // Hot re-enable shows up without the loop calling anything.
        cfg.honeytoken_detection_enabled = true;
        cfg.fim_enabled = true;
        let block = snapshot_with_policy(&Coverage::default(), Some(&cfg));
        assert_eq!(
            get(&block, "WindowsHoneytokenCollector"),
            Some(DetectorState::Enabled)
        );
        assert_eq!(
            get(&block, "WindowsFilesystemCollector/fim"),
            Some(DetectorState::Enabled)
        );
    }

    #[test]
    fn failed_eventlog_channels_degrade_authentication() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("WindowsEventLogCollector");
        let mut coverage = Coverage::default();
        coverage.set_eventlog_active("Security", false);
        coverage.set_eventlog_active("System", true);
        let cfg = AgentConfig {
            logs_enabled: true,
            ..AgentConfig::default()
        };
        let block = snapshot_with_policy(&coverage, Some(&cfg));
        let failed = block
            .detectors
            .iter()
            .find(|d| d.id == "eventlog:Security")
            .unwrap();
        assert_eq!(failed.state, DetectorState::DisabledFault);
        assert_eq!(failed.cause.as_deref(), Some("read_failed"));
        assert!(!block.detectors.iter().any(|d| d.id == "eventlog:System"));
        assert_ne!(
            cap(&block, "authentication"),
            Some(CapabilityState::Running)
        );
    }

    #[test]
    fn failed_ebpf_programs_are_reported_under_their_owner() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("EbpfSyscallCollector");
        let mut coverage = Coverage::default();
        coverage
            .ebpf_telemetry_programs
            .insert("module/module_load".into(), false);
        coverage
            .ebpf_honeytoken_programs
            .insert("openat".into(), false);
        let cfg = AgentConfig {
            honeytoken_detection_enabled: true,
            ..AgentConfig::default()
        };
        let block = snapshot_with_policy(&coverage, Some(&cfg));
        assert!(block
            .detectors
            .iter()
            .any(|d| d.id == "ebpf:module/module_load" && d.capability == "syscall_activity"));
        assert!(block
            .detectors
            .iter()
            .any(|d| d.id == "ebpf_honeytoken:openat" && d.capability == "deception"));
    }

    #[test]
    fn feature_detectors_stay_visible_when_their_owner_faults() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("WindowsFilesystemCollector");
        faulted("WindowsFilesystemCollector", "panicked");
        let cfg = AgentConfig {
            fim_enabled: true,
            ..AgentConfig::default()
        };
        let block = snapshot_with_policy(&Coverage::default(), Some(&cfg));
        let fim = block
            .detectors
            .iter()
            .find(|d| d.id == "WindowsFilesystemCollector/fim")
            .expect("feature detector vanished with its owner");
        assert_eq!(fim.state, DetectorState::DisabledFault);
        assert_eq!(fim.cause.as_deref(), Some("owner_panicked"));
        started("WindowsFilesystemCollector");
    }

    #[test]
    fn raw_sys_enter_fallback_is_not_a_fault() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("EbpfExecCollector");
        let mut coverage = Coverage::default();
        coverage
            .ebpf_telemetry_programs
            .insert("raw_syscalls/sys_enter".into(), false);
        coverage
            .ebpf_honeytoken_programs
            .insert("raw_syscalls/sys_enter".into(), false);
        let block = snapshot_with_policy(&coverage, Some(&AgentConfig::default()));
        assert!(!block
            .detectors
            .iter()
            .any(|d| d.id.contains("raw_syscalls")));
    }

    #[test]
    fn single_probe_failures_reach_their_capability() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        started("EbpfSyscallCollector");
        started("WindowsEtwCollector");
        let coverage = Coverage {
            ebpf_honeytoken_inode: Some(false),
            ebpf_sensitive_file_read: Some(false),
            etw_dns_provider: Some(false),
            etw_process_provider: Some(true),
            ..Coverage::default()
        };
        let cfg = AgentConfig {
            honeytoken_detection_enabled: true,
            etw_enabled: true,
            ..AgentConfig::default()
        };
        let block = snapshot_with_policy(&coverage, Some(&cfg));
        let find = |id: &str| block.detectors.iter().find(|d| d.id == id);
        let inode = find("ebpf_honeytoken_inode").expect("inode probe failure missing");
        assert_eq!(inode.capability, "deception");
        assert_eq!(inode.state, DetectorState::DisabledFault);
        assert_ne!(cap(&block, "deception"), Some(CapabilityState::Running));
        assert_eq!(
            find("ebpf_sensitive_file_read").unwrap().capability,
            "credential_access"
        );
        assert_eq!(find("etw:dns").unwrap().capability, "network");
        assert!(
            find("etw:process").is_none(),
            "healthy providers add nothing"
        );
        // Honeytoken detection off: its probe is policy scope, not a fault.
        let off = AgentConfig {
            honeytoken_detection_enabled: false,
            ..cfg
        };
        let block = snapshot_with_policy(&coverage, Some(&off));
        let inode = block
            .detectors
            .iter()
            .find(|d| d.id == "ebpf_honeytoken_inode")
            .unwrap();
        assert_eq!(inode.state, DetectorState::DisabledByPolicy);
    }

    /// Every capability a probe can produce is reported, not absent: running
    /// when healthy, disabled_by_policy when its gate is off.
    #[test]
    fn every_probe_capability_is_reported_healthy_and_policy_off() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let all_true = Coverage {
            ebpf_sensitive_file_read: Some(true),
            ebpf_honeytoken_inode: Some(true),
            etw_process_provider: Some(true),
            etw_driver_load: Some(true),
            etw_network_provider: Some(true),
            etw_dns_provider: Some(true),
            etw_pipe_provider: Some(true),
            etw_amsi_provider: Some(true),
            ..Coverage::default()
        };
        for (owner, id, capability, result, gate) in PROBES {
            assert_eq!(
                result(&all_true),
                Some(true),
                "{id}: fixture misses its field"
            );
            started(owner);
            let on = AgentConfig::default();
            let block = snapshot_with_policy(&all_true, Some(&on));
            assert_eq!(
                cap(&block, capability),
                Some(CapabilityState::Running),
                "{id} healthy"
            );
            if let Some(gate) = gate {
                // Find an off config by flipping the switches gates read.
                let off = AgentConfig {
                    sensitive_file_read_enabled: false,
                    honeytoken_detection_enabled: false,
                    ..AgentConfig::default()
                };
                assert!(!gate(&off), "{id}: gate not covered by the off fixture");
                let block = snapshot_with_policy(&all_true, Some(&off));
                let d = block
                    .detectors
                    .iter()
                    .find(|d| d.id == *id)
                    .expect("policy-off probe absent");
                assert_eq!(d.state, DetectorState::DisabledByPolicy, "{id}");
                assert!(cap(&block, capability).is_some(), "{id}: capability absent");
            }
        }
    }

    /// Third state for every sub-detector: its owner faulted or is policy-off.
    /// The capability stays present and the cause names the owner.
    #[test]
    fn sub_detectors_inherit_a_down_owner() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let all_true = Coverage {
            ebpf_sensitive_file_read: Some(true),
            ebpf_honeytoken_inode: Some(true),
            etw_process_provider: Some(true),
            etw_driver_load: Some(true),
            etw_network_provider: Some(true),
            etw_dns_provider: Some(true),
            etw_pipe_provider: Some(true),
            etw_amsi_provider: Some(true),
            ..Coverage::default()
        };
        let cfg = AgentConfig::default();
        let subs: Vec<(&str, &str, &str)> = PROBES
            .iter()
            .map(|(o, i, c, ..)| (*o, *i, *c))
            .chain(FEATURE_GATES.iter().map(|(o, i, c, _)| (*o, *i, *c)))
            .collect();
        for (owner, id, capability) in subs {
            for (down, expected_state, expected_cause) in [
                (true, DetectorState::DisabledFault, "owner_panicked"),
                (false, DetectorState::DisabledByPolicy, "owner_policy"),
            ] {
                started(owner);
                if down {
                    faulted(owner, "panicked");
                } else {
                    set_policy_enabled(owner, false);
                }
                // Policy-off owners must stay off: switch their own gate off
                // too, or POLICY_GATES would re-enable them from the config.
                let cfg = AgentConfig {
                    etw_enabled: down,
                    ..cfg.clone()
                };
                let block = snapshot_with_policy(&all_true, Some(&cfg));
                let d = block
                    .detectors
                    .iter()
                    .find(|d| d.id == id)
                    .unwrap_or_else(|| panic!("{id} vanished with its owner"));
                assert_eq!(d.state, expected_state, "{id}");
                assert_eq!(d.cause.as_deref(), Some(expected_cause), "{id}");
                assert!(cap(&block, capability).is_some(), "{id}: capability absent");
            }
            started(owner);
        }
    }

    /// A stalled or restarting owner (health override, not a lifecycle call)
    /// is inherited by every probe and feature it owns.
    #[test]
    fn sub_detectors_inherit_a_stalled_or_restarting_owner() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = AgentConfig::default();
        let subs: Vec<(&str, &str)> = PROBES
            .iter()
            .map(|(o, i, ..)| (*o, *i))
            .chain(FEATURE_GATES.iter().map(|(o, i, ..)| (*o, *i)))
            .collect();
        for (owner, id) in subs {
            started(owner);
            for (stalled, cause) in [(true, "owner_stalled"), (false, "owner_restarting")] {
                let coverage = Coverage {
                    ebpf_sensitive_file_read: Some(true),
                    ebpf_honeytoken_inode: Some(true),
                    etw_process_provider: Some(true),
                    etw_driver_load: Some(true),
                    etw_network_provider: Some(true),
                    etw_dns_provider: Some(true),
                    etw_pipe_provider: Some(true),
                    etw_amsi_provider: Some(true),
                    stalled_components: if stalled { vec![owner.into()] } else { vec![] },
                    failed_collectors: if stalled { vec![] } else { vec![owner.into()] },
                    ..Coverage::default()
                };
                let block = snapshot_with_policy(&coverage, Some(&cfg));
                let d = block
                    .detectors
                    .iter()
                    .find(|d| d.id == id)
                    .unwrap_or_else(|| panic!("{id} vanished with its owner"));
                assert_eq!(d.state, DetectorState::DisabledFault, "{id}");
                assert_eq!(d.cause.as_deref(), Some(cause), "{id}");
            }
        }
    }
}
