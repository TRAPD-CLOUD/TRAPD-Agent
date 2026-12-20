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
        "FilesystemCollector" | "WindowsFilesystemCollector" | "FimCollector" => "file_activity",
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

/// Current block, from the lifecycle registry and `coverage`.
pub fn snapshot(coverage: &Coverage) -> DetectorsBlock {
    let mut detectors: Vec<Detector> = Vec::new();
    if let Ok(r) = registry().lock() {
        for (name, e) in r.iter() {
            let Some((state, cause)) = e.state else {
                continue;
            };
            let mut counters = BTreeMap::new();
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
    // A collector between a failure and its restart, or one whose liveness
    // beat stopped, is not running whatever its last lifecycle call said.
    for d in &mut detectors {
        if coverage.failed_collectors.contains(&d.id) && d.state == DetectorState::Enabled {
            d.state = DetectorState::DisabledFault;
            d.cause = Some("restarting".into());
        }
        if coverage.stalled_components.contains(&d.id) {
            d.state = DetectorState::DisabledFault;
            d.cause = Some("stalled".into());
        }
    }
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
}
