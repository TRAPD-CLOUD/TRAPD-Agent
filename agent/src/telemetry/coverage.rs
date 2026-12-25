//! What the agent can currently see, and which rules ran silently.
//!
//! "No alert" only means "nothing happened" when the sensor was able to see
//! it. Collectors record their effective coverage here (ETW session healthy,
//! events lost, audit policy, how decoys are watched), and the heartbeat ships
//! it so the console can show coverage per host instead of implying it.
//!
//! The same heartbeat carries the shadow-mode counters: findings of rules that
//! are evaluated but not yet allowed to emit (`DetectionMode::Shadow`). The
//! backend aggregates them per rule to decide whether a rule is quiet enough
//! to be promoted to signal or alert.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;

pub const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
/// Only event 5861 (permanent subscription registered) is collected from it.
pub const WMI_CHANNEL: &str = "Microsoft-Windows-WMI-Activity/Operational";
/// PowerShell script-block logging (event 4104). Evaluated on the host only:
/// the record is never forwarded, since script text can hold credentials.
#[cfg_attr(not(windows), allow(dead_code))]
pub const POWERSHELL_CHANNEL: &str = "Microsoft-Windows-PowerShell/Operational";
/// Fixed set queried by the event-log collector and reported in coverage.
pub const EVENTLOG_CHANNELS: [&str; 6] = [
    "Security",
    "System",
    "Application",
    SYSMON_CHANNEL,
    WMI_CHANNEL,
    POWERSHELL_CHANNEL,
];

/// Maximum distinct rules counted between two heartbeats.
const MAX_SHADOW_RULES: usize = 512;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Coverage {
    /// Process telemetry source: `etw`, `polling`, `polling+eventlog_4688`
    /// (Windows); `ebpf`, `polling`, or `polling_perf_paranoid` (Linux: the
    /// eBPF sensors were refused by `kernel.perf_event_paranoid`, so process
    /// telemetry is degraded to /proc polling).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_sensor: Option<String>,
    /// ETW real-time session is running and delivering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_session: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_process_provider: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_network_provider: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_dns_provider: Option<bool>,
    /// Driver loads (kernel-mode images) arrive through the Kernel-Process
    /// image-load keyword. Loads before the agent started are only in the
    /// periodic driver inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_driver_load: Option<bool>,
    /// Named-pipe creates/connects via Kernel-File. Turns `false` when the
    /// agent switches it off itself because the session started losing events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_pipe_provider: Option<bool>,
    /// AMSI scan metadata via Microsoft-Antimalware-Scan-Interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etw_amsi_provider: Option<bool>,
    /// Scanned script text is captured (`script_block_capture_enabled`). When
    /// `false`, AMSI contributes only content-free verdict metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amsi_content_capture: Option<bool>,
    /// Events the ETW session dropped (cumulative since start).
    #[serde(skip_serializing_if = "is_zero")]
    pub etw_events_lost: u64,
    /// Processes seen by the poller but not by ETW (cross-view gaps).
    #[serde(skip_serializing_if = "is_zero")]
    pub sensor_gaps: u64,
    /// Advanced audit policy: Process Creation (success) enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_process_creation: Option<bool>,
    /// Command lines included in 4688 events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_command_line: Option<bool>,
    /// Audit Registry success enabled; target-key SACLs are still required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_registry: Option<bool>,
    /// Advanced audit policy: User Account Management (success) enabled.
    /// Without it Windows writes no 4720/4722/4724/4726 for the agent to read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_user_account_management: Option<bool>,
    /// Advanced audit policy: Security Group Management (success) enabled.
    /// Without it Windows writes no 4728/4732/4756.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_security_group_management: Option<bool>,
    /// How registry changes are noticed: `notify` (change notifications wake
    /// the snapshot poll) or `polling` (interval only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_sensor: Option<String>,
    /// Keys currently held by registry change notification.
    #[serde(skip_serializing_if = "is_zero")]
    pub registry_notify_keys: u64,
    /// Keys not event-driven right now, by reason (`over_capacity`,
    /// `key_missing`, `open_failed`, `arm_failed`, `wait_failed`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub registry_notify_fallbacks: BTreeMap<String, u64>,
    /// Writer attribution for registry changes (Microsoft-Windows-Kernel-Registry):
    /// `etw` (session running), `off` (switched off by config), `unavailable`
    /// (session could not start or ended) or `shed` (stopped itself after
    /// losing events). Anything but `etw` means registry events carry no
    /// writer and short-lived values are not reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_writer_sensor: Option<String>,
    /// What that sensor saw, dropped, suppressed or could not resolve, by
    /// label (`events_seen`, `events_lost`, `rate_limited`, `queue_full`,
    /// `unresolved_base`, ...; see `collectors::registry_writer::Counters`).
    /// Cumulative since agent start; zero counters are omitted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub registry_writer_counters: BTreeMap<String, u64>,
    /// Process access sensor (#302, Kernel-Audit-API-Calls): `etw` (both
    /// providers deliver), `off` (not switched on), `unavailable` (could not
    /// start, ended, or a provider fell silent) or `shed` (stopped itself
    /// after losing events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_access_sensor: Option<String>,
    /// What that sensor saw, dropped and matched, and its CPU cost, by label
    /// (see `collectors::process_access::Counters`). Zero counters are
    /// omitted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub process_access_counters: BTreeMap<String, u64>,
    /// The process that caused most events when that sensor last had to
    /// ignore a caller or stop, for example
    /// `C:\Temp\x.exe (pid 1234, 90000 of 95000 events)`. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_access_loudest: Option<String>,
    /// AMSI/ETW entry-point check of the memory scanner: processes and
    /// functions compared, hooks excused, and every reason for not comparing,
    /// plus the triggered scans (`trigger_*`), by label (see
    /// `collectors::win_api_check` and `collectors::win_scan_trigger`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub api_integrity_counters: BTreeMap<String, u64>,
    /// Last read status of each configured native Event Log channel.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub eventlog_channels: BTreeMap<&'static str, bool>,
    /// Collector is enabled and its last Security channel read succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_eventlog_active: Option<bool>,
    /// Channel readable, not a claim that Sysmon filters cover every operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysmon_eventlog_active: Option<bool>,
    /// Advanced audit policy: File System (success) enabled — decoy reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_file_system: Option<bool>,
    /// How decoy reads are detected: `kernel`, `audit`, `last_access`,
    /// `tamper_only`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_detection: Option<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub decoy_audit_armed: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub decoy_audit_unavailable: u64,
    /// Actual attachment results, not capabilities inferred from the OS.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ebpf_honeytoken_programs: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebpf_honeytoken_inode: Option<bool>,
    /// Exec command lines are read from the new process image (needs kernel
    /// BTF). `false`: they are captured at execve entry, which loses the argv
    /// of concurrent short-lived execs on current kernels (issue #260).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_argv_from_image: Option<bool>,
    /// Exec events that reached the pipeline without any command line
    /// (cumulative since start).
    #[serde(skip_serializing_if = "is_zero")]
    pub exec_cmdline_missing: u64,
    /// Sensitive credential-file read sensor (inode gate) is armed and consuming.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebpf_sensitive_file_read: Option<bool>,
    /// Telemetry hooks (`category/name`) and whether each attached. A `false`
    /// names events this host cannot produce, e.g. `module/module_load` on a
    /// kernel built without loadable modules.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ebpf_telemetry_programs: BTreeMap<String, bool>,
    /// Block rules of the IoC policy that block (`enforced`) and that only
    /// monitor because their blocking authorization expired or cannot be
    /// proven (`monitor_only`). Empty without block rules. Describes the
    /// policy, not whether prevention is enabled.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ioc_block_rules: BTreeMap<String, u64>,
    /// Collectors that exited with an error and are being restarted (or are
    /// waiting out their backoff). Their telemetry is missing meanwhile.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_collectors: Vec<String>,
    /// Components whose liveness beat stopped (see `telemetry::liveness`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stalled_components: Vec<String>,
    /// The running binary still matches its recorded baseline. `Some(false)`
    /// means the file on disk changed while the agent was running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_integrity: Option<bool>,
}

impl Coverage {
    /// State of the process access sensor. Without `counters` the last ones
    /// stay: what was dropped before a failure still counts. Only `off` has
    /// none.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_process_access(
        &mut self,
        state: &str,
        counters: Option<BTreeMap<String, u64>>,
        loudest: Option<&str>,
    ) {
        self.process_access_sensor = Some(state.to_string());
        self.process_access_loudest = loudest.map(str::to_owned);
        if let Some(counters) = counters {
            self.process_access_counters = counters;
        } else if state == "off" {
            self.process_access_counters.clear();
        }
    }
}

impl Coverage {
    #[cfg(any(windows, test))]
    pub fn disable_eventlog_channels(&mut self) {
        for channel in EVENTLOG_CHANNELS {
            self.set_eventlog_active(channel, false);
        }
    }

    #[cfg(any(windows, test))]
    pub fn set_eventlog_active(&mut self, channel: &'static str, active: bool) {
        self.eventlog_channels.insert(channel, active);
        match channel {
            "Security" => self.security_eventlog_active = Some(active),
            "Microsoft-Windows-Sysmon/Operational" => self.sysmon_eventlog_active = Some(active),
            _ => {}
        }
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn clear_ebpf_attachments(&mut self) {
        for active in self
            .ebpf_honeytoken_programs
            .values_mut()
            .chain(self.ebpf_telemetry_programs.values_mut())
        {
            *active = false;
        }
        self.ebpf_honeytoken_inode = Some(false);
        if self.ebpf_sensitive_file_read.is_some() {
            self.ebpf_sensitive_file_read = Some(false);
        }
    }

    /// Process sensor label while the poller is live: process creates also
    /// come from Security 4688 when that audit is on and its channel readable.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn polling_label(&self) -> &'static str {
        if self.audit_process_creation == Some(true) && self.security_eventlog_active == Some(true)
        {
            "polling+eventlog_4688"
        } else {
            "polling"
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn etw_process_active(&self) -> bool {
        self.etw_session == Some(true) && self.etw_process_provider == Some(true)
    }
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn etw_network_active(&self) -> bool {
        self.etw_session == Some(true) && self.etw_network_provider == Some(true)
    }
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

fn state() -> &'static Mutex<Coverage> {
    static S: std::sync::OnceLock<Mutex<Coverage>> = std::sync::OnceLock::new();
    S.get_or_init(|| Mutex::new(Coverage::default()))
}

/// Mutate the coverage record.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn update(f: impl FnOnce(&mut Coverage)) {
    if let Ok(mut c) = state().lock() {
        f(&mut c);
    }
}

/// A collector exited with an error (`failed = true`) or is running again.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn set_collector_failed(name: &str, failed: bool) {
    update(|c| set_member(&mut c.failed_collectors, name, failed));
}

/// Publish transitions only. Removing or cancelling a source clears its marker.
pub(crate) struct SourceCoverage {
    label: String,
    failed: bool,
}

impl SourceCoverage {
    pub(crate) fn new(label: String) -> Self {
        Self {
            label,
            failed: false,
        }
    }

    pub(crate) fn set_failed(&mut self, failed: bool) {
        if self.failed != failed {
            set_collector_failed(&self.label, failed);
            self.failed = failed;
        }
    }
}

impl Drop for SourceCoverage {
    fn drop(&mut self) {
        self.set_failed(false);
    }
}

/// Replace the set of stalled components.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn set_stalled_components(mut names: Vec<String>) {
    names.sort();
    names.dedup();
    update(|c| c.stalled_components = names);
}

fn set_member(list: &mut Vec<String>, name: &str, present: bool) {
    match (list.iter().position(|n| n == name), present) {
        (None, true) => {
            list.push(name.to_string());
            list.sort();
        }
        (Some(i), false) => {
            list.remove(i);
        }
        _ => {}
    }
}

pub fn snapshot() -> Coverage {
    state().lock().map(|c| c.clone()).unwrap_or_default()
}

fn shadow() -> &'static Mutex<BTreeMap<String, u64>> {
    static S: std::sync::OnceLock<Mutex<BTreeMap<String, u64>>> = std::sync::OnceLock::new();
    S.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Count one finding of a rule running in shadow mode. Returns the count for
/// this rule since the last heartbeat (`0` when the map is full).
pub fn shadow_hit(rule_id: &str) -> u64 {
    if let Ok(mut m) = shadow().lock() {
        if let Some(n) = m.get_mut(rule_id) {
            *n = n.saturating_add(1);
            return *n;
        } else if m.len() < MAX_SHADOW_RULES {
            m.insert(rule_id.to_string(), 1);
            return 1;
        } else {
            super::metrics::metrics().state_capacity_dropped(1);
        }
    }
    0
}

/// Take the counters for a heartbeat (reset to zero).
pub fn take_shadow_hits() -> BTreeMap<String, u64> {
    shadow()
        .lock()
        .map(|mut m| std::mem::take(&mut *m))
        .unwrap_or_default()
}

/// Put counters back after a failed heartbeat so no count is lost.
pub fn restore_shadow_hits(hits: BTreeMap<String, u64>) {
    for (rule, n) in hits {
        if let Ok(mut m) = shadow().lock() {
            if m.len() < MAX_SHADOW_RULES || m.contains_key(&rule) {
                let e = m.entry(rule).or_insert(0);
                *e = e.saturating_add(n);
            } else {
                super::metrics::metrics().state_capacity_dropped(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_argv_coverage_serializes_only_when_known() {
        let quiet = serde_json::to_value(Coverage::default()).unwrap();
        assert!(quiet.get("exec_argv_from_image").is_none());
        assert!(quiet.get("exec_cmdline_missing").is_none());

        let mut c = Coverage {
            exec_argv_from_image: Some(false),
            exec_cmdline_missing: 3,
            ..Default::default()
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["exec_argv_from_image"], false);
        assert_eq!(v["exec_cmdline_missing"], 3);

        // The syscall sensor stopping says nothing about the exec tracer.
        c.clear_ebpf_attachments();
        assert_eq!(c.exec_argv_from_image, Some(false));
    }

    #[test]
    fn failed_or_stopped_ebpf_sensor_cannot_keep_attachment_claims() {
        let mut c = Coverage {
            ebpf_honeytoken_inode: Some(true),
            ..Default::default()
        };
        c.ebpf_honeytoken_programs
            .insert("sys_enter_open".into(), true);
        c.ebpf_honeytoken_programs
            .insert("sys_enter_openat2".into(), false);
        c.clear_ebpf_attachments();
        assert!(c.ebpf_honeytoken_programs.values().all(|active| !active));
        assert_eq!(c.ebpf_honeytoken_inode, Some(false));
    }

    #[test]
    fn partial_etw_coverage_keeps_the_missing_sensor_fallback() {
        let mut c = Coverage::default();
        assert!(!c.etw_process_active());
        c.etw_session = Some(true);
        c.etw_process_provider = Some(true);
        assert!(c.etw_process_active());
        assert!(!c.etw_network_active());
        c.etw_network_provider = Some(true);
        assert!(c.etw_network_active());
        c.etw_session = Some(false);
        assert!(!c.etw_process_active());
        assert!(!c.etw_network_active());
    }

    #[test]
    fn polling_label_names_4688_only_when_it_is_flowing() {
        let mut c = Coverage::default();
        assert_eq!(c.polling_label(), "polling");
        c.audit_process_creation = Some(true);
        assert_eq!(c.polling_label(), "polling");
        c.security_eventlog_active = Some(true);
        assert_eq!(c.polling_label(), "polling+eventlog_4688");
        c.audit_process_creation = Some(false);
        assert_eq!(c.polling_label(), "polling");
    }

    #[test]
    fn shadow_counters_take_and_restore() {
        let _ = take_shadow_hits();
        shadow_hit("execution.powershell_encoded");
        shadow_hit("execution.powershell_encoded");
        shadow_hit("lolbin.mshta_remote");
        let taken = take_shadow_hits();
        assert_eq!(taken.get("execution.powershell_encoded"), Some(&2));
        assert!(take_shadow_hits().is_empty());
        restore_shadow_hits(taken);
        assert_eq!(
            shadow_hit("lolbin.mshta_remote"),
            2,
            "returns the running count"
        );
        let again = take_shadow_hits();
        assert_eq!(again.get("lolbin.mshta_remote"), Some(&2));
    }

    #[test]
    fn failed_collector_set_is_sorted_and_idempotent() {
        let mut list = Vec::new();
        set_member(&mut list, "b", true);
        set_member(&mut list, "a", true);
        set_member(&mut list, "a", true);
        assert_eq!(list, ["a", "b"]);
        set_member(&mut list, "a", false);
        set_member(&mut list, "zz", false);
        assert_eq!(list, ["b"]);
        let c = Coverage {
            failed_collectors: list,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({"failed_collectors": ["b"]})
        );
    }

    #[test]
    fn coverage_serialises_only_known_facts() {
        let c = Coverage {
            process_sensor: Some("etw".into()),
            etw_session: Some(true),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({"process_sensor": "etw", "etw_session": true})
        );
    }

    #[test]
    fn registry_writer_state_and_counters_reach_the_heartbeat() {
        let c = Coverage {
            registry_writer_sensor: Some("shed".into()),
            registry_writer_counters: [("events_lost".to_string(), 5001)].into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({
                "registry_writer_sensor": "shed",
                "registry_writer_counters": {"events_lost": 5001}
            })
        );
    }

    #[test]
    fn process_access_counters_survive_a_failed_sensor() {
        let mut c = Coverage::default();
        let counters = BTreeMap::from([("rate_limited".to_string(), 7)]);
        c.set_process_access("shed", Some(counters.clone()), Some("x.exe (pid 1)"));
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({
                "process_access_sensor": "shed",
                "process_access_counters": {"rate_limited": 7},
                "process_access_loudest": "x.exe (pid 1)"
            })
        );
        c.set_process_access("unavailable", None, None);
        assert_eq!(c.process_access_sensor.as_deref(), Some("unavailable"));
        assert_eq!(c.process_access_counters, counters);
        assert_eq!(c.process_access_loudest, None);
        c.set_process_access("off", None, None);
        assert!(c.process_access_counters.is_empty());
    }

    #[test]
    fn api_integrity_counters_reach_the_heartbeat() {
        let c = Coverage {
            api_integrity_counters: [("access_denied".to_string(), 3)].into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({"api_integrity_counters": {"access_denied": 3}})
        );
    }

    #[test]
    fn source_coverage_clears_on_recovery_and_removal() {
        let label = format!("log:test-{}", uuid::Uuid::new_v4());
        let failed = || {
            crate::telemetry::coverage::snapshot()
                .failed_collectors
                .contains(&label)
        };
        let mut coverage = SourceCoverage::new(label.clone());
        coverage.set_failed(true);
        assert!(failed());
        coverage.set_failed(false);
        assert!(!failed());
        coverage.set_failed(true);
        drop(coverage);
        assert!(!failed());
    }

    #[test]
    fn native_channel_status_recovers_independently_and_resets_on_disable() {
        let mut coverage = Coverage::default();
        coverage.disable_eventlog_channels();
        for channel in EVENTLOG_CHANNELS {
            assert_eq!(coverage.eventlog_channels.get(channel), Some(&false));
            coverage.set_eventlog_active(channel, true);
        }
        coverage.set_eventlog_active("System", false);
        assert_eq!(coverage.eventlog_channels.get("Application"), Some(&true));
        assert_eq!(coverage.eventlog_channels.get("System"), Some(&false));
        coverage.disable_eventlog_channels();
        assert!(coverage.eventlog_channels.values().all(|&active| !active));
    }

    #[test]
    fn native_channel_presence_is_explicit_and_does_not_claim_audit_policy() {
        let mut c = Coverage::default();
        c.set_eventlog_active("Security", true);
        c.set_eventlog_active("Microsoft-Windows-Sysmon/Operational", false);
        let value = serde_json::to_value(&c).unwrap();
        assert_eq!(value["security_eventlog_active"], true);
        assert_eq!(value["sysmon_eventlog_active"], false);
        assert!(value.get("audit_process_creation").is_none());
        assert!(value.get("audit_registry").is_none());
        assert!(value.get("audit_user_account_management").is_none());
        assert!(value.get("audit_security_group_management").is_none());
        // Known policy is reported either way: `false` names the gap.
        c.audit_user_account_management = Some(false);
        c.audit_security_group_management = Some(true);
        let value = serde_json::to_value(&c).unwrap();
        assert_eq!(value["audit_user_account_management"], false);
        assert_eq!(value["audit_security_group_management"], true);
        c.set_eventlog_active("Security", false);
        assert_eq!(
            serde_json::to_value(c).unwrap()["security_eventlog_active"],
            false
        );
    }
}
