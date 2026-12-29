//! The heartbeat as the backend has to read it, written from the real structs.
//!
//! The console parses the beat with a schema of its own (TRAPD
//! `frontend/lib/api/heartbeat-schema.ts`), in another repository and another
//! language. A field it does not know is dropped without a trace, a value it
//! does not expect used to turn the host offline. This file is the contract
//! between the two: TRAPD keeps a copy and tests its schema against it.
//!
//! It holds **every field at once**, also those that only one system reports.
//! No host sends this combination; it is not a recording. Every struct that
//! leaves fields out when they are empty is built without `..`, so a new field
//! does not compile until it is added here.
//!
//! After a change: `TRAPD_UPDATE_GOLDEN=1 cargo test -p trapd-agent
//! heartbeat_golden`, then copy the file to TRAPD.

use super::*;
use crate::selfprotect::posture::{snapshot, PostureReport};
use crate::telemetry::coverage::{Coverage, EVENTLOG_CHANNELS};
use crate::telemetry::detectors::{
    CapabilityState, CapabilityStatus, Detector, DetectorState, DetectorsBlock, CATALOG_VERSION,
};
use crate::telemetry::metrics::{MetricsSnapshot, ReserveState};
use trapd_command::trust::{
    control_keys::{ControlKeysReport, KeySource},
    protocol::TrustReport,
    record::PolicyConflict,
};

#[cfg(target_os = "linux")]
const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/heartbeat-golden.json"
);
const BOOT_ID: &str = "f66d55df-4d2f-42a0-a2dd-41b2e5fa9b1f";
const RUN_ID: &str = "0b0e3c8e-6f0e-4d36-9c55-0d8d7f0c2a11";
/// Not the crate version: a release must not change the contract.
const VERSION: &str = "0.0.0";

fn at(secs: i64) -> chrono::DateTime<Utc> {
    chrono::DateTime::from_timestamp(1_790_000_000 + secs, 123_456_789).unwrap()
}

fn map<V: Clone>(entries: &[(&str, V)]) -> BTreeMap<String, V> {
    entries
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn coverage() -> Coverage {
    Coverage {
        process_sensor: Some("polling+eventlog_4688".into()),
        etw_session: Some(true),
        etw_process_provider: Some(true),
        etw_network_provider: Some(true),
        etw_dns_provider: Some(false),
        etw_driver_load: Some(true),
        etw_pipe_provider: Some(false),
        etw_amsi_provider: Some(true),
        amsi_content_capture: Some(false),
        etw_events_lost: 4,
        sensor_gaps: 1,
        audit_process_creation: Some(true),
        audit_command_line: Some(true),
        audit_registry: Some(false),
        audit_user_account_management: Some(true),
        audit_security_group_management: Some(true),
        registry_sensor: Some("notify".into()),
        registry_notify_keys: 40,
        registry_notify_fallbacks: map(&[("key_missing", 2)]),
        registry_writer_sensor: Some("etw".into()),
        registry_writer_counters: map(&[("events_seen", 900), ("rate_limited", 3)]),
        process_access_sensor: Some("shed".into()),
        process_access_counters: map(&[("events_seen", 95_000), ("events_lost", 12)]),
        process_access_loudest: Some("C:\\Temp\\x.exe (pid 1234, 90000 of 95000 events)".into()),
        api_integrity_counters: map(&[("processes", 40), ("access_denied", 3)]),
        eventlog_channels: EVENTLOG_CHANNELS
            .iter()
            .map(|c| (*c, *c != "Security"))
            .collect(),
        security_eventlog_active: Some(false),
        sysmon_eventlog_active: Some(true),
        audit_file_system: Some(true),
        decoy_detection: Some("kernel".into()),
        decoy_audit_armed: 5,
        decoy_audit_unavailable: 1,
        ebpf_honeytoken_programs: map(&[
            ("sys_enter_openat", true),
            ("raw_syscalls/sys_enter", true),
        ]),
        ebpf_honeytoken_inode: Some(true),
        exec_argv_from_image: Some(true),
        exec_cmdline_missing: 58,
        ebpf_sensitive_file_read: Some(true),
        ebpf_telemetry_programs: map(&[("module/module_load", false)]),
        ioc_block_rules: map(&[("enforced", 7), ("monitor_only", 2)]),
        failed_collectors: vec!["LogCollector/source-retry".into(), "log:/var/log/x".into()],
        stalled_components: vec!["NetworkCollector".into()],
        binary_integrity: Some(true),
    }
}

fn detectors() -> DetectorsBlock {
    let id = "eventlog:Security".to_string();
    DetectorsBlock {
        catalog_version: CATALOG_VERSION,
        build: VERSION,
        detectors: vec![Detector {
            id: id.clone(),
            capability: "authentication",
            state: DetectorState::DisabledFault,
            cause: Some("read_failed".into()),
            counters: [("starts", 1), ("faults", 2)].into(),
        }],
        capabilities: [(
            "authentication",
            CapabilityStatus {
                state: CapabilityState::Unavailable,
                affected_detectors: vec![id],
            },
        )]
        .into(),
    }
}

fn pipeline() -> PipelineCounters {
    // `from_snapshot` as in a real beat; only the random run identity is fixed.
    PipelineCounters {
        boot_id: BOOT_ID.into(),
        run_id: RUN_ID.into(),
        ..PipelineCounters::from_snapshot(&MetricsSnapshot {
            collector_events_received_total: 1_000,
            events_by_class: map(&[("process", 700), ("filesystem", 300)]),
            spool_accepted_total: 990,
            transport_events_sent_total: 985,
            transport_events_acknowledged_total: 980,
            collector_events_dropped_total: 10,
            security_events_dropped_total: 6,
            collector_events_dropped_by_reason: map(&[("kernel_ringbuffer_full", 10)]),
            fs_events_filtered_by_reason: map(&[("noisy:tmp:create", 3)]),
            spool_priority_evicted_total: 1,
            local_mirror_misses_total: 2,
            siem_delivery_misses_total: 3,
            state_capacity_drops_total: 17,
            spool_recovered_records_total: 4,
            spool_durability_lost: true,
            spool_reserve_state: ReserveState::InUse,
            spool_reserve_consumed_total: 2,
            transport_events_retried_total: 5,
            spool_events: 10,
            spool_bytes: 4_096,
            spool_oldest_event_age_ms: 1_500,
            detections_suppressed_total: 7,
            detections_suppressed_bytes_total: 2_048,
            ..MetricsSnapshot::default()
        })
    }
}

fn payload() -> HeartbeatPayload {
    let hash = |c: &str| c.repeat(64);
    HeartbeatPayload {
        agent_id: "agent_00000000-0000-4000-8000-000000000001".into(),
        hostname: "host.example".into(),
        agent_version: VERSION.into(),
        timestamp: at(0),
        metrics: Metrics {
            cpu_usage_pct: 12.5,
            cpu_logical_cores: 4,
            memory_total_mb: 8_000,
            memory_used_mb: 4_000,
            memory_used_pct: 50.0,
            swap_total_mb: 2_000,
            swap_used_mb: 0,
            disk_total_mb: 100_000,
            disk_used_mb: 25_000,
            disk_used_pct: 25.0,
            load_avg: [0.5, 0.25, 0.125],
            uptime_secs: 86_400,
            process_count: 200,
            agent_cpu_pct: 0.5,
            agent_rss_mb: 80,
            last_guard_capacity_sample: Some(
                crate::telemetry::snapshot::GuardCapacitySample::example(),
            ),
        },
        agent_uptime_seconds: 3_600,
        // As `lifecycle` formats it: a numeric offset, nanoseconds.
        agent_last_restart: at(-3_600).to_rfc3339(),
        previous_shutdown: lifecycle::PreviousShutdown::Unclean,
        host_shutdown: true,
        sig_envelope: Some(trapd_sig::ENVELOPE_VERSION as u8),
        sig_hybrid: true,
        process_identity: process_identity::ProcessIdentity::describe(
            false,
            Some(100),
            true,
            Some(trapd_platform::procstart::TimeNamespace::Host),
        ),
        pipeline: pipeline(),
        coverage: coverage(),
        detectors: detectors(),
        shadow_hits: map(&[("rule_a", 3)]),
        platform_posture: Some(PostureReport {
            snapshot: snapshot::Snapshot {
                platform: "linux".into(),
                taken_at: at(-60),
                settings: map(&[
                    ("secure_boot", snapshot::Setting::flag(true)),
                    ("lockdown", snapshot::Setting::unknown("unreadable")),
                ]),
            },
            boot_id: Some(BOOT_ID.into()),
        }),
        validation: Some(crate::validation::service::Status {
            catalog_version: 6,
            last_run_at: Some(at(-120)),
            last_run_id: Some(uuid::Uuid::from_u128(0x4000_8000_0000_0000_0002)),
        }),
        policy_statement: Some(1),
        trust_state: Some(TrustReport {
            control_epoch: 1,
            revision: 9,
            content_sha256: hash("a"),
            membership_epoch: 2,
            trust_generation: 1,
            counter: 0,
            conflict: Some(PolicyConflict {
                control_epoch: 1,
                revision: 9,
                content_sha256: hash("b"),
            }),
        }),
        control_keys: Some(ControlKeysReport {
            source: KeySource::Delegated,
            epoch: 2,
            key_ids: vec![format!("k1-{}", "c".repeat(32))],
            root_key_ids: vec![format!("k1-{}", "d".repeat(32))],
        }),
        agent_binary: Some(crate::selfprotect::binary_report::BinaryReport {
            sha256: "e".repeat(64),
            signature: crate::selfprotect::binary_report::Signature::Valid,
        }),
        local_prevention: local_prevention(),
        time_nonce: Some("0123456789abcdef".repeat(2)),
    }
}

/// `local_prevention` lists what this system may do, so the file is the one of
/// Linux.
#[test]
#[cfg(target_os = "linux")]
fn heartbeat_golden_is_current() {
    let now = serde_json::to_string_pretty(&payload()).unwrap() + "\n";
    if std::env::var_os("TRAPD_UPDATE_GOLDEN").is_some() {
        std::fs::write(FILE, &now).unwrap();
    }
    let file = std::fs::read_to_string(FILE).unwrap_or_default();
    assert!(
        file == now,
        "the heartbeat changed: run this test with TRAPD_UPDATE_GOLDEN=1, commit \
         {FILE} and copy it to TRAPD (frontend/scripts/fixtures/heartbeat)"
    );
}

/// The file is only a contract while it leaves nothing out.
#[test]
fn heartbeat_golden_has_every_optional_field() {
    let beat = serde_json::to_value(payload()).unwrap();
    // Written without `..`, so the compiler lists the fields; what remains is a
    // value that the serializer leaves out as empty.
    let fields = |v: &serde_json::Value| v.as_object().unwrap().len();
    assert_eq!(fields(&beat["coverage"]), 42);
    assert_eq!(fields(&beat), 24);
}
