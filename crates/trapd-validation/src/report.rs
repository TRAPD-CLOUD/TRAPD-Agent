//! Wire format of the run announcement and run report
//! (`POST /api/v1/agents/{id}/validation/runs`, spec §6.6).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Maximum event ids reported per scenario.
pub const MAX_EVENT_IDS: usize = 64;
/// Maximum scenarios per run.
pub const MAX_SCENARIOS_PER_RUN: usize = 64;

/// Why a run was started.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Scheduled,
    Manual,
    ChangeRule,
    ChangeSuppression,
    AgentUpdate,
    Boot,
    SensorChange,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
            Self::ChangeRule => "change_rule",
            Self::ChangeSuppression => "change_suppression",
            Self::AgentUpdate => "agent_update",
            Self::Boot => "boot",
            Self::SensorChange => "sensor_change",
        }
    }

    /// The trigger named by a command's `reason`; anything else is manual.
    pub fn from_command_reason(reason: Option<&str>) -> Self {
        match reason {
            Some("change_rule") => Self::ChangeRule,
            Some("change_suppression") => Self::ChangeSuppression,
            _ => Self::Manual,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum RunMessage {
    Start(RunStart),
    Finish(RunFinish),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunStart {
    pub run_id: Uuid,
    pub trigger: Trigger,
    pub scenarios: Vec<String>,
    pub catalog_version: u32,
    pub agent_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<Uuid>,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunFinish {
    pub run_id: Uuid,
    pub finished_at: DateTime<Utc>,
    pub sensor: SensorView,
    pub results: Vec<ScenarioResult>,
}

/// What the agent knows about its own sensors when the run ends.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensorView {
    /// `ebpf`, `proc`, `hybrid`, `etw`, `polling`, ...
    pub collector_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    /// Coverage fields relevant to the scenarios, copied from the heartbeat view.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub coverage: BTreeMap<String, serde_json::Value>,
}

/// Outcome of executing one scenario on the host.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ExecStatus {
    Executed,
    PrerequisiteMissing,
    Unsupported,
    RiskNotAllowed,
    Disabled,
    Timeout,
    SpawnFailed,
    KilledByPolicy,
    BlockedExternal,
    Interrupted,
}

impl ExecStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::PrerequisiteMissing => "prerequisite_missing",
            Self::Unsupported => "unsupported",
            Self::RiskNotAllowed => "risk_not_allowed",
            Self::Disabled => "disabled",
            Self::Timeout => "timeout",
            Self::SpawnFailed => "spawn_failed",
            Self::KilledByPolicy => "killed_by_policy",
            Self::BlockedExternal => "blocked_external",
            Self::Interrupted => "interrupted",
        }
    }

    /// Whether the scenario's behaviour happened on the host, so the sensor
    /// should have seen it.
    pub fn ran(self) -> bool {
        matches!(self, Self::Executed | Self::Timeout | Self::KilledByPolicy)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepRecord {
    pub step: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub exe: String,
}

/// What happened to the events the sensor attributed to a scenario.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventFates {
    /// Events stamped with this scenario's marker.
    pub tagged: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_class: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<Uuid>,
    /// Acknowledged by the backend ingest.
    pub acked: u32,
    /// Still in the agent's persistent queue when the report was written.
    pub queued: u32,
    /// Dropped by the agent, per named drop reason.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dropped: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioResult {
    pub scenario: String,
    pub version: u32,
    pub variant: u8,
    pub method: crate::Method,
    pub exec_status: ExecStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<StepRecord>,
    pub events: EventFates,
    /// Growth of the agent's global drop counters (per named reason) while
    /// this scenario ran. Drops before the stamping point (a full collector
    /// channel, a full kernel ring buffer) never reach the registry, so the
    /// marked-event fates alone cannot show them; a non-zero delta here lets
    /// the backend say "lost in the agent pipeline" instead of "sensor saw
    /// nothing".
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub drops_during: BTreeMap<String, u64>,
    /// `ok`, `failed`, or `none` when nothing needed cleaning.
    pub cleanup: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_message_round_trips_with_phase_tag() {
        let m = RunMessage::Start(RunStart {
            run_id: Uuid::nil(),
            trigger: Trigger::Scheduled,
            scenarios: vec!["lnx.exec.revshell_dev_tcp".into()],
            catalog_version: 1,
            agent_version: "0.8.0".into(),
            boot_id: None,
            command_id: None,
            started_at: DateTime::from_timestamp(0, 0).unwrap(),
        });
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.starts_with("{\"phase\":\"start\""), "{s}");
        assert_eq!(serde_json::from_str::<RunMessage>(&s).unwrap(), m);
    }

    #[test]
    fn exec_status_labels_match_serde() {
        for s in [
            ExecStatus::Executed,
            ExecStatus::PrerequisiteMissing,
            ExecStatus::Unsupported,
            ExecStatus::RiskNotAllowed,
            ExecStatus::Disabled,
            ExecStatus::Timeout,
            ExecStatus::SpawnFailed,
            ExecStatus::KilledByPolicy,
            ExecStatus::BlockedExternal,
            ExecStatus::Interrupted,
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), s.as_str());
        }
    }

    #[test]
    fn trigger_from_reason() {
        assert_eq!(
            Trigger::from_command_reason(Some("change_rule")),
            Trigger::ChangeRule
        );
        assert_eq!(Trigger::from_command_reason(Some("x")), Trigger::Manual);
        assert_eq!(Trigger::from_command_reason(None), Trigger::Manual);
    }
}
