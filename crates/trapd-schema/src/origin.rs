use serde::{Deserialize, Serialize};
/// [`EventOrigin::boot_id_scope`] of a `boot_id` that only covers the agent
/// process that minted it.
pub const BOOT_SCOPE_AGENT_PROCESS: &str = "agent_process";

/// Provenance stamped on every event.
///
/// Carried alongside `event_id` so a receiver can reconstruct the agent's
/// ordered event stream, detect gaps, and reason about timing without trusting
/// the wall clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOrigin {
    /// System boot this event belongs to; scopes `sequence` and every
    /// process identity.
    pub boot_id: String,
    /// [`BOOT_SCOPE_AGENT_PROCESS`] when the agent could not determine the
    /// host's boot identity and `boot_id` changes with every agent start: two
    /// different values then do not prove two boots. Absent when `boot_id` is
    /// the host's boot identity, and on events from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id_scope: Option<String>,
    /// Agent process this event belongs to; scopes `sequence_number`, which
    /// restarts with every process. Absent on events from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Position in this run's totally-ordered event stream, starting at 1.
    pub sequence_number: u64,
    /// Monotonic clock reading at event creation, in nanoseconds; on Linux
    /// `exec` and `fork` events, at the kernel's record of them.
    pub monotonic_timestamp_ns: u64,
    /// Collector that produced the event (`ebpf_exec`, `proc_poll`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl EventOrigin {
    /// Stamp a new origin, consuming the next sequence number.
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: Some(source.into()),
            ..Self::unsourced()
        }
    }

    /// Stamp an origin without naming a source; the collector fills it in via
    /// [`crate::AgentEvent::with_source`].
    pub fn unsourced() -> Self {
        Self {
            boot_id: crate::runtime::runtime().boot_id(),
            boot_id_scope: (!crate::runtime::runtime().boot_id_is_host_boot())
                .then(|| BOOT_SCOPE_AGENT_PROCESS.to_string()),
            run_id: Some(crate::runtime::run_id().to_string()),
            sequence_number: crate::runtime::next_sequence(),
            monotonic_timestamp_ns: crate::runtime::runtime().monotonic_ns(),
            source: None,
        }
    }

    /// The event is about something that happened before the running boot, for
    /// example a log record written before a restart and read after it. Its PIDs
    /// belong to that earlier boot, and joined to the running one they would
    /// name other processes.
    ///
    /// `boot_id` is that boot's identity. Where it is not known, all such events
    /// of an agent run share one that is marked as covering no host boot.
    pub fn of_earlier_boot(&mut self, boot_id: Option<&str>) {
        static UNKNOWN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        if let Some(boot_id) = boot_id {
            self.boot_id = boot_id.to_string();
            self.boot_id_scope = None;
            return;
        }
        self.boot_id = UNKNOWN
            .get_or_init(|| uuid::Uuid::new_v4().to_string())
            .clone();
        self.boot_id_scope = Some(BOOT_SCOPE_AGENT_PROCESS.to_string());
    }
}
