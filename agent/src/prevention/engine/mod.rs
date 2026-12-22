//! Prevention engine — wires policy, audit, network, quarantine and process
//! kill into one orchestrated runtime.
//!
//! Two input streams:
//!
//!   1. **Events**  — every `AgentEvent` flowing through the telemetry pipe
//!      is tee'd into this engine.  On `ExecEventData` we run `enforce_exec`
//!      to apply IoC rules in real time.
//!   2. **Commands** — verified `CommandEnvelope`s from the backend puller.
//!      Each is dispatched to the matching handler (kill / isolate / …).
//!
//! Errors are audited but never propagated; the prevention engine MUST keep
//! running even when individual actions fail (e.g. `nft` missing on the box).

mod action_log;
mod auto_response;
mod dispatch;
pub(crate) use dispatch::blocking;
mod events;
mod file_cmds;
mod firewall_cmds;
mod honeytoken;
mod ioc_blocks;
mod isolation;
mod net_enforce;
mod process_cmds;
mod rtr;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use tokio::sync::Notify;

use crate::config::AgentConfig;
use crate::deception::HoneytokenStore;
use crate::forensics::{self, FlightRecorder};

use super::audit::AuditEmitter;
use super::ioc_authorization::TimeTrust;
use super::ioc_blocks::IocBlocks;
use super::lsm_loader::LsmHandle;
use super::network::Backend;
use super::policy::{BlockSummary, PolicyHandle};
use super::result_outbox::ResultOutbox;

// Items the unit tests reach through `super::`.
#[cfg(test)]
use self::auto_response::clamp_unattributed_isolation;
#[cfg(test)]
use self::events::creation_drives_exec_enforcement;
#[cfg(test)]
use self::honeytoken::ResponseLevel;
#[cfg(all(test, target_os = "linux"))]
use self::net_enforce::listening_port_matches;
#[cfg(all(test, not(windows)))]
use self::net_enforce::parse_resolv_conf;
#[cfg(test)]
use self::net_enforce::{
    management_refresh_due, never_auto_block, DNS_ANSWERS_DRIVE_BLOCKS, MANAGEMENT_IPS_REFRESH,
};

/// Whether `pid` is a legitimate target for a PID-directed action.
///
/// A signed PID-targeted command (`kill` / `freeze` / `thaw` / `collect-memory`)
/// must name one real, individual process. It must never be a `kill(2)` broadcast
/// selector — `pid == -1` signals *every* process the caller may signal, `pid == 0`
/// the *whole process group* — and never init (`pid == 1`) or the agent's own PID
/// (which would let a command take the self-defense agent down via its own channel).
///
/// This is the single guard shared by both the auto-response path
/// ([`Engine::execute_auto`]) and the command handlers, so a target rejected by one
/// is rejected by the other (issue #59).
fn is_valid_target_pid(pid: i32, own_pid: i32) -> bool {
    // PID 4 is the Windows `System` process, the analogue of init.
    let first_valid = if cfg!(windows) { 4 } else { 1 };
    pid > first_valid && pid != own_pid
}

#[derive(Clone)]
pub struct EngineConfig {
    pub net_backend: Backend,
    pub management_host: Option<String>,
}

pub struct Engine {
    policy: PolicyHandle,
    audit: AuditEmitter,
    cfg: EngineConfig,
    /// Set of currently-blocked IPs/CIDRs (string form for direct nft passthrough).
    blocked: Arc<tokio::sync::Mutex<HashSet<String>>>,
    /// Automatic (policy-match) IoC drops currently installed, capped at
    /// [`MAX_AUTO_IOC_BLOCKS`] (F3). Changed only while `blocked` is locked.
    ioc_blocks: std::sync::Mutex<IocBlocks>,
    /// The `block_ip` command that last blocked a target, so the timer of an
    /// earlier one with a deadline does not remove a later block. Changed only
    /// while `blocked` is locked.
    block_commands: Arc<std::sync::Mutex<HashMap<String, String>>>,
    /// Whether a signed `update_policy` arrived since the start. The rules of
    /// earlier ones are not stored and are unknown until then.
    signed_policy_seen: std::sync::atomic::AtomicBool,
    /// Block rules that block or monitor, as last reported.
    ioc_protection: std::sync::Mutex<BlockSummary>,
    /// Source of the time proof time-limited indicators need to block.
    time_trust: fn() -> TimeTrust,
    /// Whether an exec-time (`ProcessExec`) event has been observed, i.e. the
    /// eBPF exec tracer is delivering. Until then the Linux process poller's
    /// `ProcessCreate` drives exec enforcement (F78).
    exec_events_seen: std::sync::atomic::AtomicBool,
    /// Last known management addresses and when they were last resolved
    /// (attempted), so a DNS outage cannot hide the backend from the
    /// automatic-block exemption. Refreshed at most every [`MANAGEMENT_IPS_REFRESH`].
    management_ips: std::sync::Mutex<(Vec<std::net::IpAddr>, Option<std::time::Instant>)>,
    /// Register of honeytokens deployed on this host (deploy/revoke lifecycle).
    honeytokens: Arc<HoneytokenStore>,
    /// Live agent config — read for the policy-driven honeytoken response level.
    cfg_handle: Arc<RwLock<AgentConfig>>,
    /// Bounded flight recorder of recent telemetry, pulled into a honeytoken
    /// response as the accessor session's pre-history (issue #32, point 5).
    recorder: Arc<FlightRecorder>,
    /// Cooldown register for automated responses, keyed by rule and process generation.
    auto_cooldown: Arc<tokio::sync::Mutex<HashMap<String, Instant>>>,
    /// Shared kick to the eBPF reconciler + health checker, pulsed right after a
    /// honeytoken deploy/revoke so arming and the on-disk verification run
    /// immediately instead of waiting for the next periodic tick. `None` in tests
    /// or when eBPF detection is unavailable.
    reconcile_signal: Option<Arc<Notify>>,
    /// Owns the attached kernel program for the full prevention runtime.
    kernel_blocker: LsmHandle,
    /// Durable record of each signed command's intent and result. `None` in tests.
    result_outbox: Option<Arc<ResultOutbox>>,
}

impl Engine {
    pub fn new(
        policy: PolicyHandle,
        audit: AuditEmitter,
        cfg: EngineConfig,
        honeytokens: Arc<HoneytokenStore>,
        cfg_handle: Arc<RwLock<AgentConfig>>,
    ) -> Self {
        Self {
            policy,
            audit,
            cfg,
            blocked: Arc::new(tokio::sync::Mutex::new(HashSet::new())),
            ioc_blocks: std::sync::Mutex::new(IocBlocks::in_memory()),
            block_commands: Arc::default(),
            signed_policy_seen: std::sync::atomic::AtomicBool::new(false),
            ioc_protection: std::sync::Mutex::new(BlockSummary::default()),
            time_trust: super::current_time_trust,
            exec_events_seen: std::sync::atomic::AtomicBool::new(false),
            management_ips: std::sync::Mutex::new((Vec::new(), None)),
            honeytokens,
            cfg_handle,
            recorder: Arc::new(FlightRecorder::new(forensics::recorder::DEFAULT_CAPACITY)),
            auto_cooldown: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            reconcile_signal: None,
            result_outbox: None,
            kernel_blocker: LsmHandle::disabled(),
        }
    }

    pub fn with_result_outbox(mut self, outbox: Arc<ResultOutbox>) -> Self {
        self.result_outbox = Some(outbox);
        self
    }

    /// Use the durable record of installed IoC drops.
    pub fn with_ioc_blocks(mut self, blocks: IocBlocks) -> Self {
        self.ioc_blocks = std::sync::Mutex::new(blocks);
        self
    }

    /// Attach the shared reconcile/health kick. Pulsed after every honeytoken
    /// deploy/revoke so the eBPF reconciler arms/disarms and the health checker
    /// re-verifies the affected token within ms.
    pub fn with_reconcile_signal(mut self, signal: Arc<Notify>) -> Self {
        self.reconcile_signal = Some(signal);
        self
    }

    /// Pulse the reconcile/health kick, if wired. `notify_waiters` wakes *both*
    /// consumers (the eBPF reconciler and the health checker) that are currently
    /// parked; a consumer mid-pass simply catches the change on its next periodic
    /// tick, so no wakeup is ever required for correctness.
    fn kick_reconcile(&self) {
        if let Some(sig) = &self.reconcile_signal {
            sig.notify_waiters();
        }
    }

    /// Whether prevention is switched on right now. Each action path calls this
    /// again directly before acting (TOCTOU guard): the signed config can
    /// disable prevention while an earlier step was still running. A poisoned
    /// config lock reads as disabled, like [`Settings::closed`].
    fn prevention_enabled(&self) -> bool {
        self.cfg_handle
            .read()
            .map(|c| c.prevention_enabled)
            .unwrap_or(false)
    }

    /// Copy of the config values the engine acts on, taken under one read lock.
    /// A poisoned lock yields [`Settings::closed`]: the single fail-closed
    /// policy for every config read outside the hot `prevention_enabled` path.
    fn settings(&self) -> Settings {
        match self.cfg_handle.read() {
            Ok(c) => Settings {
                poisoned: false,
                prevention_enabled: c.prevention_enabled,
                isolation_allowlist_ips: c.isolation_allowlist_ips.clone(),
                auto_response_enabled: c.auto_response_enabled,
                auto_response_action: c.auto_response_action.clone(),
                auto_response_min_severity: c.auto_response_min_severity.clone(),
                auto_response_min_confidence: c.auto_response_min_confidence,
                auto_response_allowlist: c.auto_response_allowlist.clone(),
                rtr_enabled: c.rtr_enabled,
                rtr_max_artifact_bytes: c.rtr_max_artifact_bytes,
                honeytoken_response: c.honeytoken_response.clone(),
                honeytoken_deception_escalation: c.honeytoken_deception_escalation,
            },
            Err(_) => Settings::closed(),
        }
    }
}

/// Snapshot of the live [`AgentConfig`] fields the engine reads.
struct Settings {
    /// The config lock was poisoned and every other field holds its closed value.
    poisoned: bool,
    prevention_enabled: bool,
    isolation_allowlist_ips: Vec<String>,
    auto_response_enabled: bool,
    auto_response_action: String,
    auto_response_min_severity: String,
    auto_response_min_confidence: u8,
    auto_response_allowlist: Vec<String>,
    rtr_enabled: bool,
    rtr_max_artifact_bytes: u64,
    honeytoken_response: String,
    honeytoken_deception_escalation: bool,
}

impl Settings {
    /// Fail-closed values: nothing enabled, nothing allowed. The honeytoken
    /// response stays at the non-disruptive `alert` default.
    fn closed() -> Self {
        Self {
            poisoned: true,
            prevention_enabled: false,
            isolation_allowlist_ips: Vec::new(),
            auto_response_enabled: false,
            auto_response_action: String::new(),
            auto_response_min_severity: String::new(),
            auto_response_min_confidence: 0,
            auto_response_allowlist: Vec::new(),
            rtr_enabled: false,
            rtr_max_artifact_bytes: 0,
            honeytoken_response: "alert".to_string(),
            honeytoken_deception_escalation: false,
        }
    }
}

#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod ioc_tests;
#[cfg(test)]
mod tests;
