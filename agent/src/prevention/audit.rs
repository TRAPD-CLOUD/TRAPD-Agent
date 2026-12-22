//! Tiny helper that funnels prevention actions back through the normal
//! telemetry pipeline so the backend gets a tamper-evident record of every
//! enforcement decision.

use serde_json::Value;
use tokio::sync::mpsc::{OwnedPermit, Sender};

tokio::task_local! {
    /// A signed command holds a queue slot from dispatch until its result.
    /// Background events and TTL callbacks run in separate tasks.
    static RESULT_SLOT: std::cell::RefCell<Option<OwnedPermit<AgentEvent>>>;
    /// The durable outbox entry the command's first result also goes to.
    static RESULT_RECORD: Option<(std::sync::Arc<super::result_outbox::ResultOutbox>, uuid::Uuid)>;
}
use tracing::warn;

use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, PreventionEventData, Severity,
};

#[derive(Clone)]
pub struct AuditEmitter {
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
    /// Shared by all clones, so every enforcement path counts repeats together.
    withheld: std::sync::Arc<std::sync::Mutex<super::withheld::WithheldReports>>,
    #[cfg(windows)]
    user_notifications: Option<std::sync::Arc<std::sync::RwLock<crate::config::AgentConfig>>>,
}

impl AuditEmitter {
    pub fn new(tx: Sender<AgentEvent>, agent_id: String, hostname: String) -> Self {
        Self {
            tx,
            agent_id,
            hostname,
            withheld: Default::default(),
            #[cfg(windows)]
            user_notifications: None,
        }
    }

    pub(super) async fn reserve_result(&self) -> Option<OwnedPermit<AgentEvent>> {
        self.tx.clone().reserve_owned().await.ok()
    }

    pub(super) async fn with_result_slot(
        permit: OwnedPermit<AgentEvent>,
        record: Option<(
            std::sync::Arc<super::result_outbox::ResultOutbox>,
            uuid::Uuid,
        )>,
        action: impl std::future::Future<Output = ()>,
    ) {
        RESULT_SLOT
            .scope(
                std::cell::RefCell::new(Some(permit)),
                RESULT_RECORD.scope(record, action),
            )
            .await;
    }

    /// Follow the signed config's user-notification setting. Without this call
    /// the emitter never notifies.
    #[cfg(windows)]
    pub fn with_user_notifications(
        mut self,
        config: std::sync::Arc<std::sync::RwLock<crate::config::AgentConfig>>,
    ) -> Self {
        self.user_notifications = Some(config);
        self
    }

    /// Emit one prevention event.  Best-effort — if the pipeline is full or
    /// shut down the event is dropped and a warning is logged so we never
    /// stall the response path on telemetry backpressure.
    ///
    /// Positional form kept for callers outside `prevention/`; code inside it
    /// builds an [`AuditRecord`] and calls [`AuditEmitter::record`].
    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        &self,
        action: EventAction,
        severity: Severity,
        kind: &str,
        target: impl Into<String>,
        success: bool,
        reason: impl Into<String>,
        rule_id: Option<String>,
        command_id: Option<String>,
        details: Value,
    ) {
        self.record(AuditRecord {
            action,
            severity,
            kind: kind.into(),
            target: target.into(),
            success,
            reason: reason.into(),
            rule_id,
            command_id,
            details,
        });
    }

    /// Emit one prevention event described by a typed record. Same delivery
    /// semantics as [`AuditEmitter::emit`].
    pub fn record(&self, record: AuditRecord) {
        let AuditRecord {
            action,
            severity,
            kind,
            target,
            success,
            reason,
            rule_id,
            command_id,
            details,
        } = record;
        #[cfg(windows)]
        if self.user_notifications.as_ref().is_some_and(|config| {
            config
                .read()
                .map(|c| c.user_response_notifications_enabled)
                .unwrap_or(false)
        }) {
            super::usernotify::notify(&action, &kind, success, &details);
        }
        if let Some(id) = command_id.as_deref() {
            let _ = RESULT_RECORD.try_with(|record| {
                if let Some((outbox, expected)) = record {
                    if expected.to_string() == id {
                        outbox.finish(*expected, success, &reason, &details);
                    }
                }
            });
        }
        let slot = command_id.as_ref().and_then(|_| {
            RESULT_SLOT
                .try_with(|slot| slot.borrow_mut().take())
                .ok()
                .flatten()
        });
        let event = AgentEvent::new(
            self.agent_id.clone(),
            self.hostname.clone(),
            EventClass::Prevention,
            action,
            severity,
            EventData::Prevention(PreventionEventData {
                kind: kind.clone(),
                target,
                success,
                reason,
                rule_id,
                command_id,
                details,
            }),
        );

        if let Some(slot) = slot {
            slot.send(event);
        } else if !crate::pipeline::try_emit(&self.tx, event, "prevention_audit") {
            warn!(kind, "prevention audit event dropped");
        }
    }

    /// Record a match whose block was withheld. The first one per `key` is
    /// always sent, repeats are counted (see [`super::withheld`]).
    pub(super) fn record_withheld(&self, key: String, record: AuditRecord) {
        let now = std::time::Instant::now();
        let reports = self.withheld_reports().admit(key, record, now);
        reports.into_iter().for_each(|r| self.record(r));
    }

    /// Report the counts of withheld matches that did not occur again.
    pub(super) fn flush_withheld(&self, now: std::time::Instant) {
        let reports = self.withheld_reports().flush(now);
        reports.into_iter().for_each(|r| self.record(r));
    }

    fn withheld_reports(&self) -> std::sync::MutexGuard<'_, super::withheld::WithheldReports> {
        self.withheld.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Audit a signed command that was refused before or instead of running:
    /// `CommandRejected`, medium severity, unsuccessful, tied to `cmd_id`.
    pub(super) fn command_rejected(
        &self,
        cmd_id: &str,
        kind: &str,
        target: impl Into<String>,
        reason: impl Into<String>,
        details: Value,
    ) {
        self.record(
            AuditRecord::failed(
                EventAction::CommandRejected,
                Severity::Medium,
                kind,
                target,
                reason,
            )
            .command_id(cmd_id)
            .details(details),
        );
    }

    /// Audit a signed command refused as a whole (expired, prevention off,
    /// intent not persisted), before any handler ran.
    pub(super) fn command_refused(&self, cmd_id: &str, reason: &str) {
        self.command_rejected(cmd_id, "command_rejected", "<command>", reason, Value::Null);
    }
}

/// One prevention audit event, field for field what the backend receives.
/// Built with a constructor ([`AuditRecord::ok`] / [`AuditRecord::failed`]) and
/// the optional-field setters, so no call site depends on argument order.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    action: EventAction,
    severity: Severity,
    kind: String,
    target: String,
    success: bool,
    reason: String,
    rule_id: Option<String>,
    command_id: Option<String>,
    details: Value,
}

impl AuditRecord {
    fn new(
        action: EventAction,
        severity: Severity,
        kind: &str,
        target: impl Into<String>,
        success: bool,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            action,
            severity,
            kind: kind.into(),
            target: target.into(),
            success,
            reason: reason.into(),
            rule_id: None,
            command_id: None,
            details: Value::Null,
        }
    }

    /// A successful action.
    pub fn ok(
        action: EventAction,
        severity: Severity,
        kind: &str,
        target: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(action, severity, kind, target, true, reason)
    }

    /// A refused or failed action.
    pub fn failed(
        action: EventAction,
        severity: Severity,
        kind: &str,
        target: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(action, severity, kind, target, false, reason)
    }

    /// Override the outcome when it is only known after the action ran.
    pub fn success(mut self, success: bool) -> Self {
        self.success = success;
        self
    }

    pub fn rule_id(mut self, rule_id: impl Into<String>) -> Self {
        self.rule_id = Some(rule_id.into());
        self
    }

    pub fn command_id(mut self, command_id: impl Into<String>) -> Self {
        self.command_id = Some(command_id.into());
        self
    }

    /// Set the command id when there may be none.
    pub fn command_id_opt(mut self, command_id: Option<String>) -> Self {
        self.command_id = command_id;
        self
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    /// Add how many equal matches went unreported since the last report.
    pub(super) fn suppressed_repeats(mut self, repeats: u64) -> Self {
        if repeats > 0 {
            self.details["suppressed_repeats"] = repeats.into();
        }
        self
    }

    /// Turn a reported match into the report of its `repeats`.
    pub(super) fn summarize_repeats(mut self, repeats: u64, seconds: u64) -> Self {
        self.reason = format!(
            "{repeats} more match(es) within {seconds} s of: {}",
            self.reason
        );
        self.suppressed_repeats(repeats)
    }

    #[cfg(test)]
    pub(super) fn detail(&self, key: &str) -> Option<&Value> {
        self.details.get(key)
    }
}
