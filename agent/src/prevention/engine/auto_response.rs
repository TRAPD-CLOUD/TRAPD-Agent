//! Policy-driven automatic response to detections and ransomware indicators.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::json;
use tracing::info;

use crate::detection::is_historical_windows_record;
use crate::schema::{
    AgentEvent, DetectionData, DetectionMode, EventAction, RansomwareIndicatorData, Severity,
};

use super::action_log::ActionLog;
use super::{is_valid_target_pid, Engine};
use crate::prevention::audit::AuditRecord;
use crate::prevention::process;
use crate::prevention::quarantine;
use crate::prevention::response::{self, AutoAction, Targets};

/// Per-(rule, pid) cooldown so a looping attacker (or a chatty detector) cannot
/// trigger an auto-response storm of the same action.
pub(super) const AUTO_RESPONSE_COOLDOWN: Duration = Duration::from_secs(30);

/// Host isolation from a ransomware indicator needs an attributed writer. The
/// host-wide write-rate / rename-burst counters carry no pid and count writes
/// by any local user (e.g. into `/tmp`), so on their own they must not cut the
/// host off the network (F14): such a decision degrades to `Alert`.
pub(super) fn clamp_unattributed_isolation(
    category: &str,
    targets: &Targets,
    decision: response::Decision,
) -> response::Decision {
    let attributed = targets.pid.is_some() && targets.process_start_time.is_some();
    if category == "ransomware" && decision.action == AutoAction::Isolate && !attributed {
        return response::Decision {
            action: AutoAction::Alert,
            reason: format!(
                "{}; isolation withheld: indicator has no attributed writer process",
                decision.reason
            ),
        };
    }
    decision
}

/// A detection on an indicator carries neither the origin nor the start of the
/// indicator's blocking authorization, so it cannot authorize a kill,
/// quarantine or isolation (B-0029 D10): it is reported only.
pub(super) fn clamp_unverified_ioc(
    rule_id: &str,
    category: &str,
    decision: response::Decision,
) -> response::Decision {
    let ioc = category.eq_ignore_ascii_case("ioc") || rule_id.starts_with("ioc.");
    if !ioc || matches!(decision.action, AutoAction::None | AutoAction::Alert) {
        return decision;
    }
    response::Decision {
        action: AutoAction::Alert,
        reason: format!(
            "{}; action withheld: the indicator's blocking authorization cannot be verified",
            decision.reason
        ),
    }
}

impl Engine {
    /// Auto-respond to a generic local detection (config-gated, off by default).
    pub(super) async fn auto_respond_detection(&self, event: &AgentEvent, det: &DetectionData) {
        if is_historical_windows_record(event) {
            return;
        }
        // Signals are context, and shadow findings are observations only.
        // Neither may cause a response even with permissive signed thresholds.
        if matches!(
            det.mode,
            Some(DetectionMode::Signal | DetectionMode::Shadow)
        ) {
            return;
        }
        let targets = response::targets_for_rule(&det.rule_id, &det.subject, &det.evidence);
        self.auto_respond(
            event,
            &det.rule_id,
            &det.category,
            det.confidence,
            &det.subject,
            targets,
        )
        .await;
    }

    /// Auto-respond to a ransomware indicator. Its payload carries the writer
    /// pid and the file under encryption directly, so kill + quarantine act
    /// precisely on the source.
    pub(super) async fn auto_respond_ransomware(
        &self,
        event: &AgentEvent,
        r: &RansomwareIndicatorData,
    ) {
        let targets = Targets {
            pid: r
                .pid
                .filter(|p| is_valid_target_pid(*p, std::process::id() as i32)),
            process_start_time: r.process_start_time,
            file_path: r.path.clone(),
        };
        let subject = r
            .path
            .clone()
            .or_else(|| r.comm.clone())
            .unwrap_or_else(|| "ransomware".to_string());
        self.auto_respond(
            event,
            &format!("ransomware.{}", r.indicator_type),
            "ransomware",
            90,
            &subject,
            targets,
        )
        .await;
    }

    /// Shared auto-response core: snapshot policy, decide (pure), de-dupe via a
    /// per-(rule,pid) cooldown, then execute and audit. The decision logic lives
    /// in [`crate::prevention::response`] so the "should we kill this?" call is unit-tested.
    pub(super) async fn auto_respond(
        &self,
        event: &AgentEvent,
        rule_id: &str,
        category: &str,
        confidence: u8,
        subject: &str,
        targets: Targets,
    ) {
        if !self.prevention_enabled() {
            return;
        }
        // Defence in depth behind the event loop's gate (spec §7.5): a
        // validation-marked finding (e.g. `memory.memfd_exec` of a simulation)
        // never kills, quarantines or isolates.
        if event.validation.is_some() {
            return;
        }
        let settings = self.settings();
        if settings.poisoned {
            return;
        }
        let enabled = settings.auto_response_enabled;
        let action = AutoAction::parse(&settings.auto_response_action);
        let min_sev = response::parse_severity(&settings.auto_response_min_severity);
        let min_conf = settings.auto_response_min_confidence;
        let allow = settings.auto_response_allowlist;

        let decision = response::decide(
            enabled,
            action,
            min_sev,
            min_conf,
            &allow,
            event.severity,
            rule_id,
            category,
            confidence,
            &targets,
        );
        let decision = clamp_unattributed_isolation(category, &targets, decision);
        let decision = clamp_unverified_ioc(rule_id, category, decision);
        if matches!(decision.action, AutoAction::None) {
            return;
        }

        // Cooldown so a repeating detection cannot storm the same action.
        let key = format!(
            "{rule_id}:{}:{:?}",
            targets.pid.unwrap_or(0),
            targets.process_start_time
        );
        {
            let mut cd = self.auto_cooldown.lock().await;
            let now = Instant::now();
            if let Some(prev) = cd.get(&key) {
                if now.duration_since(*prev) < AUTO_RESPONSE_COOLDOWN {
                    return;
                }
            }
            cd.insert(key, now);
            cd.retain(|_, t| now.duration_since(*t) < AUTO_RESPONSE_COOLDOWN);
        }

        self.execute_auto(rule_id, category, subject, &targets, &decision)
            .await;
    }

    /// Execute a decided auto-response: kill / quarantine / isolate. Never the
    /// agent itself or pid ≤ 1. Best-effort — failures are audited, never fatal.
    pub(super) async fn execute_auto(
        &self,
        rule_id: &str,
        category: &str,
        subject: &str,
        targets: &Targets,
        decision: &response::Decision,
    ) {
        if !self.prevention_enabled() {
            return;
        }
        let mut log = ActionLog::default();

        let wants_kill = matches!(
            decision.action,
            AutoAction::Kill | AutoAction::Quarantine | AutoAction::Isolate
        );
        if wants_kill {
            if let Some(pid) = targets.pid {
                let own_pid = std::process::id() as i32;
                if is_valid_target_pid(pid, own_pid) {
                    log.record_kill(
                        process::kill_observed(pid, targets.process_start_time).is_ok(),
                    );
                } else {
                    log.record_kill_skipped();
                }
            }
        }

        if matches!(decision.action, AutoAction::Quarantine) {
            if let Some(path) = &targets.file_path {
                // `validated_quarantine_path` resolves links, so it is only a
                // deny check here: `quarantine` must see the reported, unresolved
                // name, or its no-follow / pinned-parent defenses never see a
                // symlink or junction the writer swapped in (F19).
                log.record_quarantine(
                    response::validated_quarantine_path(path).is_some()
                        && quarantine::quarantine(Path::new(path)).is_ok(),
                );
            }
        }

        if matches!(decision.action, AutoAction::Isolate) {
            log.record_isolate(self.isolate_host_automatic().await);
        }

        log.alert_if_empty();

        let event_action = match decision.action {
            AutoAction::Isolate => EventAction::NetworkIsolated,
            AutoAction::Quarantine => EventAction::FileQuarantined,
            AutoAction::Kill => EventAction::ProcessBlocked,
            _ => EventAction::Detected,
        };
        let success = log.killed
            || log.quarantined
            || log.isolated
            || matches!(decision.action, AutoAction::Alert);

        self.audit.record(
            AuditRecord::ok(
                event_action,
                Severity::Critical,
                "auto_response",
                subject,
                format!(
                    "auto-response '{}' to detection '{}' ({})",
                    decision.action.as_str(),
                    rule_id,
                    decision.reason
                ),
            )
            .success(success)
            .rule_id(rule_id)
            .details(json!({
                "rule_id": rule_id,
                "category": category,
                "action": decision.action.as_str(),
                "reason": decision.reason,
                "target_pid": targets.pid,
                "process_start_time": targets.process_start_time,
                "target_path": targets.file_path,
                "actions": log.steps(),
                "killed": log.killed,
                "quarantined": log.quarantined,
                "isolated": log.isolated,
            })),
        );

        info!(
            rule_id,
            action = decision.action.as_str(),
            target_pid = ?targets.pid,
            "auto-response executed"
        );
    }
}
