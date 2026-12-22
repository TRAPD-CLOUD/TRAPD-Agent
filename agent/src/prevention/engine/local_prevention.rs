//! Local prevention: the declared actions of a detector class, without waiting
//! for the backend (TRAPD ADR B-0028). What may act is decided in
//! [`crate::prevention::local_prevention`]; this file looks up the facts, runs
//! the action and keeps its record.

use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use uuid::Uuid;

use crate::detection::is_historical_windows_record;
use crate::schema::{
    AgentEvent, DetectionData, DetectionMode, EventAction, RansomwareIndicatorData, Severity,
};

use super::{is_valid_target_pid, Engine};
use crate::config::LocalPreventionSetting;
use crate::prevention::audit::AuditRecord;
use crate::prevention::local_prevention::{
    class_of, decide, ClassPolicy, DetectorClass, LocalAction, Mode, Os, Pilot, ProcessTarget,
};
use crate::prevention::process;
use crate::prevention::response;
use crate::prevention::result_outbox::LocalActionFacts;

/// A repeating finding about the same process starts an action at most this often.
pub(super) const COOLDOWN: Duration = Duration::from_secs(30);

fn policy_for(
    class: &DetectorClass,
    settings: &[LocalPreventionSetting],
    now: Option<i64>,
) -> ClassPolicy {
    let settings = settings.iter().filter(|s| s.class == class.id);
    ClassPolicy::resolve(
        settings.map(|s| ClassPolicy {
            mode: Mode::parse(&s.mode),
            actions: [LocalAction::KillProcess, LocalAction::IsolateHost]
                .into_iter()
                .filter(|a| s.actions.iter().any(|x| x == a.as_str()))
                .collect(),
            pilot: s.pilot.as_ref().map(|p| Pilot {
                id: p.id.clone(),
                expires_at: p.expires_at,
            }),
        }),
        now,
    )
}

/// The same finding, action and process always give the same id, so a redelivered
/// record is recognised (B-0028 §8).
pub(super) fn action_id(
    agent_id: &str,
    event_id: Uuid,
    action: LocalAction,
    target: ProcessTarget,
) -> Uuid {
    let name = json!([
        "trapd-local-action-v1",
        agent_id,
        event_id,
        action.as_str(),
        target.pid,
        target.start_time,
    ]);
    let digest = Sha256::digest(name.to_string().as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

impl Engine {
    pub(super) async fn prevent_detection(&self, event: &AgentEvent, det: &DetectionData) {
        // Signals are context and shadow findings observations. Neither acts.
        if matches!(
            det.mode,
            Some(DetectionMode::Signal | DetectionMode::Shadow)
        ) {
            return;
        }
        let target = response::acting_process(&det.evidence);
        self.prevent(event, &det.rule_id, target).await;
    }

    pub(super) async fn prevent_ransomware(&self, event: &AgentEvent, r: &RansomwareIndicatorData) {
        let target = r
            .pid
            .zip(r.process_start_time)
            .map(|(pid, start_time)| ProcessTarget { pid, start_time });
        let rule_id = format!("ransomware.{}", r.indicator_type);
        self.prevent(event, &rule_id, target).await;
    }

    async fn prevent(&self, event: &AgentEvent, rule_id: &str, target: Option<ProcessTarget>) {
        let Some(class) = class_of(rule_id) else {
            return;
        };
        // Old records and validation runs prove nothing about a running process.
        if is_historical_windows_record(event) || event.validation.is_some() {
            return;
        }
        let settings = self.settings();
        if settings.poisoned || !settings.prevention_enabled {
            return;
        }
        let now = crate::trust::now();
        let now = (!now.uncertain).then(|| now.effective.timestamp());
        let policy = policy_for(class, &settings.local_prevention, now);
        let target = target.filter(|t| is_valid_target_pid(t.pid, std::process::id() as i32));

        for (action, verdict) in decide(class, &policy, self.released, Os::CURRENT, target) {
            let target = match verdict {
                Ok(target) => target,
                Err(withheld) => {
                    // The config asks for an action that must not run.
                    self.audit.record_withheld(
                        format!(
                            "local:{}:{}:{}",
                            class.id,
                            action.as_str(),
                            withheld.as_str()
                        ),
                        AuditRecord::failed(
                            EventAction::Detected,
                            Severity::Medium,
                            "local_prevention",
                            class.id,
                            format!("{} withheld: {}", action.as_str(), withheld.as_str()),
                        )
                        .rule_id(rule_id)
                        .details(json!({
                            "detector_class": class.id,
                            "class_revision": class.revision,
                            "action": action.as_str(),
                            "withheld": withheld.as_str(),
                        })),
                    );
                    continue;
                }
            };
            if self.admit(class, action, target).await {
                self.run_local(event, rule_id, class, &policy, action, target)
                    .await;
            }
        }
    }

    async fn admit(
        &self,
        class: &DetectorClass,
        action: LocalAction,
        target: ProcessTarget,
    ) -> bool {
        let key = format!(
            "{}:{}:{}:{}",
            class.id,
            action.as_str(),
            target.pid,
            target.start_time
        );
        let now = Instant::now();
        let mut recent = self.local_cooldown.lock().await;
        recent.retain(|_, t| now.duration_since(*t) < COOLDOWN);
        if recent.contains_key(&key) {
            return false;
        }
        recent.insert(key, now);
        true
    }

    /// Run one permitted action. Its intent is durable first: without that
    /// nothing runs, and after a crash the outcome is reported as unknown.
    async fn run_local(
        &self,
        event: &AgentEvent,
        rule_id: &str,
        class: &DetectorClass,
        policy: &ClassPolicy,
        action: LocalAction,
        target: ProcessTarget,
    ) {
        let id = action_id(&event.agent_id, event.event_id, action, target);
        let facts = LocalActionFacts {
            detection_event_id: event.event_id,
            rule_id: rule_id.into(),
            detector_class: class.id.into(),
            class_revision: class.revision,
            pilot_id: policy.pilot.as_ref().map(|p| p.id.clone()),
            policy_revision: crate::trust::accepted_revision(),
            membership_epoch: crate::trust::membership_epoch(),
            boot_id: crate::telemetry::identity::boot_id().to_string(),
            pid: target.pid,
            process_start_time: target.start_time.to_string(),
            requested_at: chrono::Utc::now(),
        };
        let Some(outbox) = &self.result_outbox else {
            warn!(%rule_id, "local action not run: no durable record");
            return;
        };
        match outbox.begin_local(id, action.as_str(), facts) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                warn!(%rule_id, %error, "local action not run: intent not persisted");
                return;
            }
        }

        // The config can switch prevention off at any time.
        let result = if !self.prevention_enabled() {
            Err("prevention was switched off".to_string())
        } else {
            match action {
                LocalAction::KillProcess => {
                    process::kill_observed(target.pid, Some(target.start_time))
                        .map(|_| "process killed".to_string())
                        .map_err(|e| format!("kill failed: {e:#}"))
                }
                LocalAction::IsolateHost => {
                    if self.isolate_host_automatic().await {
                        Ok("host isolated".to_string())
                    } else {
                        Err("isolation failed".to_string())
                    }
                }
            }
        };
        let success = result.is_ok();
        let reason = result.unwrap_or_else(|e| e);
        let details = json!({
            "action_id": id,
            "detector_class": class.id,
            "class_revision": class.revision,
            "action": action.as_str(),
            "target_pid": target.pid,
            "process_start_time": target.start_time,
            "killed": success && action == LocalAction::KillProcess,
            "isolated": success && action == LocalAction::IsolateHost,
        });
        outbox.finish(id, success, &reason, &serde_json::Value::Null);
        self.audit.record(
            AuditRecord::ok(
                match action {
                    LocalAction::KillProcess => EventAction::ProcessBlocked,
                    LocalAction::IsolateHost => EventAction::NetworkIsolated,
                },
                Severity::Critical,
                "local_prevention",
                class.id,
                reason,
            )
            .success(success)
            .rule_id(rule_id)
            .details(details),
        );
        info!(
            rule_id,
            action = action.as_str(),
            success,
            "local prevention action"
        );
    }
}
