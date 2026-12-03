//! Honeytoken-access response and deploy / revoke commands.

use base64::Engine as _;
use serde_json::json;

use crate::deception::{self, DeployRequest};
use crate::detection::honeytoken_policy;
use crate::forensics;
use crate::schema::{DetectionMode, EventAction, HoneytokenAccessData, SessionContext, Severity};

use super::action_log::ActionLog;
use super::Engine;
use crate::prevention::audit::AuditRecord;
use crate::prevention::commands::{BreadcrumbSpec, OutOfBandSpec};
use crate::prevention::process;

/// Escalating honeytoken-access response, parsed from `AgentConfig::honeytoken_response`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResponseLevel {
    /// Detection only is emitted upstream; the engine takes no further action.
    None,
    /// Default: a critical prevention alert, no process action.
    Alert,
    /// Alert + **freeze** the accessing process (SIGSTOP) and snapshot it,
    /// leaving the decision (kill / thaw) to an operator — "freeze, snapshot,
    /// then decide" (issue #32, point 5). The process is suspended, not killed.
    Freeze,
    /// Alert + SIGKILL the accessing process.
    Kill,
    /// Alert + kill + full host network isolation.
    Isolate,
}

impl ResponseLevel {
    /// The response actually taken for one access. A verified sweeper
    /// (backup/AV/indexer) is never frozen, killed or isolated automatically:
    /// a scheduled run gets no response at all, an interactive one an alert at
    /// most. An operator decides on anything more disruptive.
    pub(super) fn for_access(self, data: &HoneytokenAccessData) -> Option<Self> {
        if honeytoken_policy::assess(data, Severity::Critical).mode == DetectionMode::Signal {
            return None;
        }
        if data.allowlisted_accessor && self != ResponseLevel::None {
            return Some(ResponseLevel::Alert);
        }
        Some(self)
    }

    pub(super) fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => ResponseLevel::None,
            // "jail" semantically means *freeze the process*, not network isolate.
            "freeze" | "jail" => ResponseLevel::Freeze,
            "kill" => ResponseLevel::Kill,
            "isolate" | "isolate_network" => ResponseLevel::Isolate,
            _ => ResponseLevel::Alert, // safe default for unknown values
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            ResponseLevel::None => "none",
            ResponseLevel::Alert => "alert",
            ResponseLevel::Freeze => "freeze",
            ResponseLevel::Kill => "kill",
            ResponseLevel::Isolate => "isolate",
        }
    }
}

impl Engine {
    /// Policy-driven response to a confirmed honeytoken access. Escalating:
    /// `none` < `alert` < `kill` < `isolate`. Every decision is audited so the
    /// backend sees exactly what was done (and gets the hit telemetry for the
    /// ML feedback loop).
    pub(super) async fn respond_honeytoken(&self, data: &HoneytokenAccessData) {
        // The agent's own self-test must never freeze, kill or isolate anything.
        if data.selftest || !self.prevention_enabled() {
            return;
        }
        let Some(level) = self.honeytoken_response_level().for_access(data) else {
            return;
        };
        let pid = data.accessor.pid;
        let target = format!("{} (pid {})", data.path, pid);

        let mut log = ActionLog::starting_with_alert();
        let mut snapshot: Option<forensics::ProcessSnapshot> = None;

        // Freeze (SIGSTOP) + snapshot — suspend the intruder process without
        // killing it, capture its state while it cannot react, and leave the
        // kill/thaw decision to an operator (issue #32, point 5).
        if matches!(level, ResponseLevel::Freeze) && pid > 0 {
            log.record_freeze(
                process::freeze_observed(pid, data.accessor.process_start_time).is_ok(),
            );
            // Snapshot regardless — a process that raced to exit is itself signal.
            snapshot = Some(forensics::capture_snapshot(pid, log.frozen));
        }

        // Above `alert` (kill/isolate), terminate the accessing process.
        if matches!(level, ResponseLevel::Kill | ResponseLevel::Isolate) && pid > 0 {
            log.record_kill(process::kill_observed(pid, data.accessor.process_start_time).is_ok());
        }
        if matches!(level, ResponseLevel::Isolate) {
            log.record_isolate(self.isolate_host_automatic().await);
        }

        // Flight recorder: pull the buffered pre-history of the accessor and its
        // ancestry, so the response ships the session's recent story.
        let mut pids: Vec<i32> = Vec::with_capacity(1 + data.accessor.ancestors.len());
        pids.push(pid);
        pids.extend(data.accessor.ancestors.iter().map(|a| a.pid));
        let history = self.recorder.history_for(&pids, 64);

        // Session correlation: echo the detection-time context, filling the
        // remote source IP from buffered logons when it was not already known.
        let session = self.correlate_session(data);

        // Deception escalation (config-gated): emit the agent's signal for the
        // backend to deploy more bait / redirect into a honeypot / tarpit.
        let escalate = self.deception_escalation_enabled();
        if escalate {
            self.emit_deception_escalation(data, session.as_ref(), &target);
        }

        let severity = match level {
            ResponseLevel::None => Severity::High,
            _ => Severity::Critical,
        };
        self.audit.record(
            AuditRecord::ok(
                EventAction::HoneytokenAccess,
                severity,
                "honeytoken_response",
                target,
                format!(
                    "honeytoken '{}' accessed by {} (pid {}) — response level '{}'",
                    data.kind,
                    data.accessor.comm,
                    pid,
                    level.as_str()
                ),
            )
            .details(json!({
                "token_id": data.token_id,
                "path": data.path,
                "kind": data.kind,
                "accessor_pid": pid,
                "process_start_time": data.accessor.process_start_time,
                "accessor_comm": data.accessor.comm,
                "accessor_uid": data.accessor.uid,
                "open_flags": data.open_flags,
                "response_level": level.as_str(),
                "actions": log.steps(),
                "killed": log.killed,
                "frozen": log.frozen,
                "isolated": log.isolated,
                "snapshot": snapshot,
                "session": session,
                "flight_recorder": history,
                "escalation_triggered": escalate,
            })),
        );
    }

    /// Echo the detection-time session, correlating the remote source IP from
    /// the flight recorder's buffered logons when it is not already populated.
    pub(super) fn correlate_session(&self, data: &HoneytokenAccessData) -> Option<SessionContext> {
        let mut s = data.session.clone()?;
        if s.remote_addr.is_none() {
            if let Some((addr, port)) = self.recorder.correlate_remote(s.login_user.as_deref()) {
                s.remote_addr = Some(addr);
                s.remote_port = port;
            }
        }
        Some(s)
    }

    /// Emit the deception-escalation signal: a prevention event carrying the
    /// attacker context so the backend can deploy more bait, redirect the
    /// session into a real honeypot, or tarpit it. The agent never mints bait or
    /// reroutes traffic itself (that is backend/infra work) — it raises the
    /// trigger with full context (issue #32, point 5).
    pub(super) fn emit_deception_escalation(
        &self,
        data: &HoneytokenAccessData,
        session: Option<&SessionContext>,
        target: &str,
    ) {
        self.audit.record(
            AuditRecord::ok(
                EventAction::DeceptionEscalation,
                Severity::Critical,
                "deception_escalation",
                target,
                format!(
                    "deception escalation triggered by honeytoken '{}' hit (pid {})",
                    data.kind, data.accessor.pid
                ),
            )
            .details(json!({
                "token_id": data.token_id,
                "path": data.path,
                "kind": data.kind,
                "accessor": data.accessor,
                "session": session,
                "recommended": ["deploy_additional_bait", "redirect_honeypot", "tarpit"],
            })),
        );
    }

    pub(super) fn honeytoken_response_level(&self) -> ResponseLevel {
        ResponseLevel::parse(&self.settings().honeytoken_response)
    }

    pub(super) fn deception_escalation_enabled(&self) -> bool {
        self.settings().honeytoken_deception_escalation
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn cmd_deploy_honeytoken(
        &self,
        path: &str,
        content_b64: &str,
        mode: u32,
        mimic_neighbor: bool,
        canary_marker: Option<String>,
        out_of_band: Option<Box<OutOfBandSpec>>,
        kind: Option<String>,
        breadcrumbs: &[BreadcrumbSpec],
        cmd_id: &str,
    ) {
        let content = match base64::engine::general_purpose::STANDARD.decode(content_b64) {
            Ok(c) => c,
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::HoneytokenDeployed,
                        Severity::Medium,
                        "honeytoken_deploy",
                        path,
                        format!("bad base64 content: {e}"),
                    )
                    .command_id(cmd_id),
                );
                return;
            }
        };

        // Decode breadcrumbs; a single bad one is skipped (logged) rather than
        // failing the whole deployment.
        let breadcrumbs: Vec<deception::Breadcrumb> = breadcrumbs
            .iter()
            .filter_map(|b| {
                match base64::engine::general_purpose::STANDARD.decode(&b.content_b64) {
                    Ok(content) => Some(deception::Breadcrumb {
                        path: b.path.clone(),
                        content,
                        mode: b.mode,
                        append: b.append,
                    }),
                    Err(e) => {
                        tracing::warn!(path = %b.path, error = %e, "skipping breadcrumb with bad base64");
                        None
                    }
                }
            })
            .collect();

        // Map the wire-level out-of-band spec into the deception model. The
        // descriptor is validated inside `deploy`, so a malformed one fails the
        // placement cleanly rather than planting an uncorrelatable canary.
        let out_of_band = out_of_band.map(|o| {
            let o = *o;
            deception::OutOfBandCanary {
                channel: o.channel,
                tracking_id: o.tracking_id,
                markers: o.markers,
            }
        });

        let req = DeployRequest {
            path: path.to_string(),
            content,
            mode,
            mimic_neighbor,
            canary_marker,
            out_of_band,
            kind,
            command_id: Some(cmd_id.to_string()),
            breadcrumbs,
        };

        match deception::deploy(&self.honeytokens, req) {
            Ok(record) => {
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::HoneytokenDeployed,
                        Severity::Info,
                        "honeytoken_deploy",
                        record.path.clone(),
                        format!("honeytoken '{}' deployed", record.kind),
                    )
                    .command_id(cmd_id)
                    // Never echo the bait content — only safe metadata. The
                    // `out_of_band` block is the agent's registration of a
                    // second-channel canary (issue #32, point 2): it binds this
                    // token to its host (the event carries agent_id/hostname) and
                    // to the channel/tracking_id/markers the backend needs to
                    // correlate an inbound foreign signal. Markers are the *fake*
                    // attacker-facing identifiers (key id, tracking domain), never
                    // the bait content, so they are safe to publish.
                    .details(json!({
                        "id": record.id,
                        "kind": record.kind,
                        "mode": record.mode,
                        "size_bytes": record.size_bytes,
                        "sha256": record.sha256,
                        "mimic_neighbor": record.mimic_neighbor,
                        "neighbor_path": record.neighbor_path,
                        "has_canary": record.canary_marker.is_some(),
                        "breadcrumbs": record.breadcrumbs.len(),
                        "out_of_band": record.out_of_band.as_ref().map(|o| json!({
                            "channel": o.channel,
                            "tracking_id": o.tracking_id,
                            "markers": o.markers,
                        })),
                    })),
                );
                // Arm the new token in the eBPF maps + verify it on disk now,
                // rather than waiting for the next periodic reconcile tick.
                self.kick_reconcile();
            }
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::HoneytokenDeployed,
                        Severity::Medium,
                        "honeytoken_deploy",
                        path,
                        format!("honeytoken deploy failed: {e:#}"),
                    )
                    .command_id(cmd_id),
                );
            }
        }
    }

    pub(super) fn cmd_revoke_honeytoken(&self, path: &str, cmd_id: &str) {
        let outcome = deception::revoke(&self.honeytokens, path);
        // Disarm in the kernel maps immediately on a successful revoke.
        if outcome.is_ok() {
            self.kick_reconcile();
        }
        match outcome {
            Ok(record) => {
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::HoneytokenRevoked,
                        Severity::Info,
                        "honeytoken_revoke",
                        record.path.clone(),
                        format!("honeytoken '{}' revoked", record.kind),
                    )
                    .command_id(cmd_id)
                    // Echo the out-of-band tracking id on revoke so the backend can
                    // retire the canary's correlation entry (issue #32, point 2).
                    .details(json!({
                        "id": record.id,
                        "kind": record.kind,
                        "out_of_band": record.out_of_band.as_ref().map(|o| json!({
                            "channel": o.channel,
                            "tracking_id": o.tracking_id,
                        })),
                    })),
                );
            }
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::HoneytokenRevoked,
                        Severity::Medium,
                        "honeytoken_revoke",
                        path,
                        format!("honeytoken revoke failed: {e:#}"),
                    )
                    .command_id(cmd_id),
                );
            }
        }
    }
}
