//! Signed-command dispatch loop.

use std::sync::Arc;

use tokio::sync::mpsc::Receiver;
use tracing::warn;

use crate::deception;
use crate::prevention::audit::AuditEmitter;
use crate::prevention::commands::{CommandEnvelope, CommandPayload};
use crate::prevention::software;

use super::Engine;

impl Engine {
    /// Spawn the command-dispatch loop.
    pub fn spawn_command_loop(self: Arc<Self>, mut rx: Receiver<CommandEnvelope>) {
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let Some(slot) = self.audit.reserve_result().await else {
                    warn!(command_id = %cmd.command_id, "audit channel closed before dispatch");
                    return;
                };
                // The intent is durable before anything runs; without it a crash
                // could leave an action whose outcome nobody ever learns.
                let record = match &self.result_outbox {
                    Some(outbox) => {
                        if let Err(error) = outbox.begin(cmd.command_id, &cmd.payload.kind()) {
                            warn!(command_id = %cmd.command_id, %error, "command not run: intent not persisted");
                            AuditEmitter::with_result_slot(slot, None, async {
                                self.audit.command_refused(
                                    &cmd.command_id.to_string(),
                                    "cannot persist the command intent",
                                );
                            })
                            .await;
                            crate::trust::finish_command(cmd.command_id, false);
                            continue;
                        }
                        Some((Arc::clone(outbox), cmd.command_id))
                    }
                    None => None,
                };
                let me = Arc::clone(&self);
                tokio::spawn(async move {
                    let command_id = cmd.command_id;
                    AuditEmitter::with_result_slot(slot, record, me.handle(cmd)).await;
                    if let Some(outbox) = &me.result_outbox {
                        if outbox.is_open(command_id) {
                            outbox.finish_without_result(command_id);
                        }
                    }
                    // After the result is durable: a crash in between reports
                    // the command as interrupted instead of losing it.
                    crate::trust::finish_command(command_id, false);
                });
            }
        });
    }

    pub(super) async fn handle(&self, env: CommandEnvelope) {
        let cmd_id = env.command_id.to_string();
        if env.expires_at <= crate::trust::now().effective {
            self.audit
                .command_refused(&cmd_id, "command expired before execution");
            return;
        }
        if !self.prevention_enabled() {
            self.kernel_blocker.set_enabled(false).await;
            self.audit
                .command_refused(&cmd_id, "prevention is disabled by agent configuration");
            return;
        }
        match &env.payload {
            CommandPayload::KillPid {
                pid,
                process_generation,
            } => {
                self.cmd_kill_pid(*pid, process_generation.map(|g| g.0), &cmd_id);
            }
            CommandPayload::IsolateNetwork { allowlist_ips } => {
                self.cmd_isolate(allowlist_ips.clone(), &cmd_id).await;
            }
            CommandPayload::DeisolateNetwork => {
                self.cmd_deisolate(&cmd_id);
            }
            CommandPayload::QuarantineFile { path } => {
                blocking(|| self.cmd_quarantine(path, &cmd_id));
            }
            CommandPayload::RestoreFile { quarantine_id } => {
                self.cmd_restore(quarantine_id, &cmd_id);
            }
            CommandPayload::BlockIp { ip, ttl_secs } => {
                self.cmd_block_ip(ip, *ttl_secs, &cmd_id).await;
            }
            CommandPayload::UnblockIp { ip } => {
                self.cmd_unblock_ip(ip, &cmd_id).await;
            }
            CommandPayload::UpdatePolicy { rules } => {
                self.cmd_update_policy(rules.clone(), env.issued_at, &cmd_id)
                    .await;
            }
            CommandPayload::InstallPackage { name } => {
                self.cmd_package(software::Operation::Install(name), &cmd_id)
                    .await;
            }
            CommandPayload::RemovePackage { name } => {
                self.cmd_package(software::Operation::Remove(name), &cmd_id)
                    .await;
            }
            CommandPayload::UpgradePackage { name } => {
                let op = match name {
                    Some(n) => software::Operation::Upgrade(n),
                    None => software::Operation::UpgradeAll,
                };
                self.cmd_package(op, &cmd_id).await;
            }
            CommandPayload::DeployHoneytoken {
                path,
                content_b64,
                mode,
                mimic_neighbor,
                canary_marker,
                out_of_band,
                token_kind,
                breadcrumbs,
            } => {
                self.cmd_deploy_honeytoken(
                    path,
                    content_b64,
                    *mode,
                    *mimic_neighbor,
                    canary_marker.clone(),
                    out_of_band.clone(),
                    token_kind.clone(),
                    breadcrumbs,
                    &cmd_id,
                );
            }
            CommandPayload::RevokeHoneytoken { path } => {
                self.cmd_revoke_honeytoken(path, &cmd_id);
            }
            CommandPayload::SelftestHoneytoken { path } => {
                // The result (pass or failure) is reported under the command id.
                let _ =
                    deception::selftest::run(&self.honeytokens, &self.audit, path, Some(&cmd_id))
                        .await;
            }
            CommandPayload::RunValidation {
                run_id,
                scenarios,
                reason,
            } => {
                self.cmd_run_validation(*run_id, scenarios, reason.as_deref(), env.command_id)
                    .await;
            }
            CommandPayload::FreezePid {
                pid,
                process_generation,
            } => {
                self.cmd_freeze_pid(*pid, process_generation.map(|g| g.0), &cmd_id);
            }
            CommandPayload::ThawPid {
                pid,
                process_generation,
            } => {
                self.cmd_thaw_pid(*pid, process_generation.map(|g| g.0), &cmd_id);
            }
            CommandPayload::RunScript {
                interpreter,
                script_b64,
                timeout_secs,
            } => {
                self.cmd_run_script(interpreter.as_deref(), script_b64, *timeout_secs, &cmd_id)
                    .await;
            }
            CommandPayload::CollectFile { path, max_bytes } => {
                blocking(|| self.cmd_collect_file(path, *max_bytes, &cmd_id));
            }
            CommandPayload::ListDirectory { path } => {
                blocking(|| self.cmd_list_directory(path, &cmd_id));
            }
            CommandPayload::CollectProcessMemory {
                pid,
                max_bytes,
                process_start_time,
            } => {
                blocking(|| {
                    self.cmd_collect_process_memory(*pid, *max_bytes, *process_start_time, &cmd_id)
                });
            }
        }
    }
}

impl Engine {
    /// Start a validation run (spec §6.4). The command result says whether
    /// the run was announced and started; the run report itself goes to the
    /// console's validation endpoint.
    async fn cmd_run_validation(
        &self,
        run_id: uuid::Uuid,
        scenarios: &[String],
        reason: Option<&str>,
        command_id: uuid::Uuid,
    ) {
        use crate::prevention::audit::AuditRecord;
        use trapd_schema::{EventAction, Severity};
        let cmd_id = command_id.to_string();
        let target = run_id.to_string();
        if scenarios.len() > trapd_validation::report::MAX_SCENARIOS_PER_RUN
            || scenarios
                .iter()
                .any(|id| !trapd_validation::catalog::is_valid_id(id))
        {
            self.audit.record(
                AuditRecord::failed(
                    EventAction::ValidationRun,
                    Severity::Low,
                    "run_validation",
                    target,
                    "invalid scenario list",
                )
                .command_id(cmd_id),
            );
            return;
        }
        let trigger = trapd_validation::Trigger::from_command_reason(reason);
        let outcome = match crate::validation::service::get() {
            None => Err(crate::validation::service::Refusal::Disabled),
            Some(svc) => {
                svc.start(run_id, trigger, scenarios, Some(command_id))
                    .await
            }
        };
        let details = serde_json::json!({ "run_id": run_id, "trigger": trigger.as_str() });
        let record = match outcome {
            Ok(_) => AuditRecord::ok(
                EventAction::ValidationRun,
                Severity::Info,
                "run_validation",
                target,
                "validation run started",
            ),
            Err(refusal) => AuditRecord::failed(
                EventAction::ValidationRun,
                Severity::Low,
                "run_validation",
                target,
                refusal.as_str(),
            ),
        };
        self.audit
            .record(record.command_id(cmd_id).details(details));
    }
}

/// Run file or memory I/O of a command (multi-GB files, hung NFS/FUSE paths,
/// large dumps) without stalling a runtime worker. `block_in_place` rather than
/// `spawn_blocking`: the command's result slot is a task-local and must stay
/// visible. A current-thread runtime (tests) cannot hand its worker over.
pub(crate) fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

#[cfg(test)]
mod blocking_tests {
    tokio::task_local! {
        static SLOT: u32;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocking_io_keeps_the_command_task_locals() {
        // The command result slot is a task-local: the I/O must still see it.
        let seen = tokio::spawn(SLOT.scope(7, async { super::blocking(|| SLOT.get()) }))
            .await
            .unwrap();
        assert_eq!(seen, 7);
    }

    #[tokio::test]
    async fn blocking_runs_inline_on_a_current_thread_runtime() {
        assert_eq!(super::blocking(|| 5), 5);
    }
}
