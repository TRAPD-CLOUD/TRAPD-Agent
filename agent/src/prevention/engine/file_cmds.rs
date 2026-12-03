//! File quarantine / restore and package commands.

use std::path::Path;

use serde_json::{json, Value};
use tracing::error;
use uuid::Uuid;

use crate::prevention::audit::AuditRecord;
use crate::prevention::quarantine;
use crate::prevention::software::{self, Operation};
use crate::schema::{EventAction, Severity};

use super::Engine;

impl Engine {
    pub(super) fn cmd_quarantine(&self, path: &str, cmd_id: &str) {
        let res = quarantine::quarantine(Path::new(path));
        match res {
            Ok(record) => {
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::FileQuarantined,
                        Severity::High,
                        "quarantine",
                        record.original_path.clone(),
                        format!("file quarantined as {}", record.id),
                    )
                    .command_id(cmd_id)
                    .details(serde_json::to_value(&record).unwrap_or(Value::Null)),
                );
            }
            Err(e) => {
                error!(path, error = %e, "quarantine failed");
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::FileQuarantined,
                        Severity::Medium,
                        "quarantine",
                        path,
                        format!("quarantine failed: {e:#}"),
                    )
                    .command_id(cmd_id),
                );
            }
        }
    }

    pub(super) fn cmd_restore(&self, qid: &str, cmd_id: &str) {
        let parsed = match Uuid::parse_str(qid) {
            Ok(u) => u,
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::FileRestored,
                        Severity::Low,
                        "restore",
                        qid,
                        format!("invalid quarantine id: {e}"),
                    )
                    .command_id(cmd_id),
                );
                return;
            }
        };
        match quarantine::restore(&parsed) {
            Ok(record) => {
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::FileRestored,
                        Severity::Info,
                        "restore",
                        record.original_path.clone(),
                        "file restored from quarantine",
                    )
                    .command_id(cmd_id)
                    .details(serde_json::to_value(&record).unwrap_or(Value::Null)),
                );
            }
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::FileRestored,
                        Severity::Medium,
                        "restore",
                        qid,
                        format!("restore failed: {e:#}"),
                    )
                    .command_id(cmd_id),
                );
            }
        }
    }

    /// Run a software-management operation and audit the outcome.  Package work
    /// starts the package manager with an argv (no shell) and a deadline.
    pub(super) async fn cmd_package(&self, op: Operation<'_>, cmd_id: &str) {
        let (action, kind, target): (EventAction, &str, String) = match &op {
            Operation::Install(p) => (
                EventAction::PackageInstalled,
                "package_install",
                p.to_string(),
            ),
            Operation::Remove(p) => (EventAction::PackageRemoved, "package_remove", p.to_string()),
            Operation::Upgrade(p) => (
                EventAction::PackageUpgraded,
                "package_upgrade",
                p.to_string(),
            ),
            Operation::UpgradeAll => (
                EventAction::PackageUpgraded,
                "package_upgrade",
                "<all>".to_string(),
            ),
        };

        let result = software::execute(op).await;
        let severity = if result.success {
            Severity::Info
        } else {
            Severity::Medium
        };

        self.audit.record(
            AuditRecord::ok(action, severity, kind, target, result.summary)
                .success(result.success)
                .command_id(cmd_id)
                .details(json!({ "output": result.output })),
        );
    }
}
