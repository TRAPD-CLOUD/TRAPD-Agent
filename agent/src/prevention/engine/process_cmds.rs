//! PID-directed commands: kill / freeze / thaw.

use serde_json::{json, Value};

use crate::forensics;
use crate::prevention::audit::AuditRecord;
use crate::prevention::process;
use crate::schema::{EventAction, Severity};

use super::{is_valid_target_pid, Engine};

/// The signal-style operations a signed PID command can request.
#[derive(Clone, Copy)]
enum ProcessOp {
    Kill,
    Freeze,
    Thaw,
}

impl ProcessOp {
    /// Audit `kind` for this operation (also the rejection kind).
    fn kind(self) -> &'static str {
        match self {
            ProcessOp::Kill => "process_block",
            ProcessOp::Freeze => "process_freeze",
            ProcessOp::Thaw => "process_thaw",
        }
    }

    fn event_action(self) -> EventAction {
        match self {
            ProcessOp::Kill => EventAction::ProcessBlocked,
            ProcessOp::Freeze => EventAction::ProcessFrozen,
            ProcessOp::Thaw => EventAction::ProcessThawed,
        }
    }

    fn severity(self) -> Severity {
        match self {
            ProcessOp::Kill | ProcessOp::Freeze => Severity::High,
            ProcessOp::Thaw => Severity::Info,
        }
    }

    /// Act on `pid`, but only if it is still the observed process generation.
    fn apply(self, pid: i32, process_start_time: Option<u64>) -> anyhow::Result<()> {
        match self {
            ProcessOp::Kill => process::kill_observed(pid, process_start_time),
            ProcessOp::Freeze => process::freeze_observed(pid, process_start_time),
            ProcessOp::Thaw => process::thaw_observed(pid, process_start_time),
        }
    }

    fn success_reason(self, pid: i32) -> String {
        match self {
            ProcessOp::Kill => format!("SIGKILL delivered to pid {pid}"),
            ProcessOp::Freeze => format!("pid {pid} frozen (SIGSTOP) for forensic capture"),
            ProcessOp::Thaw => format!("pid {pid} resumed (SIGCONT)"),
        }
    }

    /// Audit `details` of a successful run. A freeze also ships a forensic
    /// snapshot of the process while it is suspended (issue #32, point 5).
    fn success_details(self, pid: i32, process_start_time: Option<u64>) -> Value {
        match self {
            ProcessOp::Kill => {
                json!({ "pid": pid, "process_start_time": process_start_time, "source": "command" })
            }
            ProcessOp::Freeze => {
                let snapshot = forensics::capture_snapshot(pid, true);
                json!({ "pid": pid, "process_start_time": process_start_time, "frozen": true, "snapshot": snapshot })
            }
            ProcessOp::Thaw => {
                json!({ "pid": pid, "process_start_time": process_start_time, "thawed": true })
            }
        }
    }
}

impl Engine {
    /// Gate a PID-directed command on a sane target. Returns `true` if `pid`
    /// names a single real process that may be acted on; otherwise emits a
    /// `CommandRejected` audit event and returns `false` so the caller bails
    /// out **before** any signal is sent. Rejects broadcast selectors
    /// (`pid <= 0`), init (`pid == 1`) and the agent's own PID (issue #59).
    fn accept_target_pid(
        &self,
        pid: i32,
        process_start_time: Option<u64>,
        kind: &str,
        cmd_id: &str,
    ) -> bool {
        let own_pid = std::process::id() as i32;
        if is_valid_target_pid(pid, own_pid) {
            return true;
        }
        self.audit.command_rejected(
            cmd_id,
            kind,
            pid.to_string(),
            format!(
                "refusing PID-targeted command: pid {pid} is not a valid single \
                 target (must be > 1 and not the agent's own pid {own_pid})"
            ),
            json!({ "pid": pid, "process_start_time": process_start_time, "rejected": "invalid_target_pid" }),
        );
        false
    }

    fn process_action_succeeded(
        &self,
        result: anyhow::Result<()>,
        pid: i32,
        process_start_time: Option<u64>,
        kind: &str,
        cmd_id: &str,
    ) -> bool {
        match result {
            Ok(()) => true,
            Err(error) => {
                self.audit.command_rejected(
                    cmd_id,
                    kind,
                    pid.to_string(),
                    format!("process action refused or failed: {error}"),
                    json!({ "pid": pid, "process_start_time": process_start_time, "source": "command" }),
                );
                false
            }
        }
    }

    /// Validate the target, act on exactly the observed process generation and
    /// audit the outcome. Nothing is signalled before the target passes
    /// [`Engine::accept_target_pid`].
    fn run_process_command(
        &self,
        op: ProcessOp,
        pid: i32,
        process_start_time: Option<u64>,
        cmd_id: &str,
    ) {
        let kind = op.kind();
        if !self.accept_target_pid(pid, process_start_time, kind, cmd_id) {
            return;
        }
        if !self.process_action_succeeded(
            op.apply(pid, process_start_time),
            pid,
            process_start_time,
            kind,
            cmd_id,
        ) {
            return;
        }
        self.audit.record(
            AuditRecord::ok(
                op.event_action(),
                op.severity(),
                kind,
                pid.to_string(),
                op.success_reason(pid),
            )
            .command_id(cmd_id)
            .details(op.success_details(pid, process_start_time)),
        );
    }

    pub(super) fn cmd_kill_pid(&self, pid: i32, process_start_time: Option<u64>, cmd_id: &str) {
        self.run_process_command(ProcessOp::Kill, pid, process_start_time, cmd_id);
    }

    /// Freeze a process (SIGSTOP) on operator command and audit a forensic
    /// snapshot of it while it is suspended (issue #32, point 5).
    pub(super) fn cmd_freeze_pid(&self, pid: i32, process_start_time: Option<u64>, cmd_id: &str) {
        self.run_process_command(ProcessOp::Freeze, pid, process_start_time, cmd_id);
    }

    /// Resume a previously-frozen process (SIGCONT) on operator command.
    pub(super) fn cmd_thaw_pid(&self, pid: i32, process_start_time: Option<u64>, cmd_id: &str) {
        self.run_process_command(ProcessOp::Thaw, pid, process_start_time, cmd_id);
    }
}
