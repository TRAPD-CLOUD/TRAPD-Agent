//! Record of the steps an automated responder took, as the audit `details`
//! of the honeytoken and auto-response events report them.

/// Steps taken so far (`"kill"`, `"kill_failed"`, ...) plus one outcome flag per
/// kind of action. The caller picks which flags go into its audit JSON, so each
/// responder keeps its own key set.
#[derive(Debug, Default)]
pub(super) struct ActionLog {
    steps: Vec<&'static str>,
    pub(super) killed: bool,
    pub(super) frozen: bool,
    pub(super) quarantined: bool,
    pub(super) isolated: bool,
}

impl ActionLog {
    /// A log that already carries the `alert` step (a honeytoken response always
    /// alerts first).
    pub(super) fn starting_with_alert() -> Self {
        Self {
            steps: vec!["alert"],
            ..Self::default()
        }
    }

    pub(super) fn record_kill(&mut self, ok: bool) {
        self.killed = ok;
        self.steps.push(if ok { "kill" } else { "kill_failed" });
    }

    /// A kill that was refused because the target is the agent itself or not a
    /// single valid process.
    pub(super) fn record_kill_skipped(&mut self) {
        self.steps.push("kill_skipped_self");
    }

    pub(super) fn record_freeze(&mut self, ok: bool) {
        self.frozen = ok;
        self.steps.push(if ok { "freeze" } else { "freeze_failed" });
    }

    pub(super) fn record_quarantine(&mut self, ok: bool) {
        self.quarantined = ok;
        self.steps.push(if ok {
            "quarantine"
        } else {
            "quarantine_failed"
        });
    }

    pub(super) fn record_isolate(&mut self, ok: bool) {
        self.isolated = ok;
        self.steps
            .push(if ok { "isolate" } else { "isolate_failed" });
    }

    /// Report `alert` when no other step was taken.
    pub(super) fn alert_if_empty(&mut self) {
        if self.steps.is_empty() {
            self.steps.push("alert");
        }
    }

    pub(super) fn steps(&self) -> &[&'static str] {
        &self.steps
    }
}

#[cfg(test)]
mod tests {
    use super::ActionLog;

    #[test]
    fn steps_and_flags_follow_the_recorded_outcomes() {
        let mut log = ActionLog::starting_with_alert();
        log.record_freeze(false);
        log.record_kill(true);
        log.record_isolate(false);
        assert_eq!(
            log.steps(),
            ["alert", "freeze_failed", "kill", "isolate_failed"]
        );
        assert!(log.killed && !log.frozen && !log.isolated && !log.quarantined);
    }

    #[test]
    fn an_empty_log_reports_alert_but_a_skipped_kill_does_not() {
        let mut log = ActionLog::default();
        log.alert_if_empty();
        assert_eq!(log.steps(), ["alert"]);

        let mut log = ActionLog::default();
        log.record_kill_skipped();
        log.alert_if_empty();
        assert_eq!(log.steps(), ["kill_skipped_self"]);
        assert!(!log.killed);
    }
}
