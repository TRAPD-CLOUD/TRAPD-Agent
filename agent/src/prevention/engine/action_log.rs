//! Record of the steps an automated responder took, as the audit `details`
//! of the honeytoken events reports them.

/// Steps taken so far (`"kill"`, `"kill_failed"`, ...) plus one outcome flag per
/// kind of action. The caller picks which flags go into its audit JSON, so each
/// responder keeps its own key set.
#[derive(Debug, Default)]
pub(super) struct ActionLog {
    steps: Vec<&'static str>,
    pub(super) killed: bool,
    pub(super) frozen: bool,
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

    pub(super) fn record_freeze(&mut self, ok: bool) {
        self.frozen = ok;
        self.steps.push(if ok { "freeze" } else { "freeze_failed" });
    }

    pub(super) fn record_isolate(&mut self, ok: bool) {
        self.isolated = ok;
        self.steps
            .push(if ok { "isolate" } else { "isolate_failed" });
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
        assert!(log.killed && !log.frozen && !log.isolated);
    }
}
