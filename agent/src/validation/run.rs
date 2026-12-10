//! One validation run: pick scenarios, run them in order under the crash
//! journal, then gather what happened to their events.

use super::{journal, runner};
use chrono::Utc;
use std::path::Path;
use std::time::Duration;
use trapd_validation::catalog::{catalog, Platform, Scenario};
use trapd_validation::report::{ExecStatus, ScenarioResult, MAX_SCENARIOS_PER_RUN};
use trapd_validation::Trigger;
use uuid::Uuid;

/// Most runs started per rolling hour, whatever asks for them (spec §7.4).
pub const MAX_RUNS_PER_HOUR: usize = 4;

/// Scenarios of a run: the requested ids that exist for this platform, or the
/// whole platform catalog when none were named. Unknown ids are returned
/// separately so the report can name them.
pub fn select(requested: &[String]) -> (Vec<&'static Scenario>, Vec<String>) {
    let platform = Platform::current();
    let all = catalog()
        .scenarios
        .iter()
        .filter(|s| Some(s.platform) == platform);
    if requested.is_empty() {
        return (all.take(MAX_SCENARIOS_PER_RUN).collect(), Vec::new());
    }
    let mut chosen = Vec::new();
    let mut unknown = Vec::new();
    for id in requested.iter().take(MAX_SCENARIOS_PER_RUN) {
        match catalog()
            .scenarios
            .iter()
            .find(|s| &s.id == id && Some(s.platform) == platform)
        {
            Some(s) if !chosen.iter().any(|c: &&Scenario| c.id == s.id) => chosen.push(s),
            Some(_) => {}
            None => unknown.push(id.clone()),
        }
    }
    (chosen, unknown)
}

pub struct Options<'a> {
    pub run_id: Uuid,
    pub trigger: Trigger,
    pub state_dir: Option<&'a Path>,
    pub env: runner::Env<'a>,
    /// How long to wait after the last scenario for the pipeline to ship
    /// marked events before their fates are read (spec: up to 20 s).
    pub settle: Duration,
    /// Called after each scenario (progress, logging).
    pub on_result: &'a (dyn Fn(&ScenarioResult) + Sync),
}

/// Run the scenarios. Blocking: call from a blocking thread.
pub fn execute(opts: &Options<'_>, scenarios: &[&Scenario]) -> Vec<ScenarioResult> {
    let mut j = journal::Journal {
        run_id: opts.run_id,
        trigger: opts.trigger,
        scenarios: scenarios.iter().map(|s| s.id.clone()).collect(),
        done: Vec::new(),
        started_at: Utc::now(),
    };
    if let Some(state) = opts.state_dir {
        if let Err(e) = journal::write(state, &j) {
            tracing::warn!(error = %e, "validation journal not written");
        }
    }
    let mut results = Vec::with_capacity(scenarios.len());
    for s in scenarios {
        let r = runner::run_scenario(opts.run_id, s, &opts.env);
        (opts.on_result)(&r);
        results.push(r);
        j.done.push(s.id.clone());
        if let Some(state) = opts.state_dir {
            let _ = journal::write(state, &j);
        }
    }
    if results
        .iter()
        .any(|r| r.steps.iter().any(|s| s.pid.is_some()))
    {
        let deadline = std::time::Instant::now() + opts.settle;
        // Wait until every stamped event has a final fate or time runs out.
        loop {
            for r in results.iter_mut() {
                runner::collect_fates(opts.run_id, r);
            }
            let open = results.iter().any(|r| r.events.queued > 0 || unresolved(r));
            if !open || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    // The report holds what it needs now; the registry's report statistics
    // of this run are no longer read.
    super::registry::forget_run(opts.run_id);
    // The journal stays until the caller has stored the finish report
    // (`journal::clear_run`): a stop before that still recovers the run.
    results
}

fn unresolved(r: &ScenarioResult) -> bool {
    let e = &r.events;
    let known = e.acked + e.queued + e.dropped.values().sum::<u32>();
    (e.ids.len() as u32) > known
}

/// Results for a run a previous agent process did not finish.
pub fn interrupted_results(j: &journal::Journal) -> Vec<ScenarioResult> {
    let now = Utc::now();
    j.scenarios
        .iter()
        .filter(|id| !j.done.contains(id))
        .filter_map(|id| trapd_validation::scenario(id))
        .map(|s| ScenarioResult {
            scenario: s.id.clone(),
            version: s.version,
            variant: 0,
            method: s.method,
            exec_status: ExecStatus::Interrupted,
            reason: Some("agent_restarted".into()),
            started_at: j.started_at,
            ended_at: now,
            exit_code: None,
            steps: Vec::new(),
            events: Default::default(),
            drops_during: Default::default(),
            cleanup: "none".into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_all_or_named_and_reports_unknown() {
        let (all, unknown) = select(&[]);
        assert!(unknown.is_empty());
        if cfg!(target_os = "linux") {
            assert!(all.len() >= 4);
            let (some, unknown) = select(&[
                "lnx.exec.revshell_dev_tcp".into(),
                "lnx.exec.revshell_dev_tcp".into(),
                "lnx.nope.nope".into(),
            ]);
            assert_eq!(some.len(), 1);
            assert_eq!(unknown, vec!["lnx.nope.nope".to_string()]);
        }
    }

    #[test]
    fn interrupted_lists_only_unfinished() {
        let j = journal::Journal {
            run_id: Uuid::new_v4(),
            trigger: Trigger::Scheduled,
            scenarios: vec![
                "lnx.exec.revshell_dev_tcp".into(),
                "lnx.evasion.history_clear".into(),
            ],
            done: vec!["lnx.exec.revshell_dev_tcp".into()],
            started_at: Utc::now(),
        };
        let r = interrupted_results(&j);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].scenario, "lnx.evasion.history_clear");
        assert_eq!(r[0].exec_status, ExecStatus::Interrupted);
    }
}
