//! In-process registry of the running validation scenario (ADR B-0010).
//!
//! The only place that decides whether an event carries the validation marker.
//! It holds the exact identities of processes the agent started itself
//! (`pid` + start time) and the descendants they spawn, nothing else. Nothing a
//! monitored process does — its command line, environment, file names — can put
//! an entry here: only the runner writes it, from the child it forked.
//!
//! One scenario at a time. Entries outlive the scenario for [`RETAIN`], because
//! sensor events are built some time after the kernel saw the activity, and then
//! expire on their own.
//!
//! What was stamped is counted separately per `(run_id, scenario)`, over all
//! steps of the scenario, and kept until the run report is assembled
//! ([`forget_run`]): a run can last longer than [`RETAIN`], and the report must
//! not depend on how long processes stay attributable.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use trapd_schema::{AgentEvent, EventData, ValidationMark};
use uuid::Uuid;

/// How long a finished scenario's processes stay attributable.
pub const RETAIN: Duration = Duration::from_secs(120);
/// Events without a start time are attributed by pid alone only this long after
/// the runner reaped the child. Pids are allocated increasingly on Linux, so a
/// reuse inside this window would need a full wrap of the pid space.
pub const PID_ONLY_GRACE: Duration = Duration::from_secs(10);
/// Within the grace window an event matched by pid alone must have been
/// created (`origin.monotonic_timestamp_ns`) at most this long after the reap:
/// a process that got the reaped pid would need a full wrap of the pid space
/// inside it. Covers collector read-out lag after the child's exit.
pub const PID_ONLY_SLACK_NS: u64 = 500_000_000;
/// Most processes (scenario child plus descendants) tracked per scenario.
pub const MAX_PROCS: usize = 64;
/// Most event ids remembered per scenario for the run report.
pub const MAX_IDS: usize = trapd_validation::report::MAX_EVENT_IDS;
/// Most per-scenario report statistics kept (oldest dropped first): one full
/// run plus one that was never collected.
pub const MAX_REPORTS: usize = 2 * trapd_validation::report::MAX_SCENARIOS_PER_RUN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProcKey {
    pid: i32,
    start: u64,
}

#[derive(Debug)]
struct Active {
    mark: ValidationMark,
    procs: HashSet<ProcKey>,
    /// Pids of the scenario's own children while they are not yet reaped
    /// (their pid cannot be reused), or until `pid_only_until` after.
    live_pids: HashSet<i32>,
    pid_only_until: Option<Instant>,
    /// Reaped own children: pid to the monotonic time (ns) of the reap.
    reaped: HashMap<i32, u64>,
    /// When the scenario was disarmed; `None` while it runs.
    until: Option<Instant>,
    stats: Stats,
}

/// What the registry stamped for one scenario.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub tagged: u32,
    pub by_class: BTreeMap<String, u32>,
    pub ids: Vec<Uuid>,
}

impl Stats {
    fn count(&mut self, class: String, id: Uuid) {
        self.tagged = self.tagged.saturating_add(1);
        *self.by_class.entry(class).or_default() += 1;
        if self.ids.len() < MAX_IDS {
            self.ids.push(id);
        }
    }
}

/// Report statistics of one scenario of a run, summed over its steps.
#[derive(Debug)]
struct Report {
    run_id: Uuid,
    scenario: String,
    stats: Stats,
}

#[derive(Debug)]
struct State {
    active: Vec<Active>,
    /// Outlive `active` entries: removed by [`forget_run`] or, bounded by
    /// [`MAX_REPORTS`], oldest first.
    reports: Vec<Report>,
}

static STATE: Mutex<State> = Mutex::new(State {
    active: Vec::new(),
    reports: Vec::new(),
});

fn lock() -> std::sync::MutexGuard<'static, State> {
    // A poisoned lock only means a panic elsewhere mid-update; the data is
    // plain state. Never disable stamping because of it.
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn prune(state: &mut Vec<Active>, now: Instant) {
    state.retain(|a| a.until.is_none_or(|u| now < u));
}

/// Arm the registry for one scenario step. Fails when another scenario is
/// still running (one at a time).
pub fn arm(run_id: Uuid, scenario: &str, step: u8) -> bool {
    if !trapd_validation::catalog::is_valid_id(scenario) {
        return false;
    }
    let now = Instant::now();
    let mut guard = lock();
    let state = &mut *guard;
    prune(&mut state.active, now);
    if state.active.iter().any(|a| a.until.is_none()) {
        return false;
    }
    if !state
        .reports
        .iter()
        .any(|r| r.run_id == run_id && r.scenario == scenario)
    {
        state.reports.push(Report {
            run_id,
            scenario: scenario.to_string(),
            stats: Stats::default(),
        });
        while state.reports.len() > MAX_REPORTS {
            state.reports.remove(0);
        }
    }
    state.active.push(Active {
        mark: ValidationMark {
            run_id,
            scenario: scenario.to_string(),
            step,
        },
        procs: HashSet::new(),
        live_pids: HashSet::new(),
        pid_only_until: None,
        reaped: HashMap::new(),
        until: None,
        stats: Stats::default(),
    });
    true
}

/// Register the child the runner forked. Requires its start time: without it
/// the pid alone is not an identity.
pub fn add_child(pid: i32, start: u64) -> bool {
    if pid <= 0 {
        return false;
    }
    let mut state = lock();
    let Some(active) = state.active.iter_mut().find(|a| a.until.is_none()) else {
        return false;
    };
    if active.procs.len() >= MAX_PROCS {
        return false;
    }
    active.procs.insert(ProcKey { pid, start });
    active.live_pids.insert(pid);
    true
}

/// The runner reaped the child: its pid may be reused from now on.
pub fn child_reaped(pid: i32) {
    let mut state = lock();
    if let Some(active) = state
        .active
        .iter_mut()
        .rev()
        .find(|a| a.live_pids.contains(&pid))
    {
        active.live_pids.remove(&pid);
        active
            .reaped
            .insert(pid, trapd_schema::runtime::runtime().monotonic_ns());
        active.pid_only_until = Some(Instant::now() + PID_ONLY_GRACE);
    }
}

/// End the running step and return what it stamped so far. Entries stay
/// attributable for `retain`; later stamps are counted into [`stats_for`].
pub fn disarm(retain: Duration) -> Option<Stats> {
    let mut state = lock();
    let active = state.active.iter_mut().find(|a| a.until.is_none())?;
    active.until = Some(Instant::now() + retain);
    Some(active.stats.clone())
}

/// Stamp statistics of a scenario of a run over all its steps, including late
/// events. Kept after the scenario's processes stopped being attributable,
/// until [`forget_run`].
pub fn stats_for(run_id: Uuid, scenario: &str) -> Option<Stats> {
    let state = lock();
    state
        .reports
        .iter()
        .find(|r| r.run_id == run_id && r.scenario == scenario)
        .map(|r| r.stats.clone())
}

/// The run report was assembled: drop its statistics. Late events of the run
/// are still stamped while attributable, but no longer counted.
pub fn forget_run(run_id: Uuid) {
    lock().reports.retain(|r| r.run_id != run_id);
}

/// The registry is process-global; tests that use it (here and in the runner)
/// hold this lock.
#[cfg(test)]
pub(crate) static SERIAL: Mutex<()> = Mutex::new(());

/// Forget everything (tests, shutdown).
#[cfg(test)]
pub fn reset() {
    let mut state = lock();
    state.active.clear();
    state.reports.clear();
}

/// Process identity of an event: own (pid, start) and parent (ppid, start).
struct Keys {
    pid: Option<i32>,
    start: Option<u64>,
    ppid: Option<i32>,
    parent_start: Option<u64>,
}

fn keys(data: &EventData) -> Option<Keys> {
    let k = |pid: Option<i32>, start: Option<u64>, ppid: Option<i32>, ps: Option<u64>| {
        Some(Keys {
            pid,
            start,
            ppid,
            parent_start: ps,
        })
    };
    match data {
        EventData::ProcessExec(e) => k(
            Some(e.pid),
            e.process_start_time,
            Some(e.ppid),
            e.parent_start_time,
        ),
        EventData::ProcessCreate(e) => k(
            Some(e.pid),
            e.process_start_time,
            Some(e.ppid),
            e.parent_start_time,
        ),
        EventData::ProcessTerminate(e) => k(Some(e.pid), e.process_start_time, None, None),
        EventData::FileOpen(e) => k(Some(e.pid), e.process_start_time, None, None),
        EventData::NetworkConnection(e) => k(e.pid, e.process_start_time, None, None),
        EventData::DnsResolution(e) => k(e.pid, e.process_start_time, None, None),
        EventData::NetworkSocket(e) => k(Some(e.pid), None, None, None),
        EventData::FileUnlink(e) => k(Some(e.pid), None, None, None),
        EventData::FileRename(e) => k(Some(e.pid), None, None, None),
        EventData::FileChmod(e) => k(Some(e.pid), None, None, None),
        EventData::FileChown(e) => k(Some(e.pid), None, None, None),
        EventData::Mmap(e) => k(Some(e.pid), e.process_start_time, None, None),
        EventData::MemfdCreate(e) => k(Some(e.pid), e.process_start_time, None, None),
        EventData::MemoryAnomaly(e) => k(Some(e.pid), None, None, None),
        EventData::Dns(e) => k(Some(e.pid), e.process_start_time, None, None),
        EventData::PrivilegeChange(e) => k(Some(e.pid), e.process_start_time, e.ppid, None),
        EventData::ProcessAccess(e) => k(
            i32::try_from(e.source_pid).ok(),
            e.source_start_time,
            None,
            None,
        ),
        // Findings of the agent's own memory scan (`memory.memfd_exec` of the
        // memfd scenario) name the scanned process in `evidence`, read from
        // `/proc` by the agent, never from anything the process says about
        // itself. The start-up file finding names the process that wrote the
        // file, as the kernel saw it. Other findings may name a victim or an
        // actor in `pid`, so they are not attributed by it.
        EventData::Detection(d)
            if d.category == "memory" || d.rule_id == "persistence.shell_init_modified" =>
        {
            let pid = d
                .evidence
                .get("pid")
                .and_then(serde_json::Value::as_i64)
                .and_then(|p| i32::try_from(p).ok())?;
            let start = d
                .evidence
                .get("process_start_time")
                .and_then(serde_json::Value::as_u64);
            k(Some(pid), start, None, None)
        }
        _ => None,
    }
}

/// An event without a start time, matched by pid alone (review 8.6, F3).
/// - The runner's own, unreaped child: its pid cannot be reused.
/// - Any other tracked process that still exists: only if `/proc` shows the
///   tracked start time (a process that took over the pid has another).
/// - A tracked process that is gone: while the step's child is unreaped, or
///   if the event was created no later than [`PID_ONLY_SLACK_NS`] after the
///   reap and within [`PID_ONLY_GRACE`].
fn pid_only_match(active: &Active, pid: i32, created_ns: Option<u64>, now: Instant) -> bool {
    if active.live_pids.contains(&pid) {
        return true;
    }
    if !active.procs.iter().any(|p| p.pid == pid) {
        return false;
    }
    if let Some(start) = crate::telemetry::identity::process_start_time(pid) {
        return active.procs.contains(&ProcKey { pid, start });
    }
    let Some(created) = created_ns else {
        return false;
    };
    if !active.live_pids.is_empty() {
        return true;
    }
    active.pid_only_until.is_some_and(|u| now < u)
        && active
            .reaped
            .values()
            .max()
            .is_some_and(|&reaped_ns| created <= reaped_ns.saturating_add(PID_ONLY_SLACK_NS))
}

fn class_name(event: &AgentEvent) -> String {
    serde_json::to_value(&event.class)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".into())
}

/// Stamp `event` when it belongs to the running (or recently finished)
/// scenario. Never overwrites a mark and never removes one: the field can only
/// ever be set here.
pub fn stamp(event: &mut AgentEvent) {
    if event.validation.is_some() {
        // Not ours to keep: a mark can only come from this registry, so an
        // event entering the pipeline with one is dropped of it here.
        event.validation = None;
    }
    let Some(k) = keys(&event.data) else { return };
    let created_ns = event.origin.as_ref().map(|o| o.monotonic_timestamp_ns);
    let now = Instant::now();
    let mut guard = lock();
    let state = &mut *guard;
    if state.active.is_empty() {
        return;
    }
    prune(&mut state.active, now);
    for active in state.active.iter_mut().rev() {
        let mut hit = false;
        if let (Some(pid), Some(start)) = (k.pid, k.start) {
            hit = active.procs.contains(&ProcKey { pid, start });
            // A descendant: its parent is one of ours. Adopt it so its own
            // children are attributed as well.
            if !hit {
                if let (Some(ppid), Some(ps)) = (k.ppid, k.parent_start) {
                    if active.procs.contains(&ProcKey {
                        pid: ppid,
                        start: ps,
                    }) && active.procs.len() < MAX_PROCS
                    {
                        active.procs.insert(ProcKey { pid, start });
                        hit = true;
                    }
                }
            }
        } else if let Some(pid) = k.pid {
            hit = pid_only_match(active, pid, created_ns, now);
        }
        if hit {
            let class = class_name(event);
            if let Some(report) = state
                .reports
                .iter_mut()
                .find(|r| r.run_id == active.mark.run_id && r.scenario == active.mark.scenario)
            {
                report.stats.count(class.clone(), event.event_id);
            }
            active.stats.count(class, event.event_id);
            event.validation = Some(active.mark.clone());
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_schema::{EventAction, EventClass, ExecEventData, Severity};

    fn exec(pid: i32, start: Option<u64>, ppid: i32, pstart: Option<u64>) -> AgentEvent {
        let data = ExecEventData {
            pid,
            ppid,
            process_start_time: start,
            parent_start_time: pstart,
            exe: "/bin/sh".into(),
            cmdline: "sh -c :".into(),
            ..Default::default()
        };
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::new(data)),
        )
    }

    fn terminate(pid: i32, start: Option<u64>) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            EventAction::Terminate,
            Severity::Info,
            EventData::ProcessTerminate(trapd_schema::ProcessTerminateData {
                pid,
                name: "sh".into(),
                process_start_time: start,
            }),
        )
    }

    #[test]
    fn a_stop_with_a_start_time_is_matched_by_generation() {
        let _g = guard();
        assert!(arm(Uuid::new_v4(), "lnx.exec.revshell_dev_tcp", 0));
        assert!(add_child(100, 5000));
        let mut ours = terminate(100, Some(5000));
        stamp(&mut ours);
        assert!(ours.validation.is_some());
        // The PID alone would match while our child is unreaped.
        let mut other = terminate(100, Some(4000));
        stamp(&mut other);
        assert!(other.validation.is_none(), "an earlier holder of the PID");
    }

    fn guard() -> std::sync::MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        g
    }

    #[test]
    fn marks_only_the_exact_child() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.exec.revshell_dev_tcp", 0));
        assert!(add_child(100, 5000));

        let mut ours = exec(100, Some(5000), 1, Some(1));
        stamp(&mut ours);
        let mark = ours.validation.clone().expect("child is marked");
        assert_eq!(mark.run_id, run);
        assert_eq!(mark.scenario, "lnx.exec.revshell_dev_tcp");

        let mut other_pid = exec(101, Some(5000), 1, Some(1));
        stamp(&mut other_pid);
        assert!(other_pid.validation.is_none(), "different pid");

        let mut reused = exec(100, Some(9999), 1, Some(1));
        stamp(&mut reused);
        assert!(reused.validation.is_none(), "same pid, other start time");

        let stats = disarm(RETAIN).unwrap();
        assert_eq!(stats.tagged, 1);
        assert_eq!(stats.ids, vec![ours.event_id]);
    }

    #[test]
    fn descendants_are_adopted_transitively() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.a.b", 0));
        assert!(add_child(200, 10));
        let mut child = exec(201, Some(11), 200, Some(10));
        stamp(&mut child);
        assert!(child.validation.is_some());
        let mut grandchild = exec(202, Some(12), 201, Some(11));
        stamp(&mut grandchild);
        assert!(grandchild.validation.is_some());
        let mut stranger = exec(203, Some(13), 200, Some(99));
        stamp(&mut stranger);
        assert!(stranger.validation.is_none(), "parent pid reused");
    }

    /// Two pids with no process behind them: a pid-only match consults
    /// `/proc`, so test pids must not belong to a real process on this host.
    fn free_pids() -> [i32; 2] {
        let mut free = (4_000_000..4_190_000)
            .step_by(997)
            .filter(|p| !std::path::Path::new(&format!("/proc/{p}")).exists());
        [free.next().unwrap(), free.next().unwrap()]
    }

    #[test]
    fn missing_start_time_only_while_child_unreaped_or_just_reaped() {
        let _g = guard();
        let [child, other_pid] = free_pids();
        assert!(arm(Uuid::new_v4(), "lnx.a.b", 0));
        assert!(add_child(child, 1));
        let mut live = exec(child, None, 1, None);
        stamp(&mut live);
        assert!(live.validation.is_some(), "unreaped child");
        child_reaped(child);
        let mut late = exec(child, None, 1, None);
        stamp(&mut late);
        assert!(late.validation.is_some(), "within the grace window");
        let mut other = exec(other_pid, None, 1, None);
        stamp(&mut other);
        assert!(other.validation.is_none());
    }

    /// Review 8.6, F3: after the reap, a pid-only event is ours only if it was
    /// created before the pid could have been reused.
    #[test]
    fn pid_only_after_reap_needs_an_event_created_before_reuse() {
        let _g = guard();
        let [child, grandchild_pid] = free_pids();
        assert!(arm(Uuid::new_v4(), "lnx.a.b", 0));
        assert!(add_child(child, 1));
        // An adopted descendant (start time known while it ran).
        let mut grandchild = exec(grandchild_pid, Some(2), child, Some(1));
        stamp(&mut grandchild);
        assert!(grandchild.validation.is_some());
        child_reaped(child);
        let after_reuse = |pid: i32| {
            let mut e = exec(pid, None, 1, None);
            if let Some(o) = e.origin.as_mut() {
                o.monotonic_timestamp_ns = trapd_schema::runtime::runtime().monotonic_ns()
                    + PID_ONLY_SLACK_NS
                    + 1_000_000_000;
            }
            e
        };
        let mut reused = after_reuse(child);
        stamp(&mut reused);
        assert!(
            reused.validation.is_none(),
            "created after the pid was free"
        );
        let mut no_origin = exec(child, None, 1, None);
        no_origin.origin = None;
        stamp(&mut no_origin);
        assert!(no_origin.validation.is_none(), "no creation time");
        // A gone descendant's event from before the reap is still ours; one
        // created after the pid could be reused is not.
        let mut descendant = exec(grandchild_pid, None, 1, None);
        stamp(&mut descendant);
        assert!(descendant.validation.is_some(), "created before reuse");
        let mut late_descendant = after_reuse(grandchild_pid);
        stamp(&mut late_descendant);
        assert!(
            late_descendant.validation.is_none(),
            "descendant pid after reuse"
        );
    }

    #[test]
    fn incoming_marks_are_removed_and_nothing_marks_after_expiry() {
        let _g = guard();
        let mut forged = exec(1, Some(1), 0, None);
        forged.validation = Some(ValidationMark {
            run_id: Uuid::new_v4(),
            scenario: "lnx.x.y".into(),
            step: 0,
        });
        stamp(&mut forged);
        assert!(
            forged.validation.is_none(),
            "a mark never enters from outside"
        );

        assert!(arm(Uuid::new_v4(), "lnx.a.b", 0));
        assert!(add_child(400, 4));
        disarm(Duration::from_millis(0));
        std::thread::sleep(Duration::from_millis(5));
        let mut late = exec(400, Some(4), 1, None);
        stamp(&mut late);
        assert!(late.validation.is_none(), "expired");
    }

    #[test]
    fn one_scenario_at_a_time_and_bounded() {
        let _g = guard();
        assert!(arm(Uuid::new_v4(), "lnx.a.b", 0));
        assert!(!arm(Uuid::new_v4(), "lnx.a.c", 0), "second arm refused");
        assert!(!arm(Uuid::new_v4(), "BAD ID", 0));
        for i in 0..MAX_PROCS as i32 {
            assert!(add_child(1000 + i, 1));
        }
        assert!(!add_child(5000, 1), "process cap");
        disarm(RETAIN);
        assert!(
            arm(Uuid::new_v4(), "lnx.a.c", 0),
            "next scenario after disarm"
        );
    }

    fn memory_finding(category: &str, pid: i32, start: Option<u64>) -> AgentEvent {
        let mut evidence = serde_json::json!({ "pid": pid, "comm": "sleep" });
        if let Some(s) = start {
            evidence["process_start_time"] = serde_json::json!(s);
        }
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Detection,
            EventAction::Detected,
            Severity::Critical,
            EventData::Detection(Box::new(trapd_schema::DetectionData {
                rule_id: "memory.memfd_exec".into(),
                category: category.into(),
                confidence: 90,
                evidence,
                ..Default::default()
            })),
        )
    }

    #[test]
    fn memory_scan_findings_are_attributed_by_identity() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.memory.memfd_exec", 0));
        assert!(add_child(600, 60));
        let mut ours = memory_finding("memory", 600, Some(60));
        stamp(&mut ours);
        assert_eq!(ours.validation.map(|m| m.run_id), Some(run));
        let mut reused = memory_finding("memory", 600, Some(61));
        stamp(&mut reused);
        assert!(reused.validation.is_none(), "other process generation");
        let mut other = memory_finding("memory", 601, Some(60));
        stamp(&mut other);
        assert!(other.validation.is_none());
        let mut not_memory = memory_finding("credential_access", 600, Some(60));
        stamp(&mut not_memory);
        assert!(not_memory.validation.is_none(), "only memory-scan findings");
    }

    #[test]
    fn startup_file_findings_are_attributed_to_the_writer() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.persistence.startup_file", 0));
        assert!(add_child(600, 60));
        let finding = |rule: &str, pid, start| {
            let mut e = memory_finding("persistence", pid, Some(start));
            if let EventData::Detection(d) = &mut e.data {
                d.rule_id = rule.into();
            }
            stamp(&mut e);
            e.validation.map(|m| m.run_id)
        };
        let rule = "persistence.shell_init_modified";
        assert_eq!(finding(rule, 600, 60), Some(run));
        assert_eq!(finding(rule, 600, 61), None, "other process generation");
        assert_eq!(finding(rule, 601, 60), None, "other process");
        assert_eq!(finding("persistence.other", 600, 60), None, "other finding");
    }

    #[test]
    fn late_events_of_a_finished_scenario_still_count() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.a.b", 0));
        assert!(add_child(500, 5));
        disarm(RETAIN);
        let mut late = exec(500, Some(5), 1, None);
        stamp(&mut late);
        assert!(late.validation.is_some());
        assert_eq!(stats_for(run, "lnx.a.b").unwrap().tagged, 1);
    }

    /// A multi-step scenario arms one entry per step; the report counts all
    /// of them, not only the first step's.
    #[test]
    fn stats_sum_every_step_of_a_scenario() {
        let _g = guard();
        let run = Uuid::new_v4();
        let id = "lnx.exec.staged_download_exec";
        assert!(arm(run, id, 0));
        assert!(add_child(800, 80));
        let mut first = exec(800, Some(80), 1, None);
        stamp(&mut first);
        disarm(RETAIN);
        assert!(arm(run, id, 1));
        assert!(add_child(801, 81));
        let mut second = exec(801, Some(81), 1, None);
        stamp(&mut second);
        let mut second_child = exec(802, Some(82), 801, Some(81));
        stamp(&mut second_child);
        disarm(RETAIN);
        let stats = stats_for(run, id).unwrap();
        assert_eq!(stats.tagged, 3);
        assert_eq!(stats.by_class.get("process"), Some(&3));
        assert_eq!(
            stats.ids,
            vec![first.event_id, second.event_id, second_child.event_id]
        );
    }

    /// A run longer than `RETAIN` (the memfd step alone waits for a memory
    /// sweep): an early scenario's attribution expires, its report statistics
    /// stay until the report is assembled.
    #[test]
    fn report_stats_outlive_attribution_until_the_run_is_forgotten() {
        let _g = guard();
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.a.b", 0));
        assert!(add_child(900, 90));
        let mut ours = exec(900, Some(90), 1, None);
        stamp(&mut ours);
        disarm(Duration::from_millis(0));
        std::thread::sleep(Duration::from_millis(5));
        // A later scenario prunes the expired entry.
        assert!(arm(run, "lnx.a.c", 0));
        disarm(Duration::from_millis(0));
        let mut late = exec(900, Some(90), 1, None);
        stamp(&mut late);
        assert!(late.validation.is_none(), "attribution expired as before");
        let stats = stats_for(run, "lnx.a.b").expect("kept for the report");
        assert_eq!(stats.tagged, 1);
        assert_eq!(stats.ids, vec![ours.event_id]);
        forget_run(run);
        assert!(stats_for(run, "lnx.a.b").is_none());
        assert!(stats_for(run, "lnx.a.c").is_none());
    }

    #[test]
    fn report_stats_are_bounded() {
        let _g = guard();
        let first = Uuid::new_v4();
        assert!(arm(first, "lnx.a.b", 0));
        disarm(RETAIN);
        for _ in 0..MAX_REPORTS {
            assert!(arm(Uuid::new_v4(), "lnx.a.b", 0));
            disarm(RETAIN);
        }
        assert!(stats_for(first, "lnx.a.b").is_none(), "oldest dropped");
        assert_eq!(lock().reports.len(), MAX_REPORTS);
    }

    /// The eBPF `connect(2)` event (`NetworkSocket`) carries no start time:
    /// `lnx.ioc.test_indicator` relies on the pid of its own, unreaped bash.
    #[test]
    fn connect_events_of_the_step_are_marked_by_pid() {
        let _g = guard();
        let connect = |pid: i32| {
            AgentEvent::new(
                "a".into(),
                "h".into(),
                EventClass::Network,
                EventAction::Connection,
                Severity::Info,
                EventData::NetworkSocket(trapd_schema::NetworkSocketData {
                    pid,
                    uid: 0,
                    gid: 0,
                    username: "root".into(),
                    comm: "bash".into(),
                    op: "connect".into(),
                    family: "ipv4".into(),
                    addr: "127.77.77.77".into(),
                    port: 9,
                    process_start_time: None,
                }),
            )
        };
        let run = Uuid::new_v4();
        assert!(arm(run, "lnx.ioc.test_indicator", 0));
        assert!(add_child(700, 70));
        let mut ours = connect(700);
        stamp(&mut ours);
        assert_eq!(ours.validation.map(|m| m.run_id), Some(run));
        let mut other = connect(701);
        stamp(&mut other);
        assert!(other.validation.is_none(), "another process");
        assert_eq!(
            stats_for(run, "lnx.ioc.test_indicator")
                .unwrap()
                .by_class
                .get("network"),
            Some(&1)
        );
    }
}
