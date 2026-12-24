use super::*;
use crate::schema::{EventAction, FileOpenData, Severity};

const START: u64 = 5000;

fn at(ms: u64) -> Instant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_millis(ms)
}

fn event(class: EventClass, action: EventAction, data: EventData, ns: u64) -> AgentEvent {
    let mut e = AgentEvent::new("a".into(), "h".into(), class, action, Severity::Info, data);
    e.origin.as_mut().unwrap().monotonic_timestamp_ns = ns;
    e
}

fn fork(parent: i32, child: i32, start: Option<u64>, ns: u64) -> AgentEvent {
    let data = serde_json::json!({
        "parent_pid": parent, "child_pid": child, "parent_comm": "systemd",
        "child_comm": "systemd", "process_start_time": start,
        "parent_start_time": 7, "thread": false,
    });
    event(
        EventClass::Process,
        EventAction::Fork,
        EventData::Fork(serde_json::from_value(data).unwrap()),
        ns,
    )
}

fn thread(parent: i32, tid: i32) -> AgentEvent {
    let mut e = fork(parent, tid, None, 1);
    if let EventData::Fork(d) = &mut e.data {
        d.thread = Some(true);
    }
    e
}

fn exec(pid: i32, ppid: i32, start: Option<u64>, ns: u64) -> AgentEvent {
    let data = serde_json::json!({
        "pid": pid, "ppid": ppid, "uid": 0, "gid": 0, "username": "root", "comm": "sh",
        "exe": "/bin/sh", "cmdline": "sh", "cwd": "/", "process_start_time": start,
    });
    event(
        EventClass::Process,
        EventAction::Exec,
        EventData::ProcessExec(Box::new(serde_json::from_value(data).unwrap())),
        ns,
    )
}

fn open(pid: i32) -> AgentEvent {
    let data: FileOpenData = serde_json::from_value(serde_json::json!({
        "pid": pid, "uid": 0, "gid": 0, "username": "root", "comm": "x", "path": "/etc/x", "flags": 1,
    }))
    .unwrap();
    event(
        EventClass::Filesystem,
        EventAction::Open,
        EventData::FileOpen(data),
        1,
    )
}

fn feed(f: &mut ForkFolder, e: AgentEvent, ms: u64) -> Vec<AgentEvent> {
    let mut out = Vec::new();
    f.process(e, at(ms), &mut out);
    out
}

fn due(f: &mut ForkFolder, ms: u64) -> Vec<AgentEvent> {
    let mut out = Vec::new();
    f.flush_due(at(ms), &mut out);
    out
}

fn kinds(events: &[AgentEvent]) -> Vec<&'static str> {
    events
        .iter()
        .map(|e| match e.data {
            EventData::Fork(_) => "fork",
            EventData::ProcessExec(_) => "exec",
            _ => "other",
        })
        .collect()
}

fn exec_data(e: &AgentEvent) -> &ExecEventData {
    match &e.data {
        EventData::ProcessExec(d) => d,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_exec_of_a_slow_service_start_tells_the_fork() {
    let mut f = ForkFolder::default();
    let forked = fork(1, 40, Some(START), 100);
    let time = forked.timestamp;
    assert!(feed(&mut f, forked, 0).is_empty());
    let out = feed(&mut f, exec(40, 1, Some(START), 200), 554);
    assert_eq!(kinds(&out), ["exec"]);
    let d = exec_data(&out[0]);
    let origin = d.fork.as_ref().unwrap();
    assert_eq!((origin.parent_pid, origin.parent_start_time), (1, Some(7)));
    assert_eq!(
        (origin.parent_comm.as_str(), origin.forked_at),
        ("systemd", time)
    );
    assert_eq!((d.ppid, d.parent_start_time), (1, Some(7)));
    // What it does later needs no fork, and a second exec takes nothing over.
    assert_eq!(kinds(&feed(&mut f, open(40), 600)), ["other"]);
    let again = feed(&mut f, exec(40, 1, Some(START), 300), 700);
    assert!(exec_data(&again[0]).fork.is_none());
    assert!(due(&mut f, 10_000).is_empty());
    assert_eq!(f.next_deadline(), None);
}

#[test]
fn an_exec_that_does_not_name_the_creator_does_not_fold() {
    // Gone before /proc was read; adopted by init; the parent's PID reused.
    let mut reused = exec(40, 30, Some(START), 200);
    if let EventData::ProcessExec(d) = &mut reused.data {
        d.parent_start_time = Some(8);
    }
    for execed in [
        exec(40, 0, Some(START), 200),
        exec(40, 1, Some(START), 200),
        reused,
    ] {
        let mut f = ForkFolder::default();
        feed(&mut f, fork(30, 40, Some(START), 100), 0);
        let out = feed(&mut f, execed, 1);
        assert_eq!(kinds(&out), ["fork", "exec"]);
        assert!(exec_data(&out[1]).fork.is_none());
    }
}

#[test]
fn an_act_delivered_before_the_fork_keeps_the_fork() {
    let mut f = ForkFolder::default();
    feed(&mut f, open(40), 0);
    let out = feed(&mut f, fork(1, 40, Some(START), 100), 1);
    assert_eq!(kinds(&out), ["fork"]);
    // An act of long ago was another process with the PID.
    let mut f = ForkFolder::default();
    feed(&mut f, open(40), 0);
    assert!(feed(&mut f, fork(1, 40, Some(START), 100), 3_001).is_empty());
}

#[test]
fn the_memory_of_acts_is_bounded() {
    let mut f = ForkFolder::default();
    for i in 0..3 * ACTED_CAP {
        feed(&mut f, open(i32::try_from(i).unwrap()), 0);
        assert!(f.acted.len() <= ACTED_CAP && f.acted_order.len() <= ACTED_CAP);
    }
    // One busy process does not push the others out.
    let mut f = ForkFolder::default();
    feed(&mut f, open(40), 0);
    for _ in 0..2 * ACTED_CAP {
        feed(&mut f, open(41), 10);
    }
    assert_eq!(f.acted.len(), 2);
}

/// Fill the budget for single events.
fn spend_the_budget(f: &mut ForkFolder) {
    for i in 0..SINGLES as i32 {
        feed(f, fork(9, 1000 + i, Some(START), 100), 0);
    }
    assert_eq!(due(f, 3_000).len(), SINGLES as usize);
}

#[test]
fn a_late_act_beyond_the_budget_still_brings_the_fork() {
    let mut f = ForkFolder::default();
    spend_the_budget(&mut f);
    feed(&mut f, fork(9, 40, Some(START), 100), 3_000);
    assert!(due(&mut f, 6_000).is_empty());
    assert_eq!(kinds(&feed(&mut f, open(40), 7_000)), ["fork", "other"]);
    // A quiet one is summed up after the extra time.
    feed(&mut f, fork(9, 41, Some(START), 100), 7_000);
    assert!(due(&mut f, 10_000).is_empty());
    assert!(due(&mut f, 23_000).is_empty());
    assert!(f.held.is_empty());
    assert_eq!(stands_for(&due(&mut f, 70_000)), 1);
}

#[test]
fn only_a_proven_identity_folds() {
    // The PID was reused: another start time, or one side does not know it.
    for (forked, execed) in [
        (Some(START), Some(START + 1)),
        (Some(START), None),
        (None, Some(START)),
        (None, None),
    ] {
        let mut f = ForkFolder::default();
        let mut out = feed(&mut f, fork(1, 40, forked, 100), 0);
        out.extend(feed(&mut f, exec(40, 1, execed, 200), 1));
        assert_eq!(kinds(&out), ["fork", "exec"], "{forked:?} {execed:?}");
        assert!(exec_data(&out[1]).fork.is_none());
    }
}

#[test]
fn a_child_that_acts_first_is_announced_first() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    assert_eq!(kinds(&feed(&mut f, open(40), 1)), ["fork", "other"]);
    let out = feed(&mut f, exec(40, 1, Some(START), 200), 2);
    assert!(exec_data(&out[0]).fork.is_none(), "the fork was sent");
}

#[test]
fn a_grandchild_brings_its_parent_out() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    assert_eq!(
        kinds(&feed(&mut f, fork(40, 41, Some(START), 150), 1)),
        ["fork"]
    );
    // The same when the exec overtook the record of the second fork.
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    assert_eq!(
        kinds(&feed(&mut f, exec(40, 1, Some(START), 200), 1)),
        ["exec"]
    );
    assert_eq!(
        kinds(&feed(&mut f, fork(40, 41, Some(START), 150), 2)),
        ["fork"]
    );
    // A fork after the exec needs nothing.
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    feed(&mut f, exec(40, 1, Some(START), 200), 1);
    assert!(feed(&mut f, fork(40, 41, Some(START), 250), 2).is_empty());
}

#[test]
fn a_fork_without_exec_is_sent_when_its_time_is_up() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    assert_eq!(f.next_deadline(), Some(at(0) + HOLD));
    assert!(due(&mut f, 2_999).is_empty());
    let out = due(&mut f, 3_000);
    assert_eq!(kinds(&out), ["fork"]);
    assert!(out[0].validation.is_none());
    assert_eq!(f.next_deadline(), None);
}

#[test]
fn an_exec_that_may_still_fail_does_not_fold() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    let mut entry = exec(40, 1, Some(START), 200);
    if let EventData::ProcessExec(d) = &mut entry.data {
        d.ld_preload = Some("x.so".into());
    }
    assert_eq!(kinds(&feed(&mut f, entry, 1)), ["fork", "exec"]);
}

#[test]
fn a_finding_comes_after_every_held_fork() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    feed(&mut f, fork(1, 41, Some(START), 100), 0);
    let finding = event(
        EventClass::Detection,
        EventAction::Detected,
        EventData::Detection(Box::default()),
        1,
    );
    assert_eq!(kinds(&feed(&mut f, finding, 1)), ["fork", "fork", "other"]);
}

fn stands_for(events: &[AgentEvent]) -> u64 {
    events
        .iter()
        .map(|e| match &e.data {
            EventData::Fork(d) => 1 + d.suppressed_repeats.unwrap_or(0),
            _ => 0,
        })
        .sum()
}

#[test]
fn a_fork_bomb_is_bounded_and_every_fork_is_accounted_for() {
    let mut f = ForkFolder::default();
    let total = 20_000;
    let mut out = Vec::new();
    for i in 0..total {
        out.extend(feed(
            &mut f,
            fork(9, 100 + i, Some(START), 100),
            u64::try_from(i).unwrap() / 20,
        ));
        assert!(f.held.len() <= HELD_CAP && f.queue.len() <= 2 * HELD_CAP);
    }
    assert!(!out.is_empty(), "it shows while it runs");
    out.extend(due(&mut f, 10_000));
    out.extend(due(&mut f, 25_000));
    out.extend(due(&mut f, 80_000));
    assert_eq!(stands_for(&out), total as u64);
    assert!(out.len() <= SINGLES as usize + 2, "{} events", out.len());
    assert_eq!(f.next_deadline(), None);
}

#[test]
fn threads_are_summed_up_apart_from_processes() {
    let mut f = ForkFolder::default();
    for i in 0..50 {
        assert!(feed(&mut f, thread(9, 100 + i), 0).is_empty());
    }
    let out = due(&mut f, 60_000);
    assert_eq!((out.len(), stands_for(&out)), (1, 50));
}

#[test]
fn many_names_do_not_grow_the_state() {
    let mut f = ForkFolder::default();
    let mut out = Vec::new();
    for i in 0..1000 {
        let mut e = thread(9, 100 + i);
        if let EventData::Fork(d) = &mut e.data {
            d.parent_comm = format!("n{i}");
        }
        out.extend(feed(&mut f, e, 0));
        assert!(f.groups.len() <= GROUPS_CAP);
    }
    f.flush_all(&mut out);
    assert_eq!(stands_for(&out), 1000);
}

#[test]
fn an_orderly_stop_sends_what_is_held() {
    let mut f = ForkFolder::default();
    feed(&mut f, fork(1, 40, Some(START), 100), 0);
    feed(&mut f, thread(9, 41), 0);
    feed(&mut f, fork(1, 42, Some(START), 100), 0);
    feed(&mut f, exec(42, 1, Some(START), 200), 1);
    let mut out = Vec::new();
    f.flush_all(&mut out);
    assert_eq!(kinds(&out), ["fork", "fork"]);
    assert!(f.held.is_empty() && f.groups.is_empty());
}

#[test]
fn switched_off_nothing_changes() {
    let mut r = super::super::Reducer::new(&super::super::Settings::default());
    let batch = vec![fork(1, 40, Some(START), 1), exec(40, 1, Some(START), 2)];
    let ids: Vec<_> = batch.iter().map(|e| e.event_id).collect();
    let out = r.process(batch, at(0));
    assert_eq!(out.iter().map(|e| e.event_id).collect::<Vec<_>>(), ids);
    assert_eq!(r.next_deadline(), None);
    assert!(r.flush_all().is_empty());
}

#[test]
fn children_that_act_leave_the_budget_to_the_quiet_ones() {
    let mut f = ForkFolder::default();
    for i in 0..2 * SINGLES as i32 {
        feed(&mut f, fork(1, 1000 + i, Some(START), 1), 0);
        assert_eq!(feed(&mut f, open(1000 + i), 0).len(), 2);
    }
    feed(&mut f, fork(1, 40, Some(START), 1), 1);
    feed(&mut f, fork(1, 41, Some(START), 1), 1);
    assert_eq!(due(&mut f, 3_001).len(), 2, "both named");
}

#[test]
fn a_new_minute_sends_what_waits_but_not_what_an_exec_tells() {
    let mut f = ForkFolder::default();
    feed(&mut f, thread(1, 90), 0);
    feed(&mut f, thread(1, 91), 0);
    feed(&mut f, fork(1, 10, Some(START), 1), 0);
    feed(&mut f, exec(10, 1, Some(START), 2), 1);
    feed(&mut f, fork(1, 11, Some(START), 1), 2);
    let mut out = Vec::new();
    f.new_minute(Duration::from_secs(60), at(3), &mut out);
    let children: Vec<i32> = out.iter().map(|e| fork_of(e).unwrap().child_pid).collect();
    assert_eq!(children, [91, 11]);
    // The exec of the one that was sent carries nothing twice.
    let late = feed(&mut f, exec(11, 1, Some(START), 2), 4);
    assert!(matches!(&late[0].data, EventData::ProcessExec(d) if d.fork.is_none()));
    assert!(due(&mut f, 3_000).is_empty(), "told by the exec");
}
