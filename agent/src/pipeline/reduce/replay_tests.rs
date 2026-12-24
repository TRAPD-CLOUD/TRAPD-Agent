//! Replays a recorded run through the stage, switched on and off, and compares
//! what can be found out from the events on either side.
//!
//! The recording (`tests/fixtures/event-volume/README.md`) mixes everyday work with
//! attack steps. Two things are compared:
//!
//! * **file findings**: `fs_rules::classify` on the `open` and `unlink`
//!   events, which is a detection that needs path, access and actor;
//! * **who did it**: for every event that acts, the chain of ancestors that the
//!   process events *before* it yield: newest create, fork or exec row of the PID
//!   that is not younger than the act.
//!
//! The backend's own rules are in another repository and are not run here.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{Reducer, Settings};
use crate::schema::{AgentEvent, EventData};
use trapd_detection::fs_rules::{change_from_open_flags, classify, FileChange};

const RECORDING: &str = include_str!("../../../tests/fixtures/event-volume/linux-mixed.ndjson");

fn recording() -> Vec<AgentEvent> {
    parse(RECORDING)
}

/// `EventData` is untagged, and an `open` would be read back as the older payload
/// that has a `path` only, so the payload is read by the action.
fn parse(ndjson: &str) -> Vec<AgentEvent> {
    ndjson
        .lines()
        .map(|line| {
            let raw: serde_json::Value = serde_json::from_str(line).unwrap();
            let data = &raw["data"];
            let mut event: AgentEvent =
                serde_json::from_value(raw.clone()).unwrap_or_else(|e| panic!("{e}: {line}"));
            event.data = match raw["action"].as_str().unwrap() {
                "fork" => EventData::Fork(read(data)),
                "exec" => EventData::ProcessExec(Box::new(read(data))),
                "open" => EventData::FileOpen(read(data)),
                "unlink" => EventData::FileUnlink(read(data)),
                "chmod" => EventData::FileChmod(read(data)),
                "rename" => EventData::FileRename(read(data)),
                _ => event.data,
            };
            event
        })
        .collect()
}

fn read<T: serde::de::DeserializeOwned>(data: &serde_json::Value) -> T {
    serde_json::from_value(data.clone()).unwrap_or_else(|e| panic!("{e}: {data}"))
}

/// Feed the events at the pace they were recorded, with the flushes between.
fn replay(events: Vec<AgentEvent>, settings: &Settings) -> Vec<AgentEvent> {
    let mut reducer = Reducer::new(settings);
    let (base, first) = (Instant::now(), events[0].timestamp);
    let mut out = Vec::new();
    for event in events {
        let passed = (event.timestamp - first).to_std().unwrap_or(Duration::ZERO);
        let now = base + passed;
        while let Some(due) = reducer.next_deadline().filter(|due| *due <= now) {
            out.extend(reducer.flush_due(due));
        }
        out.extend(reducer.process(vec![event], now));
    }
    out.extend(reducer.flush_all());
    out
}

fn kind(e: &AgentEvent) -> String {
    let word = |v: serde_json::Value| v.as_str().unwrap().to_string();
    format!(
        "{}/{}",
        word(serde_json::to_value(&e.class).unwrap()),
        word(serde_json::to_value(&e.action).unwrap())
    )
}

fn per_kind(events: &[AgentEvent]) -> BTreeMap<String, usize> {
    let mut n = BTreeMap::new();
    for e in events {
        *n.entry(kind(e)).or_default() += 1;
    }
    n
}

/// Rule, path and process of every file finding.
fn findings(events: &[AgentEvent]) -> Vec<(String, String, i32)> {
    let mut found: Vec<_> = events
        .iter()
        .filter_map(|e| {
            let (path, change, exe, pid) = match &e.data {
                EventData::FileOpen(d) => {
                    (&d.path, change_from_open_flags(d.flags)?, &d.exe, d.pid)
                }
                EventData::FileUnlink(d) => (&d.path, FileChange::Unlink, &d.exe, d.pid),
                _ => return None,
            };
            let hit = classify(path, change, exe.as_deref())?;
            Some((hit.rule_id.to_string(), path.clone(), pid))
        })
        .collect();
    found.sort();
    found
}

/// PID, parent and time of a process row.
fn row(e: &AgentEvent) -> Option<(i32, i32)> {
    match &e.data {
        EventData::ProcessCreate(d) => Some((d.pid, d.ppid)),
        EventData::ProcessExec(d) => Some((d.pid, d.ppid)),
        EventData::Fork(d) if d.thread != Some(true) => Some((d.child_pid, d.parent_pid)),
        _ => None,
    }
}

fn chain(events: &[AgentEvent], mut pid: i32, act: &AgentEvent) -> Vec<i32> {
    let mut found = vec![pid];
    let mut until = act.timestamp;
    while let Some((at, parent)) = events
        .iter()
        .filter(|e| e.timestamp <= until)
        .filter_map(|e| Some((e.timestamp, row(e)?)))
        .filter(|(_, (p, _))| *p == pid)
        .max_by_key(|(at, _)| *at)
        .map(|(at, (_, parent))| (at, parent))
    {
        found.push(parent);
        if found.len() > 16 {
            break;
        }
        (pid, until) = (parent, at);
    }
    found
}

/// The chain behind everything that is not a fork, by event.
fn chains(events: &[AgentEvent]) -> BTreeMap<String, Vec<i32>> {
    events
        .iter()
        .filter_map(|e| {
            let pid = match &e.data {
                EventData::ProcessExec(d) => d.pid,
                EventData::FileOpen(d) => d.pid,
                EventData::FileUnlink(d) => d.pid,
                EventData::FileChmod(d) => d.pid,
                _ => return None,
            };
            Some((e.event_id.to_string(), chain(events, pid, e)))
        })
        .collect()
}

fn report(name: &str, off: &[AgentEvent], on: &[AgentEvent]) {
    let after = per_kind(on);
    println!("{name}: {} -> {} events", off.len(), on.len());
    for (kind, before) in per_kind(off) {
        println!("  {kind}: {before} -> {}", after.get(&kind).unwrap_or(&0));
    }
}

/// How many forks the events tell about, on their own or by another event.
fn forks_told(events: &[AgentEvent]) -> u64 {
    events
        .iter()
        .map(|e| match &e.data {
            EventData::Fork(d) => 1 + d.suppressed_repeats.unwrap_or(0),
            EventData::ProcessExec(d) => u64::from(d.fork.is_some()),
            _ => 0,
        })
        .sum()
}

#[test]
fn folded_forks_lose_no_finding_and_no_ancestor() {
    let off = replay(recording(), &Settings::default());
    let on = replay(
        recording(),
        &Settings {
            forks: true,
            ..Default::default()
        },
    );
    report("TRAPD_FOLD_FORKS", &off, &on);
    assert_eq!(off.len(), recording().len(), "off means untouched");
    // .bashrc and profile.d written, .bash_history emptied and removed.
    assert_eq!(findings(&off).len(), 4, "{:?}", findings(&off));
    assert_eq!(findings(&off), findings(&on));
    let (before, after) = (chains(&off), chains(&on));
    assert!(before.values().any(|c| c.len() >= 3));
    assert_eq!(before, after);
    assert_eq!(forks_told(&off), forks_told(&on), "every fork is told");
    let forks = |e: &[AgentEvent]| per_kind(e)["process/fork"];
    assert!(forks(&on) * 2 < forks(&off), "worth a switch");
}

/// Events sent after one of a later minute.
fn late_for_their_minute(events: &[AgentEvent]) -> usize {
    let mut newest = i64::MIN;
    let mut late = 0;
    for e in events {
        let minute = e.timestamp.timestamp().div_euclid(60);
        late += usize::from(minute < newest);
        newest = newest.max(minute);
    }
    late
}

/// Wherever the minute ends within the recording, nothing of it comes after it.
fn keeps_the_minutes(settings: &Settings) {
    let events = recording();
    let first = events[0].timestamp;
    let length = (events[events.len() - 1].timestamp - first).num_milliseconds();
    let mut turned = 0;
    for step in 1..20 {
        // The minute ends after `step` twentieths of the recording.
        let end = first + chrono::Duration::milliseconds(length * step / 20);
        let shift =
            chrono::Duration::milliseconds(60_000 - end.timestamp_millis().rem_euclid(60_000));
        let mut shifted = events.clone();
        for e in &mut shifted {
            e.timestamp += shift;
        }
        let on = replay(shifted.clone(), settings);
        assert!(
            late_for_their_minute(&on) <= late_for_their_minute(&shifted),
            "step {step}"
        );
        assert_eq!(forks_told(&shifted), forks_told(&on));
        assert_eq!(opens_told(&shifted), opens_told(&on));
        assert_eq!(findings(&shifted), findings(&on));
        turned += usize::from(on.len() < shifted.len());
    }
    assert_eq!(turned, 19, "still reduces");
}

#[test]
fn folded_forks_stay_in_their_minute() {
    keeps_the_minutes(&Settings {
        forks: true,
        ..Default::default()
    });
}

/// Fork and file events come from separate kernel buffers, so a child's act can be
/// delivered in front of its fork.
#[test]
fn a_fork_delivered_late_loses_no_ancestor() {
    let mut events = recording();
    let mut swapped = 0;
    for i in 1..events.len() {
        let EventData::Fork(fork) = &events[i - 1].data else {
            continue;
        };
        if matches!(&events[i].data, EventData::FileOpen(d) if d.pid == fork.child_pid) {
            events.swap(i - 1, i);
            swapped += 1;
        }
    }
    assert!(swapped >= 5, "{swapped} pairs");
    let settings = Settings {
        forks: true,
        ..Default::default()
    };
    let on = replay(events.clone(), &settings);
    assert_eq!(chains(&events), chains(&on));
}

/// Opens the events tell about, single or counted.
fn opens_told(events: &[AgentEvent]) -> u64 {
    events
        .iter()
        .map(|e| match &e.data {
            EventData::FileOpen(d) => 1 + d.suppressed_repeats.unwrap_or(0),
            _ => 0,
        })
        .sum()
}

#[test]
fn counted_opens_lose_no_finding() {
    let off = replay(recording(), &Settings::default());
    let on = replay(
        recording(),
        &Settings {
            opens: true,
            ..Default::default()
        },
    );
    report("TRAPD_FOLD_OPENS", &off, &on);
    assert_eq!(findings(&off), findings(&on));
    assert_eq!(opens_told(&off), opens_told(&on), "every open is told");
    let opens = |e: &[AgentEvent]| per_kind(e)["filesystem/open"];
    assert!(opens(&on) * 3 < opens(&off), "worth a switch");
    // Every attack step of the recording is still there as itself.
    for path in [
        "/etc/cron.d/zz-probe",
        "/etc/systemd/system/zz-probe.service",
        "/etc/profile.d/zz-probe.sh",
        "/etc/ld.so.preload",
        "/tmp/wl3/home/probe/.bashrc",
        "/tmp/wl3/home/probe/.ssh/authorized_keys",
        "/tmp/wl3/home/probe/.config/autostart/p.desktop",
        "/tmp/wl3/home/probe/.bash_history",
        "/tmp/.zz-probe",
        "crontabs/tmp.1",
    ] {
        let single = |e: &AgentEvent| matches!(&e.data, EventData::FileOpen(d) if d.path == path);
        assert!(off.iter().any(single), "{path} is not in the recording");
        assert!(on.iter().any(single), "{path} was counted away");
    }
}

#[test]
fn both_switches_together_lose_nothing() {
    let off = replay(recording(), &Settings::default());
    let both = Settings {
        forks: true,
        opens: true,
        ..Default::default()
    };
    let on = replay(recording(), &both);
    report("both", &off, &on);
    assert_eq!(findings(&off), findings(&on));
    assert_eq!(opens_told(&off), opens_told(&on));
    assert_eq!(forks_told(&off), forks_told(&on));
    // Every act that is still sent has the ancestors it had.
    let before = chains(&off);
    for (event, chain) in chains(&on) {
        assert_eq!(before[&event], chain, "{event}");
    }
}

#[test]
fn both_switches_keep_the_minutes() {
    keeps_the_minutes(&Settings {
        forks: true,
        opens: true,
        ..Default::default()
    });
}

/// Reduce any recording, to run the outcome through the backend's rules:
/// `TRAPD_REPLAY_IN=x.ndjson TRAPD_REPLAY_OUT=y.ndjson TRAPD_FOLD_FORKS=1
/// cargo test -p trapd-agent -- --ignored reduce_a_recording`.
#[test]
#[ignore = "a tool, needs TRAPD_REPLAY_IN and TRAPD_REPLAY_OUT"]
fn reduce_a_recording() {
    let var = |name| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let off = parse(&std::fs::read_to_string(var("TRAPD_REPLAY_IN")).unwrap());
    let on = replay(off.clone(), &Settings::from_env());
    report("reduced", &off, &on);
    let lines: Vec<_> = on
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    std::fs::write(var("TRAPD_REPLAY_OUT"), lines.join("\n") + "\n").unwrap();
}
