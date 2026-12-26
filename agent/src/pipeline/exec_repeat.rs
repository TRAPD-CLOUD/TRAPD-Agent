//! Aggregation of identical exec events while the pipeline channel is under
//! pressure (finding `exec-flood-drops`).
//!
//! Exec events are never bulk, so a tight loop of a benign binary
//! (`for i in $(seq 30000); do /bin/true; done`) filled the whole
//! collector->consumer channel with identical execs. Everything else arriving
//! during the flood — the attacker's real payload exec, honeytoken hits,
//! self-protection events — was then dropped as `userspace_channel_full`.
//!
//! While the channel has less than half of its slots free, an exec whose key
//! `(exe, cmdline, ppid, uid)` was already emitted [`PASS_PER_WINDOW`] times
//! in the current window is folded into a counter instead of taking a slot.
//! The next emitted exec for that key carries the count as
//! `suppressed_repeats`, and every folded event is counted as
//! `exec_repeat_folded` (it already holds a sequence number), so the loss stays visible to the backend's
//! telemetry-loss signal. Execs with a new key are never folded, which keeps
//! the channel available for the event the flood tries to hide.
//!
//! Limitation: a flood that varies the command line per exec produces a new
//! key every time and is not folded. It waits in the overflow
//! ([`super::overflow`]) and, when that is full, displaces itself.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::schema::{AgentEvent, EventData};

/// Identical execs that always pass per key and window.
pub const PASS_PER_WINDOW: u32 = 8;
/// Length of an aggregation window.
pub const WINDOW: Duration = Duration::from_secs(1);
/// Bound on tracked keys; when exceeded, those that are not being folded are
/// forgotten, so a key-churning flood cannot grow memory.
pub const MAX_KEYS: usize = 4096;

#[derive(Hash, PartialEq, Eq, Clone)]
struct Key {
    exe: String,
    cmdline: String,
    ppid: i32,
    uid: u32,
}

#[derive(Default)]
struct Entry {
    passed_in_window: u32,
    window_start: Option<Instant>,
    /// Folded since the last emitted event for this key.
    pending: u64,
}

#[derive(Default)]
pub struct ExecRepeatGate {
    entries: HashMap<Key, Entry>,
}

/// Outcome of [`ExecRepeatGate::check`].
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Emit,
    Fold,
}

impl ExecRepeatGate {
    /// Decide whether `event` is emitted or folded. On `Emit`, pending folded
    /// repeats for the key are attached to the event as `suppressed_repeats`.
    pub fn check(&mut self, event: &mut AgentEvent, under_pressure: bool, now: Instant) -> Verdict {
        let EventData::ProcessExec(exec) = &mut event.data else {
            return Verdict::Emit;
        };
        let key = Key {
            exe: exec.exe.clone(),
            cmdline: exec.cmdline.clone(),
            ppid: exec.ppid,
            uid: exec.uid,
        };
        if self.entries.len() >= MAX_KEYS && !self.entries.contains_key(&key) {
            // Pending counts of evicted keys were already counted as
            // exec_repeat_folded; only the per-key annotation is lost.
            // Keys that are being folded stay: otherwise a second flood that
            // varies its command line would end the folding of the first.
            self.entries.retain(|_, e| {
                e.passed_in_window >= PASS_PER_WINDOW
                    && e.window_start
                        .is_some_and(|start| now.duration_since(start) < WINDOW)
            });
            if self.entries.len() >= MAX_KEYS {
                self.entries.clear();
            }
        }
        let entry = self.entries.entry(key).or_default();
        let fresh = entry
            .window_start
            .is_none_or(|start| now.duration_since(start) >= WINDOW);
        if fresh {
            entry.window_start = Some(now);
            entry.passed_in_window = 0;
        }
        if under_pressure && entry.passed_in_window >= PASS_PER_WINDOW {
            entry.pending += 1;
            return Verdict::Fold;
        }
        entry.passed_in_window += 1;
        if entry.pending > 0 {
            exec.suppressed_repeats = Some(entry.pending);
            entry.pending = 0;
        }
        Verdict::Emit
    }
}

#[cfg(not(test))]
static GATE: Mutex<Option<ExecRepeatGate>> = Mutex::new(None);

// One per test thread, so that tests that run at the same time do not fold or
// evict each other's events.
#[cfg(test)]
thread_local! {
    static GATE: Mutex<Option<ExecRepeatGate>> = const { Mutex::new(None) };
}

/// Process-wide gate used by [`super::try_emit`].
pub fn check_global(event: &mut AgentEvent, under_pressure: bool) -> Verdict {
    if !matches!(event.data, EventData::ProcessExec(_)) {
        return Verdict::Emit;
    }
    #[cfg(not(test))]
    return check_in(&GATE, event, under_pressure);
    #[cfg(test)]
    GATE.with(|gate| check_in(gate, event, under_pressure))
}

fn check_in(
    gate: &Mutex<Option<ExecRepeatGate>>,
    event: &mut AgentEvent,
    under_pressure: bool,
) -> Verdict {
    let Ok(mut guard) = gate.lock() else {
        return Verdict::Emit;
    };
    guard
        .get_or_insert_with(ExecRepeatGate::default)
        .check(event, under_pressure, Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventAction, EventClass, ExecEventData, Severity};

    fn exec(exe: &str, cmdline: &str, ppid: i32) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::new(ExecEventData {
                pid: 1,
                ppid,
                uid: 1000,
                exe: exe.into(),
                cmdline: cmdline.into(),
                ..Default::default()
            })),
        )
    }

    fn repeats(e: &AgentEvent) -> Option<u64> {
        match &e.data {
            EventData::ProcessExec(x) => x.suppressed_repeats,
            _ => None,
        }
    }

    #[test]
    fn a_flood_of_new_keys_does_not_end_the_folding_of_another() {
        let mut gate = ExecRepeatGate::default();
        let now = Instant::now();
        let same = || exec("/bin/true", "true", 1);
        for _ in 0..PASS_PER_WINDOW {
            assert_eq!(gate.check(&mut same(), true, now), Verdict::Emit);
        }
        for i in 0..3 * MAX_KEYS {
            gate.check(&mut exec("/bin/echo", &format!("echo {i}"), 1), true, now);
            assert!(gate.entries.len() <= MAX_KEYS);
        }
        assert_eq!(gate.check(&mut same(), true, now), Verdict::Fold);
    }

    #[test]
    fn never_folds_without_pressure() {
        let mut g = ExecRepeatGate::default();
        let t = Instant::now();
        for _ in 0..100 {
            let mut e = exec("/bin/true", "/bin/true", 10);
            assert_eq!(g.check(&mut e, false, t), Verdict::Emit);
            assert_eq!(repeats(&e), None);
        }
    }

    #[test]
    fn folds_repeats_under_pressure_and_reports_count() {
        let mut g = ExecRepeatGate::default();
        let t = Instant::now();
        let mut emitted = 0;
        for _ in 0..100 {
            let mut e = exec("/bin/true", "/bin/true", 10);
            if g.check(&mut e, true, t) == Verdict::Emit {
                emitted += 1;
            }
        }
        assert_eq!(emitted, PASS_PER_WINDOW);
        // Next window: the first emitted event carries the folded count.
        let mut e = exec("/bin/true", "/bin/true", 10);
        assert_eq!(g.check(&mut e, true, t + WINDOW), Verdict::Emit);
        assert_eq!(repeats(&e), Some(100 - u64::from(PASS_PER_WINDOW)));
        let mut e = exec("/bin/true", "/bin/true", 10);
        assert_eq!(g.check(&mut e, true, t + WINDOW), Verdict::Emit);
        assert_eq!(repeats(&e), None);
    }

    #[test]
    fn new_key_passes_during_flood() {
        let mut g = ExecRepeatGate::default();
        let t = Instant::now();
        for _ in 0..1000 {
            let _ = g.check(&mut exec("/bin/true", "/bin/true", 10), true, t);
        }
        // Same binary, different args, different parent: all distinct keys.
        for e in [
            exec("/tmp/payload", "/tmp/payload", 10),
            exec("/bin/true", "/bin/true --x", 10),
            exec("/bin/true", "/bin/true", 11),
        ] {
            let mut e = e;
            assert_eq!(g.check(&mut e, true, t), Verdict::Emit);
        }
    }

    #[test]
    fn key_map_is_bounded() {
        let mut g = ExecRepeatGate::default();
        let t = Instant::now();
        for i in 0..(MAX_KEYS * 3) {
            let _ = g.check(&mut exec("/bin/x", &format!("/bin/x {i}"), 1), true, t);
            assert!(g.entries.len() <= MAX_KEYS);
        }
    }
}
