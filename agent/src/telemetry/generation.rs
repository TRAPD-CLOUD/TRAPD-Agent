//! Two processes with one PID and one start tick.
//!
//! `/proc` counts start times in ticks, 10 ms on most hosts. Without root it
//! takes a full PID wrap within one tick to get two processes with the same
//! `(pid, start_time)`; root can rewind `kernel.ns_last_pid` and get them at
//! will (TRAPD#667, probe 2). The key then names two processes, and the rule of
//! ADR B-0025 D2 is that such an identity is unknown.
//!
//! Kernel records carry the start time in nanoseconds, which tells the two
//! apart. This table remembers the last generation the kernel reported per PID.
//! Once a second one appears in the same tick, no start time is reported for
//! that PID and tick any more, for either process: the event says "unknown"
//! instead of naming the wrong one. What was sent before the second process
//! existed names the first one and stays right.
//!
//! The table also keeps who forked a process. `/proc` names the parent of the
//! moment, and once the creator exited that is the process that adopted the
//! orphan: init, but also a `systemd --user` or a container shim.
//!
//! Only processes that a kernel record named are known here. A process that
//! only `/proc` saw, or one whose predecessor left the table, is not noticed.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// PIDs kept. At the limit the older half goes, by start time.
const CAPACITY: usize = 16_384;

#[derive(Debug, Clone, Copy)]
struct Seen {
    ticks: u64,
    ns: u64,
    /// Another process had this PID in the same tick.
    ambiguous: bool,
    /// Who forked it, from the kernel's fork record.
    creator: Option<Creator>,
}

/// The process that forked another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Creator {
    pub pid: i32,
    /// Start time in ticks, `None` when it does not name one process.
    pub start_time: Option<u64>,
}

#[derive(Default)]
struct Generations {
    by_pid: HashMap<i32, Seen>,
}

impl Generations {
    /// Takes note of a kernel start time. Records of several rings arrive out of
    /// order, so one of an earlier generation changes nothing.
    fn observe(&mut self, pid: i32, ticks: u64, ns: u64) {
        match self.by_pid.get_mut(&pid) {
            Some(seen) if seen.ticks > ticks => return,
            Some(seen) if seen.ticks == ticks => {
                seen.ambiguous |= seen.ns != ns;
                return;
            }
            _ => {}
        }
        if self.by_pid.len() >= CAPACITY && !self.by_pid.contains_key(&pid) {
            let mut ticks: Vec<u64> = self.by_pid.values().map(|s| s.ticks).collect();
            let middle = ticks.len() / 2;
            let (_, median, _) = ticks.select_nth_unstable(middle);
            let median = *median;
            self.by_pid.retain(|_, s| s.ticks > median);
        }
        self.by_pid.insert(
            pid,
            Seen {
                ticks,
                ns,
                ambiguous: false,
                creator: None,
            },
        );
    }

    /// Only for the generation that is in the table: a fork record that comes
    /// in after the PID has a new owner tells nothing about that one.
    fn set_creator(&mut self, pid: i32, ticks: u64, creator: Creator) {
        if let Some(seen) = self.by_pid.get_mut(&pid).filter(|s| s.ticks == ticks) {
            seen.creator = Some(creator);
        }
    }

    fn creator(&self, pid: i32, ticks: u64) -> Option<Creator> {
        self.by_pid
            .get(&pid)
            .filter(|s| s.ticks == ticks && !s.ambiguous)?
            .creator
    }

    fn last_start(&self, pid: i32) -> Option<u64> {
        self.by_pid
            .get(&pid)
            .filter(|s| !s.ambiguous)
            .map(|s| s.ticks)
    }

    fn is_ambiguous(&self, pid: i32, ticks: u64) -> bool {
        self.by_pid
            .get(&pid)
            .is_some_and(|s| s.ambiguous && s.ticks == ticks)
    }
}

fn table() -> &'static Mutex<Generations> {
    static TABLE: OnceLock<Mutex<Generations>> = OnceLock::new();
    TABLE.get_or_init(Mutex::default)
}

fn lock() -> std::sync::MutexGuard<'static, Generations> {
    table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Takes note of the kernel start time `ns` (`ticks` in `/proc` units) and
/// returns the ticks if they name this process alone.
pub fn from_kernel(pid: i32, ticks: u64, ns: u64) -> Option<u64> {
    let mut table = lock();
    table.observe(pid, ticks, ns);
    (!table.is_ambiguous(pid, ticks)).then_some(ticks)
}

/// Takes note of who forked the process `(pid, ticks)`, which [`from_kernel`]
/// has reported before.
pub fn forked_by(pid: i32, ticks: u64, creator: Creator) {
    lock().set_creator(pid, ticks, creator);
}

/// Who forked the process `(pid, ticks)`. `None` when no fork record named it or
/// when the key names two processes.
pub fn creator(pid: i32, ticks: u64) -> Option<Creator> {
    lock().creator(pid, ticks)
}

/// Start time of the last process the kernel reported under `pid`, which may
/// have ended since. `None` when no record named one or when its start time names
/// two processes. The caller has to know that this process is the one it means.
pub fn last_start(pid: i32) -> Option<u64> {
    lock().last_start(pid)
}

/// `ticks` read from `/proc`, unless two processes are known to share them.
pub fn unambiguous(pid: i32, ticks: u64) -> Option<u64> {
    (!lock().is_ambiguous(pid, ticks)).then_some(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: u64 = 10_000_000;

    #[test]
    fn the_last_start_outlives_the_process_and_is_never_a_guess() {
        let mut table = Generations::default();
        assert_eq!(table.last_start(7), None);
        table.observe(7, 100, 1_000_000_001);
        assert_eq!(table.last_start(7), Some(100));
        // The PID went to another process; a late record of the first is no news.
        table.observe(7, 300, 3_000_000_001);
        table.observe(7, 100, 1_000_000_001);
        assert_eq!(table.last_start(7), Some(300));
        // A second process in the same tick: the start time names neither.
        table.observe(7, 300, 3_000_000_002);
        assert_eq!(table.last_start(7), None);
    }

    #[test]
    fn a_second_process_in_the_same_tick_makes_the_identity_unknown() {
        let mut g = Generations::default();
        g.observe(7, 500, 500 * TICK + 1);
        g.observe(7, 500, 500 * TICK + 1);
        assert!(!g.is_ambiguous(7, 500), "a second exec of one process");
        g.observe(7, 500, 500 * TICK + 2);
        assert!(g.is_ambiguous(7, 500));
        // A late record of either one does not lift it.
        g.observe(7, 500, 500 * TICK + 1);
        g.observe(7, 499, 499 * TICK);
        assert!(g.is_ambiguous(7, 500));
        assert!(!g.is_ambiguous(7, 499) && !g.is_ambiguous(8, 500));
        // The next owner of the PID is a clean one again.
        g.observe(7, 501, 501 * TICK);
        assert!(!g.is_ambiguous(7, 501));
    }

    #[test]
    fn the_creator_belongs_to_one_generation() {
        let by = |pid| Creator {
            pid,
            start_time: Some(400),
        };
        let mut g = Generations::default();
        g.observe(7, 500, 500 * TICK);
        assert_eq!(g.creator(7, 500), None, "no fork record yet");
        g.set_creator(7, 500, by(3));
        // An exec record of the same process keeps it.
        g.observe(7, 500, 500 * TICK);
        assert_eq!(g.creator(7, 500), Some(by(3)));
        assert_eq!(g.creator(7, 501), None);
        assert_eq!(g.creator(8, 500), None);
        // The next owner of the PID does not inherit it, and a late record of
        // the previous owner does not reach it.
        g.observe(7, 600, 600 * TICK);
        g.set_creator(7, 500, by(3));
        assert_eq!((g.creator(7, 500), g.creator(7, 600)), (None, None));
        // Two processes in one tick: either could be meant.
        g.set_creator(7, 600, by(4));
        g.observe(7, 600, 600 * TICK + 1);
        assert_eq!(g.creator(7, 600), None);
    }

    #[test]
    fn the_table_is_bounded_and_keeps_the_newest() {
        let mut g = Generations::default();
        let last = CAPACITY as u64 + 10;
        for n in 1..=last {
            g.observe(n as i32, n, n * TICK);
        }
        assert!(g.by_pid.len() <= CAPACITY);
        assert!(g.by_pid.contains_key(&(last as i32)));
        // All in one tick, for example a table filled right after boot.
        let mut g = Generations::default();
        for n in 1..=last {
            g.observe(n as i32, 1, n);
        }
        assert!(g.by_pid.len() <= CAPACITY && g.by_pid.contains_key(&(last as i32)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_proc_read_of_an_ambiguous_generation_is_unknown() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let ticks = crate::telemetry::identity::process_start_time(pid).unwrap();
        assert_eq!(from_kernel(pid, ticks, ticks * TICK), Some(ticks));
        assert_eq!(
            crate::telemetry::identity::process_start_time(pid),
            Some(ticks)
        );
        assert_eq!(from_kernel(pid, ticks, ticks * TICK + 1), None);
        assert_eq!(crate::telemetry::identity::process_start_time(pid), None);
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
