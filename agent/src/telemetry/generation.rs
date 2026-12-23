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
            },
        );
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

/// `ticks` read from `/proc`, unless two processes are known to share them.
pub fn unambiguous(pid: i32, ticks: u64) -> Option<u64> {
    (!lock().is_ambiguous(pid, ticks)).then_some(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: u64 = 10_000_000;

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
