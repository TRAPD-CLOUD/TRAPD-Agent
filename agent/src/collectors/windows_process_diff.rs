//! What the Windows process poller concludes from two snapshots of the process
//! table; platform-neutral so it is tested on every build host.

use std::collections::HashMap;

use crate::schema::ProcessTerminateData;

/// pid → (name, creation FILETIME when it could be read).
pub type Snapshot = HashMap<i32, (String, Option<u64>)>;

/// A creation FILETIME read by PID, if it belongs to the process `sysinfo`
/// lists with start second `coarse` (Unix). The two are read one after the
/// other, so another process may hold the PID by then; its time is not used.
/// `sysinfo` reports 0 for a process it could not open.
pub fn precise_start(filetime: Option<u64>, coarse: u64) -> Option<u64> {
    const UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
    filetime.filter(|t| (t / 10_000_000).checked_sub(UNIX_EPOCH_SECONDS) == Some(coarse))
}

/// Both polls read a precise start time and they differ: the PID now holds a
/// different process. A missing start time does not prove a reuse.
pub fn replaced(before: Option<u64>, after: Option<u64>) -> bool {
    matches!((before, after), (Some(a), Some(b)) if a != b)
}

/// Processes of `known` that are gone from `current`, or whose PID provably
/// belongs to another process now. Each carries the start time read while it
/// was alive: for a reused PID that of the previous occupant, never that of
/// its successor.
pub fn terminated(known: &Snapshot, current: &Snapshot) -> Vec<ProcessTerminateData> {
    known
        .iter()
        .filter(|(pid, (_, before))| {
            current
                .get(pid)
                .is_none_or(|(_, after)| replaced(*before, *after))
        })
        .map(|(pid, (name, start))| ProcessTerminateData {
            pid: *pid,
            name: name.clone(),
            process_start_time: *start,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(rows: &[(i32, &str, Option<u64>)]) -> Snapshot {
        rows.iter()
            .map(|(pid, name, start)| (*pid, (name.to_string(), *start)))
            .collect()
    }

    fn rows(known: &Snapshot, current: &Snapshot) -> Vec<(i32, String, Option<u64>)> {
        let mut out: Vec<_> = terminated(known, current)
            .into_iter()
            .map(|t| (t.pid, t.name, t.process_start_time))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_precise_start_must_fall_into_the_listed_second() {
        let second = 1_797_552_005; // 2026-12-17
        let first = (second + 11_644_473_600) * 10_000_000;
        for t in [first, first + 7_556_179, first + 9_999_999] {
            assert_eq!(precise_start(Some(t), second), Some(t));
        }
        for t in [first - 1, first + 10_000_000, 0, 1, u64::MAX] {
            assert_eq!(precise_start(Some(t), second), None, "{t}");
        }
        assert_eq!(precise_start(None, second), None);
        assert_eq!(precise_start(Some(first), 0), None, "not opened");
    }

    #[test]
    fn a_vanished_process_carries_the_start_time_read_while_it_lived() {
        let known = snapshot(&[(7, "ping.exe", Some(100)), (8, "alive.exe", Some(50))]);
        let current = snapshot(&[(8, "alive.exe", Some(50))]);
        assert_eq!(
            rows(&known, &current),
            [(7, "ping.exe".to_string(), Some(100))]
        );
    }

    #[test]
    fn an_unread_start_time_stays_absent() {
        let known = snapshot(&[(7, "protected.exe", None)]);
        assert_eq!(
            rows(&known, &Snapshot::new()),
            [(7, "protected.exe".to_string(), None)]
        );
    }

    #[test]
    fn a_reused_pid_terminates_its_previous_occupant() {
        let known = snapshot(&[(7, "old.exe", Some(100))]);
        let current = snapshot(&[(7, "new.exe", Some(200))]);
        assert_eq!(
            rows(&known, &current),
            [(7, "old.exe".to_string(), Some(100))]
        );
    }

    #[test]
    fn a_missing_start_time_does_not_prove_a_reuse() {
        for (before, after) in [(None, Some(1)), (Some(1), None), (None, None)] {
            let known = snapshot(&[(7, "a.exe", before)]);
            let current = snapshot(&[(7, "a.exe", after)]);
            assert!(rows(&known, &current).is_empty(), "{before:?} {after:?}");
        }
    }
}
