//! Scans of a single process on a trigger, instead of a shorter sweep interval.
//!
//! A collector that sees something suspicious about a process calls
//! [`request_scan`]. The call only appends to a small bounded queue, so it is
//! cheap enough for any caller; the memory scanner picks the work up within a
//! second and does it on the blocking pool.
//!
//! One trigger means several scans. `csc.exe` below PowerShell starts *before*
//! the compiled code can patch anything, and a remote thread is reported when
//! it starts, not when it is done. So the process is scanned at once and again
//! after [`FOLLOW_UPS_MS`]. Triggers for a process generation that still has
//! scans ahead of it are folded into those, except that the last scan is moved
//! back so that it is never earlier than the full window after the newest
//! trigger.
//!
//! Pure: the time is passed in, everything is tested on every platform.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use crate::collectors::win_api_integrity::file_name;

/// `csc.exe` started by PowerShell; the PowerShell parent is scanned.
pub const COMPILER_UNDER_POWERSHELL: &str = "csc_under_powershell";
/// Another process started a thread in this one; the target is scanned.
/// Raised by the process access sensor while it is on.
pub const REMOTE_THREAD: &str = "remote_thread";

/// Milliseconds after the trigger at which the process is scanned.
pub const FOLLOW_UPS_MS: [u64; 4] = [0, 3_000, 10_000, 30_000];
/// Process generations with scans ahead of them.
const MAX_PLANS: usize = 64;
/// Scans handed out per second.
pub const MAX_PER_TICK: usize = 4;
/// Least time between two handouts. A little under a second, so that a timer
/// that fires slightly early is not turned away.
const TICK_MS: u64 = 900;

/// One scan that is due now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanRequest {
    pub pid: i32,
    pub process_start_time: u64,
    pub reason: &'static str,
}

#[derive(Debug)]
struct Plan {
    request: ScanRequest,
    /// `None` until the scheduler first sees the plan.
    triggered_at: Option<u64>,
    /// Index into [`FOLLOW_UPS_MS`] of the next scan.
    next: usize,
    /// A further trigger arrived after this one.
    again: bool,
}

impl Plan {
    fn due_at(&self) -> u64 {
        self.triggered_at
            .unwrap_or(0)
            .saturating_add(FOLLOW_UPS_MS[self.next.min(FOLLOW_UPS_MS.len() - 1)])
    }
}

#[derive(Debug, Default)]
struct Scheduler {
    plans: Vec<Plan>,
    /// Time of the last handout.
    handed_out: Option<u64>,
    counters: BTreeMap<&'static str, u64>,
}

impl Scheduler {
    fn count(&mut self, label: &'static str) {
        *self.counters.entry(label).or_default() += 1;
    }

    fn request(&mut self, request: ScanRequest) -> bool {
        self.count("trigger_requests");
        if request.pid <= 4 || request.process_start_time == 0 {
            self.count("trigger_invalid");
            return false;
        }
        if let Some(plan) = self.plans.iter_mut().find(|p| {
            p.request.pid == request.pid
                && p.request.process_start_time == request.process_start_time
        }) {
            plan.again |= plan.next > 0;
            self.count("trigger_folded");
            return true;
        }
        if self.plans.len() >= MAX_PLANS {
            // A process never scanned goes before the repeat of another one.
            let furthest = (0..self.plans.len())
                .filter(|&i| self.plans[i].next > 0)
                .max_by_key(|&i| self.plans[i].next);
            let Some(i) = furthest else {
                self.count("trigger_dropped_queue_full");
                return false;
            };
            self.plans.swap_remove(i);
            self.count("trigger_follow_ups_dropped");
        }
        self.plans.push(Plan {
            request,
            triggered_at: None,
            next: 0,
            again: false,
        });
        true
    }

    /// At most `max` scans due at `now_ms`: first scans before repeats, then
    /// the longest overdue. The rest stays due.
    fn take_due(&mut self, now_ms: u64, max: usize) -> Vec<ScanRequest> {
        for plan in &mut self.plans {
            plan.triggered_at.get_or_insert(now_ms);
        }
        self.plans.sort_by_key(|p| (p.next > 0, p.due_at()));
        let mut out = Vec::new();
        for plan in &mut self.plans {
            if out.len() >= max {
                break;
            }
            if plan.due_at() > now_ms {
                continue;
            }
            out.push(plan.request);
            if plan.again {
                // Start the window over from here; the immediate scan of the
                // new trigger is this one.
                plan.again = false;
                plan.triggered_at = Some(now_ms);
                plan.next = 1;
                continue;
            }
            plan.next += 1;
            // Late (rate limited): one scan stands for all it is late for.
            while plan.next < FOLLOW_UPS_MS.len() && plan.due_at() <= now_ms {
                plan.next += 1;
            }
        }
        self.plans.retain(|p| p.next < FOLLOW_UPS_MS.len());
        *self.counters.entry("trigger_scans").or_default() += out.len() as u64;
        out
    }

    /// As [`Self::take_due`] at the fixed rate, however often it is asked: a
    /// sweep asks after every process.
    fn take_paced(&mut self, now_ms: u64) -> Vec<ScanRequest> {
        if self
            .handed_out
            .is_some_and(|last| now_ms.saturating_sub(last) < TICK_MS)
        {
            return Vec::new();
        }
        let due = self.take_due(now_ms, MAX_PER_TICK);
        if !due.is_empty() {
            self.handed_out = Some(now_ms);
        }
        due
    }

    fn forget(&mut self, pid: i32, start: u64) {
        self.plans
            .retain(|p| p.request.pid != pid || p.request.process_start_time != start);
    }
}

fn with<T>(f: impl FnOnce(&mut Scheduler) -> T) -> Option<T> {
    static S: OnceLock<Mutex<Scheduler>> = OnceLock::new();
    S.get_or_init(Mutex::default)
        .lock()
        .ok()
        .map(|mut s| f(&mut s))
}

/// Ask for scans of one process generation, starting within a second. `false`
/// when the request is not usable or no room is left (counted either way).
///
/// `start_time` is the creation time of the process to scan, in the unit of
/// `telemetry::identity::process_start_time`. Never pass a guess: a scan of
/// another generation is refused.
pub fn request_scan(pid: i32, start_time: u64, reason: &'static str) -> bool {
    with(|s| {
        s.request(ScanRequest {
            pid,
            process_start_time: start_time,
            reason,
        })
    })
    .unwrap_or(false)
}

/// Scans due at `now_ms` (any monotonic clock, always the same one), at most
/// [`MAX_PER_TICK`] per second. Cheap when nothing is due.
pub fn take_due(now_ms: u64) -> Vec<ScanRequest> {
    with(|s| s.take_paced(now_ms)).unwrap_or_default()
}

/// Drop the remaining scans of a process that is gone.
pub fn forget(pid: i32, start_time: u64) {
    with(|s| s.forget(pid, start_time));
}

/// Drop everything: scanning is switched off.
pub fn clear() {
    with(|s| s.plans.clear());
}

/// Cumulative counters by label, for coverage.
pub fn counters() -> BTreeMap<&'static str, u64> {
    with(|s| s.counters.clone()).unwrap_or_default()
}

/// `csc.exe` started by PowerShell: `Add-Type` compiling C#, the usual way
/// to load an AMSI/ETW patch. The PowerShell parent is the process to scan.
pub fn is_compiler_under_powershell(child_exe: &str, parent_exe: Option<&str>) -> bool {
    file_name(child_exe) == "csc.exe"
        && parent_exe
            .map(file_name)
            .is_some_and(|p| p == "powershell.exe" || p == "pwsh.exe" || p == "powershell_ise.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(pid: i32) -> ScanRequest {
        ScanRequest {
            pid,
            process_start_time: 7,
            reason: COMPILER_UNDER_POWERSHELL,
        }
    }

    fn pids(due: Vec<ScanRequest>) -> Vec<i32> {
        due.iter().map(|r| r.pid).collect()
    }

    #[test]
    fn one_trigger_scans_at_once_and_again_after_the_patch_can_be_in_place() {
        let mut s = Scheduler::default();
        assert!(s.request(req(100)));
        let mut at = Vec::new();
        for second in 50..120u64 {
            if !s.take_due(second * 1000, 4).is_empty() {
                at.push(second - 50);
            }
        }
        assert_eq!(at, [0, 3, 10, 30]);
        assert!(s.plans.is_empty(), "nothing is left behind");
        assert_eq!(s.counters["trigger_scans"], 4);
    }

    #[test]
    fn triggers_for_the_same_generation_fold_and_extend_the_window() {
        let mut s = Scheduler::default();
        assert!(s.request(req(100)));
        assert!(s.request(req(100)));
        assert_eq!(s.plans.len(), 1);
        assert_eq!(s.take_due(0, 4).len(), 1);
        assert!(s.request(req(100)));
        // Served by the scan at 3 s; from there the full window runs again.
        let mut at = Vec::new();
        for second in 1..60u64 {
            if !s.take_due(second * 1000, 4).is_empty() {
                at.push(second);
            }
        }
        assert_eq!(at, [3, 6, 13, 33]);
        assert_eq!(s.counters["trigger_folded"], 2);
        // Another generation of the same PID is another process.
        assert!(s.request(req(100)));
        assert!(s.request(ScanRequest {
            process_start_time: 8,
            ..req(100)
        }));
        assert_eq!(s.plans.len(), 2);
    }

    #[test]
    fn the_rate_is_limited_and_nothing_waiting_is_lost() {
        let mut s = Scheduler::default();
        for pid in 100..110 {
            assert!(s.request(req(pid)));
        }
        let mut seen = pids(s.take_due(0, 4));
        assert_eq!(seen.len(), 4);
        // At 3 s repeats are due as well, but unscanned processes go first.
        seen.extend(pids(s.take_due(3_000, 4)));
        seen.extend(pids(s.take_due(4_000, 2)));
        seen.sort_unstable();
        assert_eq!(seen, (100..110).collect::<Vec<_>>());
    }

    #[test]
    fn asking_more_often_does_not_raise_the_rate() {
        let mut s = Scheduler::default();
        for pid in 100..110 {
            s.request(req(pid));
        }
        let handed: Vec<usize> = (0..=20).map(|i| s.take_paced(i * 100).len()).collect();
        assert_eq!((handed[0], handed[9], handed[18]), (4, 4, 2));
        assert_eq!(handed.iter().sum::<usize>(), 10);
        // An empty answer does not delay a request that arrives right after.
        s.plans.clear();
        assert!(s.take_paced(50_000).is_empty());
        s.request(req(200));
        assert_eq!(pids(s.take_paced(50_001)), [200]);
    }

    #[test]
    fn a_late_scan_stands_for_the_ones_it_missed() {
        let mut s = Scheduler::default();
        s.request(req(100));
        assert_eq!(s.take_due(0, 4).len(), 1);
        assert_eq!(s.take_due(12_000, 4).len(), 1);
        assert_eq!(s.take_due(12_001, 4).len(), 0);
        assert_eq!(s.take_due(30_000, 4).len(), 1);
        assert!(s.plans.is_empty());
    }

    #[test]
    fn the_queue_is_bounded_and_drops_are_counted() {
        let mut s = Scheduler::default();
        for pid in 0..MAX_PLANS as i32 {
            assert!(s.request(req(100 + pid)));
        }
        assert!(!s.request(req(5000)));
        assert_eq!(s.counters["trigger_dropped_queue_full"], 1);
        // Once some had their first scan, a new process takes the place of
        // a repeat instead of being refused.
        assert_eq!(s.take_due(0, 4).len(), 4);
        assert!(s.request(req(5000)));
        assert_eq!(s.plans.len(), MAX_PLANS);
        assert_eq!(s.counters["trigger_follow_ups_dropped"], 1);
    }

    #[test]
    fn unusable_requests_are_refused() {
        let mut s = Scheduler::default();
        for pid in [-1, 0, 4] {
            assert!(!s.request(req(pid)));
        }
        assert!(!s.request(ScanRequest {
            process_start_time: 0,
            ..req(100)
        }));
        assert_eq!(s.counters["trigger_invalid"], 4);
        assert!(s.plans.is_empty());
    }

    #[test]
    fn an_exited_process_loses_its_remaining_scans() {
        let mut s = Scheduler::default();
        s.request(req(100));
        s.request(req(101));
        s.take_due(0, 4);
        s.forget(100, 8);
        assert_eq!(s.plans.len(), 2, "another generation");
        s.forget(100, 7);
        assert_eq!(pids(s.take_due(3_000, 4)), [101]);
    }

    #[test]
    fn compiler_rule() {
        assert!(is_compiler_under_powershell(
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        ));
        assert!(is_compiler_under_powershell(
            r"csc.exe",
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe")
        ));
        assert!(!is_compiler_under_powershell(
            r"csc.exe",
            Some(r"C:\x\devenv.exe")
        ));
        assert!(!is_compiler_under_powershell(r"csc.exe", None));
        assert!(!is_compiler_under_powershell(
            r"cmd.exe",
            Some("powershell.exe")
        ));
    }
}
