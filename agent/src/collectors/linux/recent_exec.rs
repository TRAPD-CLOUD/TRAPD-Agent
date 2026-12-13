//! What the exec tracer saw of a process, kept for a short while after exec.
//!
//! A decoy read by `cat`, `cp` or `head` is over within a millisecond. By the
//! time the honeytoken hit is enriched, `/proc/<pid>` is gone and the alert
//! would name a PID and a 15-character `comm` and nothing else: no executable,
//! no command line, no parent chain. The exec tracer reported that very
//! process moments earlier with all of it. This module keeps those records for
//! [`TTL`] so the honeytoken path can fall back to them.
//!
//! PID reuse: a record is only used when `/proc` has nothing for the PID, it
//! is younger than [`TTL`], and (for the accessor) its `comm` equals the one
//! the kernel reported with the access. An ancestor that has exited is taken
//! from its record without that check; there is no kernel-side name to compare
//! it with, and the alternative is a chain that ends one step early.
//!
//! The process start time is never answered from here. It binds response
//! actions to a live process and stays a `/proc` read.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use trapd_detection::honeytoken::ProcInfo;
use trapd_schema::SessionContext;

/// How long an exec record may stand in for a process that has exited.
const TTL: Duration = Duration::from_secs(30);
/// Records kept. Expired ones are dropped first; if the table is still full it
/// is cleared, which only costs the fallback for a moment.
const CAPACITY: usize = 4096;
/// Bytes of command line kept per record (bounds the table at about 8 MiB).
const MAX_CMDLINE: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSnapshot {
    /// 0 when the tracer could not read it.
    pub ppid: i32,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
}

struct RecentExecs {
    entries: HashMap<i32, (Instant, ExecSnapshot)>,
}

impl RecentExecs {
    fn record(&mut self, pid: i32, mut snapshot: ExecSnapshot, now: Instant) {
        if snapshot.cmdline.len() > MAX_CMDLINE {
            let cut = snapshot.cmdline.floor_char_boundary(MAX_CMDLINE);
            snapshot.cmdline.truncate(cut);
        }
        if self.entries.len() >= CAPACITY && !self.entries.contains_key(&pid) {
            self.entries
                .retain(|_, (at, _)| now.duration_since(*at) < TTL);
            if self.entries.len() >= CAPACITY {
                self.entries.clear();
            }
        }
        self.entries.insert(pid, (now, snapshot));
    }

    fn lookup(&self, pid: i32, now: Instant) -> Option<ExecSnapshot> {
        self.entries
            .get(&pid)
            .filter(|(at, _)| now.duration_since(*at) < TTL)
            .map(|(_, snapshot)| snapshot.clone())
    }
}

fn table() -> &'static Mutex<RecentExecs> {
    static TABLE: OnceLock<Mutex<RecentExecs>> = OnceLock::new();
    TABLE.get_or_init(|| {
        Mutex::new(RecentExecs {
            entries: HashMap::new(),
        })
    })
}

/// Called by the exec tracer for every exec it reports.
pub fn record(pid: i32, snapshot: ExecSnapshot) {
    if let Ok(mut table) = table().lock() {
        table.record(pid, snapshot, Instant::now());
    }
}

fn lookup(pid: i32) -> Option<ExecSnapshot> {
    table().lock().ok()?.lookup(pid, Instant::now())
}

/// `/proc` first; the exec record of the same PID when the process is gone.
pub struct WithExecFallback<'a, P, L = fn(i32) -> Option<ExecSnapshot>> {
    live: P,
    accessor_pid: i32,
    accessor_comm: &'a str,
    lookup: L,
}

impl<'a, P: ProcInfo> WithExecFallback<'a, P> {
    /// `accessor_comm` is the name the kernel reported with the access.
    pub fn new(live: P, accessor_pid: i32, accessor_comm: &'a str) -> Self {
        Self {
            live,
            accessor_pid,
            accessor_comm,
            lookup,
        }
    }
}

impl<P: ProcInfo, L: Fn(i32) -> Option<ExecSnapshot>> WithExecFallback<'_, P, L> {
    fn snapshot(&self, pid: i32) -> Option<ExecSnapshot> {
        let snapshot = (self.lookup)(pid)?;
        if pid == self.accessor_pid && snapshot.comm != self.accessor_comm {
            // Another process owned this PID when the record was taken.
            return None;
        }
        Some(snapshot)
    }
}

impl<P: ProcInfo, L: Fn(i32) -> Option<ExecSnapshot>> ProcInfo for WithExecFallback<'_, P, L> {
    fn process_start_time(&self, pid: i32) -> Option<u64> {
        self.live.process_start_time(pid)
    }
    fn ppid(&self, pid: i32) -> Option<i32> {
        self.live
            .ppid(pid)
            .or_else(|| self.snapshot(pid).map(|s| s.ppid).filter(|ppid| *ppid > 0))
    }
    fn comm(&self, pid: i32) -> Option<String> {
        self.live
            .comm(pid)
            .or_else(|| self.snapshot(pid).map(|s| s.comm))
    }
    fn exe(&self, pid: i32) -> Option<String> {
        self.live.exe(pid).or_else(|| {
            self.snapshot(pid)
                .map(|s| s.exe)
                .filter(|exe| !exe.is_empty())
        })
    }
    fn cmdline(&self, pid: i32) -> Option<String> {
        self.live.cmdline(pid).or_else(|| {
            self.snapshot(pid)
                .map(|s| s.cmdline)
                .filter(|cmdline| !cmdline.is_empty())
        })
    }
    fn username(&self, uid: u32) -> String {
        self.live.username(uid)
    }
    fn session(&self, pid: i32) -> Option<SessionContext> {
        self.live.session(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(ppid: i32, comm: &str, cmdline: &str) -> ExecSnapshot {
        ExecSnapshot {
            ppid,
            comm: comm.to_string(),
            exe: format!("/usr/bin/{comm}"),
            cmdline: cmdline.to_string(),
        }
    }

    fn empty() -> RecentExecs {
        RecentExecs {
            entries: HashMap::new(),
        }
    }

    #[test]
    fn a_record_expires_and_a_newer_exec_of_the_pid_replaces_it() {
        let mut table = empty();
        let t0 = Instant::now();
        table.record(10, snapshot(1, "cat", "cat /srv/.env"), t0);
        assert_eq!(table.lookup(10, t0 + TTL / 2).unwrap().comm, "cat");
        assert!(table.lookup(10, t0 + TTL).is_none());
        assert!(table.lookup(11, t0).is_none());

        table.record(10, snapshot(1, "head", "head x"), t0 + TTL / 2);
        assert_eq!(table.lookup(10, t0 + TTL).unwrap().comm, "head");
    }

    #[test]
    fn the_table_is_bounded_and_the_command_line_is_cut() {
        let mut table = empty();
        let t0 = Instant::now();
        for pid in 0..CAPACITY as i32 {
            table.record(pid, snapshot(1, "x", "x"), t0);
        }
        // Full of live records: the next one clears the table.
        table.record(1_000_000, snapshot(1, "y", "y"), t0 + TTL / 2);
        assert_eq!(table.entries.len(), 1);

        // Full of expired records: only those go.
        let mut table = empty();
        for pid in 0..CAPACITY as i32 - 1 {
            table.record(pid, snapshot(1, "x", "x"), t0);
        }
        table.record(900_000, snapshot(1, "keep", "keep"), t0 + TTL / 2);
        table.record(1_000_000, snapshot(1, "y", "y"), t0 + TTL);
        assert_eq!(table.entries.len(), 2);
        assert!(table.lookup(900_000, t0 + TTL).is_some());

        let long = "é".repeat(MAX_CMDLINE);
        table.record(5, snapshot(1, "z", &long), t0 + TTL);
        let kept = table.lookup(5, t0 + TTL).unwrap().cmdline;
        assert!(kept.len() <= MAX_CMDLINE && long.starts_with(&kept));
    }

    /// A `/proc` that knows only the listed PIDs.
    struct Live(Vec<(i32, i32, &'static str)>);

    impl ProcInfo for Live {
        fn ppid(&self, pid: i32) -> Option<i32> {
            self.0.iter().find(|p| p.0 == pid).map(|p| p.1)
        }
        fn comm(&self, pid: i32) -> Option<String> {
            self.0.iter().find(|p| p.0 == pid).map(|p| p.2.to_string())
        }
        fn exe(&self, pid: i32) -> Option<String> {
            self.comm(pid).map(|c| format!("/live/{c}"))
        }
        fn cmdline(&self, pid: i32) -> Option<String> {
            self.comm(pid).map(|c| format!("{c} --live"))
        }
        fn username(&self, _uid: u32) -> String {
            "root".to_string()
        }
        fn session(&self, _pid: i32) -> Option<SessionContext> {
            None
        }
    }

    fn with<'a>(
        live: Live,
        accessor_comm: &'a str,
        records: Vec<(i32, ExecSnapshot)>,
    ) -> WithExecFallback<'a, Live, impl Fn(i32) -> Option<ExecSnapshot>> {
        WithExecFallback {
            live,
            accessor_pid: 500,
            accessor_comm,
            lookup: move |pid| records.iter().find(|r| r.0 == pid).map(|r| r.1.clone()),
        }
    }

    #[test]
    fn an_exited_accessor_is_described_by_its_exec_record() {
        // PID 500 (cat) is gone; its shell 400 is still there.
        let proc = with(
            Live(vec![(400, 1, "bash")]),
            "cat",
            vec![(500, snapshot(400, "cat", "cat /srv/app/.env"))],
        );
        assert_eq!(proc.exe(500).as_deref(), Some("/usr/bin/cat"));
        assert_eq!(proc.cmdline(500).as_deref(), Some("cat /srv/app/.env"));
        assert_eq!(proc.ppid(500), Some(400));
        // The parent is alive: /proc answers.
        assert_eq!(proc.exe(400).as_deref(), Some("/live/bash"));
        assert_eq!(proc.ppid(400), Some(1));
        assert_eq!(proc.process_start_time(500), None);
    }

    #[test]
    fn a_live_process_is_never_answered_from_a_record() {
        let proc = with(
            Live(vec![(500, 400, "cat")]),
            "cat",
            vec![(500, snapshot(7, "cat", "cat old"))],
        );
        assert_eq!(proc.exe(500).as_deref(), Some("/live/cat"));
        assert_eq!(proc.cmdline(500).as_deref(), Some("cat --live"));
        assert_eq!(proc.ppid(500), Some(400));
    }

    #[test]
    fn a_record_of_another_program_on_the_accessors_pid_is_not_used() {
        // The record says PID 500 was `ls`; the kernel says `cat` read the decoy.
        let proc = with(
            Live(vec![]),
            "cat",
            vec![(500, snapshot(400, "ls", "ls -la"))],
        );
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);
        assert_eq!(proc.ppid(500), None);
    }

    #[test]
    fn empty_fields_of_a_record_stay_unknown() {
        let mut record = snapshot(0, "cat", "");
        record.exe.clear();
        let proc = with(Live(vec![]), "cat", vec![(500, record)]);
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);
        assert_eq!(proc.ppid(500), None);
        assert_eq!(proc.comm(500).as_deref(), Some("cat"));
    }
}
