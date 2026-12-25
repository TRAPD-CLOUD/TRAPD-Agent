//! What the exec tracer saw of a process, kept for a short while after exec.
//!
//! A decoy read by `cat`, `cp` or `head` is over within a millisecond. By the
//! time the honeytoken hit is enriched, `/proc/<pid>` is gone and the alert
//! would name a PID and a 15-character `comm` and nothing else: no executable,
//! no command line, no parent chain. The exec tracer reported that very
//! process moments earlier with all of it. This module keeps those records for
//! [`TTL`] so the honeytoken path can fall back to them.
//!
//! PID reuse: the kernel recycles PIDs, so a record stands in only for the
//! accessor, and only when it is proven to be the same process: the kernel
//! reported the same task start time with the exec and with the access. A
//! process keeps its start time across a second exec, so the record must also
//! be of an exec that happened before the access (kernel timestamps on both)
//! and carry the `comm` the access reported. `/proc` must have nothing for the
//! PID and the record must be younger than [`TTL`]. Without a start time or a
//! timestamp on either side the record is not used.
//!
//! What the exec tracer read from `/proc` for a record (parent PID, sometimes
//! the command line) is kept only when `/proc` showed that same generation
//! before and after the reads; see [`proc_reads_are_of`].
//!
//! Ancestors are never taken from records: there is nothing to prove their
//! generation with. The accessor's recorded parent PID is passed on only while
//! a live process holds it that started no later than the accessor; otherwise
//! the chain ends at the accessor.
//!
//! The process start time is never answered from here. It binds response
//! actions to a live process and stays a `/proc` read.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use trapd_detection::honeytoken::ProcInfo;
use trapd_schema::{SessionContext, Truncation};

/// How long an exec record may stand in for a process that has exited.
const TTL: Duration = Duration::from_secs(30);
/// Records kept. Expired ones are dropped first; if the table is still full it
/// is cleared, which only costs the fallback for a moment.
const CAPACITY: usize = 4096;
/// Bytes of command line kept per record (bounds the table at about 16 MiB:
/// two records per process).
const MAX_CMDLINE: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSnapshot {
    /// 0 when the tracer could not read it.
    pub ppid: i32,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    /// Set when `cmdline` is a prefix of the real one.
    pub cmdline_truncation: Option<Truncation>,
    /// `cmdline` is the complete argv the kernel read from the new image at
    /// the exec, not something read from `/proc` afterwards, and no argument
    /// was dropped or contains white space: split at its spaces it is the argv.
    pub cmdline_at_exec: bool,
    /// SHA-256 of the complete argv the kernel read at the exec, also when an
    /// argument contains white space. `None` when it was not captured whole.
    pub argv_sha256: Option<String>,
    /// Kernel start time of the process in ns since boot; 0 when the tracer
    /// could not report it. A record without it is never used.
    pub start_ns: u64,
    /// Kernel monotonic time of the exec in ns; 0 when unknown. A record
    /// without it is never used.
    pub exec_ns: u64,
}

/// The `index`-th u64 of the bytes an exec record carries after its fixed
/// part (0: task start time, 1: time of the exec, 2: mount namespace,
/// 3: start time of the parent). `None` for an older eBPF
/// object and for a value the kernel side could not provide.
pub fn tail_u64(tail: Option<&[u8]>, index: usize) -> Option<u64> {
    let bytes = tail?.get(index * 8..index * 8 + 8)?;
    let value = u64::from_ne_bytes(bytes.try_into().ok()?);
    (value > 0).then_some(value)
}

/// Whether `/proc/<pid>` reads describe the process the kernel reported with
/// start time `start_ns`: `/proc` must have shown that start time (field 22 of
/// `stat`, in clock ticks) both before and after the reads. A PID that changed
/// owner in between, or a process that is already gone, fails this.
pub fn proc_reads_are_of(
    start_ns: u64,
    ticks_before: Option<u64>,
    ticks_after: Option<u64>,
) -> bool {
    same_generation(start_ns, ticks_before, ticks_after, ns_per_tick())
}

fn same_generation(
    start_ns: u64,
    before: Option<u64>,
    after: Option<u64>,
    ns_per_tick: Option<u64>,
) -> bool {
    start_ns > 0
        && before.is_some()
        && before == after
        && before == ns_per_tick.map(|tick| start_ns / tick)
}

/// The last exec of a process and the one before it. A program that opens a
/// file and at once execs the next one (`perl -e '…; exec "mandb"'`) is only
/// described by the older record.
struct Execs {
    at: Instant,
    last: ExecSnapshot,
    before: Option<ExecSnapshot>,
}

struct RecentExecs {
    entries: HashMap<i32, Execs>,
}

impl RecentExecs {
    fn record(&mut self, pid: i32, mut snapshot: ExecSnapshot, now: Instant) {
        if snapshot.start_ns == 0 || snapshot.exec_ns == 0 {
            // Unusable later, and it must not outlive what it replaces: this
            // PID now runs something the table cannot vouch for.
            self.entries.remove(&pid);
            return;
        }
        if snapshot.cmdline.len() > MAX_CMDLINE {
            let cut = snapshot.cmdline.floor_char_boundary(MAX_CMDLINE);
            // An earlier cut knows the real length; otherwise it is this one.
            let original = snapshot
                .cmdline_truncation
                .as_ref()
                .map_or(snapshot.cmdline.len(), |t| t.original_length);
            snapshot.cmdline.truncate(cut);
            snapshot.cmdline_truncation = Some(Truncation::new(original, cut));
        }
        if self.entries.len() >= CAPACITY && !self.entries.contains_key(&pid) {
            self.entries
                .retain(|_, execs| now.duration_since(execs.at) < TTL);
            if self.entries.len() >= CAPACITY {
                self.entries.clear();
            }
        }
        // Of the same process only: a PID with another start time is another one.
        let before = self
            .entries
            .remove(&pid)
            .filter(|execs| {
                now.duration_since(execs.at) < TTL && execs.last.start_ns == snapshot.start_ns
            })
            .map(|execs| execs.last);
        self.entries.insert(
            pid,
            Execs {
                at: now,
                last: snapshot,
                before,
            },
        );
    }

    fn lookup(&self, pid: i32, now: Instant) -> Option<ExecSnapshot> {
        self.lookup_both(pid, now).map(|(last, _)| last)
    }

    fn lookup_both(&self, pid: i32, now: Instant) -> Option<(ExecSnapshot, Option<ExecSnapshot>)> {
        self.entries
            .get(&pid)
            .filter(|execs| now.duration_since(execs.at) < TTL)
            .map(|execs| (execs.last.clone(), execs.before.clone()))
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

fn lookup_both(pid: i32) -> Option<(ExecSnapshot, Option<ExecSnapshot>)> {
    table().lock().ok()?.lookup_both(pid, Instant::now())
}

/// `/proc` field 22 counts in these units since boot. `None` when the system
/// does not say, or for a `USER_HZ` that does not divide a second evenly (none
/// of the supported architectures): kernel times then have no tick value.
fn ns_per_tick() -> Option<u64> {
    whole_ns_per_tick(trapd_platform::procstart::start_time_units_per_second()?)
}

fn whole_ns_per_tick(ticks_per_second: u64) -> Option<u64> {
    1_000_000_000_u64
        .is_multiple_of(ticks_per_second)
        .then(|| 1_000_000_000 / ticks_per_second)
}

/// What `/proc/<pid>` said about a process, with the start time read before
/// and after the other fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcReads {
    pub start_ticks_before: Option<u64>,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub cmdline_truncation: Option<Truncation>,
    pub ppid: Option<i32>,
    /// Whether the process, or one of its threads, bore the reader's name
    /// during the reads. An exec renames the process and ends its other
    /// threads, so this is what ties the image `/proc` shows to the one that
    /// opened the file; the exec tracer's record of a later exec can still be
    /// on its way.
    pub bears_reader_name: bool,
    pub start_ticks_after: Option<u64>,
}

/// Who a process was at a moment the kernel reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    /// Set when `cmdline` is a prefix of the real one.
    pub cmdline_truncation: Option<Truncation>,
    /// `cmdline` is the complete argv the kernel captured at the exec that
    /// preceded the access. Without this it was read from `/proc` afterwards,
    /// where the process itself can have written it.
    pub cmdline_at_exec: bool,
    /// See [`ExecSnapshot::argv_sha256`]; of the exec that preceded the access.
    pub argv_sha256: Option<String>,
    pub ppid: Option<i32>,
}

/// Identify the process `pid` that the kernel saw at `at_ns` with the name
/// `comm` and the task start time `start_ns`, for sensors whose events carry
/// both (a sensitive-file open).
///
/// `/proc` answers when it shows that same generation before and after the
/// reads and the process still bears the reader's name, unless it is known
/// to have exec'd after `at_ns`: its image and command line are then those of
/// a later program. The record of the last exec before `at_ns`
/// fills what `/proc` does not have, under the conditions of
/// [`WithExecFallback`]. Whatever neither can prove stays `None`: an unknown reader is reported as unknown, never as the
/// process that holds the PID now.
pub fn identify(pid: i32, comm: &str, start_ns: u64, at_ns: u64, proc: ProcReads) -> Identity {
    let (last, before) = lookup_both(pid).unzip();
    identify_from(
        comm,
        start_ns,
        at_ns,
        proc,
        last,
        before.flatten(),
        ns_per_tick(),
    )
}

fn identify_from(
    comm: &str,
    start_ns: u64,
    at_ns: u64,
    proc: ProcReads,
    last: Option<ExecSnapshot>,
    before: Option<ExecSnapshot>,
    ns_per_tick: Option<u64>,
) -> Identity {
    if start_ns == 0 || at_ns == 0 {
        return Identity::default();
    }
    let last = last.filter(|r| r.start_ns == start_ns);
    let alive = same_generation(
        start_ns,
        proc.start_ticks_before,
        proc.start_ticks_after,
        ns_per_tick,
    );
    let execed_since = last.as_ref().is_some_and(|r| r.exec_ns > at_ns);
    let record = if execed_since {
        before.filter(|r| r.start_ns == start_ns)
    } else {
        last
    };
    // What /proc says about the image counts while the process is of this
    // generation and has not exec'd since. The parent does not change with an
    // exec, so a live process of this generation names it either way.
    let (live_exe, live_cmdline) = if alive && !execed_since && proc.bears_reader_name {
        (proc.exe, proc.cmdline.map(|c| (c, proc.cmdline_truncation)))
    } else {
        (None, None)
    };
    let live_ppid = alive.then_some(proc.ppid).flatten();
    // The exec record fills what /proc no longer has. A process that is
    // exiting still has its stat line but neither image link nor command line.
    let record = record.filter(|r| r.exec_ns <= at_ns && r.comm == comm);
    // The argv the kernel captured at that exec, if it is complete.
    let at_exec = record
        .as_ref()
        .filter(|r| r.cmdline_at_exec && r.cmdline_truncation.is_none() && !r.cmdline.is_empty())
        .map(|r| r.cmdline.clone());
    // Known by its joined command line below; the hash tells the argv exactly.
    let argv = record
        .as_ref()
        .filter(|r| r.cmdline_truncation.is_none())
        .and_then(|r| Some((r.cmdline.clone(), r.argv_sha256.clone()?)));
    let (rec_exe, rec_cmdline, rec_ppid) = match record {
        Some(r) => (
            Some(r.exe),
            Some((r.cmdline, r.cmdline_truncation)),
            Some(r.ppid),
        ),
        None => (None, None, None),
    };
    // The marker travels with the command line it describes.
    let live_cmdline = live_cmdline.filter(|(cmdline, _)| !cmdline.is_empty());
    // A command line read from /proc is what the process shows now, and a
    // process can rewrite it. It counts as the one from the exec only when it
    // still equals what the kernel captured then.
    let cmdline_at_exec = match (&live_cmdline, &at_exec) {
        (Some((live, _)), Some(captured)) => live == captured,
        (None, Some(_)) => true,
        (_, None) => false,
    };
    // Under the same condition: a process that shows something else now can have
    // exec'd again without a record.
    let argv_sha256 = argv
        .filter(|(captured, _)| {
            live_cmdline
                .as_ref()
                .is_none_or(|(live, _)| live == captured)
        })
        .map(|(_, sha256)| sha256);
    let (cmdline, cmdline_truncation) = live_cmdline
        .or(rec_cmdline.filter(|(cmdline, _)| !cmdline.is_empty()))
        .map_or((None, None), |(cmdline, cut)| (Some(cmdline), cut));
    Identity {
        exe: live_exe.or(rec_exe).filter(|exe| !exe.is_empty()),
        cmdline,
        cmdline_truncation,
        cmdline_at_exec,
        argv_sha256,
        ppid: live_ppid.or(rec_ppid).filter(|ppid| *ppid > 0),
    }
}

/// `/proc` field 22 for the start time the kernel reported for `pid`. `None`
/// also when another process had this PID in the same tick.
pub fn start_ticks(pid: i32, start_ns: u64) -> Option<u64> {
    if start_ns == 0 {
        return None;
    }
    crate::telemetry::generation::from_kernel(pid, start_ns / ns_per_tick()?, start_ns)
}

/// Whether a process whose `/proc` start time is `parent_ticks` can be the
/// parent of one the kernel started at `child_start_ns`.
pub fn can_be_parent(parent_ticks: u64, child_start_ns: u64) -> bool {
    ns_per_tick().is_some_and(|tick| parent_ticks.saturating_mul(tick) <= child_start_ns)
}

/// `/proc` first; for the accessor, its exec record when the process is gone.
pub struct WithExecFallback<'a, P, L = fn(i32) -> Option<ExecSnapshot>> {
    live: P,
    accessor_pid: i32,
    accessor_comm: &'a str,
    /// Start time the kernel reported with the access.
    accessor_start_ns: Option<u64>,
    /// Kernel monotonic time of the access.
    accessed_ns: Option<u64>,
    ns_per_tick: Option<u64>,
    lookup: L,
}

impl<'a, P: ProcInfo> WithExecFallback<'a, P> {
    /// `accessor_comm`, `accessor_start_ns` and `accessed_ns` are what the
    /// kernel reported with the access.
    pub fn new(
        live: P,
        accessor_pid: i32,
        accessor_comm: &'a str,
        accessor_start_ns: Option<u64>,
        accessed_ns: Option<u64>,
    ) -> Self {
        Self {
            live,
            accessor_pid,
            accessor_comm,
            accessor_start_ns,
            accessed_ns,
            ns_per_tick: ns_per_tick(),
            lookup,
        }
    }
}

impl<P: ProcInfo, L: Fn(i32) -> Option<ExecSnapshot>> WithExecFallback<'_, P, L> {
    fn snapshot(&self, pid: i32) -> Option<ExecSnapshot> {
        if pid != self.accessor_pid {
            return None;
        }
        let start_ns = self.accessor_start_ns.filter(|start| *start > 0)?;
        let accessed_ns = self.accessed_ns.filter(|at| *at > 0)?;
        let snapshot = (self.lookup)(pid)?;
        // Same PID and same start time: the same process. An exec before the
        // access, under the name the access reported: the image that read the
        // decoy. A record of an exec after the access describes what the
        // process became, not what read the decoy.
        (snapshot.start_ns == start_ns
            && snapshot.exec_ns <= accessed_ns
            && snapshot.comm == self.accessor_comm)
            .then_some(snapshot)
    }

    /// The accessor's recorded parent, while a live process that can be its
    /// parent holds that PID: one that started no later than the accessor.
    fn recorded_parent(&self, snapshot: &ExecSnapshot) -> Option<i32> {
        let ppid = Some(snapshot.ppid).filter(|ppid| *ppid > 0)?;
        let parent_ticks = self.live.process_start_time(ppid)?;
        (parent_ticks.saturating_mul(self.ns_per_tick?) <= snapshot.start_ns).then_some(ppid)
    }
}

impl<P: ProcInfo, L: Fn(i32) -> Option<ExecSnapshot>> ProcInfo for WithExecFallback<'_, P, L> {
    fn process_start_time(&self, pid: i32) -> Option<u64> {
        self.live.process_start_time(pid)
    }
    fn ppid(&self, pid: i32) -> Option<i32> {
        self.live.ppid(pid).or_else(|| {
            self.snapshot(pid)
                .and_then(|snapshot| self.recorded_parent(&snapshot))
        })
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

    /// 10 s after boot, in the kernel's ns and in `/proc` ticks (100 Hz).
    const START_NS: u64 = 10_000_000_000;
    const START_TICKS: u64 = 1_000;
    /// Kernel monotonic times of the exec and of the access after it.
    const EXEC_NS: u64 = 10_000_500_000;
    const ACCESS_NS: u64 = 10_000_900_000;

    fn snapshot(ppid: i32, comm: &str, cmdline: &str) -> ExecSnapshot {
        ExecSnapshot {
            ppid,
            comm: comm.to_string(),
            exe: format!("/usr/bin/{comm}"),
            cmdline: cmdline.to_string(),
            cmdline_truncation: None,
            cmdline_at_exec: true,
            argv_sha256: None,
            start_ns: START_NS,
            exec_ns: EXEC_NS,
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
    fn an_exec_without_a_start_time_is_not_kept_and_drops_the_older_record() {
        let mut table = empty();
        let t0 = Instant::now();
        table.record(10, snapshot(1, "cat", "cat x"), t0);
        let mut unknown = snapshot(1, "head", "head x");
        unknown.start_ns = 0;
        table.record(10, unknown, t0);
        assert!(table.lookup(10, t0).is_none());

        table.record(10, snapshot(1, "cat", "cat x"), t0);
        let mut untimed = snapshot(1, "head", "head x");
        untimed.exec_ns = 0;
        table.record(10, untimed, t0);
        assert!(table.lookup(10, t0).is_none());
    }

    #[test]
    fn start_and_exec_time_are_read_from_the_record_tail() {
        assert_eq!(tail_u64(None, 0), None);
        assert_eq!(tail_u64(Some(&[1, 2, 3]), 0), None);
        assert_eq!(tail_u64(Some(&0_u64.to_ne_bytes()), 0), None);
        let mut tail = START_NS.to_ne_bytes().to_vec();
        assert_eq!(tail_u64(Some(&tail), 0), Some(START_NS));
        // An object that sends the start time only.
        assert_eq!(tail_u64(Some(&tail), 1), None);
        tail.extend_from_slice(&EXEC_NS.to_ne_bytes());
        assert_eq!(tail_u64(Some(&tail), 1), Some(EXEC_NS));
    }

    #[test]
    fn proc_reads_count_only_for_the_generation_the_kernel_reported() {
        let ns = 10_000_000;
        let tick = Some(ns);
        let ticks = Some(START_TICKS);
        assert!(same_generation(START_NS, ticks, ticks, tick));
        // Anywhere within the tick is the same /proc value.
        assert!(same_generation(START_NS + ns - 1, ticks, ticks, tick));
        // Gone before or after the reads, or another owner of the PID.
        assert!(!same_generation(START_NS, None, None, tick));
        assert!(!same_generation(START_NS, ticks, None, tick));
        assert!(!same_generation(START_NS, None, ticks, tick));
        assert!(!same_generation(
            START_NS,
            ticks,
            Some(START_TICKS + 5),
            tick
        ));
        assert!(!same_generation(
            START_NS,
            Some(START_TICKS + 5),
            Some(START_TICKS + 5),
            tick
        ));
        // No start time from the kernel: nothing to compare with.
        assert!(!same_generation(0, Some(0), Some(0), tick));
        // Unknown tick length: nothing to convert with.
        assert!(!same_generation(START_NS, ticks, ticks, None));
    }

    #[test]
    fn a_tick_length_is_derived_from_the_reported_rate_only() {
        assert_eq!(whole_ns_per_tick(100), Some(10_000_000));
        assert_eq!(whole_ns_per_tick(250), Some(4_000_000));
        assert_eq!(whole_ns_per_tick(1000), Some(1_000_000));
        // 1/1024 s is no whole number of ns; dividing by a rounded length
        // would drift away from what /proc shows.
        assert_eq!(whole_ns_per_tick(1024), None);
        assert_eq!(whole_ns_per_tick(0), None);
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

    /// A `/proc` that knows only the listed PIDs: (pid, ppid, comm, start ticks).
    struct Live(Vec<(i32, i32, &'static str, u64)>);

    impl ProcInfo for Live {
        fn process_start_time(&self, pid: i32) -> Option<u64> {
            self.0.iter().find(|p| p.0 == pid).map(|p| p.3)
        }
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

    /// The accessor is PID 500, reported by the kernel as `accessor_comm`
    /// started at `accessor_start_ns`.
    fn with<'a>(
        live: Live,
        accessor_comm: &'a str,
        accessor_start_ns: Option<u64>,
        records: Vec<(i32, ExecSnapshot)>,
    ) -> WithExecFallback<'a, Live, impl Fn(i32) -> Option<ExecSnapshot>> {
        WithExecFallback {
            live,
            accessor_pid: 500,
            accessor_comm,
            accessor_start_ns,
            accessed_ns: Some(ACCESS_NS),
            ns_per_tick: Some(10_000_000),
            lookup: move |pid| records.iter().find(|r| r.0 == pid).map(|r| r.1.clone()),
        }
    }

    #[test]
    fn an_exited_accessor_is_described_by_its_exec_record() {
        // PID 500 (cat) is gone; its shell 400 is still there and older.
        let proc = with(
            Live(vec![(400, 1, "bash", START_TICKS - 500)]),
            "cat",
            Some(START_NS),
            vec![(500, snapshot(400, "cat", "cat /srv/app/.env"))],
        );
        assert_eq!(proc.exe(500).as_deref(), Some("/usr/bin/cat"));
        assert_eq!(proc.cmdline(500).as_deref(), Some("cat /srv/app/.env"));
        assert_eq!(proc.ppid(500), Some(400));
        // The parent is alive: /proc answers.
        assert_eq!(proc.exe(400).as_deref(), Some("/live/bash"));
        assert_eq!(proc.ppid(400), Some(1));
        // Response actions bind to a live process only.
        assert_eq!(proc.process_start_time(500), None);
    }

    #[test]
    fn a_live_process_is_never_answered_from_a_record() {
        let proc = with(
            Live(vec![(500, 400, "cat", START_TICKS)]),
            "cat",
            Some(START_NS),
            vec![(500, snapshot(7, "cat", "cat old"))],
        );
        assert_eq!(proc.exe(500).as_deref(), Some("/live/cat"));
        assert_eq!(proc.cmdline(500).as_deref(), Some("cat --live"));
        assert_eq!(proc.ppid(500), Some(400));
    }

    #[test]
    fn a_record_of_another_generation_of_the_pid_is_not_used() {
        // A fork-only child reused PID 500 and inherited the name `cat`: the
        // record of the earlier `cat` carries another start time.
        let proc = with(
            Live(vec![]),
            "cat",
            Some(START_NS + 2_000_000_000),
            vec![(500, snapshot(400, "cat", "cat /etc/hostname"))],
        );
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);
        assert_eq!(proc.ppid(500), None);
        assert_eq!(proc.comm(500), None);
    }

    #[test]
    fn without_a_start_time_from_the_access_the_generation_is_unknown() {
        for unknown in [None, Some(0)] {
            let proc = with(
                Live(vec![]),
                "cat",
                unknown,
                vec![(500, snapshot(400, "cat", "cat x"))],
            );
            assert_eq!(proc.exe(500), None);
            assert_eq!(proc.cmdline(500), None);
        }
    }

    #[test]
    fn a_record_of_another_image_of_the_same_process_is_not_used() {
        // Same process, but the record says `ls`; the kernel says `cat` read
        // the decoy (it exec'd again in between).
        let proc = with(
            Live(vec![]),
            "cat",
            Some(START_NS),
            vec![(500, snapshot(400, "ls", "ls -la"))],
        );
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);
        assert_eq!(proc.ppid(500), None);
    }

    const TICK: Option<u64> = Some(10_000_000);

    /// A process with at most one recorded exec.
    fn identify_with(
        comm: &str,
        start_ns: u64,
        at_ns: u64,
        proc: ProcReads,
        last: Option<ExecSnapshot>,
        ns_per_tick: Option<u64>,
    ) -> Identity {
        identify_from(comm, start_ns, at_ns, proc, last, None, ns_per_tick)
    }

    #[test]
    fn a_reader_that_execed_since_is_described_by_the_exec_before() {
        // man-db.postinst: perl looks up a user (which reads /etc/shadow) and
        // becomes mandb a millisecond later.
        let script = "perl -e getpwnam(\"man\"); exec \"/usr/bin/mandb\"";
        let mut table = empty();
        let now = Instant::now();
        let mut perl = snapshot(700, "perl", script);
        // An argument with white space: the joined text does not prove the argv.
        perl.cmdline_at_exec = false;
        perl.argv_sha256 = Some("aa".into());
        table.record(7, perl, now);
        let mut mandb = snapshot(700, "mandb", "/usr/bin/mandb -pq");
        mandb.exec_ns = ACCESS_NS + 5;
        table.record(7, mandb.clone(), now);
        let (last, before) = table.lookup_both(7, now).unwrap();

        let proc = reads(
            Some(START_TICKS),
            "/usr/bin/mandb",
            "/usr/bin/mandb -pq",
            700,
        );
        let id = |comm: &str, last: &ExecSnapshot, before: Option<ExecSnapshot>| {
            identify_from(
                comm,
                START_NS,
                ACCESS_NS,
                proc.clone(),
                Some(last.clone()),
                before,
                TICK,
            )
        };
        let reader = id("perl", &last, before.clone());
        assert_eq!(reader.exe.as_deref(), Some("/usr/bin/perl"));
        assert_eq!(reader.cmdline.as_deref(), Some(script));
        assert!(!reader.cmdline_at_exec);
        assert_eq!(reader.argv_sha256.as_deref(), Some("aa"));

        // Only an exec before the access, of this process and with its name.
        let earlier = before.unwrap();
        for wrong in [
            ExecSnapshot {
                exec_ns: ACCESS_NS + 1,
                ..earlier.clone()
            },
            ExecSnapshot {
                start_ns: START_NS + 10_000_000,
                ..earlier.clone()
            },
            ExecSnapshot {
                comm: "python3".into(),
                ..earlier.clone()
            },
        ] {
            let unknown = id("perl", &last, Some(wrong));
            assert_eq!((unknown.exe, unknown.argv_sha256), (None, None));
        }
        // The later program is described by its own record.
        mandb.exec_ns = ACCESS_NS - 5;
        assert_eq!(
            id("mandb", &mandb, Some(earlier)).exe.as_deref(),
            Some("/usr/bin/mandb")
        );
    }

    #[test]
    fn the_exec_before_is_kept_only_for_the_same_process() {
        let mut table = empty();
        let now = Instant::now();
        table.record(7, snapshot(700, "perl", "perl x"), now);
        let mut reused = snapshot(1, "cat", "cat y");
        reused.start_ns = START_NS + 10_000_000;
        table.record(7, reused, now);
        assert_eq!(table.lookup_both(7, now).unwrap().1, None);

        // Nor after an exec the table cannot vouch for.
        table.record(8, snapshot(700, "perl", "perl x"), now);
        let mut unknown = snapshot(700, "sh", "sh");
        unknown.exec_ns = 0;
        table.record(8, unknown, now);
        table.record(8, snapshot(700, "cat", "cat y"), now);
        assert_eq!(table.lookup_both(8, now).unwrap().1, None);
    }

    fn reads(ticks: Option<u64>, exe: &str, cmdline: &str, ppid: i32) -> ProcReads {
        ProcReads {
            start_ticks_before: ticks,
            exe: Some(exe.into()),
            cmdline: Some(cmdline.into()),
            cmdline_truncation: None,
            ppid: Some(ppid),
            bears_reader_name: true,
            start_ticks_after: ticks,
        }
    }

    #[test]
    fn an_exec_the_tracer_has_not_reported_yet_does_not_describe_the_reader() {
        // bash opened the file and exec'd sleep; the record of that exec is
        // still on its way, the one of bash is there.
        let mut proc = reads(Some(START_TICKS), "/usr/bin/sleep", "sleep 3", 700);
        proc.bears_reader_name = false;
        let mut earlier = snapshot(700, "bash", "bash -c exec 3</etc/shadow; exec sleep 3");
        earlier.exe = "/usr/bin/bash".into();
        let id = identify_with(
            "bash",
            START_NS,
            ACCESS_NS,
            proc.clone(),
            Some(earlier),
            TICK,
        );
        assert_eq!(id.exe.as_deref(), Some("/usr/bin/bash"));
        assert_eq!(
            id.cmdline.as_deref(),
            Some("bash -c exec 3</etc/shadow; exec sleep 3")
        );
        // Without a record the image is unknown, not sleep's.
        let id = identify_with("bash", START_NS, ACCESS_NS, proc, None, TICK);
        assert_eq!((id.exe, id.cmdline, id.ppid), (None, None, Some(700)));
    }

    #[test]
    fn a_live_process_of_the_reported_generation_is_identified_from_proc() {
        let proc = reads(
            Some(START_TICKS),
            "/usr/bin/perl",
            "perl -w /usr/sbin/dpkg-preconfigure",
            700,
        );
        let id = identify_with("perl", START_NS, ACCESS_NS, proc, None, TICK);
        assert_eq!(id.exe.as_deref(), Some("/usr/bin/perl"));
        assert_eq!(
            id.cmdline.as_deref(),
            Some("perl -w /usr/sbin/dpkg-preconfigure")
        );
        assert_eq!(id.ppid, Some(700));
    }

    #[test]
    fn the_new_owner_of_a_reused_pid_is_not_the_reader() {
        // perl opened the file and exited; mandb holds the PID now.
        let proc = reads(Some(START_TICKS + 40), "/usr/bin/mandb", "mandb --quiet", 1);
        let id = identify_with("perl", START_NS, ACCESS_NS, proc.clone(), None, TICK);
        assert_eq!(id, Identity::default());

        // The exec record of the reader still answers.
        let mut record = snapshot(700, "perl", "perl -w /usr/sbin/dpkg-preconfigure");
        record.exe = "/usr/bin/perl".into();
        let id = identify_with("perl", START_NS, ACCESS_NS, proc, Some(record), TICK);
        assert_eq!(id.exe.as_deref(), Some("/usr/bin/perl"));
        assert_eq!(
            id.cmdline.as_deref(),
            Some("perl -w /usr/sbin/dpkg-preconfigure")
        );
        assert_eq!(id.ppid, Some(700));
    }

    #[test]
    fn a_command_line_counts_as_the_execs_only_when_the_kernel_captured_it() {
        let real = "/usr/bin/perl /usr/sbin/dpkg-preconfigure --apt";
        let record = || snapshot(700, "dpkg-preconfigu", real);
        let id = |comm: &str, proc: ProcReads, record: Option<ExecSnapshot>| {
            identify_with(comm, START_NS, ACCESS_NS, proc, record, TICK)
        };

        // Alive and unchanged, or already gone: the captured argv.
        let live = reads(Some(START_TICKS), "/usr/bin/perl", real, 700);
        assert!(id("dpkg-preconfigu", live.clone(), Some(record())).cmdline_at_exec);
        let gone = id("dpkg-preconfigu", ProcReads::default(), Some(record()));
        assert_eq!(gone.cmdline.as_deref(), Some(real));
        assert!(gone.cmdline_at_exec);

        // No record: /proc is all there is, and that is not proof.
        let unproven = id("dpkg-preconfigu", live.clone(), None);
        assert_eq!(unproven.cmdline.as_deref(), Some(real));
        assert!(!unproven.cmdline_at_exec);

        // perl -e '$0 = "<real>"': the process renamed itself and shows the
        // forged command line; the exec record says what was started.
        let mut started = snapshot(700, "perl", "perl -e $0=q{...}; open(F,q{/etc/shadow})");
        started.exe = "/usr/bin/perl".into();
        let forged = id("/usr/bin/perl /", live.clone(), Some(started.clone()));
        assert_eq!(forged.cmdline.as_deref(), Some(real));
        assert!(!forged.cmdline_at_exec);
        // The same with the name left alone (argv memory overwritten).
        let forged = id("perl", live.clone(), Some(started));
        assert!(!forged.cmdline_at_exec);

        // A record that is itself a /proc read, or cut, proves nothing.
        let mut from_proc = record();
        from_proc.cmdline_at_exec = false;
        assert!(!id("dpkg-preconfigu", live.clone(), Some(from_proc)).cmdline_at_exec);
        let mut cut = record();
        cut.cmdline_truncation = Some(Truncation::new(9_000, real.len()));
        assert!(!id("dpkg-preconfigu", ProcReads::default(), Some(cut)).cmdline_at_exec);

        // A record of an exec after the access does not describe the reader.
        let mut later = record();
        later.exec_ns = ACCESS_NS + 1;
        assert!(!id("dpkg-preconfigu", live, Some(later)).cmdline_at_exec);
    }

    #[test]
    fn the_argv_hash_is_dropped_when_the_process_shows_another_command_line() {
        let script = "perl -e one two";
        let mut record = snapshot(700, "perl", script);
        record.cmdline_at_exec = false;
        record.argv_sha256 = Some("aa".into());
        let hash = |proc: ProcReads, record: &ExecSnapshot| {
            let record = Some(record.clone());
            identify_with("perl", START_NS, ACCESS_NS, proc, record, TICK).argv_sha256
        };
        let shows = |cmdline| reads(Some(START_TICKS), "/usr/bin/perl", cmdline, 700);
        assert_eq!(hash(shows(script), &record).as_deref(), Some("aa"));
        assert_eq!(
            hash(ProcReads::default(), &record).as_deref(),
            Some("aa"),
            "already gone"
        );
        // Rewritten, or another exec whose record was lost.
        assert_eq!(hash(shows("perl -e other"), &record), None);
        // An exec after the access, and a command line that was cut.
        let mut later = record.clone();
        later.exec_ns = ACCESS_NS + 1;
        assert_eq!(hash(ProcReads::default(), &later), None);
        record.cmdline_truncation = Some(Truncation::new(9_000, script.len()));
        assert_eq!(hash(ProcReads::default(), &record), None);
    }

    #[test]
    fn a_cut_command_line_keeps_its_marker() {
        // From /proc.
        let mut proc = reads(Some(START_TICKS), "/usr/bin/perl", "perl -e", 700);
        proc.cmdline_truncation = Some(Truncation::new(90_000, 7));
        let id = identify_with("perl", START_NS, ACCESS_NS, proc, None, TICK);
        assert_eq!(id.cmdline_truncation, Some(Truncation::new(90_000, 7)));

        // From a record the table cut itself.
        let mut table = empty();
        let long = "x".repeat(MAX_CMDLINE + 500);
        table.record(7, snapshot(700, "perl", &long), Instant::now());
        let record = table.lookup(7, Instant::now()).unwrap();
        assert_eq!(
            record.cmdline_truncation,
            Some(Truncation::new(MAX_CMDLINE + 500, MAX_CMDLINE))
        );
        let id = identify_with(
            "perl",
            START_NS,
            ACCESS_NS,
            ProcReads::default(),
            Some(record),
            TICK,
        );
        assert_eq!(id.cmdline.map(|c| c.len()), Some(MAX_CMDLINE));
        assert_eq!(
            id.cmdline_truncation,
            Some(Truncation::new(MAX_CMDLINE + 500, MAX_CMDLINE))
        );

        // A marker never outlives its command line.
        let mut proc = reads(Some(START_TICKS), "/usr/bin/perl", "", 700);
        proc.cmdline_truncation = Some(Truncation::new(9, 0));
        let id = identify_with("perl", START_NS, ACCESS_NS, proc, None, TICK);
        assert_eq!((id.cmdline, id.cmdline_truncation), (None, None));
    }

    #[test]
    fn an_exiting_reader_is_completed_from_its_exec_record() {
        // A zombie: the stat line is still there, image and command line are not.
        let proc = ProcReads {
            start_ticks_before: Some(START_TICKS),
            exe: None,
            cmdline: None,
            cmdline_truncation: None,
            ppid: Some(700),
            bears_reader_name: true,
            start_ticks_after: Some(START_TICKS),
        };
        let mut record = snapshot(0, "cat", "cat /etc/shadow");
        record.exe = "/usr/bin/cat".into();
        let id = identify_with("cat", START_NS, ACCESS_NS, proc.clone(), Some(record), TICK);
        assert_eq!(id.exe.as_deref(), Some("/usr/bin/cat"));
        assert_eq!(id.cmdline.as_deref(), Some("cat /etc/shadow"));
        assert_eq!(id.ppid, Some(700));

        // Without a record only the parent is known.
        let id = identify_with("cat", START_NS, ACCESS_NS, proc, None, TICK);
        assert_eq!((id.exe, id.cmdline, id.ppid), (None, None, Some(700)));
    }

    #[test]
    fn a_pid_that_changed_owner_during_the_reads_is_not_the_reader() {
        let mut proc = reads(Some(START_TICKS), "/usr/bin/mandb", "mandb", 1);
        proc.start_ticks_after = Some(START_TICKS + 40);
        assert_eq!(
            identify_with("perl", START_NS, ACCESS_NS, proc.clone(), None, TICK),
            Identity::default()
        );
        proc.start_ticks_after = None;
        assert_eq!(
            identify_with("perl", START_NS, ACCESS_NS, proc, None, TICK),
            Identity::default()
        );
    }

    #[test]
    fn a_reader_that_execed_since_is_not_described_by_its_new_image() {
        // sh opened the file, then exec'd nc: /proc shows nc.
        let proc = reads(Some(START_TICKS), "/usr/bin/nc", "nc 203.0.113.9 443", 700);
        let mut later = snapshot(700, "nc", "nc 203.0.113.9 443");
        later.exec_ns = ACCESS_NS + 5;
        let id = identify_with("sh", START_NS, ACCESS_NS, proc, Some(later), TICK);
        assert_eq!(id.exe, None);
        assert_eq!(id.cmdline, None);
        // Still the same process: its parent is known.
        assert_eq!(id.ppid, Some(700));
    }

    #[test]
    fn a_record_of_another_generation_or_name_is_not_the_reader() {
        let gone = ProcReads::default();
        let mut other = snapshot(700, "perl", "perl x");
        other.start_ns = START_NS + 10_000_000;
        assert_eq!(
            identify_with("perl", START_NS, ACCESS_NS, gone.clone(), Some(other), TICK),
            Identity::default()
        );
        let renamed = snapshot(700, "python3", "python3 x");
        assert_eq!(
            identify_with(
                "perl",
                START_NS,
                ACCESS_NS,
                gone.clone(),
                Some(renamed),
                TICK
            ),
            Identity::default()
        );
        // Without a start time from the kernel nothing can be proven.
        let live = reads(Some(START_TICKS), "/usr/bin/perl", "perl x", 700);
        assert_eq!(
            identify_with(
                "perl",
                0,
                ACCESS_NS,
                live,
                Some(snapshot(700, "perl", "perl x")),
                TICK
            ),
            Identity::default()
        );
    }

    #[test]
    fn a_record_of_an_exec_after_the_access_is_not_used() {
        // The process read the decoy as /usr/bin/cat and then exec'd another
        // `cat` (same start time, same name) before the hit was enriched.
        let mut later = snapshot(400, "cat", "cat /tmp/other");
        later.exe = "/tmp/cat".into();
        later.exec_ns = ACCESS_NS + 1;
        let proc = with(
            Live(vec![]),
            "cat",
            Some(START_NS),
            vec![(500, later.clone())],
        );
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);

        // Without a time for the access the order is unknown.
        let mut earlier = later;
        earlier.exec_ns = EXEC_NS;
        let mut proc = with(Live(vec![]), "cat", Some(START_NS), vec![(500, earlier)]);
        assert_eq!(proc.exe(500).as_deref(), Some("/tmp/cat"));
        proc.accessed_ns = None;
        assert_eq!(proc.exe(500), None);
    }

    #[test]
    fn an_ancestor_is_never_taken_from_a_record() {
        // The parent 400 is gone too and has a record: the chain ends at the
        // accessor instead of naming whatever exec'd as PID 400 last.
        let proc = with(
            Live(vec![]),
            "cat",
            Some(START_NS),
            vec![
                (500, snapshot(400, "cat", "cat x")),
                (400, snapshot(1, "bash", "bash")),
            ],
        );
        assert_eq!(proc.exe(500).as_deref(), Some("/usr/bin/cat"));
        assert_eq!(proc.ppid(500), None);
        assert_eq!(proc.exe(400), None);
        assert_eq!(proc.comm(400), None);
    }

    #[test]
    fn a_recorded_parent_pid_held_by_a_younger_process_is_not_passed_on() {
        // PID 400 now belongs to a process that started after the accessor.
        let proc = with(
            Live(vec![(400, 1, "nginx", START_TICKS + 1)]),
            "cat",
            Some(START_NS),
            vec![(500, snapshot(400, "cat", "cat x"))],
        );
        assert_eq!(proc.ppid(500), None);
        // Started within the same tick: can be the parent.
        let proc = with(
            Live(vec![(400, 1, "bash", START_TICKS)]),
            "cat",
            Some(START_NS),
            vec![(500, snapshot(400, "cat", "cat x"))],
        );
        assert_eq!(proc.ppid(500), Some(400));
    }

    #[test]
    fn empty_fields_of_a_record_stay_unknown() {
        let mut record = snapshot(0, "cat", "");
        record.exe.clear();
        let proc = with(Live(vec![]), "cat", Some(START_NS), vec![(500, record)]);
        assert_eq!(proc.exe(500), None);
        assert_eq!(proc.cmdline(500), None);
        assert_eq!(proc.ppid(500), None);
        assert_eq!(proc.comm(500).as_deref(), Some("cat"));
    }
}
