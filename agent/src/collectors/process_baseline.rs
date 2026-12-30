//! Bounded baseline of the processes that were already running when the agent
//! started.
//!
//! Process creation events only exist for processes that *started after* the
//! agent. A shell, `sshd` or `explorer.exe` launched before the agent therefore
//! never produced one, and the backend cannot resolve the parent of anything
//! they spawn (`parent_not_found`). The baseline closes that gap by emitting
//! each already-running process once, as an `EventClass::Process` /
//! `EventAction::Snapshot` event carrying the ordinary [`ProcessCreateData`].
//!
//! `Snapshot` (not `Create`) is the marker: these processes were not *created*
//! by anything we observed, so creation-driven detection and enforcement must
//! not treat them as new executions. Agent-side consumers that key on
//! `ProcessCreate` (Windows exec prevention, the flight recorder) skip them.
//!
//! Identity follows the repository rule: a process is `(pid, start time)`. An
//! entry without a start time can never be correlated, so it is not emitted,
//! and `parent_start_time` is only set when the parent generation is provably
//! older than the child ([`parent_generation_before_child`]); a recycled PID or
//! a missing start time leaves it unknown. Linux counts start times in ticks of
//! 10 ms, and a session starts several programs within one. There an equal start
//! is proof too, see [`parent_of_same_tick`].
//!
//! On Windows the baseline leaves without image hashes, because reading every
//! running image first would delay the lineage. [`emit_late_hashes`] computes
//! them afterwards, slowly, and repeats the snapshot of a process with its hash.
//! The repetition carries the time of the first snapshot: it says more about the
//! same moment, not that something happened later.
//!
//! Pure selection ([`build_baseline`]) is separated from I/O ([`emit_baseline`])
//! so both bounds (count cap, emission rate) are testable with fakes.

use std::collections::HashMap;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::Sender;
use tracing::{info, warn};

use crate::schema::{AgentEvent, EventAction, EventClass, EventData, ProcessCreateData, Severity};
use crate::telemetry::identity::parent_generation_before_child;
#[cfg(any(windows, test))]
use crate::telemetry::image_hash::HashOutcome;
use crate::telemetry::metrics::metrics;
use crate::telemetry::DropReason;

/// Upper bound on baseline events per agent start.
pub const MAX_BASELINE_PROCESSES: usize = 4096;
/// Events sent back to back before pausing.
pub const EMIT_BATCH: usize = 64;
/// Pause between batches: 4096 events take roughly 3 s, so startup cannot
/// flood the channel shared with live collectors.
pub const EMIT_PAUSE: Duration = Duration::from_millis(50);

/// Result of selecting which running processes become baseline events.
#[derive(Debug, Default)]
pub struct Baseline {
    /// Sorted by pid, `parent_start_time` filled where provable.
    pub processes: Vec<ProcessCreateData>,
    /// Skipped because no start time could be read (cannot be correlated).
    pub skipped_unknown_start: usize,
    /// Skipped because of the count cap.
    pub dropped_over_cap: usize,
}

/// The parent of a process that started in the same tick, on Linux only.
///
/// `/proc/<pid>/stat` names the parent that is alive at that moment: when a
/// parent exits, the kernel names the adopter at once. So the PID can only have
/// got a new owner between that read and the read of the parent, and the new owner
/// started after the first of the two. `read_after` is a start time from before
/// the table was read (that of the agent). A process that started in an earlier
/// tick than that shares its tick with its parent, never with such a new owner.
fn parent_of_same_tick(child: Option<u64>, parent: u64, read_after: Option<u64>) -> Option<u64> {
    (child == Some(parent) && parent < read_after?).then_some(parent)
}

/// Select and annotate the baseline from one process-table read.
///
/// `read_after`: see [`parent_of_same_tick`]; `None` on Windows, where the
/// parent PID is not updated when the parent exits.
///
/// Lowest pids win when the cap is hit: parents are overwhelmingly older than
/// their children, so the cap sheds the most recently started processes, which
/// the live collectors are about to observe anyway.
pub fn build_baseline(
    table: Vec<ProcessCreateData>,
    cap: usize,
    read_after: Option<u64>,
) -> Baseline {
    let mut by_pid: HashMap<i32, ProcessCreateData> = HashMap::with_capacity(table.len());
    let mut skipped_unknown_start = 0;
    for p in table {
        // Start time 0 is "unknown" on every platform we read it from.
        if p.process_start_time.is_none_or(|s| s == 0) {
            skipped_unknown_start += 1;
            continue;
        }
        by_pid.insert(p.pid, p);
    }

    let starts: HashMap<i32, u64> = by_pid
        .iter()
        .filter_map(|(pid, p)| p.process_start_time.map(|s| (*pid, s)))
        .collect();

    let mut processes: Vec<ProcessCreateData> = by_pid.into_values().collect();
    processes.sort_unstable_by_key(|p| p.pid);
    let dropped_over_cap = processes.len().saturating_sub(cap);
    processes.truncate(cap);

    for p in &mut processes {
        let child = p.process_start_time;
        p.parent_start_time = starts.get(&p.ppid).and_then(|parent| {
            parent_generation_before_child(child, Some(*parent))
                .or_else(|| parent_of_same_tick(child, *parent, read_after))
        });
    }

    Baseline {
        processes,
        skipped_unknown_start,
        dropped_over_cap,
    }
}

/// What [`emit_baseline`] managed to hand to the channel.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EmitReport {
    pub sent: usize,
    pub dropped_channel_full: usize,
    /// The receiver is gone; the remaining events were not attempted.
    pub channel_closed: bool,
}

/// Send the baseline in rate-limited batches.
///
/// Uses `try_send`: a full channel means live telemetry is competing, and the
/// baseline is the lower-priority stream, so it is shed and counted
/// ([`DropReason::UserspaceChannelFull`]) instead of blocking.
///
/// `unhashed` collects the snapshots that were sent without an image hash, for
/// [`emit_late_hashes`].
pub async fn emit_baseline(
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    baseline: Baseline,
    batch: usize,
    pause: Duration,
    mut unhashed: Option<&mut Vec<AgentEvent>>,
) -> EmitReport {
    let mut report = EmitReport::default();
    metrics().events_dropped(
        DropReason::RateLimitApplied,
        baseline.dropped_over_cap as u64,
    );
    if baseline.dropped_over_cap > 0 {
        warn!(
            dropped = baseline.dropped_over_cap,
            cap = MAX_BASELINE_PROCESSES,
            "process baseline capped; newest pids omitted"
        );
    }

    let total = baseline.processes.len();
    for (i, data) in baseline.processes.into_iter().enumerate() {
        if i > 0 && batch > 0 && i % batch == 0 && !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
        let event = AgentEvent::new(
            agent_id.to_string(),
            hostname.to_string(),
            EventClass::Process,
            EventAction::Snapshot,
            Severity::Info,
            EventData::ProcessCreate(data),
        );
        let copy = unhashed
            .as_ref()
            .filter(|_| lacks_hash(&event))
            .map(|_| event.clone());
        match tx.try_send(event) {
            Ok(()) => {
                report.sent += 1;
                if let (Some(list), Some(copy)) = (unhashed.as_deref_mut(), copy) {
                    list.push(copy);
                }
            }
            Err(TrySendError::Full(_)) => {
                metrics().event_dropped(DropReason::UserspaceChannelFull);
                report.dropped_channel_full += 1;
            }
            Err(TrySendError::Closed(_)) => {
                report.channel_closed = true;
                break;
            }
        }
    }
    info!(
        sent = report.sent,
        total,
        skipped_unknown_start = baseline.skipped_unknown_start,
        "process baseline emitted"
    );
    report
}

fn lacks_hash(event: &AgentEvent) -> bool {
    matches!(&event.data, EventData::ProcessCreate(p)
        if p.exe_sha256.is_none() && !p.exe.is_empty() && p.process_start_time.is_some())
}

/// Hashing rests three times as long as it worked, so it takes at most a
/// quarter of one core and of the disk.
#[cfg(any(windows, test))]
const HASH_REST: u32 = 3;
/// Time after which the remaining images are left without a hash.
#[cfg(any(windows, test))]
pub const HASH_TIME: Duration = Duration::from_secs(15 * 60);

/// What [`emit_late_hashes`] did.
#[cfg(any(windows, test))]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LateHashes {
    pub sent: usize,
    /// Too large, unreadable, or the file changed since the process started.
    pub without_hash: usize,
    /// Not looked at within the time allowed.
    pub out_of_time: usize,
}

/// Repeat each snapshot of `unhashed` with the hash of its image, one image at a
/// time. `hash` gets the path and the start time of the process; it runs on the
/// blocking pool and is expected to cache per file.
#[cfg(any(windows, test))]
pub async fn emit_late_hashes(
    tx: &Sender<AgentEvent>,
    unhashed: Vec<AgentEvent>,
    hash: fn(PathBuf, u64) -> HashOutcome,
    limit: Duration,
) -> LateHashes {
    let begun = std::time::Instant::now();
    let mut report = LateHashes::default();
    for first in unhashed {
        if begun.elapsed() >= limit {
            report.out_of_time += 1;
            continue;
        }
        let EventData::ProcessCreate(mut data) = first.data else {
            continue;
        };
        let (exe, start) = (
            PathBuf::from(&data.exe),
            data.process_start_time.unwrap_or(0),
        );
        let work = std::time::Instant::now();
        let outcome = tokio::task::spawn_blocking(move || hash(exe, start)).await;
        let rest = work.elapsed() * HASH_REST;
        match outcome.ok().as_ref().and_then(HashOutcome::digest) {
            Some(digest) => {
                data.exe_sha256 = Some(digest.to_owned());
                let mut event = AgentEvent::new(
                    first.agent_id,
                    first.hostname,
                    first.class,
                    first.action,
                    first.severity,
                    EventData::ProcessCreate(data),
                );
                event.timestamp = first.timestamp;
                if let (Some(now), Some(then)) = (event.origin.as_mut(), first.origin) {
                    now.monotonic_timestamp_ns = then.monotonic_timestamp_ns;
                }
                if tx.send(event).await.is_err() {
                    return report;
                }
                report.sent += 1;
            }
            None => report.without_hash += 1,
        }
        tokio::select! {
            _ = tx.closed() => return report,
            _ = tokio::time::sleep(rest) => {}
        }
    }
    info!(
        sent = report.sent,
        without_hash = report.without_hash,
        out_of_time = report.out_of_time,
        secs = begun.elapsed().as_secs(),
        "process baseline hashed"
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32, start: Option<u64>) -> ProcessCreateData {
        ProcessCreateData {
            pid,
            ppid,
            name: format!("p{pid}"),
            process_start_time: start,
            ..Default::default()
        }
    }

    #[test]
    fn links_parent_generation_when_older_than_child() {
        let b = build_baseline(vec![p(1, 0, Some(10)), p(50, 1, Some(20))], 100, None);
        let child = b.processes.iter().find(|x| x.pid == 50).unwrap();
        assert_eq!(child.parent_start_time, Some(10));
        let root = b.processes.iter().find(|x| x.pid == 1).unwrap();
        assert_eq!(root.parent_start_time, None);
    }

    #[test]
    fn recycled_parent_pid_is_not_linked() {
        // Child (start 20) names ppid 7, but pid 7 now belongs to a process
        // that started later (30): a different generation than the real parent.
        let b = build_baseline(vec![p(7, 1, Some(30)), p(50, 7, Some(20))], 100, None);
        let child = b.processes.iter().find(|x| x.pid == 50).unwrap();
        assert_eq!(child.parent_start_time, None);
    }

    #[test]
    fn a_parent_of_the_same_tick_counts_if_both_ran_before_the_table_was_read() {
        let table = || vec![p(7, 1, Some(20)), p(50, 7, Some(20))];
        let parent =
            |read_after| build_baseline(table(), 100, read_after).processes[1].parent_start_time;
        assert_eq!(parent(Some(21)), Some(20));
        // Started in the tick of the read or later: the PID could be reused.
        assert_eq!(parent(Some(20)), None);
        assert_eq!(parent(Some(19)), None);
        // A later start is another process, however early the read was.
        let b = build_baseline(vec![p(7, 1, Some(30)), p(50, 7, Some(20))], 100, Some(99));
        assert_eq!(b.processes[1].parent_start_time, None);
    }

    #[test]
    fn equal_start_times_are_not_provable_without_the_time_of_the_read() {
        let b = build_baseline(vec![p(7, 1, Some(20)), p(50, 7, Some(20))], 100, None);
        assert_eq!(b.processes[1].parent_start_time, None);
    }

    #[test]
    fn missing_or_zero_start_time_is_skipped_and_never_a_parent_link() {
        let b = build_baseline(
            vec![p(7, 1, None), p(8, 1, Some(0)), p(50, 7, Some(20))],
            100,
            None,
        );
        assert_eq!(b.skipped_unknown_start, 2);
        assert_eq!(b.processes.len(), 1);
        assert_eq!(b.processes[0].parent_start_time, None);
    }

    #[test]
    fn cap_keeps_lowest_pids_and_counts_the_rest() {
        let table: Vec<_> = (1..=10).map(|i| p(i, 0, Some(i as u64))).collect();
        let b = build_baseline(table, 4, None);
        assert_eq!(
            b.processes.iter().map(|x| x.pid).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(b.dropped_over_cap, 6);
    }

    #[test]
    fn capped_out_parent_is_still_used_for_the_link_of_kept_children() {
        // Parent pid 9 (older) is capped out; the kept child must still
        // resolve its generation from the full table.
        let b = build_baseline(vec![p(2, 9, Some(20)), p(9, 0, Some(5))], 1, None);
        assert_eq!(b.processes.len(), 1);
        assert_eq!(b.processes[0].parent_start_time, Some(5));
    }

    #[tokio::test]
    async fn emits_snapshot_action_with_process_create_payload() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let b = build_baseline(vec![p(1, 0, Some(1))], 10, None);
        let r = emit_baseline(&tx, "a", "h", b, EMIT_BATCH, Duration::ZERO, None).await;
        assert_eq!(r.sent, 1);
        let ev = rx.recv().await.unwrap();
        assert!(matches!(ev.action, EventAction::Snapshot));
        assert!(matches!(ev.class, EventClass::Process));
        assert!(matches!(ev.data, EventData::ProcessCreate(_)));
    }

    #[tokio::test]
    async fn full_channel_sheds_and_counts_without_blocking() {
        let (tx, _rx) = tokio::sync::mpsc::channel(2);
        let table: Vec<_> = (1..=5).map(|i| p(i, 0, Some(i as u64))).collect();
        let b = build_baseline(table, 10, None);
        let r = emit_baseline(&tx, "a", "h", b, 2, Duration::ZERO, None).await;
        assert_eq!(r.sent, 2);
        assert_eq!(r.dropped_channel_full, 3);
    }

    #[tokio::test]
    async fn closed_channel_stops_early() {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        drop(rx);
        let b = build_baseline(vec![p(1, 0, Some(1)), p(2, 0, Some(2))], 10, None);
        let r = emit_baseline(&tx, "a", "h", b, 1, Duration::ZERO, None).await;
        assert!(r.channel_closed);
        assert_eq!(r.sent, 0);
    }

    #[tokio::test]
    async fn emission_is_paced_in_batches() {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let table: Vec<_> = (1..=10).map(|i| p(i, 0, Some(i as u64))).collect();
        let b = build_baseline(table, 10, None);
        let t0 = std::time::Instant::now();
        emit_baseline(&tx, "a", "h", b, 4, Duration::from_millis(30), None).await;
        // 10 events / batch 4 => pauses before events 4 and 8.
        assert!(t0.elapsed() >= Duration::from_millis(60));
    }

    const HASH: &str = "sha256:ab";

    fn with_image(pid: i32, exe: &str) -> ProcessCreateData {
        ProcessCreateData {
            exe: exe.into(),
            ..p(pid, 0, Some(100 + pid as u64))
        }
    }

    async fn sent_without_hash(
        tx: &Sender<AgentEvent>,
        table: Vec<ProcessCreateData>,
    ) -> Vec<AgentEvent> {
        let mut unhashed = Vec::new();
        let b = build_baseline(table, 10, None);
        emit_baseline(tx, "a", "h", b, 0, Duration::ZERO, Some(&mut unhashed)).await;
        unhashed
    }

    #[tokio::test]
    async fn a_late_hash_repeats_the_same_snapshot_and_nothing_else() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let hashed = ProcessCreateData {
            exe_sha256: Some("sha256:cd".into()),
            ..with_image(3, "c.exe")
        };
        let table = vec![with_image(1, "a.exe"), with_image(2, ""), hashed];
        let unhashed = sent_without_hash(&tx, table).await;
        assert_eq!(unhashed.len(), 1, "no path and a known hash need no repeat");
        let first = rx.recv().await.unwrap();
        for _ in 0..2 {
            rx.recv().await.unwrap();
        }

        let hash = |exe: PathBuf, start| {
            assert_eq!((exe, start), (PathBuf::from("a.exe"), 101));
            HashOutcome::Hashed(HASH.into())
        };
        let r = emit_late_hashes(&tx, unhashed, hash, HASH_TIME).await;
        assert_eq!((r.sent, r.without_hash, r.out_of_time), (1, 0, 0));
        let again = rx.recv().await.unwrap();
        assert!(rx.try_recv().is_err());

        assert!(matches!(again.action, EventAction::Snapshot));
        assert_eq!(again.timestamp, first.timestamp);
        let clock = |e: &AgentEvent| e.origin.as_ref().unwrap().monotonic_timestamp_ns;
        assert_eq!(clock(&again), clock(&first));
        // An event of its own for the transport.
        assert_ne!(again.event_id, first.event_id);
        assert!(again.sequence_number() > first.sequence_number());
        let mut expected = serde_json::to_value(&first.data).unwrap();
        expected["exe_sha256"] = HASH.into();
        assert_eq!(serde_json::to_value(&again.data).unwrap(), expected);
    }

    /// The stage behind the channel drops second reports of a process. The hash
    /// has to get past it, however soon it follows.
    #[tokio::test]
    async fn a_late_hash_passes_the_merge_stage() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let table = vec![ProcessCreateData {
            cmdline: "a.exe -k".into(),
            ..with_image(1, "a.exe")
        }];
        let unhashed = sent_without_hash(&tx, table).await;
        let hash = |_, _| HashOutcome::Hashed(HASH.into());
        emit_late_hashes(&tx, unhashed, hash, HASH_TIME).await;
        drop(tx);

        let mut merger = crate::pipeline::process_merge::ProcessCreateMerger::new();
        let mut hashes = Vec::new();
        while let Some(event) = rx.recv().await {
            for event in merger.process(vec![event], std::time::Instant::now()) {
                let EventData::ProcessCreate(data) = event.data else {
                    unreachable!()
                };
                hashes.push(data.exe_sha256);
            }
        }
        assert_eq!(hashes, [None, Some(HASH.into())]);
    }

    #[tokio::test]
    async fn an_image_without_a_hash_is_not_repeated() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let table = vec![with_image(1, "changed.exe"), with_image(2, "big.exe")];
        let unhashed = sent_without_hash(&tx, table).await;
        for _ in 0..2 {
            rx.recv().await.unwrap();
        }
        let hash = |exe: PathBuf, _| {
            if exe.starts_with("big.exe") {
                HashOutcome::TooLarge
            } else {
                HashOutcome::Unreadable(crate::telemetry::EnrichmentError::ProcessExited)
            }
        };
        let r = emit_late_hashes(&tx, unhashed, hash, HASH_TIME).await;
        assert_eq!((r.sent, r.without_hash), (0, 2));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn late_hashing_rests_stops_in_time_and_ends_with_the_agent() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let table = || vec![with_image(1, "a.exe"), with_image(2, "b.exe")];
        let slow = |_: PathBuf, _| {
            std::thread::sleep(Duration::from_millis(20));
            HashOutcome::Hashed(HASH.into())
        };
        let unhashed = sent_without_hash(&tx, table()).await;
        let begun = std::time::Instant::now();
        emit_late_hashes(&tx, unhashed, slow, HASH_TIME).await;
        assert!(begun.elapsed() >= Duration::from_millis(2 * 20 * 4));

        let unhashed = sent_without_hash(&tx, table()).await;
        let r = emit_late_hashes(&tx, unhashed, slow, Duration::from_millis(1)).await;
        assert_eq!((r.sent, r.out_of_time), (1, 1));

        let unhashed = sent_without_hash(&tx, table()).await;
        rx.close();
        while rx.try_recv().is_ok() {}
        let r = emit_late_hashes(&tx, unhashed, slow, HASH_TIME).await;
        assert_eq!(r, LateHashes::default());
    }
}
