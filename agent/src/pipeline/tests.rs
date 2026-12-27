//! Persistent-queue tests.
//!
//! The queue's contract is that an accepted event is always in exactly one of
//! three states — acknowledged, still queued, or dropped with a named reason —
//! and these tests exercise the paths where that could silently break: crashes
//! mid-append, corrupted journals, capacity overflow, partial and duplicate
//! acknowledgements, and a filesystem that stops accepting writes.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::journal::{self, JournalRecord};
use super::spool::Spool;
use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, ExecEventData, Severity, SystemSnapshotData,
};

fn dummy_event() -> AgentEvent {
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::System,
        EventAction::Snapshot,
        Severity::Info,
        EventData::SystemSnapshot(SystemSnapshotData {
            os: "Linux".to_string(),
            kernel: "6.0.0".to_string(),
            distro: "Test".to_string(),
            cpu_count: 1,
            cpu_usage_pct: 0.0,
            memory_total_mb: 1024,
            memory_used_mb: 512,
            memory_free_mb: 512,
            uptime_secs: 100,
            load_avg: [0.0, 0.0, 0.0],
        }),
    )
}

/// An exec event whose command line is `size` bytes — for size-limit tests.
fn exec_event_with_cmdline(size: usize) -> AgentEvent {
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::Process,
        EventAction::Exec,
        Severity::Info,
        EventData::ProcessExec(Box::new(ExecEventData {
            cmdline: "a".repeat(size),
            ..Default::default()
        })),
    )
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trapd_spool_{}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            tag,
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn journal(&self) -> PathBuf {
        self.0.join("queue.journal")
    }

    fn unwritable_journal(&self) -> PathBuf {
        // A regular file cannot contain a journal on either platform, even
        // when tests run as root or Administrator. No host path or ACL needed.
        let parent = self.0.join("not-a-directory");
        std::fs::write(&parent, b"blocks journal directory creation").unwrap();
        parent.join("queue.journal")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── In-memory semantics ──────────────────────────────────────────────────────

#[test]
fn accepted_events_get_increasing_handles() {
    let mut s = Spool::in_memory(10);
    let a = s.push(dummy_event()).unwrap();
    let b = s.push(dummy_event()).unwrap();
    assert!(b > a, "acknowledgement handles must be unique and ordered");
    assert_eq!(s.len(), 2);
}

#[test]
fn overflow_evicts_oldest_and_names_the_reason() {
    let mut s = Spool::in_memory(3);
    for _ in 0..4 {
        s.push(dummy_event()).unwrap();
    }
    assert_eq!(s.len(), 3, "capacity must be enforced");
    assert_eq!(
        s.dropped_total(),
        1,
        "the eviction must be counted, not silent"
    );
}

#[test]
fn byte_capacity_is_enforced_independently_of_the_event_count() {
    // 1000 events would fit by count, but not by bytes.
    let mut s = Spool::in_memory(1000).with_max_bytes(4096);
    for _ in 0..50 {
        s.push(exec_event_with_cmdline(512)).unwrap();
    }
    assert!(
        s.bytes() <= 4096,
        "byte ceiling must hold, got {} bytes",
        s.bytes()
    );
    assert!(s.dropped_total() > 0, "evictions must be counted");
    assert!(s.len() < 50);
}

#[test]
fn an_oversized_event_is_refused_with_a_reason() {
    let mut s = Spool::in_memory(10);
    let err = s
        .push(exec_event_with_cmdline(
            crate::telemetry::limits::MAX_EVENT_BYTES + 1,
        ))
        .unwrap_err();
    assert_eq!(
        err,
        crate::telemetry::DropReason::EventTooLarge,
        "an event too large to ever ship must be refused at the door"
    );
    assert_eq!(s.len(), 0, "it must not occupy the queue");
}

#[test]
fn peek_does_not_consume() {
    let mut s = Spool::in_memory(100);
    for _ in 0..5 {
        s.push(dummy_event()).unwrap();
    }
    assert_eq!(s.peek_batch(3).len(), 3);
    assert_eq!(s.len(), 5, "peek must leave the queue intact");
    assert_eq!(s.peek_batch(100).len(), 5, "peek is capped at what exists");
}

#[test]
fn peek_returns_entries_in_fifo_order() {
    let mut s = Spool::in_memory(100);
    let seqs: Vec<u64> = (0..5).map(|_| s.push(dummy_event()).unwrap()).collect();
    let peeked: Vec<u64> = s.peek_batch(5).iter().map(|e| e.seq).collect();
    assert_eq!(peeked, seqs, "delivery order must follow arrival order");
}

// ── Priority lane ────────────────────────────────────────────────────────────

fn detection_event() -> AgentEvent {
    let mut e = dummy_event();
    e.class = EventClass::Detection;
    e
}

#[test]
fn detections_are_sent_ahead_of_older_bulk_telemetry() {
    let mut s = Spool::in_memory(1_000);
    for _ in 0..500 {
        s.push(dummy_event()).unwrap();
    }
    let detection = s.push(detection_event()).unwrap();

    let batch = s.peek_batch(100);
    assert_eq!(batch.len(), 100);
    assert!(
        batch.iter().any(|e| e.seq == detection),
        "a detection queued behind 500 bulk events must still be in the next batch"
    );
}

#[test]
fn a_detection_storm_cannot_starve_bulk_telemetry() {
    let mut s = Spool::in_memory(1_000);
    let bulk: Vec<u64> = (0..50).map(|_| s.push(dummy_event()).unwrap()).collect();
    for _ in 0..300 {
        s.push(detection_event()).unwrap();
    }
    let batch = s.peek_batch(100);
    let bulk_in_batch = batch.iter().filter(|e| bulk.contains(&e.seq)).count();
    assert_eq!(
        bulk_in_batch, 25,
        "a quarter of each batch stays reserved for bulk"
    );
    assert_eq!(batch.len(), 100);
}

#[test]
fn unused_priority_slots_are_filled_with_bulk_and_vice_versa() {
    let mut s = Spool::in_memory(1_000);
    s.push(detection_event()).unwrap();
    for _ in 0..200 {
        s.push(dummy_event()).unwrap();
    }
    assert_eq!(
        s.peek_batch(100).len(),
        100,
        "bulk fills what priority leaves"
    );

    let mut only_priority = Spool::in_memory(1_000);
    for _ in 0..200 {
        only_priority.push(detection_event()).unwrap();
    }
    assert_eq!(
        only_priority.peek_batch(100).len(),
        100,
        "priority fills what bulk leaves"
    );
}

#[test]
fn a_batch_keeps_arrival_order_and_never_repeats_an_entry() {
    let mut s = Spool::in_memory(1_000);
    for i in 0..60 {
        s.push(if i % 3 == 0 {
            detection_event()
        } else {
            dummy_event()
        })
        .unwrap();
    }
    let seqs: Vec<u64> = s.peek_batch(40).iter().map(|e| e.seq).collect();
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(seqs, sorted, "ascending, no duplicates");
}

#[test]
fn a_priority_event_wakes_the_transport_but_bulk_does_not() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut s = Spool::in_memory(10);
        let wake = s.priority_wake();

        s.push(dummy_event()).unwrap();
        let quiet =
            tokio::time::timeout(std::time::Duration::from_millis(50), wake.notified()).await;
        assert!(
            quiet.is_err(),
            "bulk telemetry must not wake the transport early"
        );

        s.push(detection_event()).unwrap();
        let woken =
            tokio::time::timeout(std::time::Duration::from_millis(50), wake.notified()).await;
        assert!(
            woken.is_ok(),
            "a detection must wake it, even before it waits"
        );
    });
}

// ── Acknowledgement semantics ────────────────────────────────────────────────

#[test]
fn acknowledging_removes_exactly_those_entries() {
    let mut s = Spool::in_memory(100);
    let seqs: Vec<u64> = (0..5).map(|_| s.push(dummy_event()).unwrap()).collect();

    assert_eq!(s.ack(&seqs[1..3]), 2);
    assert_eq!(s.len(), 3);

    let remaining: Vec<u64> = s.peek_batch(10).iter().map(|e| e.seq).collect();
    assert_eq!(remaining, vec![seqs[0], seqs[3], seqs[4]]);
}

/// A rejected validation event is recorded as dropped with the named reason;
/// an acknowledged one as acked. Both leave the queue.
#[test]
fn rejecting_records_validation_events_as_dropped() {
    use crate::validation::fate::{self, Fate};
    let marked = || {
        let mut e = dummy_event();
        e.validation = Some(trapd_schema::ValidationMark {
            run_id: uuid::Uuid::new_v4(),
            scenario: "lnx.a.b".into(),
            step: 0,
        });
        e
    };
    let mut s = Spool::in_memory(100);
    let (a, b) = (marked(), marked());
    let (a_id, b_id) = (a.event_id, b.event_id);
    let sa = s.push(a).unwrap();
    let sb = s.push(b).unwrap();
    assert_eq!(
        s.reject(&[sa], crate::telemetry::DropReason::BackendRejected),
        1
    );
    assert_eq!(s.ack(&[sb]), 1);
    assert_eq!(s.len(), 0);
    assert_eq!(fate::get(a_id), Some(Fate::Dropped("backend_rejected")));
    assert_eq!(fate::get(b_id), Some(Fate::Acked));
}

#[test]
fn a_partial_acknowledgement_leaves_the_rest_queued() {
    // The backend accepted 3 of 5; the other 2 must stay for redelivery.
    let mut s = Spool::in_memory(100);
    let seqs: Vec<u64> = (0..5).map(|_| s.push(dummy_event()).unwrap()).collect();

    s.ack(&seqs[..3]);
    assert_eq!(s.len(), 2, "unacknowledged events must never be discarded");
    let left: Vec<u64> = s.peek_batch(10).iter().map(|e| e.seq).collect();
    assert_eq!(left, vec![seqs[3], seqs[4]]);
}

#[test]
fn a_duplicate_acknowledgement_is_harmless() {
    let mut s = Spool::in_memory(100);
    let seqs: Vec<u64> = (0..3).map(|_| s.push(dummy_event()).unwrap()).collect();

    assert_eq!(s.ack(&seqs[..2]), 2);
    assert_eq!(
        s.ack(&seqs[..2]),
        0,
        "re-acknowledging must not remove anything else"
    );
    assert_eq!(s.len(), 1);
}

#[test]
fn acknowledging_an_unknown_handle_is_a_noop() {
    let mut s = Spool::in_memory(100);
    s.push(dummy_event()).unwrap();
    assert_eq!(s.ack(&[999_999]), 0);
    assert_eq!(s.len(), 1, "a stale handle must not evict a live event");
}

#[test]
fn acknowledging_out_of_order_works() {
    let mut s = Spool::in_memory(100);
    let seqs: Vec<u64> = (0..4).map(|_| s.push(dummy_event()).unwrap()).collect();
    s.ack(&[seqs[3], seqs[0]]);
    let left: Vec<u64> = s.peek_batch(10).iter().map(|e| e.seq).collect();
    assert_eq!(left, vec![seqs[1], seqs[2]]);
}

#[test]
fn acknowledging_frees_bytes() {
    let mut s = Spool::in_memory(100);
    let seq = s.push(exec_event_with_cmdline(1024)).unwrap();
    assert!(s.bytes() > 1024);
    s.ack(&[seq]);
    assert_eq!(s.bytes(), 0, "byte accounting must not leak on ack");
}

#[test]
fn an_empty_acknowledgement_changes_nothing() {
    let mut s = Spool::in_memory(100);
    s.push(dummy_event()).unwrap();
    assert_eq!(s.ack(&[]), 0);
    assert_eq!(s.len(), 1);
}

// ── Retry / backoff ──────────────────────────────────────────────────────────

#[test]
fn a_failed_entry_is_held_back_then_retried() {
    let mut s = Spool::in_memory(100);
    let seq = s.push(dummy_event()).unwrap();
    let now = Instant::now();

    s.nack_at(&[seq], now);
    assert!(
        s.peek_batch_at(10, now).is_empty(),
        "a just-failed entry must not be retried immediately"
    );

    // Once its backoff elapses it becomes eligible again.
    s.set_not_before(seq, None);
    assert_eq!(s.peek_batch_at(10, now).len(), 1);
}

#[test]
fn repeated_failures_increase_the_attempt_count() {
    let mut s = Spool::in_memory(100);
    let seq = s.push(dummy_event()).unwrap();
    let now = Instant::now();

    for expected in 1..=3 {
        s.nack_at(&[seq], now);
        s.set_not_before(seq, None);
        assert_eq!(s.peek_batch_at(10, now)[0].attempts, expected);
    }
}

#[test]
fn a_backed_off_entry_does_not_block_the_ones_behind_it() {
    // Head-of-line blocking would stall the whole queue on one poison record.
    let mut s = Spool::in_memory(100);
    let first = s.push(dummy_event()).unwrap();
    let second = s.push(dummy_event()).unwrap();
    let now = Instant::now();

    s.nack_at(&[first], now);
    let batch = s.peek_batch_at(10, now);
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].seq, second, "the queue must keep making progress");
}

#[test]
fn nacking_an_unknown_handle_is_a_noop() {
    let mut s = Spool::in_memory(100);
    let seq = s.push(dummy_event()).unwrap();
    s.nack_at(&[999_999], Instant::now());
    assert_eq!(s.peek_batch(10)[0].attempts, 0);
    assert_eq!(s.peek_batch(10)[0].seq, seq);
}

#[test]
fn a_future_deadline_keeps_an_entry_ineligible() {
    let mut s = Spool::in_memory(100);
    let seq = s.push(dummy_event()).unwrap();
    let now = Instant::now();
    s.set_not_before(seq, Some(now + Duration::from_secs(60)));
    assert!(s.peek_batch_at(10, now).is_empty());
    assert_eq!(
        s.peek_batch_at(10, now + Duration::from_secs(61)).len(),
        1,
        "it must become eligible once the deadline passes"
    );
}

// ── Durability & crash recovery ──────────────────────────────────────────────

#[test]
fn periodic_fsync_runs_well_before_compaction_threshold() {
    // Durability must not depend on hitting COMPACT_EVERY (5,000 appends) — a
    // much more frequent periodic fsync (every 50 appends, FSYNC_EVERY in
    // spool.rs) is what actually bounds the crash-loss window. This exercises
    // the fsync counter directly rather than trying to observe crash
    // survival, which a unit test cannot do.
    let dir = TempDir::new("periodic_fsync");
    let mut s = Spool::durable_at(dir.journal(), 1_000);

    assert_eq!(s.fsyncs_total(), 0, "no appends yet — no fsync yet");

    for _ in 0..60 {
        s.push(dummy_event()).unwrap();
    }
    assert!(
        s.fsyncs_total() >= 1,
        "a periodic fsync must have run well before the 5,000-append compaction threshold"
    );
}

#[test]
fn unacknowledged_events_survive_a_restart() {
    let dir = TempDir::new("restart");
    let ids: Vec<_> = {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let events: Vec<AgentEvent> = (0..3).map(|_| dummy_event()).collect();
        let ids: Vec<_> = events.iter().map(|e| e.event_id).collect();
        for e in events {
            s.push(e).unwrap();
        }
        ids
    }; // dropped without a checkpoint — an unclean stop

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s2.len(), 3, "no unacknowledged event may be lost");
    let recovered: Vec<_> = s2.peek_batch(10).iter().map(|e| e.event.event_id).collect();
    assert_eq!(recovered, ids, "and they must be the same events");
}

#[test]
fn event_ids_are_stable_across_recovery() {
    // Backend deduplication depends on this exactly.
    let dir = TempDir::new("stable_ids");
    let original = {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let e = dummy_event();
        let id = e.event_id;
        s.push(e).unwrap();
        id
    };

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(
        s2.peek_batch(1)[0].event.event_id,
        original,
        "recovery must never mint a new event_id"
    );
}

/// The process key a backend builds from one delivered event, in the wire form
/// it receives.
fn canonical_key(event: &AgentEvent) -> (String, i64, u64) {
    let wire: serde_json::Value =
        serde_json::from_slice(&trapd_schema::ocsf::encode_event(event).unwrap()).unwrap();
    trapd_schema::ocsf::validate(&wire).unwrap();
    let trapd = &wire["unmapped"]["trapd"];
    (
        trapd["origin"]["boot_id"].as_str().unwrap().to_string(),
        trapd["data"]["pid"].as_i64().unwrap(),
        trapd["data"]["process_start_time"].as_u64().unwrap(),
    )
}

fn terminate_event(pid: i32, start: u64) -> AgentEvent {
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::Process,
        EventAction::Terminate,
        Severity::Info,
        EventData::ProcessTerminate(crate::schema::ProcessTerminateData {
            pid,
            name: "worker".to_string(),
            process_start_time: Some(start),
        }),
    )
}

/// An event as an earlier agent run in `boot_id` captured it.
fn captured_in(boot_id: &str, run_id: &str, pid: i32, start: u64) -> AgentEvent {
    let mut event = terminate_event(pid, start);
    let origin = event.origin.as_mut().unwrap();
    origin.boot_id = boot_id.to_string();
    origin.run_id = Some(run_id.to_string());
    event
}

#[test]
fn replayed_events_keep_the_boot_run_and_start_time_of_their_capture() {
    // TRAPD#671: an event spooled before a reboot is delivered after it by an
    // agent with another boot_id and run_id. Stamping the current ones would
    // move the process into a boot it never ran in.
    let dir = TempDir::new("capture_identity");
    let captured = {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let event = captured_in("boot-before", "run-before", 4242, 777);
        s.push(event.clone()).unwrap();
        event
    };

    // The first restart also rewrites the journal, the second reads the result.
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        s.checkpoint();
    }
    let s = Spool::durable_at(dir.journal(), 100);
    let replayed = &s.peek_batch(10)[0].event;

    let (now, was) = (
        crate::schema::EventOrigin::new("test"),
        captured.origin.as_ref().unwrap(),
    );
    let origin = replayed.origin.as_ref().unwrap();
    assert_ne!(origin.boot_id, now.boot_id);
    assert_ne!(origin.run_id, now.run_id);
    assert_eq!(origin.boot_id, "boot-before");
    assert_eq!(origin.run_id.as_deref(), Some("run-before"));
    assert_eq!(origin.sequence_number, was.sequence_number);
    assert_eq!(origin.monotonic_timestamp_ns, was.monotonic_timestamp_ns);
    assert_eq!(origin.boot_id_scope, was.boot_id_scope);
    assert_eq!(
        canonical_key(replayed),
        ("boot-before".to_string(), 4242, 777)
    );
}

#[test]
fn pid_reuse_across_agent_restart_and_reboot_yields_distinct_canonical_keys() {
    let dir = TempDir::new("canonical_keys");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        // One process seen by two agent runs of one boot, then its PID reused
        // in that boot, then the same PID at the same tick after a reboot.
        s.push(captured_in("boot-a", "run-1", 4242, 777)).unwrap();
        s.push(captured_in("boot-a", "run-2", 4242, 777)).unwrap();
        s.push(captured_in("boot-a", "run-2", 4242, 9_001)).unwrap();
        s.push(captured_in("boot-b", "run-3", 4242, 777)).unwrap();
    }
    let s = Spool::durable_at(dir.journal(), 100);
    let keys: Vec<_> = s
        .peek_batch(10)
        .iter()
        .map(|entry| canonical_key(&entry.event))
        .collect();
    assert_eq!(keys.len(), 4);
    assert_eq!(keys[0], keys[1], "an agent restart is not a new process");
    let distinct: std::collections::HashSet<_> = keys.iter().collect();
    assert_eq!(distinct.len(), 3, "{keys:?}");
}

#[test]
fn retry_state_survives_a_restart() {
    let dir = TempDir::new("retry_state");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let seq = s.push(dummy_event()).unwrap();
        s.nack_at(&[seq], Instant::now());
        s.nack_at(&[seq], Instant::now());
        s.checkpoint();
    }

    let s2 = Spool::durable_at(dir.journal(), 100);
    let entry = &s2.peek_batch_at(10, Instant::now() + Duration::from_secs(3600))[0];
    assert_eq!(
        entry.attempts, 2,
        "a poison record must not reset its backoff every restart"
    );
}

#[test]
fn acknowledged_events_are_gone_after_a_checkpoint() {
    let dir = TempDir::new("checkpoint");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let seqs: Vec<u64> = (0..3).map(|_| s.push(dummy_event()).unwrap()).collect();
        s.ack(&seqs[..2]);
        s.checkpoint();
    }

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s2.len(), 1, "acknowledged events must not be replayed");
}

#[test]
fn without_a_checkpoint_delivery_is_at_least_once() {
    // The documented trade-off: a crash between "shipped" and "compacted"
    // replays already-delivered events. Duplicates are safe because event_id is
    // stable; losing them would not be.
    let dir = TempDir::new("atleastonce");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let seqs: Vec<u64> = (0..2).map(|_| s.push(dummy_event()).unwrap()).collect();
        s.ack(&seqs[..1]);
        // No checkpoint — simulates a crash right after shipping.
    }

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(
        s2.len(),
        2,
        "at-least-once: replaying a delivered event is acceptable, losing one is not"
    );
}

#[test]
fn replay_skips_duplicate_and_out_of_range_handles_and_honours_byte_budget() {
    let dir = TempDir::new("replay_handles");
    let mut data = Vec::new();
    for seq in [1, 1, u64::MAX, 2, 3] {
        data.extend(journal::encode(&JournalRecord::new(seq, dummy_event())).unwrap());
    }
    std::fs::write(dir.journal(), data).unwrap();
    let mut spool = Spool::open_at(dir.journal(), 100, 1100);
    assert_eq!(spool.corrupt_records(), 2);
    assert!(spool.bytes() <= 1100);
    let new = spool.push(dummy_event()).unwrap();
    assert_eq!(new, 4);
}

#[test]
fn count_limited_legacy_replay_preserves_original_even_when_bytes_fit() {
    let dir = TempDir::new("archive_count");
    let mut original = Vec::new();
    for seq in 1..=3 {
        original.extend(journal::encode(&JournalRecord::new(seq, dummy_event())).unwrap());
    }
    std::fs::write(dir.journal(), &original).unwrap();
    let s = Spool::durable_at(dir.journal(), 1);
    assert!(s.is_durable());
    assert_eq!(s.len(), 1);
    drop(s);
    let archive = dir.journal().with_extension("journal.pre-budget");
    assert_eq!(std::fs::read(&archive).unwrap(), original);
    let mut other = original.clone();
    other.extend(journal::encode(&JournalRecord::new(4, dummy_event())).unwrap());
    std::fs::write(dir.journal(), &other).unwrap();
    let s = Spool::durable_at(dir.journal(), 1);
    assert!(s.is_degraded());
    assert!(!s.is_durable());
    assert_eq!(std::fs::read(&archive).unwrap(), original);
    assert_eq!(std::fs::read(dir.journal()).unwrap(), other);
}

#[cfg(unix)]
#[test]
fn replay_refuses_special_files_without_replacing_them() {
    let dir = TempDir::new("replay_special");
    std::os::unix::fs::symlink("/dev/null", dir.journal()).unwrap();
    let spool = Spool::durable_at(dir.journal(), 100);
    assert!(spool.is_degraded());
    assert!(dir.journal().is_symlink());
    assert!(!spool.is_durable());
}

#[test]
fn handles_are_not_reissued_after_recovery() {
    let dir = TempDir::new("seq_continuity");
    let last = {
        let mut s = Spool::durable_at(dir.journal(), 100);
        let mut last = 0;
        for _ in 0..3 {
            last = s.push(dummy_event()).unwrap();
        }
        last
    };

    let mut s2 = Spool::durable_at(dir.journal(), 100);
    let next = s2.push(dummy_event()).unwrap();
    assert!(
        next > last,
        "a recovered spool must not reuse handle {last} (got {next})"
    );
}

#[test]
fn capacity_is_enforced_while_replaying() {
    let dir = TempDir::new("replay_cap");
    {
        let mut s = Spool::durable_at(dir.journal(), 50);
        for _ in 0..20 {
            s.push(dummy_event()).unwrap();
        }
    }
    // Restart with a much smaller cap: recovery must not blow past it.
    let s2 = Spool::durable_at(dir.journal(), 5);
    assert_eq!(s2.len(), 5, "a large journal must not overflow a small cap");
}

#[test]
fn replayed_events_balance_after_recovery_overflow_new_pushes_and_acknowledgement() {
    let dir = TempDir::new("replay_accounting");
    let mut ids = Vec::new();
    {
        let mut spool = Spool::durable_at(dir.journal(), 10);
        for _ in 0..5 {
            let event = detection_event();
            ids.push(event.event_id);
            spool.push(event).unwrap();
        }
        spool.checkpoint();
    }
    let mut spool = Spool::durable_at(dir.journal(), 3);
    let recovered = 5u64;
    assert_eq!(spool.dropped_total(), 2);
    assert_eq!(recovered, spool.len() as u64 + spool.dropped_total());
    let current = spool.push(dummy_event()).unwrap();
    assert!(spool
        .peek_batch(10)
        .iter()
        .any(|entry| entry.seq == current));
    assert!(spool
        .peek_batch(10)
        .iter()
        .all(|entry| entry.event.event_id != ids[2]));
    assert_eq!(recovered + 1, spool.len() as u64 + spool.dropped_total());
    let batch = spool.peek_batch(2);
    let acked = spool.ack(&batch.iter().map(|entry| entry.seq).collect::<Vec<_>>()) as u64;
    assert_eq!(acked, 2);
    assert_eq!(
        recovered + 1,
        acked + spool.len() as u64 + spool.dropped_total()
    );
}

// ── Damaged journals ─────────────────────────────────────────────────────────

#[test]
fn a_torn_final_record_is_recovered_around_not_flagged_as_corruption() {
    let dir = TempDir::new("torn_tail");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        s.push(dummy_event()).unwrap();
        s.push(dummy_event()).unwrap();
        s.checkpoint();
    }

    // Simulate a crash mid-append: chop the file's last few bytes.
    let mut bytes = std::fs::read(super::spool::first_segment(&dir.journal())).unwrap();
    bytes.truncate(bytes.len() - 12);
    std::fs::write(super::spool::first_segment(&dir.journal()), &bytes).unwrap();

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s2.len(), 1, "the intact record must still be recovered");
    assert_eq!(
        s2.corrupt_records(),
        0,
        "an interrupted append is expected, not corruption"
    );
}

#[test]
fn a_corrupt_record_is_counted_and_the_rest_still_recover() {
    let dir = TempDir::new("corrupt");
    {
        let mut s = Spool::durable_at(dir.journal(), 100);
        for _ in 0..3 {
            s.push(dummy_event()).unwrap();
        }
        s.checkpoint();
    }

    // Corrupt the payload of the middle record, leaving its framing intact.
    let text = std::fs::read_to_string(super::spool::first_segment(&dir.journal())).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let target = lines.len() / 2;
    let line = &mut lines[target];
    let mid = line.len() / 2 + 20;
    line.replace_range(mid..mid + 1, "X");
    std::fs::write(
        super::spool::first_segment(&dir.journal()),
        lines.join("\n") + "\n",
    )
    .unwrap();

    let s2 = Spool::durable_at(dir.journal(), 100);
    assert_eq!(
        s2.corrupt_records(),
        1,
        "corruption must be counted so health escalates to recovery_required"
    );
    assert_eq!(
        s2.len(),
        2,
        "one damaged record must not cost the whole journal"
    );
}

#[test]
fn a_journal_of_pure_garbage_does_not_crash_recovery() {
    let dir = TempDir::new("garbage");
    std::fs::write(
        dir.journal(),
        b"\x00\x01\x02 not a journal at all\n\xff\xfe\nzzzz 9 abc\n",
    )
    .unwrap();

    let s = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s.len(), 0);
    assert!(
        s.corrupt_records() > 0,
        "garbage must be reported, not ignored"
    );
}

#[test]
fn an_empty_journal_recovers_cleanly() {
    let dir = TempDir::new("empty");
    std::fs::write(dir.journal(), b"").unwrap();
    let s = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s.len(), 0);
    assert_eq!(s.corrupt_records(), 0);
}

#[test]
fn a_record_with_an_absurd_length_prefix_is_rejected_without_allocating() {
    let dir = TempDir::new("huge_len");
    let line = format!("00000000 {} x\n", u64::MAX);
    std::fs::write(dir.journal(), line.as_bytes()).unwrap();

    // The bound is what stops this from attempting a u64::MAX allocation.
    let s = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s.len(), 0);
    assert!(s.corrupt_records() > 0);
}

#[test]
fn a_record_from_a_newer_agent_is_skipped_not_misread() {
    let dir = TempDir::new("newer_version");
    let mut rec = JournalRecord::new(1, dummy_event());
    rec.v = journal::RECORD_VERSION + 99;
    let mut body = journal::JOURNAL_HEADER.as_bytes().to_vec();
    body.push(b'\n');
    body.extend_from_slice(&journal::encode(&rec).unwrap());
    std::fs::write(dir.journal(), &body).unwrap();

    let s = Spool::durable_at(dir.journal(), 100);
    assert_eq!(s.len(), 0, "an unreadable record must not be guessed at");
    assert_eq!(
        s.corrupt_records(),
        0,
        "a version mismatch is not disk corruption"
    );
}

// ── Filesystem failure ───────────────────────────────────────────────────────

#[test]
fn an_unwritable_location_degrades_to_memory_instead_of_failing() {
    // A read-only filesystem or a full disk must not stop collection.
    let dir = TempDir::new("unwritable");
    let s = Spool::durable_at(dir.unwritable_journal(), 100);
    assert!(s.is_degraded(), "the loss of durability must be visible");
    assert!(!s.is_durable());
}

#[test]
fn a_degraded_spool_still_accepts_and_serves_events() {
    let dir = TempDir::new("degraded");
    let mut s = Spool::durable_at(dir.unwritable_journal(), 100);
    assert!(s.is_degraded());
    assert!(!s.is_durable());
    s.push(dummy_event()).unwrap();
    assert_eq!(
        s.len(),
        1,
        "collection must continue even without durable backing"
    );
    assert_eq!(s.peek_batch(10).len(), 1);
}

#[test]
fn journal_files_are_not_world_readable() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new("perms");
        let mut s = Spool::durable_at(dir.journal(), 100);
        s.push(dummy_event()).unwrap();
        s.checkpoint();

        let mode = std::fs::metadata(super::spool::first_segment(&dir.journal()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "the journal holds full command lines — it must be owner-only"
        );

        let dir_mode = std::fs::metadata(dir.journal().parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "the spool directory must be owner-only");
        let seg_dir_mode = std::fs::metadata(dir.journal().with_extension("d"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            seg_dir_mode, 0o700,
            "the segment directory must be owner-only"
        );
    }
}

#[test]
fn compaction_leaves_no_temporary_file_behind() {
    let dir = TempDir::new("no_tmp");
    let mut s = Spool::durable_at(dir.journal(), 100);
    s.push(dummy_event()).unwrap();
    s.checkpoint();

    let leftovers: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .chain(std::fs::read_dir(dir.journal().with_extension("d")).unwrap())
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("tmp"))
        .collect();
    assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
}

// ── Whole-cycle invariant ────────────────────────────────────────────────────

#[test]
fn every_accepted_event_is_acknowledged_queued_or_counted_as_dropped() {
    // The pipeline's central promise, checked as arithmetic.
    let dir = TempDir::new("accounting");
    let mut s = Spool::durable_at(dir.journal(), 10);

    let mut accepted = 0u64;
    let mut refused = 0u64;
    for _ in 0..25 {
        match s.push(dummy_event()) {
            Ok(_) => accepted += 1,
            Err(_) => refused += 1,
        }
    }

    // Acknowledge half of what is still queued.
    let batch = s.peek_batch(5);
    let acked = s.ack(&batch.iter().map(|e| e.seq).collect::<Vec<_>>()) as u64;

    let queued = s.len() as u64;
    let evicted = s.dropped_total();

    assert_eq!(
        accepted,
        acked + queued + evicted,
        "accepted={accepted} must equal acked={acked} + queued={queued} + evicted={evicted}"
    );
    assert_eq!(refused, 0, "no event should have been refused in this run");
}

// ── Overflow policy ──────────────────────────────────────────────────────────

#[test]
fn overflow_keeps_current_bulk_telemetry_in_a_queue_of_detections() {
    let mut s = Spool::in_memory(3);
    let oldest = s.push(detection_event()).unwrap();
    s.push(detection_event()).unwrap();
    s.push(detection_event()).unwrap();
    let current = s.push(dummy_event()).unwrap();
    assert_eq!(s.len(), 3);
    assert_eq!(s.dropped_total(), 1);
    let held = s.peek_batch(10);
    assert!(held.iter().any(|e| e.seq == current));
    assert!(held.iter().all(|e| e.seq != oldest));
}

#[test]
fn overflow_evicts_oldest_detection_before_newer_bulk() {
    let mut s = Spool::in_memory(3);
    let oldest = s.push(detection_event()).unwrap();
    let second = s.push(dummy_event()).unwrap();
    let third = s.push(dummy_event()).unwrap();
    let fourth = s.push(detection_event()).unwrap();
    let mut held: Vec<_> = s.peek_batch(10).iter().map(|e| e.seq).collect();
    held.sort_unstable();
    assert_eq!(held, vec![second, third, fourth]);
    assert!(!held.contains(&oldest));
    assert_eq!(s.dropped_total(), 1);
}

#[test]
fn byte_overflow_keeps_the_newest_bulk_event() {
    let mut s = Spool::in_memory(10);
    let oldest = s.push(detection_event()).unwrap();
    s.push(dummy_event()).unwrap();
    let limit = s.bytes();
    let mut s = s.with_max_bytes(limit);
    let newest = s.push(dummy_event()).unwrap();
    let held = s.peek_batch(10);
    assert!(held.iter().any(|e| e.seq == newest));
    assert!(held.iter().all(|e| e.seq != oldest));
    assert!(s.bytes() <= limit);
    assert_eq!(s.dropped_total(), 1);
}

#[test]
fn a_full_queue_of_detections_evicts_the_oldest_and_reports_it() {
    let before = crate::telemetry::metrics::metrics()
        .snapshot()
        .spool_priority_evicted_total;
    let mut s = Spool::in_memory(2);
    let first = s.push(detection_event()).unwrap();
    s.push(detection_event()).unwrap();
    s.push(detection_event()).unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s.dropped_total(), 1);
    assert!(
        s.peek_batch(10).iter().all(|e| e.seq != first),
        "with no bulk left the oldest detection is the one shed"
    );
    let after = crate::telemetry::metrics::metrics()
        .snapshot()
        .spool_priority_evicted_total;
    assert!(
        after > before,
        "losing a detection must be reported separately"
    );
}

#[test]
fn accepted_events_are_counted_by_class() {
    let before = crate::telemetry::metrics::metrics().snapshot();
    crate::pipeline::accepted(&detection_event());
    let after = crate::telemetry::metrics::metrics().snapshot();
    let get = |s: &crate::telemetry::metrics::MetricsSnapshot| {
        s.events_by_class.get("detection").copied().unwrap_or(0)
    };
    assert!(get(&after) > get(&before));
}

#[tokio::test]
async fn next_batch_takes_queued_events_up_to_the_limit_and_reports_close() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(super::MAX_BATCH * 2);
    for _ in 0..(super::MAX_BATCH + 10) {
        tx.send(dummy_event()).await.unwrap();
    }
    let mut batch = Vec::new();
    assert!(super::next_batch(&mut rx, &mut batch).await);
    assert_eq!(batch.len(), super::MAX_BATCH, "one pass is bounded");
    batch.clear();
    assert!(super::next_batch(&mut rx, &mut batch).await);
    assert_eq!(batch.len(), 10, "the remainder arrives in the next pass");
    batch.clear();
    drop(tx);
    assert!(
        !super::next_batch(&mut rx, &mut batch).await,
        "a closed, drained channel ends the loop"
    );
    assert!(batch.is_empty());
}

#[test]
fn pipeline_and_consumer_batch_fit_the_large_record_payload_budget() {
    // Slot counts alone mask the cost of valid large log records. This
    // arithmetic budgets wire payload, not allocator overhead or host RSS.
    let (tx, _rx) = super::create_pipeline();
    let payload = crate::telemetry::limits::MAX_EVENT_BYTES;
    assert!(tx.max_capacity() * payload <= 16 * 1024 * 1024);
    const {
        assert!(super::MAX_BATCH * crate::telemetry::limits::MAX_EVENT_BYTES <= 8 * 1024 * 1024);
    }
}

// ── F21 / F25: reserved channel capacity for security-critical events ───────

fn bulk_open_event(sensitive: Option<&str>) -> AgentEvent {
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::Filesystem,
        EventAction::Open,
        Severity::Info,
        EventData::FileOpen(crate::schema::FileOpenData {
            pid: 42,
            uid: 1000,
            gid: 1000,
            username: "u".to_string(),
            comm: "flood".to_string(),
            path: "/dev/null".to_string(),
            flags: 1,
            exe: None,
            process_start_time: None,
            cmdline: None,
            cmdline_evidence: None,
            argv_sha256: None,
            truncated_fields: None,
            ppid: None,
            parent_exe: None,
            sensitive_class: sensitive.map(str::to_string),
            suppressed_repeats: None,
        }),
    )
}

#[test]
fn bulk_flood_cannot_take_reserved_slots() {
    let (tx, mut rx) = super::create_pipeline();
    let mut accepted = 0;
    for _ in 0..super::CHANNEL_CAPACITY * 4 {
        if super::try_emit(&tx, bulk_open_event(None), "test_flood") {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted,
        super::CHANNEL_CAPACITY - super::RESERVED_CRITICAL_SLOTS
    );
    // Security-critical events still find room while the flood continues.
    // Distinct command lines, so the exec repeat gate does not fold them.
    for i in 0..super::RESERVED_CRITICAL_SLOTS {
        assert!(super::try_emit(
            &tx,
            exec_event_with_cmdline(8 + i),
            "test_exec"
        ));
        assert!(!super::try_emit(&tx, bulk_open_event(None), "test_flood"));
    }
    // Once really full, everything is shed (bounded, no extra queue).
    assert!(!super::try_emit(
        &tx,
        exec_event_with_cmdline(7),
        "test_exec"
    ));
    drop(tx);
    let mut n = 0;
    while rx.try_recv().is_ok() {
        n += 1;
    }
    assert_eq!(n, super::CHANNEL_CAPACITY);
}

#[test]
fn sensitive_reads_and_non_telemetry_are_not_bulk() {
    assert!(super::is_bulk(&bulk_open_event(None)));
    assert!(!super::is_bulk(&bulk_open_event(Some("shadow"))));
    assert!(!super::is_bulk(&exec_event_with_cmdline(8)));
    assert!(!super::is_bulk(&dummy_event()));
}

fn fork_event() -> AgentEvent {
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::Process,
        EventAction::Fork,
        Severity::Info,
        EventData::Fork(crate::schema::ForkData {
            parent_pid: 1,
            child_pid: 2,
            parent_comm: "stress-ng".to_string(),
            child_comm: "stress-ng".to_string(),
            process_start_time: None,
            parent_start_time: None,
            thread: None,
            suppressed_repeats: None,
        }),
    )
}

#[test]
fn load_noise_is_bulk_but_persistence_and_credential_paths_are_not() {
    assert!(super::is_bulk(&fork_event()));
    for p in [
        "/etc/cron.d/rtlab-x",
        "/var/spool/cron/crontabs/root",
        "/etc/systemd/system/evil.service",
        "/home/u/.ssh/authorized_keys",
        "/root/.ssh/authorized_keys",
        "/etc/shadow",
        "/etc/ld.so.preload",
        "/etc/sudoers.d/x",
        "/tmp/.rt_history_x",
        "/home/u/.bash_history",
        "/home/u/.bashrc",
    ] {
        assert!(super::is_security_sensitive_path(p), "{p}");
    }
    for p in [
        "/tmp/stress-ng-123/hdd-0",
        "/home/u/build/target/foo.o",
        "/root/stress-ng-1/file",
        "/etc/hostname",
    ] {
        assert!(!super::is_security_sensitive_path(p), "{p}");
    }
}

#[test]
fn spool_at_capacity_evicts_bulk_before_security_events() {
    let mut s = Spool::in_memory(4);
    let exec = s.push(dummy_event()).unwrap();
    s.push(fork_event()).unwrap();
    s.push(fork_event()).unwrap();
    s.push(fork_event()).unwrap();
    // Two more events must evict the two oldest *bulk* entries, not the exec.
    s.push(fork_event()).unwrap();
    let exec2 = s.push(dummy_event()).unwrap();
    assert_eq!(s.len(), 4);
    assert!(s.contains_seq(exec));
    assert!(s.contains_seq(exec2));
}

#[test]
fn spool_without_bulk_entries_still_evicts_oldest_first() {
    let mut s = Spool::in_memory(2);
    let a = s.push(dummy_event()).unwrap();
    let b = s.push(dummy_event()).unwrap();
    let c = s.push(dummy_event()).unwrap();
    assert!(!s.contains_seq(a));
    assert!(s.contains_seq(b) && s.contains_seq(c));
}

fn fs_event(path: &str, integrity: crate::schema::IntegrityStatus) -> AgentEvent {
    use crate::schema::{FilesystemEventData, FilesystemOperation, FilesystemSource};
    AgentEvent::new(
        "agent-test".to_string(),
        "test-host".to_string(),
        EventClass::Filesystem,
        EventAction::Modify,
        Severity::Info,
        EventData::Filesystem(FilesystemEventData {
            path: path.to_string(),
            operation: FilesystemOperation::Modified,
            source: FilesystemSource::PeriodicScan,
            integrity,
            expected_hash: None,
            actual_hash: None,
            size_delta: None,
            actor: None,
            actor_evidence: None,
            change_summary: None,
            content_kind: None,
        }),
    )
}

#[test]
fn integrity_violations_are_never_bulk() {
    use crate::schema::IntegrityStatus;
    assert!(super::is_bulk(&fs_event(
        "/tmp/x",
        IntegrityStatus::NotChecked
    )));
    assert!(!super::is_bulk(&fs_event(
        "/tmp/x",
        IntegrityStatus::Violation
    )));
}

#[test]
fn relative_paths_are_kept_conservatively() {
    for p in ["evil.service", "./authorized_keys", "../cron.d/x", ""] {
        assert!(super::is_security_sensitive_path(p), "{p:?}");
    }
    assert!(!super::is_bulk(&fs_event(
        "evil.service",
        crate::schema::IntegrityStatus::NotChecked
    )));
}

#[test]
fn windows_persistence_paths_are_sensitive() {
    for p in [
        r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk",
        r"C:\Windows\System32\Tasks\Evil",
        r"\\?\C:\Windows\System32\drivers\etc\hosts",
        "c:/programdata/trapd/config.json",
    ] {
        assert!(super::is_security_sensitive_path(p), "{p}");
    }
    assert!(!super::is_security_sensitive_path(r"C:\build\obj\foo.o"));
}

#[test]
fn unnormalised_absolute_paths_are_sensitive() {
    for p in [
        "/tmp/../etc/systemd/system/evil.service",
        "/etc//systemd/system/evil.service",
        "/tmp/./x",
        "/tmp/..",
        r"C:\temp\..\Windows\System32\Tasks\x",
        r"C:\temp\.\x",
    ] {
        assert!(super::is_security_sensitive_path(p), "{p}");
    }
    assert!(!super::is_security_sensitive_path("/tmp/a..b/.hidden"));
}

#[test]
fn protected_directories_themselves_are_sensitive() {
    for p in [
        "/home/u/.ssh",
        "/root/.ssh",
        r"C:\Users\u\.ssh",
        "/etc/cron.d",
        "/etc/systemd",
        "/etc/systemd/system",
        "/usr/lib/systemd",
        "/etc/pam.d",
        "/etc/init.d",
        "/etc/ssh",
        "/var/spool/cron",
    ] {
        assert!(super::is_security_sensitive_path(p), "{p}");
    }
    assert!(!super::is_security_sensitive_path("/home/u/.sshx"));
}

/// The front of the queue is all program starts once the bulk events there are
/// gone. The noise behind them must still go first, however far back it is.
#[test]
fn spool_finds_bulk_events_behind_a_long_run_of_security_events() {
    let mut s = Spool::in_memory(6_000);
    let execs: Vec<u64> = (0..3_000).map(|_| s.push(dummy_event()).unwrap()).collect();
    for _ in 0..10_000 {
        s.push(fork_event()).unwrap();
    }
    assert!(s.len() <= 6_000 && s.len() > 5_800, "{}", s.len());
    assert!(execs.iter().all(|seq| s.contains_seq(*seq)));
    assert_eq!(s.dropped_total(), 13_000 - s.len() as u64);
}

fn exec_of(exe: &str, n: usize) -> AgentEvent {
    let mut event = exec_event_with_cmdline(8);
    if let EventData::ProcessExec(e) = &mut event.data {
        e.exe = exe.to_string();
        e.cmdline = format!("{exe} {n}");
    }
    event
}

/// Neither bulk nor a finding: a flood of one program may not push out what
/// others did, and the queue still ends with the newest events.
#[test]
fn a_flood_of_one_program_evicts_itself() {
    let mut s = Spool::in_memory(2_000);
    let before = s.push(exec_of("/tmp/payload", 0)).unwrap();
    let mut last = 0;
    for i in 0..5_000 {
        last = s.push(exec_of("/usr/bin/echo", i)).unwrap();
    }
    let after = s.push(exec_of("/tmp/payload", 1)).unwrap();
    assert_eq!(s.len(), 2_000);
    for seq in [before, last, after] {
        assert!(s.contains_seq(seq));
    }
}

#[test]
fn without_a_flood_the_oldest_event_goes() {
    let mut s = Spool::in_memory(100);
    let first = s.push(exec_of("/usr/bin/p0", 0)).unwrap();
    let second = s.push(exec_of("/usr/bin/p1", 0)).unwrap();
    for i in 2..101 {
        s.push(exec_of(&format!("/usr/bin/p{i}"), 0)).unwrap();
    }
    assert!(!s.contains_seq(first));
    assert!(s.contains_seq(second));
}

/// What counts as noise must be known again after a restart.
#[test]
fn eviction_after_a_restart_still_spares_security_events() {
    let dir = std::env::temp_dir().join(format!("trapd_evict_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("queue.journal");
    {
        let mut s = Spool::durable_at(path.clone(), 100);
        s.push(exec_of("/tmp/payload", 0)).unwrap();
        for _ in 0..99 {
            s.push(fork_event()).unwrap();
        }
        s.checkpoint();
    }
    let mut s = Spool::durable_at(path, 100);
    assert_eq!(s.len(), 100);
    for i in 0..300 {
        s.push(exec_of("/usr/bin/echo", i)).unwrap();
    }
    let first = s.peek_batch(1).remove(0);
    assert!(matches!(&first.event.data, EventData::ProcessExec(e) if e.exe == "/tmp/payload"));
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_write_to_a_protected_place_is_not_bulk() {
    let open = |path: &str, flags: u64| {
        let mut event = bulk_open_event(None);
        if let EventData::FileOpen(o) = &mut event.data {
            o.path = path.to_string();
            o.flags = flags;
        }
        event
    };
    for path in ["/etc/cron.d/x", "/root/.ssh/authorized_keys", "/etc/shadow"] {
        assert_eq!(
            super::lane(&open(path, 0x241)),
            super::Lane::Evidence,
            "{path}"
        );
        // Every `ls` reads /etc/passwd.
        assert!(super::is_bulk(&open(path, 0)), "{path}");
    }
    for path in ["/tmp/x", "foo.o"] {
        assert!(super::is_bulk(&open(path, 0x241)), "{path}");
    }
}

#[test]
fn paths_that_cannot_be_resolved_are_activity_not_evidence() {
    use crate::schema::IntegrityStatus;
    let lane = |path| super::lane(&fs_event(path, IntegrityStatus::NotChecked));
    assert_eq!(lane("evil.service"), super::Lane::Activity);
    assert_eq!(lane("/etc/cron.d/x"), super::Lane::Evidence);
    assert_eq!(lane("/tmp/x"), super::Lane::Bulk);
}
