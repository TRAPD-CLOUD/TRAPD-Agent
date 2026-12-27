//! Burst measurement for the collector->consumer channel (GAP-MATRIX L1).
//!
//! Drives the *real* downstream stages — [`try_emit`], [`next_batch`],
//! `consume_batch` (classification, accounting, local write, SIEM hook) and the
//! durable [`Spool`] journal in a temp directory — with synthetic bursts, and
//! reports drops, peak channel occupancy and drain time per channel capacity.
//! Nothing touches the network and no collector runs.
//!
//! The producer is a plain OS thread calling `try_emit`, which is how the
//! ring-buffer consumer threads feed the channel in production.
//!
//! ```text
//! cargo test --release -p trapd-agent pipeline::burst -- --ignored --nocapture
//! ```
//!
//! Drops are counted from `try_emit`'s return value, not from the global
//! metrics, so concurrently running tests cannot skew the numbers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::{next_batch_with, overflow, try_emit, Spool, CHANNEL_CAPACITY, MAX_BATCH};
use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, ExecEventData, FileOpenData, NetworkSocketData,
    Severity,
};

#[derive(Clone, Copy, Debug)]
enum Kind {
    Process,
    File,
    Connection,
}

fn event(kind: Kind, i: u64) -> AgentEvent {
    match kind {
        Kind::Process => AgentEvent::new(
            "agent-burst".to_string(),
            "burst-host".to_string(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::new(ExecEventData {
                pid: i as i32,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                username: "alice".into(),
                comm: "cc1plus".into(),
                exe: "/usr/lib/gcc/x86_64-linux-gnu/13/cc1plus".into(),
                // Distinct per event (one source file each), so the exec
                // repeat gate does not fold the burst.
                cmdline: format!(
                    "/usr/lib/gcc/x86_64-linux-gnu/13/cc1plus -quiet -I include -I src \
                     -D NDEBUG -O2 -std=gnu++20 -o /tmp/ccXXXXXX.s src/module{i}.cpp"
                ),
                cwd: "/home/alice/build".into(),
                ..Default::default()
            })),
        ),
        Kind::Connection => AgentEvent::new(
            "agent-burst".to_string(),
            "burst-host".to_string(),
            EventClass::Network,
            EventAction::Connection,
            Severity::Info,
            EventData::NetworkSocket(NetworkSocketData {
                pid: 4_000,
                uid: 1_000,
                gid: 1_000,
                username: "alice".into(),
                comm: "client".into(),
                op: "connect".into(),
                family: "ipv4".into(),
                addr: "127.0.0.1".into(),
                port: (i % 60_000) as u16,
                process_start_time: Some(77),
            }),
        ),
        Kind::File => AgentEvent::new(
            "agent-burst".to_string(),
            "burst-host".to_string(),
            EventClass::Filesystem,
            EventAction::Open,
            Severity::Info,
            EventData::FileOpen(FileOpenData {
                pid: (i % 4000) as i32,
                uid: 1000,
                gid: 1000,
                username: "alice".into(),
                comm: "node".into(),
                path: format!("/home/alice/project/node_modules/pkg{}/index.js", i % 5000),
                flags: 0,
                exe: None,
                process_start_time: None,
                cmdline: None,
                cmdline_evidence: None,
                argv_sha256: None,
                truncated_fields: None,
                ppid: None,
                parent_exe: None,
                sensitive_class: None,
                suppressed_repeats: None,
            }),
        ),
    }
}

/// How the producer paces itself.
#[derive(Clone, Copy, Debug)]
enum Load {
    /// `total` events as fast as the producer thread can emit them.
    Max { total: u64 },
    /// `per_sec` events/s for `secs` seconds (catch-up bursts every ~1 ms tick).
    Rate { per_sec: u64, secs: u64 },
}

impl Load {
    fn total(self) -> u64 {
        match self {
            Load::Max { total } => total,
            Load::Rate { per_sec, secs } => per_sec * secs,
        }
    }
}

#[derive(Debug)]
struct Outcome {
    sent: u64,
    dropped: u64,
    peak_occupancy: usize,
    drain: Duration,
    spooled: usize,
    spool_dropped: u64,
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trapd_burst_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run one scenario against a channel of `capacity` and the real consumer.
///
/// `consume` = `false` withholds the consumer until the producer has finished,
/// which is the deterministic worst case (a stalled consumer).
fn run(kind: Kind, load: Load, capacity: usize, consume: bool) -> Outcome {
    run_with(kind, load, capacity, consume, false)
}

fn run_with(
    kind: Kind,
    load: Load,
    capacity: usize,
    consume: bool,
    with_overflow: bool,
) -> Outcome {
    let dir = TempDir::new();
    // Large enough that the spool itself never sheds: this isolates the channel.
    let spool = Spool::durable_at(dir.0.join("queue.journal"), 200_000);
    let spool = Arc::new(Mutex::new(spool));
    let siem = crate::output::siem::SiemForwarder::from_config(
        &crate::config::AgentConfig::default(),
        env!("CARGO_PKG_VERSION"),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (tx, mut rx) = mpsc::channel::<AgentEvent>(capacity);
    let overflow = with_overflow.then(|| overflow::enable(&tx));
    let consumed = Arc::new(AtomicU64::new(0));
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let mut go_tx = Some(go_tx);

    let consumer = {
        let spool = Arc::clone(&spool);
        let consumed = Arc::clone(&consumed);
        rt.spawn(async move {
            let _ = go_rx.await;
            let mut checkpoints = crate::detection::CheckpointTracker::default();
            let mut batch = Vec::with_capacity(MAX_BATCH);
            while next_batch_with(&mut rx, overflow.as_deref(), &mut batch).await {
                let n = batch.len() as u64;
                crate::consume_batch(
                    std::mem::take(&mut batch),
                    &mut checkpoints,
                    None,
                    &crate::output::OutputMode::Off,
                    &spool,
                    &siem,
                )
                .await;
                consumed.fetch_add(n, Ordering::Relaxed);
            }
        })
    };
    if consume {
        let _ = go_tx.take().map(|g| g.send(()));
    }

    let total = load.total();
    let producer = std::thread::spawn(move || {
        let (mut sent, mut dropped, mut peak) = (0u64, 0u64, 0usize);
        let start = Instant::now();
        let mut emit = |i: u64, tx: &mpsc::Sender<AgentEvent>| {
            if try_emit(tx, event(kind, i), "burst") {
                sent += 1;
            } else {
                dropped += 1;
            }
            peak = peak.max(tx.max_capacity() - tx.capacity());
        };
        match load {
            Load::Max { total } => (0..total).for_each(|i| emit(i, &tx)),
            Load::Rate { per_sec, .. } => {
                let mut i = 0u64;
                while i < total {
                    let due = ((start.elapsed().as_secs_f64() * per_sec as f64) as u64).min(total);
                    while i < due {
                        emit(i, &tx);
                        i += 1;
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
        (sent, dropped, peak, tx)
    });
    let (sent, dropped, peak, tx) = producer.join().unwrap();
    let done = Instant::now();
    if let Some(g) = go_tx.take() {
        let _ = g.send(());
    }
    while consumed.load(Ordering::Relaxed) < sent {
        std::thread::sleep(Duration::from_millis(1));
    }
    let drain = done.elapsed();
    drop(tx);
    rt.block_on(consumer).unwrap();
    assert_eq!(sent + dropped, total);

    let (spooled, spool_dropped) = {
        let s = spool.lock().unwrap();
        (s.len(), s.dropped_total())
    };
    Outcome {
        sent,
        dropped,
        peak_occupancy: peak,
        drain,
        spooled,
        spool_dropped,
    }
}

// ---------------------------------------------------------------------------
// Fast, deterministic regression tests
// ---------------------------------------------------------------------------

/// The worst case for a burst of exactly `CHANNEL_CAPACITY` events: the consumer
/// makes no progress at all while it arrives. Nothing may be dropped, and every
/// event must then reach the spool. No clocks involved.
#[test]
fn a_burst_up_to_the_configured_capacity_is_not_dropped_even_with_a_stalled_consumer() {
    let out = run(
        Kind::Process,
        Load::Max {
            total: CHANNEL_CAPACITY as u64,
        },
        CHANNEL_CAPACITY,
        false,
    );
    assert_eq!(out.dropped, 0, "{out:?}");
    assert_eq!(out.peak_occupancy, CHANNEL_CAPACITY);
    assert_eq!(out.spooled as u64, out.sent, "{out:?}");
    assert_eq!(out.spool_dropped, 0);
}

/// The loss is exactly the overflow and nothing else: attribution stays exact.
#[test]
fn overflow_beyond_capacity_is_counted_exactly_and_the_rest_is_delivered() {
    let extra = 100u64;
    let out = run(
        Kind::File,
        Load::Max {
            total: 1_024 + extra,
        },
        1_024,
        false,
    );
    // File opens are bulk telemetry: they never take the reserved slots.
    let reserved = super::RESERVED_CRITICAL_SLOTS as u64;
    assert_eq!(out.dropped, extra + reserved, "{out:?}");
    assert_eq!(out.sent, 1_024 - reserved);
    assert_eq!(out.spooled as u64, 1_024 - reserved);
}

/// Finding `exec-flood-drops`: `for i in $(seq 30000); do /bin/true; done`
/// filled the channel with identical execs and the payload exec that followed
/// was dropped. With the consumer fully stalled (worst case), the flood must be
/// folded and a new exec, a different command line and a non-exec
/// security event must all still get a slot.
#[test]
fn identical_exec_flood_does_not_crowd_out_a_new_exec() {
    let (tx, mut rx) = mpsc::channel::<AgentEvent>(CHANNEL_CAPACITY);
    let flood = |i: u64| {
        let mut e = event(Kind::Process, i);
        if let EventData::ProcessExec(x) = &mut e.data {
            x.exe = "/bin/true-flood-test".into();
            x.cmdline = "/bin/true-flood-test".into();
            x.ppid = 4242;
        }
        e
    };
    let mut rejected = 0u64;
    for i in 0..30_000 {
        if !try_emit(&tx, flood(i), "burst") {
            rejected += 1;
        }
    }
    assert_eq!(rejected, 0, "identical execs must be folded, not dropped");
    let occupied = tx.max_capacity() - tx.capacity();
    assert!(
        occupied <= CHANNEL_CAPACITY / 2 + super::exec_repeat::PASS_PER_WINDOW as usize,
        "flood took {occupied} slots"
    );

    let mut payload = flood(0);
    if let EventData::ProcessExec(x) = &mut payload.data {
        x.exe = "/tmp/payload-flood-test".into();
        x.cmdline = "/tmp/payload-flood-test --connect".into();
    }
    let payload_id = payload.event_id;
    assert!(try_emit(&tx, payload, "burst"), "payload exec was dropped");
    let file = event(Kind::File, 1);
    let file_id = file.event_id;
    // A bulk file open still respects the reserved slots and also fits.
    assert!(try_emit(&tx, file, "burst"));

    drop(tx);
    let mut ids = Vec::new();
    while let Ok(e) = rx.try_recv() {
        ids.push(e.event_id);
    }
    assert!(ids.contains(&payload_id));
    assert!(ids.contains(&file_id));
}

// ---------------------------------------------------------------------------
// Measurement (ignored: timing-dependent, run on a reference machine)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "measurement, prints a table; run with --release -- --ignored --nocapture"]
fn burst_measurement_table() {
    let scenarios: [(&str, Kind, Load); 6] = [
        ("max 1k", Kind::Process, Load::Max { total: 1_000 }),
        ("max 5k", Kind::Process, Load::Max { total: 5_000 }),
        ("max 20k", Kind::Process, Load::Max { total: 20_000 }),
        ("max 50k", Kind::Process, Load::Max { total: 50_000 }),
        (
            "process storm 2k/s x5s",
            Kind::Process,
            Load::Rate {
                per_sec: 2_000,
                secs: 5,
            },
        ),
        (
            "file storm 10k/s x2s",
            Kind::File,
            Load::Rate {
                per_sec: 10_000,
                secs: 2,
            },
        ),
    ];
    println!(
        "| scenario | capacity | sent | dropped (userspace_channel_full) | peak occupancy | drain ms | spooled | spool drops |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for (name, kind, load) in scenarios {
        for cap in [1_024usize, 4_096, 16_384] {
            let o = run(kind, load, cap, true);
            println!(
                "| {name} | {cap} | {} | {} | {} | {} | {} | {} |",
                o.sent,
                o.dropped,
                o.peak_occupancy,
                o.drain.as_millis(),
                o.spooled,
                o.spool_dropped
            );
        }
    }
}

/// A large copy as seen on the lab VM on 2026-12-24: about 13 000 file events
/// within a second.
#[test]
#[ignore = "measurement; run with --release -- --ignored --exact --nocapture"]
fn file_burst_with_and_without_overflow() {
    for with_overflow in [false, true] {
        let out = run_with(
            Kind::File,
            Load::Rate {
                per_sec: 13_000,
                secs: 1,
            },
            CHANNEL_CAPACITY,
            true,
            with_overflow,
        );
        println!("overflow={with_overflow}: {out:?}");
    }
}

/// TRAPD#941: 212 of 1 000 connections were lost at 2 400 a second, none at 441.
#[test]
#[ignore = "measurement; run with -- --ignored --exact --nocapture"]
fn connections_per_second() {
    for per_sec in [441, 2_400, 10_000] {
        let out = run_with(
            Kind::Connection,
            Load::Rate { per_sec, secs: 1 },
            CHANNEL_CAPACITY,
            true,
            true,
        );
        println!("{per_sec}/s: {} lost, {out:?}", out.dropped);
    }
}
