//! Does an attack chain survive load it is hidden in (issues #335, TRAPD#941)?
//!
//! Drives the real [`try_emit`], [`next_batch_with`], consumer and durable
//! [`Spool`] with load far above what the consumer and the sender are given.
//! No clocks and no threads: one simulated tick emits the noise, then lets the
//! consumer take one batch, then lets the sender deliver a few events. The
//! outcome is therefore the same on every machine, and it is a gate in the
//! normal test run.
//!
//! The kernel's ring buffers are not part of this: what they lose never
//! reaches [`try_emit`].

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use uuid::Uuid;

use crate::telemetry::metrics::metrics;

use super::{next_batch_with, overflow, try_emit, Spool, CHANNEL_CAPACITY, MAX_BATCH};
use crate::schema::{
    AgentEvent, DetectionData, EventAction, EventClass, EventData, ExecEventData, FileChmodData,
    FileOpenData, FileUnlinkData, FilesystemEventData, FilesystemOperation, FilesystemSource,
    ForkData, IntegrityStatus, NetworkSocketData, Severity,
};

fn event(class: EventClass, action: EventAction, data: EventData) -> AgentEvent {
    AgentEvent::new(
        "agent-load".into(),
        "load-host".into(),
        class,
        action,
        Severity::Info,
        data,
    )
}

fn exec(exe: &str, cmdline: String) -> AgentEvent {
    event(
        EventClass::Process,
        EventAction::Exec,
        EventData::ProcessExec(Box::new(ExecEventData {
            pid: 4_000,
            ppid: 3_999,
            uid: 1_000,
            username: "alice".into(),
            exe: exe.into(),
            cmdline,
            cwd: "/tmp".into(),
            ..Default::default()
        })),
    )
}

fn socket(comm: &str, op: &str, port: u16) -> AgentEvent {
    event(
        EventClass::Network,
        EventAction::Connection,
        EventData::NetworkSocket(NetworkSocketData {
            pid: 4_001,
            uid: 1_000,
            gid: 1_000,
            username: "alice".into(),
            comm: comm.into(),
            op: op.into(),
            family: "ipv4".into(),
            addr: "127.0.0.1".into(),
            port,
            process_start_time: Some(77),
        }),
    )
}

fn open(comm: &str, path: String, class: Option<&str>) -> AgentEvent {
    event(
        EventClass::Filesystem,
        EventAction::Open,
        EventData::FileOpen(FileOpenData {
            pid: 4_002,
            uid: 1_000,
            gid: 1_000,
            username: "alice".into(),
            comm: comm.into(),
            path,
            // O_WRONLY | O_CREAT, or a plain read of a watched file.
            flags: if class.is_some() { 0 } else { 0x41 },
            exe: None,
            process_start_time: Some(77),
            cmdline: None,
            cmdline_evidence: None,
            argv_sha256: None,
            truncated_fields: None,
            ppid: None,
            parent_exe: None,
            sensitive_class: class.map(str::to_string),
            suppressed_repeats: None,
        }),
    )
}

fn changed(path: String) -> AgentEvent {
    event(
        EventClass::Filesystem,
        EventAction::Modify,
        EventData::Filesystem(FilesystemEventData {
            path,
            operation: FilesystemOperation::Modified,
            source: FilesystemSource::PeriodicScan,
            integrity: IntegrityStatus::NotChecked,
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

fn unlink(comm: &str, path: String) -> AgentEvent {
    event(
        EventClass::Filesystem,
        EventAction::Unlink,
        EventData::FileUnlink(FileUnlinkData {
            pid: 4_003,
            uid: 1_000,
            gid: 1_000,
            username: "alice".into(),
            comm: comm.into(),
            path,
            process_start_time: Some(77),
            exe: None,
        }),
    )
}

fn chmod(path: String) -> AgentEvent {
    event(
        EventClass::Filesystem,
        EventAction::Chmod,
        EventData::FileChmod(FileChmodData {
            pid: 4_004,
            uid: 1_000,
            gid: 1_000,
            username: "alice".into(),
            comm: "chmod".into(),
            path,
            mode: 0o755,
            process_start_time: Some(77),
            exe: None,
        }),
    )
}

fn fork(comm: &str, child: i32) -> AgentEvent {
    event(
        EventClass::Process,
        EventAction::Fork,
        EventData::Fork(ForkData {
            parent_pid: 5_000,
            child_pid: child,
            parent_comm: comm.into(),
            child_comm: comm.into(),
            process_start_time: Some(77),
            parent_start_time: Some(7),
            thread: None,
            suppressed_repeats: None,
        }),
    )
}

/// The seven steps of issue #335 as the sensors report them, round `n`.
fn attack_chain(n: usize) -> Vec<(&'static str, AgentEvent)> {
    vec![
        (
            "reverse shell",
            exec(
                "/usr/bin/bash",
                format!("bash -c exec 3<>/dev/tcp/127.0.0.1/14444 # {n}"),
            ),
        ),
        ("reverse shell", socket("bash", "connect", 14_444)),
        (
            "cron persistence",
            exec("/usr/bin/tee", format!("tee /etc/cron.d/rtlab-{n}")),
        ),
        (
            "cron persistence",
            open("tee", format!("/etc/cron.d/rtlab-{n}"), None),
        ),
        (
            "cron persistence",
            changed(format!("/etc/cron.d/rtlab-{n}")),
        ),
        (
            "shadow read",
            exec("/usr/bin/cat", format!("cat /etc/shadow # {n}")),
        ),
        (
            "shadow read",
            open("cat", "/etc/shadow".into(), Some("shadow")),
        ),
        ("hidden binary", chmod(format!("/tmp/.h{n}"))),
        (
            "hidden binary",
            exec(&format!("/tmp/.h{n}"), format!("/tmp/.h{n}")),
        ),
        (
            "kernel thread name",
            exec(
                &format!("/tmp/[kworker{n}]"),
                format!("/tmp/[kworker{n}] -h"),
            ),
        ),
        (
            "ssh key",
            open("bash", "/home/alice/.ssh/authorized_keys".into(), None),
        ),
        (
            "ssh key",
            changed("/home/alice/.ssh/authorized_keys".into()),
        ),
        (
            "history wiped",
            exec(
                "/usr/bin/ln",
                format!("ln -sf /dev/null /tmp/.rt_history_{n}"),
            ),
        ),
        (
            "finding",
            event(
                EventClass::Detection,
                EventAction::Detected,
                EventData::Detection(Box::new(DetectionData {
                    rule_id: "deception.honeytoken_access".into(),
                    subject: format!("/root/.aws/credentials-{n}"),
                    ..Default::default()
                })),
            ),
        ),
    ]
}

/// What the attack hides in.
#[derive(Clone, Copy, Debug)]
enum Noise {
    /// `stress-ng --fork --hdd --dentry --sock`: mostly files and forks.
    StressNg,
    /// One program opening connections.
    Connections,
    /// Programs started with a different command line each time.
    Execs,
}

fn noise(kind: Noise, i: usize) -> AgentEvent {
    match kind {
        Noise::StressNg => match i % 10 {
            0..=3 => fork("stress-ng-fork", 10_000 + (i % 20_000) as i32),
            4 | 5 => open("stress-ng-hdd", format!("/tmp/stress-ng-1/hdd-{i}"), None),
            6 => changed(format!("/tmp/stress-ng-1/hdd-{i}")),
            7 => unlink("stress-ng-dentr", format!("/tmp/stress-ng-1/d-{i}")),
            // The path argument of the system call: relative ones are kept.
            8 => unlink("stress-ng-dentr", format!("d-{i}")),
            _ => socket("stress-ng-sock", "connect", 10_000 + (i % 100) as u16),
        },
        Noise::Connections => socket("scan", "connect", (i % 60_000) as u16),
        Noise::Execs => exec("/usr/bin/echo", format!("echo {i}")),
    }
}

#[derive(Default, Debug)]
struct Survivors {
    /// Per step: events emitted and events delivered or still queued.
    chain: BTreeMap<&'static str, (usize, usize)>,
    noise: (usize, usize),
}

impl Survivors {
    fn chain_total(&self) -> (usize, usize) {
        self.chain
            .values()
            .fold((0, 0), |(a, b), (x, y)| (a + x, b + y))
    }
}

struct Plan {
    kind: Noise,
    ticks: usize,
    /// Noise events per tick; the consumer takes at most [`MAX_BATCH`].
    per_tick: usize,
    /// Events the sender delivers per tick.
    sent_per_tick: usize,
    spool_max: usize,
}

fn run(plan: &Plan) -> Survivors {
    let dir = std::env::temp_dir().join(format!("trapd_attack_load_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let spool = Arc::new(Mutex::new(Spool::durable_at(
        dir.join("queue.journal"),
        plan.spool_max,
    )));
    let siem = crate::output::siem::SiemForwarder::from_config(
        &crate::config::AgentConfig::default(),
        env!("CARGO_PKG_VERSION"),
    );
    let mut out = Survivors::default();
    let mut chain: Vec<(&'static str, Uuid)> = Vec::new();
    let mut arrived: HashSet<Uuid> = HashSet::new();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentEvent>(CHANNEL_CAPACITY);
        let lanes = overflow::enable(&tx);
        let mut checkpoints = crate::detection::CheckpointTracker::default();
        let mut batch = Vec::with_capacity(MAX_BATCH);
        let mut emitted = 0usize;
        for tick in 0..plan.ticks {
            // One event of the chain every fourth tick, in the middle of the noise.
            let mut step = (tick % 4 == 0).then(|| {
                let at = tick / 4;
                let len = attack_chain(0).len();
                attack_chain(at / len).swap_remove(at % len)
            });
            for i in 0..plan.per_tick {
                if i == plan.per_tick / 2 {
                    if let Some((name, event)) = step.take() {
                        chain.push((name, event.event_id));
                        try_emit(&tx, event, "attack_load");
                    }
                }
                try_emit(&tx, noise(plan.kind, emitted), "attack_load");
                emitted += 1;
            }
            tokio::select! {
                biased;
                more = next_batch_with(&mut rx, Some(&lanes), &mut batch) => assert!(more),
                () = std::future::ready(()) => {}
            }
            crate::consume_batch(
                std::mem::take(&mut batch),
                &mut checkpoints,
                None,
                &crate::output::OutputMode::Off,
                &spool,
                &siem,
            )
            .await;
            let mut spool = spool.lock().unwrap();
            let sent = spool.peek_batch(plan.sent_per_tick);
            let seqs: Vec<u64> = sent.iter().map(|e| e.seq).collect();
            arrived.extend(sent.iter().map(|e| e.event.event_id));
            spool.ack(&seqs);
        }
        out.noise.0 = emitted;
        // The load ends: what is waiting is written and delivered.
        drop(tx);
        while next_batch_with(&mut rx, Some(&lanes), &mut batch).await {
            crate::consume_batch(
                std::mem::take(&mut batch),
                &mut checkpoints,
                None,
                &crate::output::OutputMode::Off,
                &spool,
                &siem,
            )
            .await;
        }
    });
    let mut spool = spool.lock().unwrap();
    while spool.len() > 0 {
        let sent = spool.peek_batch(500);
        assert!(!sent.is_empty(), "entries left that cannot be delivered");
        let seqs: Vec<u64> = sent.iter().map(|e| e.seq).collect();
        arrived.extend(sent.iter().map(|e| e.event.event_id));
        spool.ack(&seqs);
    }
    let _ = std::fs::remove_dir_all(&dir);

    for (name, id) in &chain {
        let entry = out.chain.entry(name).or_default();
        entry.0 += 1;
        entry.1 += usize::from(arrived.contains(id));
    }
    out.noise.1 = arrived.len() - out.chain_total().1;
    out
}

fn plan(kind: Noise) -> Plan {
    Plan {
        kind,
        ticks: 200,
        // Ten times what the consumer takes, 80 times what the sender takes.
        per_tick: 10 * MAX_BATCH,
        sent_per_tick: 4,
        spool_max: 2_000,
    }
}

fn check(kind: Noise) {
    let started = std::time::Instant::now();
    let dropped = || metrics().snapshot().collector_events_dropped_total;
    let before = dropped();
    let out = run(&plan(kind));
    // Process-wide and moved by other tests too, so a lower bound.
    let counted = dropped() - before;
    println!("{kind:?} in {:?}: {out:#?}", started.elapsed());
    let (sent, kept) = out.chain_total();
    println!(
        "{kind:?}: attack chain {kept} of {sent}, noise {} of {}",
        out.noise.1, out.noise.0
    );
    assert_eq!(kept, sent, "events of the attack were lost: {out:#?}");
    let lost = out.noise.0 - out.noise.1;
    assert!(
        lost > out.noise.0 / 2,
        "the load was not above capacity: {out:#?}"
    );
    assert!(
        counted >= lost as u64,
        "{lost} events lost, only {counted} counted"
    );
}

#[test]
fn an_attack_survives_file_and_fork_noise() {
    check(Noise::StressNg);
}

#[test]
fn an_attack_survives_a_flood_of_connections() {
    check(Noise::Connections);
}

#[test]
fn an_attack_survives_a_flood_of_program_starts() {
    check(Noise::Execs);
}
