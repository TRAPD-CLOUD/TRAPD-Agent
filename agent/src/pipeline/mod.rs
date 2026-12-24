//! The event pipeline: the in-process channel, the durable queue behind backend
//! delivery, and the accounting that makes every loss explicable.
//!
//! Collectors push [`AgentEvent`]s into a bounded mpsc channel. A single
//! consumer drains it, writes each event locally, runs the detection engine, and
//! appends to the [`Spool`] that the transport ships from.
//!
//! The channel is bounded on purpose. An unbounded channel converts a downstream
//! stall into unbounded memory growth and eventually an OOM kill, which loses
//! *everything* including the journal's in-flight state. A bounded channel turns
//! the same stall into a small, counted, attributable loss — see [`try_emit`].

use tokio::sync::mpsc;
use tracing::warn;

use crate::schema::AgentEvent;
use crate::telemetry::{metrics::metrics, DropReason};

pub mod backoff;
pub mod exec_repeat;
pub mod journal;
#[cfg(any(windows, test))]
pub mod logical_parent;
pub mod overflow;
#[cfg(any(windows, test))]
pub mod process_merge;
#[cfg(any(windows, test))]
pub mod receipt;
#[cfg(any(target_os = "linux", test))]
pub mod reduce;
mod segments;
pub mod spool;
mod spool_seal;

pub use spool::{spool_max_from_env, Spool, SpoolEntry, SPOOL_MAX_MEMORY};

/// Depth of the collector→consumer channel.
///
/// At the 256 KiB wire-record limit, 64 queued records represent 16 MiB
/// of payload before Rust object overhead. Overload follows `try_emit`'s
/// counted full-channel path.
pub const CHANNEL_CAPACITY: usize = 64;

/// Channel slots that bulk telemetry may never take (see [`is_bulk`]).
///
/// High-volume, attacker-inducible sources (ordinary file opens, passively
/// captured DNS/TLS) shared the whole channel with exec, honeytoken,
/// sensitive-read and tamper events, so a local open(2) loop or a forged
/// packet flood could keep it full and get security-critical events dropped
/// (findings F21, F25). Bulk events are now shed once fewer than this many
/// slots are free, which keeps a reserved lane for everything else without a
/// second queue or any unbounded buffering.
pub const RESERVED_CRITICAL_SLOTS: usize = 16;

/// A separate batch remains live while output and spool work completes.
pub const MAX_BATCH: usize = 32;

/// Wait for at least one event, then take everything already queued, up to
/// [`MAX_BATCH`]. Returns `false` once the channel is closed and drained.
///
/// Cancel-safe: the only await is the first `recv`, and `batch` is untouched
/// until it completes, so dropping this future (e.g. in a `select!`) loses
/// nothing.
#[cfg(any(windows, test))]
pub async fn next_batch(rx: &mut mpsc::Receiver<AgentEvent>, batch: &mut Vec<AgentEvent>) -> bool {
    next_batch_with(rx, None, batch).await
}

/// [`next_batch`] for a channel with an [`overflow`]: events of the channel go
/// first, the batch is filled up with waiting bulk events.
pub async fn next_batch_with(
    rx: &mut mpsc::Receiver<AgentEvent>,
    overflow: Option<&overflow::BulkOverflow>,
    batch: &mut Vec<AgentEvent>,
) -> bool {
    loop {
        while batch.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(event) => batch.push(event),
                Err(_) => break,
            }
        }
        if let Some(overflow) = overflow {
            overflow.drain_into(batch, MAX_BATCH);
        }
        if !batch.is_empty() {
            return true;
        }
        let added = async {
            match overflow {
                Some(overflow) => overflow.added().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            event = rx.recv() => match event {
                Some(event) => batch.push(event),
                None => {
                    // Closed: only what still waits is left.
                    if let Some(overflow) = overflow {
                        overflow.drain_into(batch, MAX_BATCH);
                    }
                    return !batch.is_empty();
                }
            },
            () = added => {}
        }
    }
}

pub fn create_pipeline() -> (mpsc::Sender<AgentEvent>, mpsc::Receiver<AgentEvent>) {
    mpsc::channel(CHANNEL_CAPACITY)
}

/// Queue a start-up self-protection finding (spool tamper, unclean shutdown, ...)
/// as a detection event. Shared by the Linux and Windows runtimes so both emit
/// the same wire event. Best effort: the channel is empty at start-up, and a
/// full one only means the finding is dropped (counted), never that start-up
/// blocks.
pub fn emit_startup_finding(
    tx: &mpsc::Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    severity: trapd_schema::Severity,
    finding: trapd_schema::DetectionData,
) {
    let event = AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        trapd_schema::EventClass::Detection,
        trapd_schema::EventAction::Detected,
        severity,
        trapd_schema::EventData::Detection(Box::new(finding)),
    );
    try_emit(tx, event, "startup_finding");
}

/// Send an event, dropping it *with attribution* if the channel is full.
///
/// Used from ring-buffer consumers, where awaiting a full channel is the wrong
/// choice: blocking stops draining the kernel ring buffer, so the loss simply
/// moves into the kernel where the agent can only count it in aggregate. Dropping
/// here keeps the loss in userspace where it is attributable to a source.
///
/// Returns `true` when the event was accepted (queued, or folded into a
/// repeat count by [`exec_repeat`]).
///
/// Accepted events are counted by the consumer, not here — see [`accepted`].
pub fn try_emit(tx: &mpsc::Sender<AgentEvent>, mut event: AgentEvent, source: &str) -> bool {
    // Fold identical execs once half the channel is taken, so an exec loop of
    // a benign binary cannot crowd out the events it is meant to hide.
    let under_pressure = tx.capacity() <= tx.max_capacity() / 2;
    if exec_repeat::check_global(&mut event, under_pressure) == exec_repeat::Verdict::Fold {
        metrics().event_dropped(DropReason::ExecRepeatFolded);
        return true;
    }
    if is_bulk(&event) && tx.capacity() <= RESERVED_CRITICAL_SLOTS && !tx.is_closed() {
        let event = match overflow::keep(tx, event) {
            Ok(()) => return true,
            Err(event) => event,
        };
        metrics().event_dropped(DropReason::UserspaceChannelFull);
        warn_throttled(DropReason::UserspaceChannelFull, source, &event);
        return false;
    }
    match tx.try_send(event) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(ev)) => {
            metrics().event_dropped(DropReason::UserspaceChannelFull);
            warn_throttled(DropReason::UserspaceChannelFull, source, &ev);
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            // The consumer is gone — shutdown, or a panicked task.
            metrics().event_dropped(DropReason::InternalError);
            false
        }
    }
}

/// High-volume telemetry that must not displace security-critical events:
/// ordinary file opens (no sensitive-file match), passively captured DNS/TLS
/// metadata, fork/exit bookkeeping and file create/modify/delete/rename
/// activity outside [`is_security_sensitive_path`]. A local load generator
/// (`stress-ng --fork --hdd --dentry`, a build, `find /`) produces exactly
/// these, and they used to compete on equal terms with the exec, persistence
/// and credential events an attacker hides inside the noise (issue #335).
/// Honeytoken hits, sensitive reads, exec, network, privilege, chmod and
/// self-protection events are never bulk; neither are detections/prevention.
pub fn is_bulk(event: &AgentEvent) -> bool {
    use crate::schema::EventData;
    match &event.data {
        EventData::FileOpen(open) => open.sensitive_class.is_none(),
        EventData::DnsResolution(_) | EventData::TlsHandshake(_) => true,
        EventData::Fork(_) | EventData::ProcessTerminate(_) => true,
        EventData::Filesystem(fs) => {
            !matches!(fs.integrity, crate::schema::IntegrityStatus::Violation)
                && !is_security_sensitive_path(&fs.path)
        }
        EventData::FileUnlink(f) => !is_security_sensitive_path(&f.path),
        EventData::FileRename(f) => {
            !is_security_sensitive_path(&f.old_path) && !is_security_sensitive_path(&f.new_path)
        }
        _ => false,
    }
}

/// Absolute POSIX path, Windows drive path (`C:\` or `C:/`) or UNC/verbatim
/// (`\\server`, `\\?\`).
fn is_absolute_path(path: &str) -> bool {
    let b = path.as_bytes();
    path.starts_with('/')
        || path.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

/// Contains `.`/`..` segments or empty segments (`//`) in either separator style.
fn is_unnormalised(path: &str) -> bool {
    path.contains("//")
        || path
            .split(['/', '\\'])
            .skip(1)
            .any(|seg| seg == "." || seg == "..")
}

/// Paths whose modification is a persistence, credential or anti-forensics
/// signal and must therefore keep the reserved (non-bulk) lane: cron, systemd
/// and init units, SSH keys, account/credential databases, the dynamic-loader
/// preload list, sudoers, PAM, shell start-up files and shell history.
///
/// Deliberately a cheap prefix/suffix check on the already-resolved path: it
/// runs on the hot ring-buffer path and must not touch the filesystem.
pub fn is_security_sensitive_path(path: &str) -> bool {
    // eBPF rename/unlink carry the syscall's path argument, which may be
    // relative to an unknown cwd (`mv x evil.service` inside
    // /etc/systemd/system). Unresolvable means "could be anything": keep it.
    if !is_absolute_path(path) {
        return true;
    }
    // Non-normalised absolute paths (`/tmp/../etc/cron.d/x`, `/etc//systemd/..`)
    // would dodge the prefix checks below; keep them too.
    if is_unnormalised(path) {
        return true;
    }
    // Windows persistence locations (Startup folder, scheduled tasks, hosts,
    // agent data) share the collector's own definition.
    if crate::collectors::fs_plan::is_security_critical(&crate::collectors::fs_plan::normalise(
        path,
    )) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "/etc/cron",
        "/etc/anacrontab",
        "/var/spool/cron",
        "/etc/systemd/",
        "/lib/systemd/",
        "/usr/lib/systemd/",
        "/etc/init.d/",
        "/etc/rc.local",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/ld.so.preload",
        "/etc/pam.d/",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/ssh/",
    ];
    const NAME_SUFFIXES: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".bash_logout",
    ];
    // A prefix that names a directory (`/etc/systemd/`) also matches that
    // directory itself, so renaming or deleting the directory is kept too.
    let dir_match =
        |p: &&str| path.starts_with(p) || p.strip_suffix('/').is_some_and(|d| path == d);
    if PREFIXES.iter().any(dir_match)
        || path.contains("/.ssh/")
        || path.ends_with("/.ssh")
        || path.ends_with("\\.ssh")
    {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    // Any "*history*" name: `.bash_history`, `.zsh_history`, and the
    // `ln -sf /dev/null ~/.x_history_y` style history-wipe links.
    name.contains("history") || NAME_SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// Forward an event to a secondary consumer (prevention, detection tee).
///
/// Same accounting as [`try_emit`] but without counting the event as newly
/// received — it was already counted when it entered the pipeline, and counting
/// it twice would make the received total meaningless. A full queue loses only
/// this copy, never the event, hence its own drop reason.
pub fn try_tee(tx: &mpsc::Sender<AgentEvent>, event: AgentEvent, source: &str) -> bool {
    match tx.try_send(event) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(ev)) => {
            metrics().event_dropped(DropReason::PreventionQueueFull);
            warn_throttled(DropReason::PreventionQueueFull, source, &ev);
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            metrics().event_dropped(DropReason::InternalError);
            false
        }
    }
}

/// Record that an event was drained from the channel and is now the pipeline's
/// responsibility.
///
/// Counted here — at the single point every event must pass through — rather
/// than in each collector. A collector that forgets to call a producer-side
/// counter would silently understate the received total and make the drop
/// accounting unverifiable; there is no equivalent way to bypass the consumer.
pub fn accepted(event: &AgentEvent) {
    metrics().collector_event_received();
    metrics().class_event_received(&event.class);
}

/// Log the first overflow and then roughly every 1000th, so a sustained stall
/// does not turn the log into the next bottleneck.
fn warn_throttled(reason: DropReason, source: &str, event: &AgentEvent) {
    let dropped = metrics().drops_for(reason);
    if dropped == 1 || dropped.is_multiple_of(1_000) {
        warn!(
            source,
            dropped_total = dropped,
            event_id = %event.event_id,
            "pipeline channel full — event dropped ({})",
            reason.as_str()
        );
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod burst;

#[cfg(test)]
mod accounting_tests {
    use super::*;

    fn event(cmdline: &str) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            trapd_schema::EventClass::Process,
            trapd_schema::EventAction::Exec,
            trapd_schema::Severity::Info,
            trapd_schema::EventData::ProcessExec(Box::new(trapd_schema::ExecEventData {
                exe: "/bin/true".into(),
                cmdline: cmdline.into(),
                ..Default::default()
            })),
        )
    }

    // The counters are process-wide and other tests move them too, so these
    // assert a lower bound on the expected reason only.
    #[test]
    fn a_folded_exec_is_counted_under_its_own_reason() {
        // Capacity 2, one slot taken: under pressure, but never full.
        let (tx, _rx) = mpsc::channel(2);
        tx.try_send(event("filler")).unwrap();
        let before = metrics().drops_for(DropReason::ExecRepeatFolded);
        for _ in 0..200 {
            try_emit(&tx, event("fold-reason-test"), "test");
        }
        let folded = metrics().drops_for(DropReason::ExecRepeatFolded) - before;
        assert!(folded >= 1, "identical execs under pressure are folded");
    }

    #[test]
    fn a_missed_prevention_copy_is_not_counted_as_a_lost_event() {
        let (tx, _rx) = mpsc::channel(1);
        assert!(try_tee(&tx, event("tee-1"), "test"));
        let before = metrics().drops_for(DropReason::PreventionQueueFull);
        assert!(!try_tee(&tx, event("tee-2"), "test"));
        assert!(metrics().drops_for(DropReason::PreventionQueueFull) > before);
    }

    #[test]
    fn startup_finding_is_queued_as_a_detection_with_the_given_severity() {
        let (tx, mut rx) = create_pipeline();
        let finding = crate::heartbeat::lifecycle::unclean_shutdown_finding(
            crate::heartbeat::lifecycle::PreviousShutdown::Unclean,
        )
        .expect("unclean shutdown yields a finding");
        emit_startup_finding(
            &tx,
            "agent-1",
            "host-1",
            trapd_schema::Severity::Low,
            finding,
        );
        let event = rx.try_recv().expect("event queued");
        assert_eq!(event.agent_id, "agent-1");
        assert_eq!(event.hostname, "host-1");
        assert!(matches!(event.class, trapd_schema::EventClass::Detection));
        assert!(matches!(event.severity, trapd_schema::Severity::Low));
        match event.data {
            trapd_schema::EventData::Detection(d) => {
                assert_eq!(d.rule_id, "selfprotect.unclean_shutdown")
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn startup_finding_never_blocks_on_a_full_channel() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let f = || trapd_schema::DetectionData::default();
        emit_startup_finding(&tx, "a", "h", trapd_schema::Severity::High, f());
        emit_startup_finding(&tx, "a", "h", trapd_schema::Severity::High, f());
    }
}
