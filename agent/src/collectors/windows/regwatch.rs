//! Windows registry persistence watcher. Reads the locations listed in
//! [`crate::collectors::registry_watch::SPECS`] every few seconds, diffs against
//! the previous snapshot and emits `class=registry` events for each changed
//! value. The first snapshot is the silent baseline.
//!
//! All pure logic (watch table, diff, storm protection) lives in
//! `collectors/registry_watch.rs`; this file only does the registry reads and
//! the event plumbing.
//!
//! When the Kernel-Registry session of `regwriter.rs` runs, each poll also
//! takes the writes it saw and reconciles them with the diff
//! (`registry_writer::plan_with_writers`): changes gain their writer, and
//! writes the diff cannot see are reported with the source
//! `windows_registry_etw`. Without the session a poll is what it always was.

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, sleep_until, Duration, Instant as TokioInstant, MissedTickBehavior};
use tracing::{info, warn};

use super::registry::{self, Hive};
use crate::collectors::registry_notify::WakeScheduler;
use crate::collectors::registry_watch::{
    encode_baseline, encode_next_baseline, load_baseline, retain_unavailable,
    snapshot_with_preferred_users, stable_event_id, PendingRegistryPoll, RegRoot, RegistryReader,
    Snapshot, StormGate, Unread, SPECS,
};
use crate::collectors::registry_writer::{
    self, plan_with_writers, reverted_event_id, writer_event_id, Attempt, AttributionRetry, Commit,
    Counters, Reverted, Shadow, ATTRIBUTION_RETRY_AFTER,
};
use crate::collectors::Collector;
use crate::schema::{AgentEvent, EventClass, EventData, Severity};

const POLL: Duration = Duration::from_secs(10);
/// With the writer sensor running, a poll asks it to deliver its buffered
/// events and waits this long before reading the registry, so the writes
/// behind a change are known when the change is planned. A write that still
/// arrives later is not reported twice; its change only goes out unattributed.
const WRITER_SETTLE: Duration = Duration::from_millis(250);

struct WinReader;

impl WinReader {
    fn hive(root: RegRoot) -> Hive {
        match root {
            RegRoot::LocalMachine => Hive::LocalMachine,
            RegRoot::Users => Hive::Users,
        }
    }
}

impl RegistryReader for WinReader {
    fn subkeys(&self, root: RegRoot, path: &str) -> Vec<String> {
        registry::subkeys_in(Self::hive(root), path, 0)
    }
    fn values(&self, root: RegRoot, path: &str) -> Vec<(String, String)> {
        registry::values_in(Self::hive(root), path, 0)
    }
    fn checked_subkeys(&self, root: RegRoot, path: &str) -> Result<Vec<String>, u32> {
        registry::subkeys_checked(Self::hive(root), path, 0)
    }
    fn checked_values(&self, root: RegRoot, path: &str) -> Result<Vec<(String, String)>, u32> {
        registry::values_checked(Self::hive(root), path, 0)
    }
}

pub struct RegistryWatchCollector {
    durable_handoff: bool,
}

impl RegistryWatchCollector {
    pub fn new(durable_handoff: bool) -> Self {
        Self { durable_handoff }
    }
}

#[async_trait]
impl Collector for RegistryWatchCollector {
    fn name(&self) -> &'static str {
        "WindowsRegistryWatchCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let baseline_path = crate::paths::state_dir().join("windows_registry_baseline.json");
        let load_path = baseline_path.clone();
        let mut previous: Option<Snapshot> = match tokio::task::spawn_blocking(move || {
            load_baseline(&load_path)
        })
        .await
        {
            Ok(Ok(saved)) => saved,
            Ok(Err(_)) => {
                warn!("registry baseline rejected or unreadable; offline changes cannot be recovered; capturing a new baseline");
                None
            }
            Err(_) => {
                warn!("registry baseline load failed; capturing a new baseline");
                None
            }
        };
        // The committed baseline: event ids derive from it, so a restart that
        // reloads the same file regenerates the same ids for the same changes.
        // It moves on even if the file could not be written; ids derived from
        // the stale file would repeat when a state returns.
        let mut committed: Option<Vec<u8>> = previous
            .as_ref()
            .and_then(|loaded| encode_baseline(loaded).ok());
        let mut persisted = committed.is_some();
        let mut gate = StormGate::default();
        let mut scan_status = crate::telemetry::coverage::SourceCoverage::new(
            "WindowsRegistryCollector/snapshot".into(),
        );
        let mut last_omitted_users = 0usize;
        let mut ticker = interval(POLL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pending: Option<PendingRegistryPoll> = None;
        // Writer evidence: what was reported ahead of the snapshot, committed
        // together with the baseline.
        let writers = registry_writer::hub();
        let mut shadow = Shadow::new();
        let mut pending_shadow = Shadow::new();
        // When the committed snapshot finished reading: writes stamped up to
        // here may already be in it. A loaded baseline is older than any
        // queued write.
        let mut represented_until = i64::MIN;
        let mut pending_represented_until = i64::MIN;
        // The values the committed poll reported as snapshot changes.
        let mut reported = std::collections::HashSet::new();
        let mut pending_reported = std::collections::HashSet::new();
        // The states it reported although they were gone again.
        let mut reverted = Reverted::default();
        let mut pending_reverted = Reverted::default();
        // Change notifications wake the loop early; the interval stays as the
        // safety net (hives loaded later, keys over the handle cap, failures).
        let (wake_tx, mut wake_rx) = tokio::sync::mpsc::channel::<()>(1);
        let _notify = super::regnotify::spawn(wake_tx);
        let mut scheduler = WakeScheduler::default();
        // A poll whose snapshot changes still lack their writer is planned
        // again from the same committed state at `retry_at`.
        let mut attribution = AttributionRetry::default();
        let mut retry_at: Option<TokioInstant> = None;
        loop {
            loop {
                let woken = scheduler.due_at().map(|at| {
                    TokioInstant::now() + at.saturating_duration_since(std::time::Instant::now())
                });
                let due = match (woken, retry_at) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    _ = ticker.tick() => break,
                    Some(()) = wake_rx.recv() => scheduler.notify(std::time::Instant::now()),
                    _ = async {
                        match due {
                            Some(at) => sleep_until(at).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => break,
                }
            }
            scheduler.mark_run(std::time::Instant::now());
            retry_at = None;
            if pending.is_none() {
                if writers.is_active() {
                    super::regwriter::flush();
                    tokio::time::sleep(WRITER_SETTLE).await;
                }
                // Writes stamped up to here are in the snapshot below; later
                // ones stay queued for the next poll.
                let cutoff = registry_writer::filetime_now();
                let preferred_users = previous
                    .as_ref()
                    .map(|previous| previous.users.clone())
                    .unwrap_or_default();
                let current = match tokio::task::spawn_blocking(move || {
                    snapshot_with_preferred_users(&WinReader, SPECS, &preferred_users)
                })
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        scan_status.set_failed(true);
                        warn!(error = %e, "registry snapshot panicked; skipping poll");
                        continue;
                    }
                };
                let snapshot_done = registry_writer::filetime_now();
                let partial = current.incomplete
                    || current.omitted_users > 0
                    || !current.unavailable.is_empty();
                if !current.unavailable.contains("HKU")
                    && current.omitted_users != last_omitted_users
                {
                    if current.omitted_users > 0 {
                        warn!(omitted_users = current.omitted_users, "registry loaded-user capacity exceeded; additional user hives are not monitored by snapshots; machine monitoring continues");
                    } else {
                        info!("registry loaded-user count returned within snapshot capacity");
                    }
                    last_omitted_users = current.omitted_users;
                }
                if current.incomplete {
                    scan_status.set_failed(true);
                    warn!("registry snapshot exceeded tracking limit; preserving baseline and skipping poll");
                    continue;
                }
                if !current.unavailable.is_empty() {
                    warn!(
                        unavailable_scopes = current.unavailable.len(),
                        "registry reads incomplete; retaining last known values for unavailable scopes"
                    );
                }
                let unread = Unread::of(&current);
                let mut next = match previous.as_ref() {
                    Some(prev) => match retain_unavailable(prev, current) {
                        Ok(next) => next,
                        Err(_) => {
                            scan_status.set_failed(true);
                            warn!("registry retained baseline exceeded limits; preserving previous baseline and skipping poll");
                            continue;
                        }
                    },
                    None => {
                        info!("registry watcher initial baseline captured");
                        current
                    }
                };
                let saved = match encode_next_baseline(
                    previous.as_ref(),
                    committed.as_deref(),
                    &mut next,
                ) {
                    Ok(saved) => saved,
                    Err(_) => {
                        scan_status.set_failed(true);
                        warn!("registry snapshot cannot be persisted within limits; preserving baseline and skipping poll");
                        continue;
                    }
                };
                scan_status.set_failed(partial);
                let mut next_gate = gate.clone();
                // Counted only once the plan is final: a discarded plan is
                // made again from the same writes.
                let scratch = Counters::default();
                let drained = writers.drain_until(cutoff);
                let requeue = drained.clone();
                let seen = match previous.as_ref() {
                    Some(prev) => registry_writer::drop_represented(
                        drained,
                        prev,
                        &reported,
                        represented_until,
                        &scratch,
                    ),
                    None => drained,
                };
                let (mut planned, next_shadow) = match previous.as_ref() {
                    Some(prev) => plan_with_writers(
                        prev,
                        &next,
                        &mut next_gate,
                        std::time::Instant::now(),
                        seen,
                        &shadow,
                        &reverted,
                        &scratch,
                    ),
                    // The first snapshot is the silent baseline.
                    None => (Vec::new(), Shadow::new()),
                };
                if attribution.decide(
                    &mut planned,
                    cutoff,
                    Commit {
                        gate: &mut next_gate,
                        now: std::time::Instant::now(),
                        unread: &unread,
                    },
                    writers.is_active(),
                    &scratch,
                ) == Attempt::Retry
                {
                    // Nothing of this plan is emitted or committed; its
                    // writes wait for the next attempt with the late ones.
                    writers.requeue(requeue);
                    retry_at = Some(TokioInstant::now() + ATTRIBUTION_RETRY_AFTER);
                    continue;
                }
                writers.counters.add(&scratch);
                pending_reverted = Reverted::of(&planned, snapshot_done);
                let baseline = committed.as_deref().unwrap_or_default();
                let events = planned
                    .into_iter()
                    .map(|planned| {
                        let (action, mut data) = (planned.action, planned.data);
                        // Ids are computed before the writer is filled in: a
                        // snapshot change keeps the id it has without the
                        // sensor, also when a crash regenerates it.
                        let observed = planned.observed_at.zip(planned.writer);
                        let event_id = match (observed, planned.reverted_at) {
                            (Some((at, writer)), _) => writer_event_id(at, writer, &action, &data),
                            (None, Some(at)) => reverted_event_id(at, &action, &data),
                            // Never regenerated: the storm budget is gone after a
                            // crash. A retried handoff keeps the built event.
                            (None, None) if data.category == "storm" => uuid::Uuid::new_v4(),
                            (None, None) => stable_event_id(baseline, action.clone(), &data),
                        };
                        if let Some(writer) = planned.writer.filter(|writer| writer.pid > 0) {
                            data.pid = Some(writer.pid);
                            data.process_start_time = writer.process_start_time;
                        }
                        let severity = if data.category == "storm" {
                            Severity::Low
                        } else {
                            Severity::Info
                        };
                        let mut event = AgentEvent::new(
                            agent_id.clone(),
                            hostname.clone(),
                            EventClass::Registry,
                            action,
                            severity,
                            EventData::Registry(data),
                        )
                        .with_source(if observed.is_some() {
                            "windows_registry_etw"
                        } else {
                            "windows_registry_snapshot"
                        });
                        event.event_id = event_id;
                        if let Some(time) = observed
                            .and_then(|(at, _)| crate::collectors::etw_map::filetime_timestamp(at))
                        {
                            event.timestamp = time;
                        }
                        event
                    })
                    .collect();
                pending_reported = previous
                    .as_ref()
                    .map(|prev| registry_writer::changed_values(prev, &next))
                    .unwrap_or_default();
                pending = Some(PendingRegistryPoll::new(next, saved, next_gate, events));
                pending_shadow = next_shadow;
                pending_represented_until = snapshot_done;
            }
            let Some(poll) = pending.as_mut() else {
                continue;
            };
            if poll.handoff(&tx, self.durable_handoff).await.is_err() {
                if tx.is_closed() {
                    return Ok(());
                }
                warn!("registry event not durably journaled; preserving pending poll for retry");
                continue;
            }
            let Some(completed) = pending.take() else {
                continue;
            };
            let (next, saved, next_gate) = completed.into_checkpoint()?;
            // Online, every planned event is fsynced before the baseline moves.
            // Offline retains the existing NDJSON output semantics.
            gate = next_gate;
            shadow = std::mem::take(&mut pending_shadow);
            represented_until = pending_represented_until;
            reported = std::mem::take(&mut pending_reported);
            reverted = std::mem::take(&mut pending_reverted);
            if next.evicted_users > 0 {
                warn!(evicted_users = next.evicted_users, "registry baseline capacity discarded inactive user hives; reloaded evicted hives establish a new silent baseline");
            }
            previous = Some(next);
            persisted &= committed.as_ref() == Some(&saved);
            if !persisted {
                let path = baseline_path.clone();
                let bytes = saved.clone();
                match tokio::task::spawn_blocking(move || {
                    crate::paths::write_atomic(&path, &bytes, 0o600)
                })
                .await
                {
                    Ok(Ok(())) => persisted = true,
                    _ => {
                        warn!("registry baseline persistence failed; restart coverage is degraded")
                    }
                }
            }
            committed = Some(saved);
        }
    }
}
