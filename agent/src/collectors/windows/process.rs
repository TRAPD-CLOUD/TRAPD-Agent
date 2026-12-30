//! Windows process telemetry: poll-based create/terminate events via `sysinfo`.
//!
//! The Windows counterpart of the Linux polling [`ProcessCollector`]
//! (`collectors/linux/process.rs`): every few seconds the process table is
//! diffed against the previous snapshot; new PIDs become
//! `EventClass::Process` / `EventAction::Create` events and vanished PIDs
//! become `Terminate` events — the exact same OS-neutral schema the Linux
//! agent emits, so the shared detection engine (Sigma rules, IOC hash/path
//! matching, behavioural analytics) inspects Windows processes unchanged.
//!
//! The executable image is SHA256-hashed at collection time (streamed off the
//! async worker via [`crate::telemetry::image_hash`], size-capped, cached per
//! path+mtime) to anchor IOC and reputation matching. Polling can
//! miss processes shorter than one interval — the same known trade-off as the
//! Linux fallback path without eBPF; an ETW-based collector can replace this
//! later without touching the schema.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use async_trait::async_trait;
use sysinfo::{Pid, ProcessRefreshKind, System, UpdateKind};
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration};
use tracing::info;

use super::image_signature::hash_and_signature;
use crate::collectors::process_baseline::{
    build_baseline, emit_baseline, emit_late_hashes, EMIT_BATCH, EMIT_PAUSE, HASH_TIME,
    MAX_BASELINE_PROCESSES,
};
use crate::collectors::windows_process_diff::{precise_start, replaced, terminated, Snapshot};
use crate::collectors::Collector;
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, ProcessCreateData, Severity};
use crate::telemetry::image_hash::HashOutcome;
use crate::telemetry::limits::{truncate_str, MAX_CMDLINE_BYTES};
use crate::telemetry::{Enrichment, EnrichmentError};

/// Poll cadence — matches the Linux polling collector.
const POLL_INTERVAL: Duration = Duration::from_secs(3);

/// The precise start time read for `pid` on an earlier poll, if that was the
/// same process. The start second is enough to tell: `sysinfo` keeps a handle
/// on every process it lists, and Windows does not reuse a PID while one is
/// open, so an equal entry of two consecutive polls cannot be a successor. A
/// failed read (`None`), which is also what a process without a handle gets, is
/// retried rather than cached.
fn reuse_start(
    starts: &HashMap<i32, (u64, Option<u64>)>,
    pid: i32,
    coarse: u64,
) -> Option<Option<u64>> {
    match starts.get(&pid) {
        Some((c, Some(t))) if *c == coarse => Some(Some(*t)),
        _ => None,
    }
}

fn refresh_kind() -> ProcessRefreshKind {
    // sysinfo's default refresh omits command lines and account identities.
    // Fetch them explicitly so detection receives the same process context
    // as the Linux collector; immutable fields only need loading once.
    ProcessRefreshKind::new()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet)
}

/// Hash on the blocking pool: a large image must not stall a Tokio worker.
async fn hash_image_off_worker(exe: PathBuf) -> (HashOutcome, Option<&'static str>) {
    tokio::task::spawn_blocking(move || hash_and_signature(&exe))
        .await
        .unwrap_or((HashOutcome::Unreadable(EnrichmentError::IoError), None))
}

/// For a process that has been running for a while. No signature verdict: that
/// costs far more, and it is given for live starts.
fn late_hash(exe: PathBuf, start: u64) -> HashOutcome {
    crate::telemetry::image_hash::hash_image_unchanged_since(&exe, start)
}

pub struct ProcessCollector {
    sys: System,
    initialized: bool,
    /// Whether the already-running baseline was emitted by this instance.
    baseline_emitted: bool,
    /// Every process seen in the previous poll.
    known: Snapshot,
    /// pid → (sysinfo start second, precise start time), so the precise time
    /// is read once per process instead of with an `OpenProcess` per poll.
    starts: HashMap<i32, (u64, Option<u64>)>,
}

impl ProcessCollector {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            initialized: false,
            baseline_emitted: false,
            known: HashMap::new(),
            starts: HashMap::new(),
        }
    }

    /// Process data for the start-up baseline. Unlike the live path it does
    /// not hash images: the baseline is lineage for the backend, and hashing
    /// the image of every running process would hold it back. The hashes follow
    /// from [`emit_late_hashes`].
    fn baseline_data(&self, pid: i32, current: &Snapshot) -> Option<ProcessCreateData> {
        let spid = Pid::from_u32(pid as u32);
        let proc_ = self.sys.process(spid)?;
        let mut notes = Enrichment::new();
        let (cmdline, truncation) =
            truncate_str(&crate::schema::redact::argv(proc_.cmd()), MAX_CMDLINE_BYTES);
        notes.truncated("cmdline", truncation);
        let exe = proc_.exe().map(Path::to_path_buf).unwrap_or_default();
        if exe.as_os_str().is_empty() {
            notes.fail("exe", EnrichmentError::IoError);
        }
        let username = self.username_of(spid);
        if username == "unknown" {
            notes.fail("username", EnrichmentError::IoError);
        }
        let start_time = current.get(&pid).and_then(|(_, s)| *s);
        Some(ProcessCreateData {
            pid,
            ppid: proc_.parent().map(|p| p.as_u32() as i32).unwrap_or(0),
            name: proc_.name().to_string(),
            exe: exe.to_string_lossy().into_owned(),
            cmdline,
            uid: 0,
            username,
            exe_sha256: None,
            process_start_time: start_time,
            // Filled by `build_baseline` from the full table.
            parent_start_time: None,
            parent_exe: None,
            signature: None,
            logical_parent: None,
            enrichment: notes.finish(0),
        })
    }

    fn username_of(&self, pid: Pid) -> String {
        crate::telemetry::identity::windows_process_account(pid.as_u32() as i32)
            .unwrap_or_else(|| "unknown".into())
    }
}

impl Default for ProcessCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for ProcessCollector {
    fn name(&self) -> &'static str {
        "WindowsProcessCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let mut ticker = interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        info!("WindowsProcessCollector: polling process table every 3s");
        crate::telemetry::metrics::metrics()
            .set_collector_mode(crate::telemetry::metrics::CollectorMode::WindowsPolling);

        // Dropped with this run, which ends the task and its hold on the channel.
        let mut late_hashes = tokio::task::JoinSet::new();

        loop {
            ticker.tick().await;
            self.sys.refresh_processes_specifics(refresh_kind());

            let mut starts = HashMap::with_capacity(self.starts.len());
            let current: Snapshot = self
                .sys
                .processes()
                .iter()
                .map(|(pid, p)| {
                    let pid = pid.as_u32() as i32;
                    let coarse = p.start_time();
                    let precise = reuse_start(&self.starts, pid, coarse).unwrap_or_else(|| {
                        precise_start(crate::telemetry::identity::process_start_time(pid), coarse)
                    });
                    starts.insert(pid, (coarse, precise));
                    (pid, (p.name().to_string(), precise))
                })
                .collect();
            self.starts = starts;

            // Processes that predate the agent never produced a create event
            // (ETW included); emit them once as a bounded baseline so the
            // backend can resolve parents such as explorer.exe or services.exe.
            if !self.baseline_emitted {
                self.baseline_emitted = true;
                let candidates: Vec<ProcessCreateData> = current
                    .keys()
                    .filter_map(|pid| self.baseline_data(*pid, &current))
                    .collect();
                let baseline = build_baseline(candidates, MAX_BASELINE_PROCESSES, None);
                // Lineage for honeytoken accessor attribution, as for live
                // creations; deception activity is deliberately not fed.
                for data in &baseline.processes {
                    crate::detection::accessor_correlation::record_process(data);
                }
                let mut unhashed = Vec::new();
                let report = emit_baseline(
                    &tx,
                    &agent_id,
                    &hostname,
                    baseline,
                    EMIT_BATCH,
                    EMIT_PAUSE,
                    Some(&mut unhashed),
                )
                .await;
                if report.channel_closed {
                    return Ok(());
                }
                let tx = tx.clone();
                late_hashes.spawn(async move {
                    emit_late_hashes(&tx, unhashed, late_hash, HASH_TIME).await;
                });
            }

            // Maintain cross-view state even while ETW owns process emissions.
            if crate::telemetry::coverage::snapshot().etw_process_active() {
                self.known = current;
                self.initialized = true;
                continue;
            }
            crate::telemetry::coverage::update(|c| {
                c.process_sensor = Some(c.polling_label().into());
            });
            crate::telemetry::metrics::metrics()
                .set_collector_mode(crate::telemetry::metrics::CollectorMode::WindowsPolling);
            // First pass: absorb the already-running baseline without events.
            if !self.initialized {
                self.known = current;
                self.initialized = true;
                continue;
            }

            // A recycled PID terminates its previous occupant before creating
            // the replacement. Missing start times do not prove a reuse.
            for data in terminated(&self.known, &current) {
                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Process,
                    EventAction::Terminate,
                    Severity::Info,
                    EventData::ProcessTerminate(data),
                );
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }

            // New processes, including a proven replacement in an existing PID.
            let created: Vec<i32> = current
                .keys()
                .filter(|pid| match self.known.get(pid) {
                    None => true,
                    Some((_, before)) => replaced(*before, current[*pid].1),
                })
                .copied()
                .collect();
            for pid in created {
                let spid = Pid::from_u32(pid as u32);
                let Some(proc_) = self.sys.process(spid) else {
                    continue; // already gone again
                };
                let exe: PathBuf = proc_.exe().map(Path::to_path_buf).unwrap_or_default();
                let ppid = proc_.parent().map(|p| p.as_u32() as i32).unwrap_or(0);
                let name = proc_.name().to_string();
                let start_time = current[&pid].1;

                // Cap the command line and mark it when it does not fit, so a
                // consumer can tell a complete command line from a prefix —
                // the same contract the Linux collectors follow.
                let mut notes = Enrichment::new();
                let (cmdline, truncation) =
                    truncate_str(&crate::schema::redact::argv(proc_.cmd()), MAX_CMDLINE_BYTES);
                notes.truncated("cmdline", truncation);

                // Everything above borrows `self.sys` through `proc_`; the two
                // calls below need `&mut self`, so the borrow has to end first.
                let username = self.username_of(spid);
                let (hash, signature) = hash_image_off_worker(exe.clone()).await;
                let exe_sha256 = hash.digest().map(str::to_owned);
                // sysinfo does not expose the native error for these missing
                // fields. Record unresolved data without inventing a cause
                // such as permission_denied or treating it as complete.
                if exe.as_os_str().is_empty() {
                    notes.fail("exe", EnrichmentError::IoError);
                }
                if let Some(cause) = hash.failure() {
                    // Oversize / unreadable image: say so instead of silently
                    // omitting the digest.
                    notes.fail("exe_sha256", cause);
                }
                if cmdline.is_empty() {
                    notes.fail("cmdline", EnrichmentError::IoError);
                }
                if username == "unknown" {
                    notes.fail("username", EnrichmentError::IoError);
                }
                if start_time.is_none() {
                    notes.fail("process_start_time", EnrichmentError::IoError);
                }

                let data = ProcessCreateData {
                    pid,
                    ppid,
                    name,
                    exe: exe.to_string_lossy().into_owned(),
                    cmdline,
                    // Windows has no numeric uid; identity is carried by
                    // `username` (account name), uid stays 0.
                    uid: 0,
                    username,
                    exe_sha256,
                    // Native GetProcessTimes creation FILETIME (100ns ticks
                    // since 1601). Its precision distinguishes PID reuse even
                    // within one second; unresolved identity remains unknown.
                    process_start_time: start_time,
                    parent_start_time: crate::telemetry::identity::parent_generation_before_child(
                        start_time,
                        current.get(&ppid).and_then(|(_, start)| *start),
                    ),
                    parent_exe: None,
                    signature: signature.map(str::to_owned),
                    logical_parent: None,
                    enrichment: notes.finish(0),
                };
                crate::deception::activity::record_exec(&data.username, &data.exe);
                crate::detection::accessor_correlation::record_process(&data);
                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Process,
                    EventAction::Create,
                    Severity::Info,
                    EventData::ProcessCreate(data),
                );
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }

            self.known = current;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_time_is_reused_only_for_the_same_process() {
        let starts: HashMap<i32, (u64, Option<u64>)> = [(10, (100, Some(7))), (11, (100, None))]
            .into_iter()
            .collect();
        assert_eq!(reuse_start(&starts, 10, 100), Some(Some(7)));
        assert_eq!(reuse_start(&starts, 10, 101), None, "reused PID");
        assert_eq!(reuse_start(&starts, 11, 100), None, "failed read retried");
        assert_eq!(reuse_start(&starts, 12, 100), None);
    }

    #[test]
    fn native_process_refresh_collects_detection_context() {
        let mut system = System::new();
        system.refresh_processes_specifics(refresh_kind());
        let process = system
            .process(Pid::from_u32(std::process::id()))
            .expect("current Windows process must be visible");
        assert!(!process.cmd().is_empty(), "command line must be requested");
        assert!(process.exe().is_some(), "executable must be requested");
        assert!(process.user_id().is_some(), "account must be requested");
    }
}
