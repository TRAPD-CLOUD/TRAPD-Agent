use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration};
use tracing::warn;
use trapd_platform::procstart::canonical_start_time;
use trapd_response::process::is_kernel_thread;
use walkdir::WalkDir;

use crate::collectors::process_baseline::{
    build_baseline, emit_baseline, EMIT_BATCH, EMIT_PAUSE, MAX_BASELINE_PROCESSES,
};
use crate::collectors::Collector;
use crate::schema::{
    AgentEvent, DetectionData, EventAction, EventClass, EventData, MemoryAnomalyData,
    ProcessCreateData, ProcessTerminateData, Severity,
};
use crate::telemetry::generation::{self, Creator};
use crate::telemetry::identity::{parent_generation_before_child, process_start_time};
use crate::telemetry::metrics::{metrics, CollectorMode};
use crate::telemetry::{Enrichment, EnrichmentError};

/// What the collector remembers about a process between polls.
///
/// The start time is carried alongside the name because a PID on its own cannot
/// answer "is this still the same process?" — see [`diff_processes`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownProcess {
    name: String,
    start_time: Option<u64>,
}

/// What changed between two polls.
#[derive(Debug, Default, PartialEq, Eq)]
struct ProcessDiff {
    /// PIDs newly observed, including PIDs that were recycled onto a new
    /// process since the previous poll.
    created: Vec<i32>,
    /// Processes that are gone, including the previous occupant of a recycled
    /// PID, each with what was known about it while it ran.
    terminated: Vec<(i32, KnownProcess)>,
}

pub struct ProcessCollector {
    initialized: bool,
    /// Shared with the poll on the blocking pool, never moved out: `run()` can
    /// end in the middle of one, and a restart that found this empty would
    /// report every running process as new.
    known: Arc<HashMap<i32, KnownProcess>>,
    uid_to_user: Arc<HashMap<u32, String>>,
    /// Baseline of every SUID binary present on the host at agent start.  An
    /// exec of a SUID binary *not* in this set is suspicious (MITRE T1548.001).
    /// Taken once: a restart must not accept what was planted since.
    suid_baseline: Option<HashSet<PathBuf>>,
}

impl ProcessCollector {
    pub fn new() -> Self {
        Self {
            initialized: false,
            known: Arc::default(),
            uid_to_user: Arc::new(load_passwd().unwrap_or_default()),
            suid_baseline: None,
        }
    }
}

/// Compare two polls and report what was created and what ended.
///
/// A poll interval is long enough for a PID to be freed and handed to a new
/// process, and the kernel recycles PIDs aggressively on a busy host. Comparing
/// PID sets alone would then see the PID in *both* polls and emit neither a
/// terminate for the process that ended nor a create for the one that started —
/// two events lost with nothing to indicate anything was missed. That silent
/// hole is exactly what the start-time comparison closes: a PID present in both
/// polls with a *different* start time is reported as a termination followed by
/// a creation.
///
/// Reuse must be *proven*, not assumed: when either start time is unknown the
/// PID is treated as the same process, because inventing a spurious
/// terminate/create pair on every unreadable `/proc` entry would be its own
/// kind of false telemetry.
fn diff_processes(
    known: &HashMap<i32, KnownProcess>,
    current: &HashMap<i32, ProcessCreateData>,
) -> ProcessDiff {
    let mut diff = ProcessDiff::default();

    for (pid, info) in current {
        match known.get(pid) {
            None => diff.created.push(*pid),
            Some(prev) => {
                let before = crate::telemetry::ProcessKey::new(*pid, prev.start_time);
                let now = crate::telemetry::ProcessKey::new(*pid, info.process_start_time);
                if before.provably_different_from(&now) {
                    // The PID was recycled: report both halves.
                    diff.terminated.push((*pid, prev.clone()));
                    diff.created.push(*pid);
                }
            }
        }
    }

    for (pid, prev) in known {
        if !current.contains_key(pid) {
            diff.terminated.push((*pid, prev.clone()));
        }
    }

    // Deterministic order keeps the emitted event stream reproducible, which
    // matters for both tests and for reading a live event log.
    diff.created.sort_unstable();
    diff.terminated.sort_unstable_by_key(|(pid, _)| *pid);
    diff
}

/// Name the parent of a new process: who created it, when the kernel's fork
/// record said so. `ppid` from `/proc` is the parent at the time of the poll,
/// which is another process once the creator exited; a `create` with that one
/// contradicts the `fork` event of the same process.
///
/// Without a fork record the parent from `/proc` stays, and its generation is
/// bound only when it provably predates the child (its PID may have been
/// recycled).
fn name_parent(
    info: &mut ProcessCreateData,
    creator: Option<Creator>,
    current: &HashMap<i32, ProcessCreateData>,
) {
    if let Some(creator) = creator {
        info.ppid = creator.pid;
        info.parent_start_time = creator.start_time;
        return;
    }
    info.parent_start_time = current.get(&info.ppid).and_then(|parent| {
        parent_generation_before_child(info.process_start_time, parent.process_start_time)
    });
}

/// The payload for a process that is gone: its own start time as last polled,
/// never that of a process that has taken over the PID since.
fn terminate_data(pid: i32, gone: KnownProcess) -> ProcessTerminateData {
    ProcessTerminateData {
        pid,
        name: gone.name,
        process_start_time: gone.start_time,
    }
}

/// True if `path` currently has its SUID bit set.  `stat()`s the binary.
fn is_suid_path(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o4000 != 0)
        .unwrap_or(false)
}

/// One-time scan of all SUID binaries on the host — the userspace equivalent of
/// `find / -xdev -perm -4000 -type f`.  Stays on the root filesystem (so the
/// `/proc`, `/sys` and `/dev` pseudo-mounts are skipped) and never follows
/// symlinks.  Errors on individual entries are ignored — a best-effort baseline.
fn scan_suid_baseline() -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    for entry in WalkDir::new("/")
        .same_file_system(true)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.permissions().mode() & 0o4000 != 0 {
                if set.len() == 4096 {
                    metrics().state_capacity_dropped(1);
                    break;
                }
                set.insert(entry.path().to_path_buf());
            }
        }
    }
    set
}

impl Default for ProcessCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn load_passwd() -> Result<HashMap<u32, String>> {
    let content = crate::collectors::read_text_capped("/etc/passwd", 512 * 1024)?;
    let mut map = HashMap::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(7, ':').collect();
        if parts.len() >= 4 {
            if let Ok(uid) = parts[2].parse::<u32>() {
                map.insert(uid, parts[0].to_string());
            }
        }
    }
    Ok(map)
}

/// Parse /proc/{pid}/maps and return (region, perms) pairs for rwx anonymous mappings.
fn check_rwx_maps(pid: i32) -> Vec<(String, String)> {
    let content =
        match crate::collectors::read_text_capped(format!("/proc/{pid}/maps"), 2 * 1024 * 1024) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
    let mut results = Vec::new();
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let region = match fields.next() {
            Some(r) => r,
            None => continue,
        };
        let perms = match fields.next() {
            Some(p) => p,
            None => continue,
        };
        let _offset = fields.next();
        let _dev = fields.next();
        let inode_str = match fields.next() {
            Some(i) => i,
            None => continue,
        };
        let pathname = fields.next();

        let inode: u64 = inode_str.parse().unwrap_or(1);
        let is_rwx = perms.contains('r') && perms.contains('w') && perms.contains('x');
        let is_anon = inode == 0 && pathname.is_none();

        if is_rwx && is_anon {
            results.push((region.to_string(), perms.to_string()));
        }
    }
    results
}

const MAX_PROCESSES: usize = 2048;

fn collect_processes(
    uid_map: &HashMap<u32, String>,
    known: &HashMap<i32, KnownProcess>,
) -> Result<HashMap<i32, ProcessCreateData>> {
    let mut out = HashMap::new();
    // Reserve slots for previous observations until a complete enumeration
    // confirms which ones departed. New processes cannot evict live identities.
    let mut new_slots = MAX_PROCESSES.saturating_sub(known.len());
    let mut omitted = 0;

    let all = match procfs::process::all_processes() {
        Ok(iter) => iter,
        Err(e) => {
            warn!("Failed to list processes: {e}");
            return Err(e.into());
        }
    };

    for proc_result in all {
        let proc = match proc_result {
            Ok(p) => p,
            Err(_) => continue,
        };

        let previous = known.get(&proc.pid);
        if previous.is_none() && new_slots == 0 {
            omitted += 1;
            continue;
        }
        let stat = match proc.stat() {
            Ok(s) => s,
            Err(_) => {
                if let Some(old) = previous {
                    out.insert(
                        proc.pid,
                        ProcessCreateData {
                            pid: proc.pid,
                            name: old.name.clone(),
                            process_start_time: old.start_time,
                            ..Default::default()
                        },
                    );
                }
                continue;
            }
        };
        // The kernel's own value, which makes this process distinguishable from
        // a later one reusing its PID.
        let start_time = canonical_start_time(stat.starttime)
            .and_then(|start| crate::telemetry::generation::unambiguous(stat.pid, start));
        if start_time.is_some()
            && known
                .get(&stat.pid)
                .is_some_and(|old| old.start_time == start_time)
        {
            out.insert(
                stat.pid,
                ProcessCreateData {
                    pid: stat.pid,
                    ppid: stat.ppid,
                    name: stat.comm,
                    process_start_time: start_time,
                    ..Default::default()
                },
            );
            continue;
        }
        let status = match proc.status() {
            Ok(s) => s,
            Err(_) => continue,
        };

        // A process can exit between the directory scan and these reads, so
        // each field is recorded as resolved-or-explained rather than being
        // flattened to an empty string that reads like "no command line".
        //
        // Kernel threads are the exception: they have no executable image and
        // no argv *by construction*, so reporting a failure for each would
        // brand a few hundred perfectly normal tasks as enrichment failures on
        // every poll and pin agent health at "degraded" forever.
        let kthread = is_kernel_thread(&stat);
        let mut notes = Enrichment::new();

        let exe = match proc.exe() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => {
                if !kthread {
                    notes.fail("exe", EnrichmentError::ProcessExited);
                }
                String::new()
            }
        };

        let cmdline = match super::ebpf_exec::proc_cmdline(stat.pid as u32) {
            Ok((value, truncation)) => {
                notes.truncated("cmdline", truncation);
                value
            }
            Err(reason) => {
                if !kthread {
                    notes.fail("cmdline", reason);
                }
                String::new()
            }
        };

        let uid = status.ruid;
        let username = uid_map.get(&uid).cloned().unwrap_or_default();
        // Hash the image the kernel runs (`/proc/<pid>/exe`), not the
        // namespace-relative path string, which for a containerised process
        // would name a different host file.
        let exe_sha256 = if exe.is_empty() {
            None
        } else {
            super::exehash::hash_process_image(stat.pid as u32, start_time, uid)
        };

        let data = ProcessCreateData {
            pid: stat.pid,
            ppid: stat.ppid,
            name: stat.comm.clone(),
            exe,
            cmdline,
            uid,
            username,
            exe_sha256,
            process_start_time: start_time,
            parent_start_time: None,
            parent_exe: None,
            signature: None,
            logical_parent: None,
            enrichment: notes.finish(if kthread { 0 } else { 2 }),
        };
        if previous.is_none() {
            new_slots -= 1;
        }
        out.insert(stat.pid, data);
    }
    metrics().state_capacity_dropped(omitted);
    Ok(out)
}

#[async_trait]
impl Collector for ProcessCollector {
    fn name(&self) -> &'static str {
        "ProcessCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let suid_baseline = match self.suid_baseline.take() {
            Some(baseline) => baseline,
            None => tokio::task::spawn_blocking(scan_suid_baseline).await?,
        };
        let suid_baseline = self.suid_baseline.insert(suid_baseline);
        let mut ticker = interval(Duration::from_secs(3));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        metrics().add_collector_mode(CollectorMode::ProcPolling);
        // The eBPF exec tracer overrides this once it is attached.
        crate::telemetry::coverage::update(|c| {
            c.process_sensor.get_or_insert_with(|| "polling".into());
        });
        let mut coverage =
            crate::telemetry::coverage::SourceCoverage::new("ProcessCollector/proc".into());

        loop {
            ticker.tick().await;

            let users = Arc::clone(&self.uid_to_user);
            let known = Arc::clone(&self.known);
            let observed =
                tokio::task::spawn_blocking(move || collect_processes(&users, &known)).await?;
            coverage.set_failed(observed.is_err());
            let current = match observed {
                Ok(processes) => processes,
                Err(error) => {
                    warn!(%error, "Process list unavailable; retaining last snapshot");
                    continue;
                }
            };

            if !self.initialized {
                self.known = Arc::new(snapshot_known(&current));
                self.initialized = true;
                // Parents that predate the agent never produced a create
                // event; emit them once so the backend can resolve chains.
                let baseline = build_baseline(
                    baseline_candidates(&current),
                    MAX_BASELINE_PROCESSES,
                    process_start_time(std::process::id() as i32),
                );
                let report = emit_baseline(
                    &tx, &agent_id, &hostname, baseline, EMIT_BATCH, EMIT_PAUSE, None,
                )
                .await;
                if report.channel_closed {
                    return Ok(());
                }
                continue;
            }

            let diff = diff_processes(&self.known, &current);
            // Before reporting: if that panics, the restarted collector goes on
            // with the next poll instead of failing on the same process again.
            self.known = Arc::new(snapshot_known(&current));

            // New processes
            for pid in diff.created {
                if let Some(info) = current.get(&pid) {
                    let mut info = info.clone();
                    // Asked now and not during the poll: the fork record comes
                    // through another channel and may just have been read.
                    let creator = info
                        .process_start_time
                        .and_then(|start| generation::creator(pid, start));
                    name_parent(&mut info, creator, &current);
                    let info = &info;
                    let event = AgentEvent::new(
                        agent_id.clone(),
                        hostname.clone(),
                        EventClass::Process,
                        EventAction::Create,
                        Severity::Info,
                        EventData::ProcessCreate(info.clone()),
                    );
                    if tx.send(event).await.is_err() {
                        return Ok(());
                    }

                    // Check for rwx anonymous memory mappings (fileless shellcode indicator).
                    let mappings = check_rwx_maps(pid);
                    // The mappings are this process's only if it still holds
                    // the PID after they were read.
                    let mapped_start = info.process_start_time.filter(|start| {
                        !mappings.is_empty() && process_start_time(pid) == Some(*start)
                    });
                    for (region, perms) in mappings {
                        let anomaly = AgentEvent::new(
                            agent_id.clone(),
                            hostname.clone(),
                            EventClass::Memory,
                            EventAction::MemoryAnomaly,
                            Severity::High,
                            EventData::MemoryAnomaly(MemoryAnomalyData {
                                pid,
                                region,
                                perms,
                                process_start_time: mapped_start,
                            }),
                        );
                        if tx.send(anomaly).await.is_err() {
                            return Ok(());
                        }
                    }

                    // ── SUID-binary tracking (MITRE T1548.001) ──────────────
                    // Flag execution of a SUID binary that was not present in
                    // the startup baseline (e.g. a freshly-planted setuid root
                    // backdoor used for privilege escalation).
                    if !info.exe.is_empty() {
                        let exe_path = PathBuf::from(&info.exe);
                        if is_suid_path(&exe_path) && !suid_baseline.contains(&exe_path) {
                            let det = AgentEvent::new(
                                agent_id.clone(),
                                hostname.clone(),
                                EventClass::Detection,
                                EventAction::Detected,
                                Severity::High,
                                EventData::Detection(Box::new(DetectionData {
                                    rule_id: "privesc.untracked_suid_exec".into(),
                                    title: "Execution of a SUID binary not in the startup baseline".into(),
                                    category: "privilege_escalation".into(),
                                    mitre_tactic: Some("TA0004 Privilege Escalation".into()),
                                    mitre_technique: Some("T1548.001".into()),
                                    confidence: 75,
                                    subject: info.exe.clone(),
                                    detail: format!(
                                        "Process {} (pid {}) executed SUID binary {} which is not in the baseline",
                                        info.name, info.pid, info.exe,
                                    ),
                                    evidence: serde_json::json!({
                                        "exe": info.exe,
                                        "pid": info.pid,
                                        "uid": info.uid,
                                        "comm": info.name,
                                    }),
                                    ..Default::default()
                                })),
                            );
                            if tx.send(det).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
            }

            // Terminated processes
            for (pid, gone) in diff.terminated {
                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Process,
                    EventAction::Terminate,
                    Severity::Info,
                    EventData::ProcessTerminate(terminate_data(pid, gone)),
                );
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

/// Processes worth a baseline event: everything except kernel threads (no
/// image, no argv), which are never a meaningful parent for a user-space chain
/// and would consume the cap on large hosts.
fn baseline_candidates(current: &HashMap<i32, ProcessCreateData>) -> Vec<ProcessCreateData> {
    current
        .values()
        .filter(|p| !(p.exe.is_empty() && p.cmdline.is_empty()))
        .cloned()
        .collect()
}

/// Reduce a poll to the state needed to diff against the next one.
fn snapshot_known(current: &HashMap<i32, ProcessCreateData>) -> HashMap<i32, KnownProcess> {
    current
        .iter()
        .map(|(pid, info)| {
            (
                *pid,
                KnownProcess {
                    name: info.name.clone(),
                    start_time: info.process_start_time,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A supervised collector is run again after a failure: the processes it
    /// knew are not new then, and the SUID baseline is not taken again.
    #[tokio::test]
    async fn a_second_run_reports_no_known_process_as_new() {
        let mut collector = ProcessCollector::new();
        // Known from the start, so the scan of the host is not repeated here.
        collector.suid_baseline = Some(HashSet::from([PathBuf::from("/marker")]));
        let own = std::process::id() as i32;
        /// Run until `pid` is reported; the pids reported by then.
        async fn run_until(collector: &mut ProcessCollector, pid: i32) -> Vec<i32> {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentEvent>(8192);
            let mut reported = Vec::new();
            let seen = async {
                while let Some(event) = rx.recv().await {
                    if let EventData::ProcessCreate(p) = &event.data {
                        reported.push(p.pid);
                        if p.pid == pid {
                            return;
                        }
                    }
                }
            };
            tokio::select! {
                _ = seen => {}
                end = collector.run(tx, "a".into(), "h".into()) => panic!("ended: {end:?}"),
                _ = tokio::time::sleep(Duration::from_secs(90)) => panic!("{pid} not reported"),
            }
            reported
        }
        run_until(&mut collector, own).await;

        // This run ends while its first poll is on the blocking pool.
        let (tx, _rx) = tokio::sync::mpsc::channel(8192);
        let run = collector.run(tx, "a".into(), "h".into());
        let _ = tokio::time::timeout(Duration::ZERO, run).await;
        assert!(collector.known.contains_key(&own));

        let mut child = std::process::Command::new("sleep")
            .arg("120")
            .spawn()
            .unwrap();
        let reported = run_until(&mut collector, child.id() as i32).await;
        let _ = child.kill();
        let _ = child.wait();
        assert!(!reported.contains(&own), "a known process was reported");
        let baseline = collector.suid_baseline.unwrap();
        assert!(baseline.contains(Path::new("/marker")));
    }

    fn known(pid: i32, name: &str, start_time: Option<u64>) -> (i32, KnownProcess) {
        (
            pid,
            KnownProcess {
                name: name.to_string(),
                start_time,
            },
        )
    }

    fn seen(pid: i32, name: &str, start_time: Option<u64>) -> (i32, ProcessCreateData) {
        (
            pid,
            ProcessCreateData {
                pid,
                name: name.to_string(),
                process_start_time: start_time,
                ..Default::default()
            },
        )
    }

    #[test]
    fn a_create_names_the_creator_and_not_the_process_that_adopted_the_child() {
        // Forked by 60, which exited; 50 is a subreaper that took the child.
        let current: HashMap<_, _> = [seen(50, "shim", Some(100)), seen(70, "child", Some(900))]
            .into_iter()
            .collect();
        let named = |creator, ppid| {
            let mut info = current[&70].clone();
            info.ppid = ppid;
            name_parent(&mut info, creator, &current);
            (info.ppid, info.parent_start_time)
        };
        let creator = |start_time| {
            Some(Creator {
                pid: 60,
                start_time,
            })
        };
        assert_eq!(named(creator(Some(900)), 50), (60, Some(900)));
        assert_eq!(named(creator(Some(880)), 1), (60, Some(880)));
        // The start time of the adopter is never lent to the creator.
        assert_eq!(named(creator(None), 50), (60, None));
        // No fork record: what /proc says, bound as before.
        assert_eq!(named(None, 50), (50, Some(100)));
        assert_eq!(named(None, 60), (60, None));
    }

    #[test]
    fn an_unchanged_process_produces_no_events() {
        let before = HashMap::from([known(100, "bash", Some(5))]);
        let after = HashMap::from([seen(100, "bash", Some(5))]);
        assert_eq!(diff_processes(&before, &after), ProcessDiff::default());
    }

    #[test]
    fn a_new_pid_is_a_creation() {
        let before = HashMap::new();
        let after = HashMap::from([seen(100, "bash", Some(5))]);
        let diff = diff_processes(&before, &after);
        assert_eq!(diff.created, vec![100]);
        assert!(diff.terminated.is_empty());
    }

    #[test]
    fn a_vanished_pid_is_a_termination() {
        let before = HashMap::from([known(100, "bash", Some(5))]);
        let after = HashMap::new();
        let diff = diff_processes(&before, &after);
        assert!(diff.created.is_empty());
        assert_eq!(diff.terminated, vec![known(100, "bash", Some(5))]);
    }

    #[test]
    fn a_recycled_pid_yields_both_a_termination_and_a_creation() {
        // The bug this exists to prevent: comparing PID sets alone sees 100 in
        // both polls and emits nothing, losing two events with no trace.
        let before = HashMap::from([known(100, "bash", Some(5))]);
        let after = HashMap::from([seen(100, "nc", Some(9_999))]);

        let diff = diff_processes(&before, &after);
        assert_eq!(
            diff.created,
            vec![100],
            "the process that took over the PID must be reported"
        );
        assert_eq!(
            diff.terminated,
            vec![known(100, "bash", Some(5))],
            "and so must the one that gave it up, under its own name and start"
        );
    }

    #[test]
    fn an_unknown_start_time_does_not_invent_a_reuse() {
        // Guessing here would emit a spurious terminate/create pair on every
        // poll for any process whose /proc entry could not be read.
        for (before_st, after_st) in [(None, Some(5)), (Some(5), None), (None, None)] {
            let before = HashMap::from([known(100, "bash", before_st)]);
            let after = HashMap::from([seen(100, "bash", after_st)]);
            assert_eq!(
                diff_processes(&before, &after),
                ProcessDiff::default(),
                "unproven reuse ({before_st:?} -> {after_st:?}) must produce no events"
            );
        }
    }

    #[test]
    fn a_renamed_process_keeping_its_start_time_is_not_a_reuse() {
        // A process can rename itself via prctl; that is not a new process.
        let before = HashMap::from([known(100, "bash", Some(5))]);
        let after = HashMap::from([seen(100, "definitely-not-bash", Some(5))]);
        assert_eq!(diff_processes(&before, &after), ProcessDiff::default());
    }

    #[test]
    fn a_termination_reports_the_previous_occupants_name() {
        // Reporting the *new* occupant's name for the terminated process would
        // attribute the exit to the wrong binary.
        let before = HashMap::from([known(100, "sshd", Some(1))]);
        let after = HashMap::from([seen(100, "cryptominer", Some(2))]);
        let diff = diff_processes(&before, &after);
        assert_eq!(diff.terminated, vec![known(100, "sshd", Some(1))]);
    }

    #[test]
    fn a_terminate_event_carries_the_start_of_the_process_that_exited() {
        // PID 100 was recycled: 5 exited, 9_999 is the new occupant.
        let before = HashMap::from([known(100, "bash", Some(5)), known(200, "unread", None)]);
        let after = HashMap::from([seen(100, "nc", Some(9_999))]);
        let ended: Vec<_> = diff_processes(&before, &after)
            .terminated
            .into_iter()
            .map(|(pid, gone)| terminate_data(pid, gone))
            .collect();
        assert_eq!(ended[0].name, "bash");
        assert_eq!(ended[0].process_start_time, Some(5));
        assert_eq!(ended[1].name, "unread");
        assert_eq!(ended[1].process_start_time, None, "unknown stays absent");
        assert!(serde_json::to_value(&ended[1])
            .unwrap()
            .get("process_start_time")
            .is_none());
    }

    /// Field 22 as the kernel prints it, read without the agent's parser.
    fn raw_start_ticks(pid: i32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let after_comm = stat.rsplit_once(") ").unwrap().1;
        after_comm.split(' ').nth(19).unwrap().parse().unwrap()
    }

    #[test]
    fn a_real_process_is_reported_with_the_ticks_proc_shows_from_start_to_end() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        // The build environment runs in the host's time namespace, or in one
        // whose offset the agent has to take out again.
        let expected = canonical_start_time(raw_start_ticks(pid));
        assert!(expected.is_some());

        let running = collect_processes(&HashMap::new(), &HashMap::new()).unwrap();
        assert_eq!(running[&pid].process_start_time, expected);
        let known = snapshot_known(&running);
        // The second poll takes the shortcut for an unchanged process.
        let again = collect_processes(&HashMap::new(), &known).unwrap();
        assert_eq!(again[&pid].process_start_time, expected);

        child.kill().unwrap();
        child.wait().unwrap();
        let after = collect_processes(&HashMap::new(), &known).unwrap();
        let (pid, gone) = diff_processes(&known, &after)
            .terminated
            .into_iter()
            .find(|(gone, _)| *gone == pid)
            .unwrap();
        assert_eq!(terminate_data(pid, gone).process_start_time, expected);
    }

    #[test]
    fn multiple_changes_are_all_reported_in_a_stable_order() {
        let before = HashMap::from([
            known(1, "init", Some(1)),
            known(2, "gone", Some(2)),
            known(3, "recycled", Some(3)),
        ]);
        let after = HashMap::from([
            seen(1, "init", Some(1)),      // unchanged
            seen(3, "newthing", Some(30)), // recycled
            seen(4, "fresh", Some(40)),    // new
        ]);

        let diff = diff_processes(&before, &after);
        assert_eq!(diff.created, vec![3, 4]);
        assert_eq!(
            diff.terminated,
            vec![known(2, "gone", Some(2)), known(3, "recycled", Some(3))]
        );
    }

    #[test]
    fn snapshot_carries_the_start_time_forward() {
        // If the snapshot dropped the start time, reuse detection would work
        // once and then silently stop.
        let current = HashMap::from([seen(7, "bash", Some(42))]);
        let snap = snapshot_known(&current);
        assert_eq!(snap[&7].start_time, Some(42));
        assert_eq!(snap[&7].name, "bash");
    }

    #[test]
    fn baseline_candidates_skip_kernel_threads_but_keep_unreadable_exe_with_cmdline() {
        let mut kthread = seen(2, "kthreadd", Some(1)).1;
        kthread.exe.clear();
        kthread.cmdline.clear();
        let mut user = seen(100, "bash", Some(5)).1;
        user.cmdline = "bash -l".into();
        let current = HashMap::from([(2, kthread), (100, user)]);
        let c = baseline_candidates(&current);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].pid, 100);
    }

    #[test]
    fn an_empty_poll_terminates_everything_known() {
        let before = HashMap::from([known(1, "a", Some(1)), known(2, "b", Some(2))]);
        let diff = diff_processes(&before, &HashMap::new());
        assert_eq!(diff.terminated.len(), 2);
        assert!(diff.created.is_empty());
    }
}
