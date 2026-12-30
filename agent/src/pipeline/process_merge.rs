//! One `process.create` per process, whichever sensors saw it.
//!
//! On Windows three independent sources can report the same process start:
//!
//! * ETW Kernel-Process (and the 3 s poller when ETW is off) — knows the exact
//!   creation FILETIME, but reads the command line only after the fact, so a
//!   short-lived LOLBin (`certutil.exe`, `mshta.exe`) arrives with
//!   `cmdline == ""` and an `io_error` marker;
//! * Security 4688 / Sysmon 1, normalised from the event log — carries the
//!   command line and account the OS recorded at creation, but no creation
//!   time, and arrives one event-log poll later.
//!
//! Forwarding both gives the backend two creates per process, and one of them
//! empty. This stage sits in front of the consumer and merges them:
//!
//! * a create that carries a command line is forwarded at once;
//! * a create without one is held for [`MERGE_GRACE`] so the audit record can
//!   complete it; after the grace it is forwarded as it is (still marked
//!   partial — the command line really could not be obtained);
//! * a second report of an already-forwarded or held process is dropped (the
//!   raw event-log record stays available as its own `Log` event);
//! * except a snapshot that adds the image hash the first report lacked
//!   (`collectors::process_baseline::emit_late_hashes`): that one is news.
//!
//! While one is held, later starts overtake it, and the backend evaluates in
//! order of arrival: `curl` held for its command line arrived after the program
//! it had downloaded. So the consumer asks the event-log collector to read at
//! once ([`ProcessCreateMerger::take_audit_wanted`], [`audit_wanted`]).
//!
//! A `process.terminate` for a held process is queued behind it, so a consumer
//! never sees a stop before its start. A stop that names its start time is
//! queued only behind that generation; one that does not goes to the newest
//! held create of its PID.
//!
//! Identity follows the process-identity rule (AGENTS.md): two reports are the
//! same process only with evidence of the same generation. Sensor reports carry
//! the creation FILETIME and must agree on it. An audit record has none, but
//! Windows writes 4688 / Sysmon 1 at process creation, so its record time must
//! lie close to the sensor's creation time ([`tolerance_ms`]), and pid, parent
//! and image must agree. Without that evidence, or when more than one
//! candidate fits, the reports stay separate events.
//!
//! The audit record can also arrive first. It is held until the sensor's report
//! is there, or the start would go out twice, each half complete.
//!
//! Without ETW the 3 s poller is the sensor: it has the creation FILETIME and
//! image digest but misses processes shorter than its interval, while 4688
//! sees every process but has neither. Either may arrive first (the poller
//! up to 3 s after creation, the event-log poll up to 5 s). An audit create
//! with no sensor counterpart yet is held ([`ProcessCreateMerger::hold_audit_for`]):
//! a sensor report that
//! arrives meanwhile becomes the event (start time, digest) and takes the
//! audit record's missing fields; otherwise the audit create goes out as it
//! is, without start time. A held audit create never suppresses a live report
//! that arrives after its release.
//!
//! A restart of the agent falls between the two reports as well: the sensor's
//! went out when the agent stopped, and the event log is read on afterwards. So
//! the forwarded creates of the last minute outlive the agent
//! ([`ProcessCreateMerger::reported`], [`ProcessCreateMerger::restore`]). An
//! audit record that adds the command line then goes out with the start time of
//! its process, any other second report is dropped as before.
//!
//! The stage is pure and clock-injected so it can be tested without a runtime.

use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::schema::{AgentEvent, EventAction, EventData, ProcessCreateData};
use crate::telemetry::enrichment::EnrichmentStatus;

/// How long a create without a command line waits for the audit record. Must
/// exceed the event-log poll interval (5 s) plus read latency.
pub const MERGE_GRACE: Duration = Duration::from_secs(8);
/// How long an audit create waits for the poller to report the same process.
/// Must exceed the poll interval (3 s) plus sampling and hashing latency.
pub const AUDIT_GRACE: Duration = Duration::from_secs(5);
/// How long an audit create waits for ETW to report the same process. ETW
/// buffers are flushed every second.
pub const ETW_GRACE: Duration = Duration::from_secs(3);
/// How far an audit record's time may lie from the sensor's creation time and
/// still describe the same process generation. Sysmon stamps the record when
/// its service writes it.
const CREATION_TOLERANCE_MS: i64 = 2_000;
/// The kernel stamps 4688 while it creates the process: within 1 ms of the
/// sensor's time in 941 of 941 pairs under load, while Windows gave out a PID
/// again after 350 ms. With the wider bound a reused PID fits two generations.
const SECURITY_TOLERANCE_MS: i64 = 100;
/// How long a forwarded create still suppresses a second report of itself.
const SEEN_TTL: Duration = Duration::from_secs(60);
/// Bound on remembered forwarded creates; the oldest are forgotten first.
const SEEN_CAP: usize = 4096;
/// Bound on creates held at once. Beyond it the oldest is released early
/// rather than growing without limit under a process storm.
const HELD_CAP: usize = 1024;

/// Wakes the event-log collector before its next regular poll.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn audit_wanted() -> &'static tokio::sync::Notify {
    static WANTED: tokio::sync::Notify = tokio::sync::Notify::const_new();
    &WANTED
}

struct Held {
    event: AgentEvent,
    deadline: Instant,
    /// Terminate events of this process, released right behind the create.
    trailing: Vec<AgentEvent>,
}

/// What identifies one report of a process start.
#[derive(Clone, Serialize, Deserialize)]
struct Ident {
    pid: i32,
    ppid: i32,
    exe: String,
    /// Creation FILETIME from a sensor; `None` for an audit record.
    start: Option<u64>,
    /// Creation time in Unix ms: from `start`, or the audit record's time.
    created_ms: Option<i64>,
    /// How far `created_ms` can be off, see [`tolerance_ms`].
    tolerance_ms: i64,
}

/// A forwarded create, as far as a later report of the process needs it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Reported {
    ident: Ident,
    parent_start: Option<u64>,
    /// It went out without a command line.
    bare: bool,
    /// It went out without the hash of its image, and none followed yet.
    #[serde(default)]
    unhashed: bool,
}

struct Seen {
    report: Reported,
    at: Instant,
    /// Forwarded before the agent was restarted, and nothing completed it since.
    completable: bool,
}

#[derive(Default)]
pub struct ProcessCreateMerger {
    held: Vec<Held>,
    seen: VecDeque<Seen>,
    /// How long an audit create waits for the sensor's report.
    audit_grace: Option<Duration>,
    /// A create was held for its audit record since the last question.
    audit_wanted: bool,
}

fn create_of(event: &AgentEvent) -> Option<&ProcessCreateData> {
    match &event.data {
        EventData::ProcessCreate(d) => Some(d),
        _ => None,
    }
}

fn create_mut(event: &mut AgentEvent) -> Option<&mut ProcessCreateData> {
    match &mut event.data {
        EventData::ProcessCreate(d) => Some(d),
        _ => None,
    }
}

/// FILETIME (100 ns ticks since 1601) to Unix milliseconds.
fn filetime_ms(ticks: u64) -> Option<i64> {
    let ticks = i64::try_from(ticks).ok()?;
    ticks
        .checked_sub(116_444_736_000_000_000)
        .map(|unix| unix.div_euclid(10_000))
}

fn tolerance_ms(event: &AgentEvent) -> i64 {
    let source = event.origin.as_ref().and_then(|o| o.source.as_deref());
    if source.is_some_and(|s| s.starts_with("windows_eventlog:Security:")) {
        SECURITY_TOLERANCE_MS
    } else {
        CREATION_TOLERANCE_MS
    }
}

fn ident_of(event: &AgentEvent) -> Option<Ident> {
    let d = create_of(event)?;
    let created_ms = match d.process_start_time {
        Some(ft) => filetime_ms(ft),
        // The record time of 4688 / Sysmon 1 is the creation time.
        None => Some(event.timestamp.timestamp_millis()),
    };
    Some(Ident {
        pid: d.pid,
        ppid: d.ppid,
        exe: d.exe.clone(),
        start: d.process_start_time,
        created_ms,
        tolerance_ms: tolerance_ms(event),
    })
}

/// Is there evidence that two reports describe the same process generation?
/// Unknown counts as "no" (AGENTS.md, process identity).
fn same_process(a: &Ident, b: &Ident) -> bool {
    if a.pid != b.pid {
        return false;
    }
    if let (Some(x), Some(y)) = (a.start, b.start) {
        return x == y;
    }
    let close = matches!(
        (a.created_ms, b.created_ms),
        (Some(x), Some(y)) if (x - y).abs() <= a.tolerance_ms.min(b.tolerance_ms)
    );
    if !close {
        return false;
    }
    if a.ppid != 0 && b.ppid != 0 && a.ppid != b.ppid {
        return false;
    }
    a.exe.is_empty() || b.exe.is_empty() || a.exe.eq_ignore_ascii_case(&b.exe)
}

/// Could a stop naming `stopped` as its start time belong to this create? An
/// audit create has no start time of its own, so its record time decides.
fn stop_fits(create: &Ident, stopped: u64) -> bool {
    match create.start {
        Some(start) => start == stopped,
        None => matches!(
            (create.created_ms, filetime_ms(stopped)),
            (Some(x), Some(y)) if (x - y).abs() <= create.tolerance_ms
        ),
    }
}

/// Start time named by the stop queued behind a held create, if any.
fn trailing_start(held: &Held) -> Option<u64> {
    held.trailing.iter().find_map(|e| match &e.data {
        EventData::ProcessTerminate(t) => t.process_start_time,
        _ => None,
    })
}

/// Fill what `held` lacks from `extra`; never overwrite a value it has.
fn complete_from(held: &mut ProcessCreateData, extra: &ProcessCreateData) {
    if held.cmdline.is_empty() && !extra.cmdline.is_empty() {
        held.cmdline = extra.cmdline.clone();
        held.enrichment.enrichment_errors.remove("cmdline");
        match extra.enrichment.truncated_fields.get("cmdline") {
            Some(t) => {
                held.enrichment
                    .truncated_fields
                    .insert("cmdline".into(), t.clone());
            }
            None => {
                held.enrichment.truncated_fields.remove("cmdline");
            }
        }
    }
    if (held.username.is_empty() || held.username == "unknown")
        && !extra.username.is_empty()
        && extra.username != "unknown"
    {
        held.username = extra.username.clone();
        held.enrichment.enrichment_errors.remove("username");
    }
    if held.exe.is_empty() && !extra.exe.is_empty() {
        held.exe = extra.exe.clone();
        held.name = extra.name.clone();
        held.enrichment.enrichment_errors.remove("exe");
    }
    if held.parent_exe.is_none() {
        held.parent_exe = extra.parent_exe.clone();
    }
    if held.exe_sha256.is_none() && extra.exe_sha256.is_some() {
        held.exe_sha256 = extra.exe_sha256.clone();
        held.enrichment.enrichment_errors.remove("exe_sha256");
    }
    if held.enrichment.enrichment_errors.is_empty() {
        if held.enrichment.enrichment_status != Some(EnrichmentStatus::Failed) {
            held.enrichment.enrichment_status = None;
        }
    } else if held.enrichment.enrichment_status.is_none() {
        held.enrichment.enrichment_status = Some(EnrichmentStatus::Partial);
    }
}

/// The second report is gone as an event of its own but took a sequence number.
fn count_merged() {
    use crate::telemetry::metrics::{metrics, Withheld};
    metrics().event_withheld(Withheld::MergedReport);
}

/// File of the forwarded creates in the state directory, from the stop of one
/// agent to the start of the next.
const REPORTED_FILE: &str = "reported_process_starts.json";
const MAX_REPORTED_BYTES: u64 = 8 * 1024 * 1024;

/// Without the file a process start can go out twice, so a failure is no error.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn store_reported(dir: &Path, reported: &[Reported]) {
    let stored = serde_json::to_vec(reported)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| crate::paths::write_atomic(&dir.join(REPORTED_FILE), &bytes, 0o600));
    if let Err(error) = stored {
        tracing::warn!(error = %format!("{error:#}"), "cannot keep the reported process starts");
    }
}

/// Takes the file away: after an unclean stop there is none, not an old one.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn take_reported(dir: &Path) -> Vec<Reported> {
    let path = dir.join(REPORTED_FILE);
    let bytes = crate::paths::bounded_regular_bytes(&path, MAX_REPORTED_BYTES);
    let _ = std::fs::remove_file(&path);
    bytes
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

impl ProcessCreateMerger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold audit creates until the live sensor can report the same process:
    /// [`ETW_GRACE`] with ETW, [`AUDIT_GRACE`] with the poller.
    pub fn hold_audit_for(&mut self, grace: Duration) {
        self.audit_grace = Some(grace);
    }

    /// Whether a create started to wait for its audit record since the last
    /// call. Once per create, so a record that never comes asks only once.
    pub fn take_audit_wanted(&mut self) -> bool {
        std::mem::take(&mut self.audit_wanted)
    }

    /// When the next held create must be released, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.held.iter().map(|h| h.deadline).min()
    }

    /// Run a batch through the stage; returns what may be forwarded now.
    pub fn process(&mut self, batch: Vec<AgentEvent>, now: Instant) -> Vec<AgentEvent> {
        self.forget_old(now);
        let mut out = Vec::with_capacity(batch.len());
        for event in batch {
            match &event.data {
                EventData::ProcessCreate(_) => self.on_create(event, now, &mut out),
                EventData::ProcessTerminate(t) => {
                    let (pid, stopped) = (t.pid, t.process_start_time);
                    // A stop belongs to the held generation it names. One
                    // without a start time goes to the newest held generation
                    // of its pid that has not stopped yet; a recycled pid's
                    // earlier generation already has its own stop queued.
                    match self.held.iter_mut().rev().find(|h| {
                        h.trailing.is_empty()
                            && ident_of(&h.event).is_some_and(|create| {
                                create.pid == pid && stopped.is_none_or(|s| stop_fits(&create, s))
                            })
                    }) {
                        Some(h) => h.trailing.push(event),
                        None => out.push(event),
                    }
                }
                _ => out.push(event),
            }
        }
        out.extend(self.flush_due(now));
        out
    }

    /// Release every held create whose grace has run out.
    pub fn flush_due(&mut self, now: Instant) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.held.len() {
            if self.held[i].deadline <= now {
                let held = self.held.remove(i);
                self.release(held, now, &mut out);
            } else {
                i += 1;
            }
        }
        out
    }

    /// Release everything (shutdown).
    pub fn flush_all(&mut self, now: Instant) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        for held in std::mem::take(&mut self.held) {
            self.release(held, now, &mut out);
        }
        out
    }

    fn release(&mut self, held: Held, now: Instant, out: &mut Vec<AgentEvent>) {
        self.remember(&held.event, now);
        out.push(held.event);
        out.extend(held.trailing);
    }

    /// The forwarded creates a second report can still arrive for.
    pub fn reported(&self) -> Vec<Reported> {
        self.seen.iter().map(|s| s.report.clone()).collect()
    }

    /// Take over what the agent before this one had forwarded.
    pub fn restore(&mut self, reported: Vec<Reported>, now: Instant) {
        let skip = reported.len().saturating_sub(SEEN_CAP);
        self.seen
            .extend(reported.into_iter().skip(skip).map(|report| Seen {
                completable: report.bare && report.ident.start.is_some(),
                report,
                at: now,
            }));
    }

    /// Start time of the process and of its parent, if the process went out
    /// without a command line before a restart. Answers once per process.
    fn complete_restored(&mut self, ident: &Ident) -> Option<(u64, Option<u64>)> {
        let seen = self
            .seen
            .iter_mut()
            .find(|s| s.completable && same_process(&s.report.ident, ident))?;
        seen.completable = false;
        Some((seen.report.ident.start?, seen.report.parent_start))
    }

    /// Does this repeated snapshot carry the hash its first report lacked?
    /// Answers yes once per process.
    fn adds_hash(&mut self, event: &AgentEvent, ident: &Ident) -> bool {
        if !matches!(event.action, EventAction::Snapshot)
            || create_of(event).is_none_or(|c| c.exe_sha256.is_none())
        {
            return false;
        }
        let seen = self.seen.iter_mut().find(|s| {
            s.report.unhashed
                && ident.start.is_some()
                && s.report.ident.start == ident.start
                && s.report.ident.pid == ident.pid
        });
        seen.map(|s| s.report.unhashed = false).is_some()
    }

    fn remember(&mut self, event: &AgentEvent, now: Instant) {
        let (Some(create), Some(ident)) = (create_of(event), ident_of(event)) else {
            return;
        };
        if self.seen.len() >= SEEN_CAP {
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            self.seen.pop_front();
        }
        self.seen.push_back(Seen {
            report: Reported {
                ident,
                parent_start: create.parent_start_time,
                bare: create.cmdline.is_empty(),
                unhashed: create.exe_sha256.is_none(),
            },
            at: now,
            completable: false,
        });
    }

    fn forget_old(&mut self, now: Instant) {
        while self
            .seen
            .front()
            .is_some_and(|s| now.duration_since(s.at) > SEEN_TTL)
        {
            self.seen.pop_front();
        }
    }

    fn on_create(&mut self, mut event: AgentEvent, now: Instant, out: &mut Vec<AgentEvent>) {
        let (Some(d), Some(ident)) = (create_of(&event), ident_of(&event)) else {
            out.push(event);
            return;
        };
        let precise = d.process_start_time.is_some();
        let extra = d.clone();

        // A second report of a process we hold. Merge only into the single
        // candidate with generation evidence; two fitting candidates are
        // ambiguous and the report stays its own event.
        let candidates: Vec<usize> = self
            .held
            .iter()
            .enumerate()
            .filter(|(_, h)| ident_of(&h.event).is_some_and(|held| same_process(&ident, &held)))
            // A held audit create whose stop named another start time is
            // another generation, however close the two were created.
            .filter(
                |(_, h)| !matches!((ident.start, trailing_start(h)), (Some(a), Some(b)) if a != b),
            )
            .map(|(i, _)| i)
            .collect();
        if let [pos] = candidates[..] {
            // Either branch below turns two reports into one event.
            count_merged();
            let held_is_audit =
                create_of(&self.held[pos].event).is_some_and(|h| h.process_start_time.is_none());
            if precise && held_is_audit {
                // The sensor report is the better base: it alone carries the
                // creation time and image digest. The audit record only
                // fills what the sensor could not read.
                let audit = self.held.remove(pos);
                let audit_data = create_of(&audit.event).cloned().unwrap_or_default();
                let mut event = event;
                if let Some(base) = create_mut(&mut event) {
                    complete_from(base, &audit_data);
                }
                let has_cmdline = create_of(&event).is_some_and(|c| !c.cmdline.is_empty());
                let merged = Held {
                    event,
                    deadline: now + MERGE_GRACE,
                    trailing: audit.trailing,
                };
                if has_cmdline {
                    self.release(merged, now, out);
                } else {
                    self.held.push(merged);
                }
                return;
            }
            if let Some(held) = create_mut(&mut self.held[pos].event) {
                complete_from(held, &extra);
            }
            // A sensor create is released once it has a command line;
            // otherwise it keeps waiting until its own deadline (a Security
            // 4688 without command line may be followed by a Sysmon 1 that
            // has one). A held audit create waits for the poller instead.
            if !held_is_audit
                && create_of(&self.held[pos].event).is_some_and(|h| !h.cmdline.is_empty())
            {
                let held = self.held.remove(pos);
                self.release(held, now, out);
            }
            return;
        }
        if candidates.is_empty() {
            // A second report of a process already forwarded.
            // A live sensor report is never replaced by an audit record that
            // went out first: only it carries the creation time and image
            // digest. Audit records and repeated sensor reports are dropped.
            let matching = || {
                self.seen
                    .iter()
                    .filter(|s| same_process(&s.report.ident, &ident))
            };
            // Distinct generations among the matches: sensor reports differ by
            // creation time; audit-only entries name no generation of their own.
            let generations = matching()
                .filter(|s| s.report.ident.start.is_some())
                .count();
            let audit_only = matching().any(|s| s.report.ident.start.is_none());
            let duplicate = if precise {
                generations == 1
            } else {
                generations == 1 || (generations == 0 && audit_only)
            };
            if duplicate {
                if self.adds_hash(&event, &ident) {
                    out.push(event);
                    return;
                }
                if !precise && !extra.cmdline.is_empty() {
                    if let Some((start, parent_start)) = self.complete_restored(&ident) {
                        if let Some(create) = create_mut(&mut event) {
                            create.process_start_time = Some(start);
                            create.parent_start_time = parent_start;
                        }
                        out.push(event);
                        return;
                    }
                }
                count_merged();
                return;
            }
        }

        let grace = if precise {
            extra.cmdline.is_empty().then_some(MERGE_GRACE)
        } else {
            self.audit_grace
        };
        if let (Some(grace), true) = (grace, candidates.is_empty()) {
            if self.held.len() >= HELD_CAP {
                let oldest = self.held.remove(0);
                self.release(oldest, now, out);
            }
            self.audit_wanted |= precise;
            self.held.push(Held {
                event,
                deadline: now + grace,
                trailing: Vec::new(),
            });
            return;
        }
        self.remember(&event, now);
        out.push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventClass, ProcessTerminateData, Severity};
    use crate::telemetry::{Enrichment, EnrichmentError};

    const START: u64 = 133_000_000_000_000_000;

    fn wrap(data: EventData, action: EventAction) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            action,
            Severity::Info,
            data,
        )
    }

    /// What ETW / the poller produce.
    fn precise(pid: i32, cmdline: &str) -> AgentEvent {
        let mut notes = Enrichment::new();
        if cmdline.is_empty() {
            notes.fail("cmdline", EnrichmentError::IoError);
            notes.fail("username", EnrichmentError::IoError);
        }
        wrap(
            EventData::ProcessCreate(ProcessCreateData {
                pid,
                ppid: 10,
                name: "certutil.exe".into(),
                exe: r"C:\Windows\System32\certutil.exe".into(),
                cmdline: cmdline.into(),
                username: if cmdline.is_empty() {
                    "unknown".into()
                } else {
                    r"HOST\u".into()
                },
                process_start_time: Some(START + pid as u64),
                enrichment: notes.finish(0),
                ..Default::default()
            }),
            EventAction::Create,
        )
    }

    /// When the process of `precise(pid, …)` was created.
    fn created(pid: i32) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp_millis(filetime_ms(START + pid as u64).unwrap()).unwrap()
    }

    /// What Security 4688 / Sysmon 1 normalise to, logged at creation.
    fn audit(pid: i32, cmdline: &str) -> AgentEvent {
        let mut event = audit_at(pid, cmdline);
        event.timestamp = created(pid);
        event
    }

    fn audit_at(pid: i32, cmdline: &str) -> AgentEvent {
        wrap(
            EventData::ProcessCreate(ProcessCreateData {
                pid,
                ppid: 10,
                name: "CERTUTIL.EXE".into(),
                exe: r"c:\windows\system32\CERTUTIL.EXE".into(),
                cmdline: cmdline.into(),
                username: r"DOM\alice".into(),
                ..Default::default()
            }),
            EventAction::Create,
        )
    }

    fn stop(pid: i32) -> AgentEvent {
        wrap(
            EventData::ProcessTerminate(ProcessTerminateData {
                pid,
                name: "certutil.exe".into(),
                process_start_time: None,
            }),
            EventAction::Terminate,
        )
    }

    fn creates(events: &[AgentEvent]) -> Vec<&ProcessCreateData> {
        events.iter().filter_map(create_of).collect()
    }

    #[test]
    fn partial_create_is_completed_by_the_audit_record() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        let out = m.process(
            vec![audit(7, "certutil -urlcache -f http://x/a a")],
            t0 + Duration::from_secs(5),
        );
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil -urlcache -f http://x/a a");
        assert_eq!(c[0].username, r"DOM\alice");
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert!(c[0].enrichment.enrichment_errors.is_empty());
        assert!(c[0].enrichment.enrichment_status.is_none());
        assert!(m.next_deadline().is_none());
    }

    #[test]
    fn a_second_report_after_a_restart_names_the_same_process() {
        let t0 = Instant::now();
        let mut before = ProcessCreateMerger::new();
        assert!(before.process(vec![precise(7, "")], t0).is_empty());
        let mut out = before.process(vec![precise(8, "certutil -dump")], t0);
        out.extend(before.flush_all(t0));
        assert_eq!(creates(&out).len(), 2);
        // Over the disk, and long after the start of the two processes.
        let dir = std::env::temp_dir().join(format!("trapd-merge-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        store_reported(&dir, &before.reported());
        let stored = take_reported(&dir);
        assert_eq!(stored.len(), 2);
        assert!(take_reported(&dir).is_empty(), "read once");
        std::fs::write(dir.join(REPORTED_FILE), b"{").unwrap();
        assert!(take_reported(&dir).is_empty(), "unusable");
        std::fs::remove_dir_all(&dir).unwrap();
        let mut m = ProcessCreateMerger::new();
        m.hold_audit_for(ETW_GRACE);
        let t1 = t0 + Duration::from_secs(300);
        m.restore(stored, t1);

        // Nothing new about 8. 7 gets its command line, once.
        let out = m.process(vec![audit(8, "certutil -dump"), audit(7, "")], t1);
        assert!(creates(&out).is_empty());
        let out = m.process(vec![audit(7, "certutil -f a")], t1);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil -f a");
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert!(creates(&m.process(vec![audit(7, "certutil -f a")], t1)).is_empty());
        assert!(m.next_deadline().is_none());

        // Another process with the PID is one of its own.
        let mut other = audit(7, "certutil -other");
        other.timestamp += chrono::Duration::milliseconds(CREATION_TOLERANCE_MS + 1);
        assert!(m.process(vec![other], t1).is_empty());
        let out = m.flush_due(t1 + ETW_GRACE);
        assert_eq!(creates(&out)[0].process_start_time, None);
    }

    #[test]
    fn unresolvable_command_line_yields_exactly_one_partial_event() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        assert_eq!(m.next_deadline(), Some(t0 + MERGE_GRACE));
        assert!(m.flush_due(t0 + Duration::from_secs(1)).is_empty());
        let out = m.flush_due(t0 + MERGE_GRACE);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert!(c[0].cmdline.is_empty());
        assert!(c[0].enrichment.enrichment_errors.contains_key("cmdline"));
        assert_eq!(
            c[0].enrichment.enrichment_status,
            Some(EnrichmentStatus::Partial)
        );
        // A late audit record without a command line adds nothing.
        assert!(m
            .process(
                vec![audit(7, "")],
                t0 + MERGE_GRACE + Duration::from_secs(1)
            )
            .is_empty());
    }

    #[test]
    fn complete_create_passes_at_once_and_suppresses_the_audit_duplicate() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let out = m.process(vec![precise(7, "cmd /c dir")], t0);
        assert_eq!(creates(&out).len(), 1);
        assert!(m.process(vec![audit(7, "cmd /c dir")], t0).is_empty());
    }

    #[test]
    fn every_merged_report_is_counted_as_withheld() {
        let merged = || {
            crate::telemetry::metrics::metrics()
                .snapshot()
                .fs_events_filtered_by_reason
                .get("merged_report:process:create")
                .copied()
                .unwrap_or(0)
        };
        let mut m = ProcessCreateMerger::new();
        let t = Instant::now();
        let before = merged();
        // Forwarded, then reported again: the second one is dropped.
        let out = m.process(vec![precise(77_001, "a.exe"), precise(77_001, "a.exe")], t);
        assert_eq!(out.len(), 1);
        assert!(merged() > before);
        // Held without a command line, then completed by a second report.
        let before = merged();
        let out = m.process(vec![precise(77_002, ""), precise(77_002, "b.exe")], t);
        assert_eq!(out.len(), 1);
        assert!(merged() > before);
    }

    fn snapshot(pid: i32, cmdline: &str, hash: Option<&str>) -> AgentEvent {
        let mut event = precise(pid, cmdline);
        event.action = EventAction::Snapshot;
        create_mut(&mut event).unwrap().exe_sha256 = hash.map(Into::into);
        event
    }

    #[test]
    fn a_snapshot_that_adds_the_hash_is_forwarded_once() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert_eq!(m.process(vec![snapshot(7, "svc", None)], t0).len(), 1);
        // A repeat without news is dropped and does not use up the exception.
        assert!(m.process(vec![snapshot(7, "svc", None)], t0).is_empty());
        let out = m.process(vec![snapshot(7, "svc", Some("ab"))], t0);
        assert_eq!(creates(&out)[0].exe_sha256.as_deref(), Some("ab"));
        assert!(m
            .process(vec![snapshot(7, "svc", Some("ab"))], t0)
            .is_empty());

        // The first report had the hash, or the repeat is a start.
        assert_eq!(m.process(vec![snapshot(8, "svc", Some("cd"))], t0).len(), 1);
        assert!(m
            .process(vec![snapshot(8, "svc", Some("cd"))], t0)
            .is_empty());
        assert_eq!(m.process(vec![snapshot(9, "svc", None)], t0).len(), 1);
        let mut start = snapshot(9, "svc", Some("ef"));
        start.action = EventAction::Create;
        assert!(m.process(vec![start], t0).is_empty());
    }

    #[test]
    fn a_held_snapshot_takes_the_hash_of_its_repeat() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![snapshot(7, "", None)], t0).is_empty());
        let mut out = m.process(vec![snapshot(7, "", Some("ab"))], t0);
        out.extend(m.flush_all(t0));
        assert_eq!(creates(&out).len(), 1);
        assert_eq!(creates(&out)[0].exe_sha256.as_deref(), Some("ab"));
    }

    #[test]
    fn identical_duplicates_from_one_sensor_collapse() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let first = precise(7, "cmd /c dir");
        let dup = first.clone();
        let out = m.process(vec![first, dup], t0);
        assert_eq!(creates(&out).len(), 1);

        let mut m = ProcessCreateMerger::new();
        let first = precise(8, "");
        let dup = first.clone();
        assert!(m.process(vec![first, dup], t0).is_empty());
        assert_eq!(creates(&m.flush_all(t0)).len(), 1);
    }

    #[test]
    fn audit_without_a_sensor_counterpart_is_forwarded() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let out = m.process(vec![audit(9, "x")], t0);
        assert_eq!(creates(&out).len(), 1);
    }

    #[test]
    fn different_process_is_never_merged() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        // Other pid, and same pid with another parent / image.
        let out = m.process(vec![audit(8, "other")], t0);
        assert_eq!(creates(&out).len(), 1);
        let mut other_parent = audit(7, "x");
        create_mut(&mut other_parent).unwrap().ppid = 99;
        assert_eq!(creates(&m.process(vec![other_parent], t0)).len(), 1);
        let mut other_image = audit(7, "x");
        create_mut(&mut other_image).unwrap().exe = r"C:\other.exe".into();
        assert_eq!(creates(&m.process(vec![other_image], t0)).len(), 1);
        // The held one is untouched and still pending.
        assert!(m.next_deadline().is_some());
    }

    #[test]
    fn recycled_pid_with_new_start_time_is_a_new_process() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let first = m.process(vec![precise(7, "a")], t0);
        assert_eq!(creates(&first).len(), 1);
        let mut again = precise(7, "b");
        create_mut(&mut again).unwrap().process_start_time = Some(START + 9_999);
        assert_eq!(creates(&m.process(vec![again], t0)).len(), 1);
    }

    #[test]
    fn terminate_never_overtakes_its_held_create() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, ""), stop(7)], t0).is_empty());
        let out = m.process(vec![audit(7, "certutil x")], t0 + Duration::from_secs(5));
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0].data, EventData::ProcessCreate(_)));
        assert!(matches!(out[1].data, EventData::ProcessTerminate(_)));
        // Terminate of an unrelated pid is not delayed.
        let out = m.process(vec![stop(55)], t0);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn held_creates_are_bounded() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let batch: Vec<_> = (0..(HELD_CAP as i32 + 5))
            .map(|p| precise(p + 1, ""))
            .collect();
        let out = m.process(batch, t0);
        assert_eq!(creates(&out).len(), 5);
        assert_eq!(m.held.len(), HELD_CAP);
    }

    #[test]
    fn audit_record_from_another_time_is_not_merged() {
        // Same pid, parent and image, but logged 30 s after the held
        // generation was created: a recycled pid, not this process.
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        let mut late = audit_at(7, "certutil -decode a b");
        late.timestamp = created(7) + chrono::Duration::seconds(30);
        let out = m.process(vec![late], t0);
        assert_eq!(creates(&out).len(), 1);
        let held = m.flush_all(t0);
        assert!(creates(&held)[0].cmdline.is_empty());
    }

    #[test]
    fn ambiguous_audit_record_stays_separate() {
        // Two held generations of the same pid/parent/image created within the
        // tolerance: the audit record cannot say which one it belongs to.
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let a = precise(7, "");
        let mut b = precise(7, "");
        create_mut(&mut b).unwrap().process_start_time = Some(START + 7 + 5_000_000);
        assert!(m.process(vec![a, b], t0).is_empty());
        let out = m.process(vec![audit(7, "certutil x")], t0);
        assert_eq!(creates(&out).len(), 1);
        let held = m.flush_all(t0);
        assert_eq!(creates(&held).len(), 2);
        assert!(creates(&held).iter().all(|c| c.cmdline.is_empty()));
    }

    #[test]
    fn empty_security_record_keeps_the_create_waiting_for_sysmon() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        // 4688 without command-line auditing: username only, still held.
        assert!(m.process(vec![audit(7, "")], t0).is_empty());
        assert!(m.next_deadline().is_some());
        let out = m.process(vec![audit(7, "certutil -urlcache x")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil -urlcache x");
        assert_eq!(c[0].username, r"DOM\alice");
    }

    #[test]
    fn forwarded_audit_record_does_not_hide_a_later_generation() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert_eq!(creates(&m.process(vec![audit(9, "x")], t0)).len(), 1);
        // pid 9 reused 20 s later, sensor report with its own creation time.
        let mut later = precise(9, "y");
        create_mut(&mut later).unwrap().process_start_time = Some(START + 9 + 200_000_000);
        assert_eq!(creates(&m.process(vec![later], t0)).len(), 1);
    }

    #[test]
    fn live_report_after_a_forwarded_audit_record_is_kept() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert_eq!(
            creates(&m.process(vec![audit(7, "certutil x")], t0)).len(),
            1
        );
        let out = m.process(vec![precise(7, "certutil x")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].process_start_time, Some(START + 7));
        // A second audit record of the same process is still a duplicate.
        assert!(m.process(vec![audit(7, "certutil x")], t0).is_empty());
    }

    #[test]
    fn stops_follow_their_own_generation() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let a = precise(7, "");
        let mut b = precise(7, "");
        create_mut(&mut b).unwrap().process_start_time = Some(START + 7 + 50_000_000);
        assert!(m.process(vec![a, stop(7), b, stop(7)], t0).is_empty());
        let out = m.flush_all(t0);
        let kinds: Vec<_> = out
            .iter()
            .map(|e| match &e.data {
                EventData::ProcessCreate(d) => {
                    format!("create {}", d.process_start_time.unwrap() - START)
                }
                EventData::ProcessTerminate(_) => "stop".to_string(),
                _ => "other".to_string(),
            })
            .collect();
        assert_eq!(kinds, ["create 7", "stop", "create 50000007", "stop"]);
    }

    fn stop_of(pid: i32, start: u64) -> AgentEvent {
        let mut event = stop(pid);
        if let EventData::ProcessTerminate(t) = &mut event.data {
            t.process_start_time = Some(start);
        }
        event
    }

    /// The previous holder of a PID stops after its successor's create was
    /// held: its stop must not become the successor's.
    #[test]
    fn a_stop_never_attaches_to_a_create_of_another_generation() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert!(m.process(vec![precise(7, "")], t0).is_empty());
        let out = m.process(vec![stop_of(7, START - 1)], t0);
        assert!(matches!(
            out[..],
            [AgentEvent {
                data: EventData::ProcessTerminate(_),
                ..
            }]
        ));
        // Its own stop still waits behind it.
        assert!(m.process(vec![stop_of(7, START + 7)], t0).is_empty());
        let out = m.flush_all(t0);
        assert_eq!(out.len(), 2);
        assert!(matches!(&out[1].data,
            EventData::ProcessTerminate(t) if t.process_start_time == Some(START + 7)));
    }

    #[test]
    fn a_stop_finds_its_generation_among_several_held() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let mut b = precise(7, "");
        create_mut(&mut b).unwrap().process_start_time = Some(START + 50_000_000);
        // The older generation's stop arrives after the newer create.
        assert!(m
            .process(vec![precise(7, ""), b, stop_of(7, START + 7)], t0)
            .is_empty());
        let out = m.flush_all(t0);
        assert_eq!(out.len(), 3);
        assert_eq!(
            create_of(&out[0]).unwrap().process_start_time,
            Some(START + 7)
        );
        assert!(matches!(out[1].data, EventData::ProcessTerminate(_)));
        assert!(create_of(&out[2]).is_some());
    }

    #[test]
    fn a_stop_with_a_start_time_joins_a_held_audit_create_only_near_its_creation() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "x")], t0).is_empty());
        // Created a minute earlier than the audited process.
        assert_eq!(
            m.process(vec![stop_of(7, START + 7 - 600_000_000)], t0)
                .len(),
            1
        );
        assert!(m.process(vec![stop_of(7, START + 7)], t0).is_empty());
        assert_eq!(m.flush_all(t0).len(), 2);
    }

    /// Two processes got the same PID within the audit tolerance; the stop
    /// tells which of them the audit record described.
    #[test]
    fn a_sensor_create_is_not_merged_into_an_audit_create_that_already_stopped() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m
            .process(vec![audit(7, "first"), stop_of(7, START + 7)], t0)
            .is_empty());
        let mut second = polled(7, "second");
        create_mut(&mut second).unwrap().process_start_time = Some(START + 7 + 10_000_000);
        let out = m.process(vec![second], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "second");
        let out = m.flush_all(t0);
        assert_eq!(creates(&out)[0].cmdline, "first");
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn unrelated_events_pass_through() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        let other = wrap(
            EventData::ProcessTerminate(ProcessTerminateData {
                pid: 1,
                name: "x".into(),
                process_start_time: None,
            }),
            EventAction::Terminate,
        );
        assert_eq!(m.process(vec![other], t0).len(), 1);
    }

    // --- No ETW: the poller and Security 4688 report the same processes. ---

    fn polling_merger() -> ProcessCreateMerger {
        let mut m = ProcessCreateMerger::new();
        m.hold_audit_for(AUDIT_GRACE);
        m
    }

    /// What the poller produces: start time and digest, command line as read.
    fn polled(pid: i32, cmdline: &str) -> AgentEvent {
        let mut event = precise(pid, cmdline);
        create_mut(&mut event).unwrap().exe_sha256 = Some("ab".repeat(32));
        event
    }

    #[test]
    fn audit_first_then_poller_yields_one_event_with_everything() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m
            .process(vec![audit(7, "certutil -urlcache x")], t0)
            .is_empty());
        assert_eq!(m.next_deadline(), Some(t0 + AUDIT_GRACE));
        // The poller sees it empty-handed: 4688 completes it.
        let out = m.process(vec![polled(7, "")], t0 + Duration::from_secs(2));
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert_eq!(c[0].exe_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(c[0].cmdline, "certutil -urlcache x");
        assert_eq!(c[0].username, r"DOM\alice");
        assert!(c[0].enrichment.enrichment_errors.is_empty());
        assert!(m.next_deadline().is_none());
        // Nothing is left to be released later.
        assert!(m.flush_all(t0 + AUDIT_GRACE).is_empty());
    }

    #[test]
    fn audit_first_then_poller_with_command_line_keeps_the_sensor_values() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "from 4688")], t0).is_empty());
        let out = m.process(vec![polled(7, "from poller")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "from poller");
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert!(c[0].exe_sha256.is_some());
    }

    #[test]
    fn poller_first_then_audit_yields_one_event() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        let out = m.process(vec![polled(7, "certutil x")], t0);
        assert_eq!(creates(&out).len(), 1);
        assert!(m.process(vec![audit(7, "certutil x")], t0).is_empty());
        assert!(m.flush_all(t0 + AUDIT_GRACE).is_empty());
    }

    #[test]
    fn poller_without_command_line_is_completed_by_a_later_audit_record() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![polled(7, "")], t0).is_empty());
        let out = m.process(vec![audit(7, "certutil x")], t0 + Duration::from_secs(4));
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil x");
        assert!(c[0].exe_sha256.is_some());
    }

    #[test]
    fn short_lived_process_seen_only_by_4688_is_forwarded_without_start_time() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "mshta x")], t0).is_empty());
        assert!(m
            .flush_due(t0 + AUDIT_GRACE - Duration::from_millis(1))
            .is_empty());
        let out = m.flush_due(t0 + AUDIT_GRACE);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "mshta x");
        assert_eq!(c[0].process_start_time, None);
        assert!(c[0].exe_sha256.is_none());
    }

    #[test]
    fn poller_only_create_is_forwarded() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        let out = m.process(vec![polled(7, "notepad")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert!(m.next_deadline().is_none());
    }

    #[test]
    fn audit_creates_are_not_held_unless_asked_for() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        assert_eq!(creates(&m.process(vec![audit(7, "x")], t0)).len(), 1);
    }

    fn etw_merger() -> ProcessCreateMerger {
        let mut m = ProcessCreateMerger::new();
        m.hold_audit_for(ETW_GRACE);
        m
    }

    #[test]
    fn an_audit_create_etw_never_reports_goes_out_after_the_grace() {
        let t0 = Instant::now();
        let mut m = etw_merger();
        assert!(m.process(vec![audit(7, "x")], t0).is_empty());
        assert_eq!(creates(&m.flush_due(t0 + ETW_GRACE)).len(), 1);
    }

    #[test]
    fn audit_first_then_etw_yields_one_complete_event() {
        let t0 = Instant::now();
        let mut m = etw_merger();
        assert!(m.process(vec![audit(7, "certutil x")], t0).is_empty());
        let out = m.process(vec![precise(7, "")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil x");
        assert_eq!(c[0].process_start_time, Some(START + 7));
        assert!(m.next_deadline().is_none());
    }

    /// Under load Windows gave out a PID again after 350 ms, for the same
    /// program under the same parent.
    #[test]
    fn a_quickly_reused_pid_keeps_each_command_line_with_its_own_start() {
        const GAP: u64 = 350 * 10_000;
        let sensor = |generation: u64| {
            let mut e = precise(7, "");
            create_mut(&mut e).unwrap().process_start_time = Some(START + 7 + generation * GAP);
            e
        };
        let security = |generation: u64| {
            let mut e = audit(7, &format!("tool {generation}"));
            e.timestamp += chrono::Duration::milliseconds(350 * generation as i64 + 1);
            e.origin.as_mut().unwrap().source = Some("windows_eventlog:Security:4688".into());
            e
        };
        let orders = [
            vec![
                sensor(0),
                sensor(1),
                sensor(2),
                security(0),
                security(1),
                security(2),
            ],
            vec![
                security(0),
                security(1),
                security(2),
                sensor(0),
                sensor(1),
                sensor(2),
            ],
            // The record of a start nobody reported yet, next to a waiting one.
            vec![
                sensor(0),
                security(1),
                security(0),
                sensor(1),
                sensor(2),
                security(2),
            ],
        ];
        for order in orders {
            let t0 = Instant::now();
            let mut m = etw_merger();
            let out = m.process(order, t0);
            let mut got: Vec<_> = creates(&out)
                .iter()
                .map(|c| (c.process_start_time, c.cmdline.clone()))
                .collect();
            got.sort();
            let want: Vec<_> = (0..3)
                .map(|g| (Some(START + 7 + g * GAP), format!("tool {g}")))
                .collect();
            assert_eq!(got, want);
            assert!(m.next_deadline().is_none());
        }
    }

    #[test]
    fn recycled_pid_within_tolerance_with_another_start_time_is_not_merged() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        // Generation A was seen by the poller; generation B of the same pid
        // started 1 s later (inside the tolerance) with another FILETIME.
        assert_eq!(creates(&m.process(vec![polled(7, "a")], t0)).len(), 1);
        let mut b = polled(7, "b");
        create_mut(&mut b).unwrap().process_start_time = Some(START + 7 + 10_000_000);
        let out = m.process(vec![b], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "b");
        // Held audit record fitting both generations merges with neither.
        let mut m = polling_merger();
        let mut b = polled(7, "b");
        create_mut(&mut b).unwrap().process_start_time = Some(START + 7 + 10_000_000);
        assert_eq!(creates(&m.process(vec![polled(7, "a"), b], t0)).len(), 2);
        assert!(m.process(vec![audit(7, "x")], t0).is_empty());
        let out = m.flush_all(t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].process_start_time, None);
    }

    #[test]
    fn sysmon_record_completes_a_held_audit_record_without_releasing_it() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "")], t0).is_empty());
        assert!(m.process(vec![audit(7, "certutil x")], t0).is_empty());
        let out = m.process(vec![polled(7, "")], t0);
        let c = creates(&out);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cmdline, "certutil x");
        assert_eq!(c[0].process_start_time, Some(START + 7));
    }

    #[test]
    fn terminate_waits_behind_a_held_audit_create() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "x"), stop(7)], t0).is_empty());
        let out = m.process(vec![polled(7, "x")], t0);
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0].data, EventData::ProcessCreate(_)));
        assert!(matches!(out[1].data, EventData::ProcessTerminate(_)));
    }

    #[test]
    fn late_poller_report_after_the_grace_is_not_suppressed_by_the_audit_create() {
        let t0 = Instant::now();
        let mut m = polling_merger();
        assert!(m.process(vec![audit(7, "x")], t0).is_empty());
        assert_eq!(creates(&m.flush_due(t0 + AUDIT_GRACE)).len(), 1);
        let out = m.process(vec![polled(7, "x")], t0 + AUDIT_GRACE);
        assert_eq!(creates(&out).len(), 1);
    }

    #[test]
    fn only_a_sensor_create_without_command_line_asks_for_the_audit_record_once() {
        let t0 = Instant::now();
        let mut m = ProcessCreateMerger::new();
        m.hold_audit_for(AUDIT_GRACE);
        m.process(vec![precise(7, "certutil x")], t0);
        assert!(!m.take_audit_wanted(), "complete");
        m.process(vec![audit(8, "certutil y")], t0);
        assert!(!m.take_audit_wanted(), "waits for the poller, not the log");
        m.process(vec![precise(9, "")], t0);
        assert!(m.take_audit_wanted());
        m.process(vec![precise(10, "certutil z")], t0);
        assert!(!m.take_audit_wanted(), "still held, but already asked");
    }
}
