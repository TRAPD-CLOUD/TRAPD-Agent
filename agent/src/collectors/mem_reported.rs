//! Which allocator-context findings the Windows memory sweep has reported,
//! kept across restarts of the agent.
//!
//! Such a finding (`memory.anon_exec` below the alert threshold) is a standing
//! condition: a JIT or a hooking engine leaves it in most desktop programs. The
//! sweep reports it once per process, but an agent that restarted knew nothing
//! of that and reported every running program again, dozens at once.
//!
//! Only a repetition is left out. An entry stands for one process generation
//! (PID and creation time) and one mapping kind, and it counts only while the
//! image path, the image hash, the severity, the confidence and the policy on
//! findings are what they were in the report. No program is trusted for its
//! name, path or publisher. Injected images and running threads are never
//! remembered here, and every doubt about the file ends in a report.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::schema::Severity;

pub const FILE: &str = "memscan_reported.json";
const VERSION: u32 = 1;
/// Room for [`MAX_ENTRIES`] of the longest entries.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
/// Longer paths are not remembered; such a finding is reported again.
const MAX_IMAGE_BYTES: usize = 512;
/// A report is written down only after this time, so that the event has left
/// the in-process channel. An agent that dies earlier reports it again.
const SETTLE: Duration = Duration::from_secs(30);
/// A condition that stands longer is reported again by the next start.
const MAX_AGE_SECS: i64 = 7 * 24 * 3600;

/// One standing condition of one process generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Condition {
    pub pid: i32,
    pub process_start_time: u64,
    pub writable: bool,
}

/// What the report said. Anything else is worth another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub image: Option<String>,
    pub sha256: Option<String>,
    pub severity: Severity,
    pub confidence: u8,
    /// [`policy_digest`] at that time.
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    #[serde(flatten)]
    condition: Condition,
    #[serde(flatten)]
    report: Report,
    /// Unix seconds.
    reported_at: i64,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    /// After another enrollment nobody has seen the reports.
    agent_id: String,
    entries: Vec<Entry>,
}

/// Digest of the settings that decide what becomes of a finding. When they
/// change, a finding hidden until then may become visible.
pub fn policy_digest(settings: &impl Serialize) -> String {
    // Settings that cannot be serialized match nothing that was stored.
    serde_json::to_vec(settings)
        .map(|bytes| hex::encode(Sha256::digest(bytes)))
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
}

#[derive(Debug, Clone, Default)]
pub struct Reported {
    path: PathBuf,
    agent_id: String,
    settled: HashMap<Condition, Entry>,
    fresh: HashMap<Condition, (Entry, Instant)>,
}

impl Reported {
    /// A missing, unreadable, oversized or foreign file yields nothing: then
    /// everything is reported.
    pub fn load(path: &Path, agent_id: &str, now: i64) -> Self {
        let file = crate::paths::bounded_regular_bytes(path, MAX_FILE_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<File>(&bytes).ok())
            .filter(|f| {
                f.version == VERSION && f.agent_id == agent_id && f.entries.len() <= MAX_ENTRIES
            });
        let settled = file
            .into_iter()
            .flat_map(|f| f.entries)
            .filter(|e| (0..=MAX_AGE_SECS).contains(&now.saturating_sub(e.reported_at)))
            .filter(|e| e.condition.process_start_time != 0)
            .map(|e| (e.condition, e))
            .collect();
        Self {
            path: path.to_path_buf(),
            agent_id: agent_id.to_string(),
            settled,
            fresh: HashMap::new(),
        }
    }

    /// Whether there is a report on this condition, whatever it said.
    pub fn has(&self, condition: &Condition) -> bool {
        self.settled.contains_key(condition)
    }

    /// Whether exactly this was reported.
    pub fn is_known(&self, condition: &Condition, report: &Report) -> bool {
        self.settled
            .get(condition)
            .is_some_and(|e| e.report == *report)
    }

    /// Note a report that is being sent.
    pub fn note(&mut self, condition: Condition, report: Report, now: i64, at: Instant) {
        self.settled.remove(&condition);
        if self.fresh.len() >= MAX_ENTRIES
            || condition.process_start_time == 0
            || report
                .image
                .as_ref()
                .is_some_and(|i| i.len() > MAX_IMAGE_BYTES)
        {
            return;
        }
        let entry = Entry {
            condition,
            report,
            reported_at: now,
        };
        self.fresh.insert(condition, (entry, at));
    }

    /// Forget processes that are gone.
    pub fn retain(&mut self, live: &HashSet<(i32, u64)>) {
        let alive = |c: &Condition| live.contains(&(c.pid, c.process_start_time));
        self.settled.retain(|c, _| alive(c));
        self.fresh.retain(|c, _| alive(c));
    }

    /// Write down the reports that were sent long enough ago. Blocking.
    pub fn settle(&mut self, at: Instant) {
        let due: Vec<Condition> = self
            .fresh
            .iter()
            .filter(|(_, (_, noted))| at.saturating_duration_since(*noted) >= SETTLE)
            .map(|(c, _)| *c)
            .collect();
        // Entries of processes that ended match nothing, so leaving them in the
        // file until the next report is harmless.
        if due.is_empty() {
            return;
        }
        for condition in due {
            let Some((entry, _)) = self.fresh.remove(&condition) else {
                continue;
            };
            if self.settled.len() < MAX_ENTRIES {
                self.settled.insert(condition, entry);
            }
        }
        if let Err(error) = self.save() {
            tracing::warn!(%error, "memscan: cannot keep the reported findings; a restart reports them again");
        }
    }

    fn save(&self) -> anyhow::Result<()> {
        let file = File {
            version: VERSION,
            agent_id: self.agent_id.clone(),
            entries: self.settled.values().cloned().collect(),
        };
        crate::paths::write_atomic(&self.path, &serde_json::to_vec(&file)?, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("trapd-memrep-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(FILE)
    }

    fn teams() -> (Condition, Report) {
        (
            Condition {
                pid: 7,
                process_start_time: 134_431_269_704_487_655,
                writable: false,
            },
            Report {
                image: Some(r"C:\Apps\teams.exe".into()),
                sha256: Some("sha256:ab".into()),
                severity: Severity::High,
                confidence: 40,
                policy: "p".into(),
            },
        )
    }

    /// A run that reported `teams()` and lived long enough to write it down.
    fn after_one_run(tag: &str) -> PathBuf {
        let path = temp(tag);
        let (condition, report) = teams();
        let start = Instant::now();
        let mut run = Reported::load(&path, "agent-1", NOW);
        assert!(!run.has(&condition), "nothing is known without a file");
        run.note(condition, report, NOW, start);
        run.settle(start + SETTLE);
        path
    }

    #[test]
    fn a_restart_does_not_repeat_what_was_reported() {
        let path = after_one_run("restart");
        let (condition, report) = teams();
        let next = Reported::load(&path, "agent-1", NOW + 60);
        assert!(next.is_known(&condition, &report));
    }

    #[test]
    fn whatever_differs_is_reported() {
        let path = after_one_run("differs");
        let (condition, report) = teams();
        let next = Reported::load(&path, "agent-1", NOW + 60);
        for other in [
            // The program started again, or its PID was reused.
            Condition {
                process_start_time: condition.process_start_time + 1,
                ..condition
            },
            Condition {
                pid: 8,
                ..condition
            },
            // Writable memory now.
            Condition {
                writable: true,
                ..condition
            },
        ] {
            assert!(!next.has(&other), "{other:?}");
        }
        for other in [
            Report {
                image: Some(r"C:\Users\x\teams.exe".into()),
                ..report.clone()
            },
            Report {
                sha256: Some("sha256:cd".into()),
                ..report.clone()
            },
            // Same path, but the file cannot be read any more.
            Report {
                sha256: None,
                ..report.clone()
            },
            Report {
                severity: Severity::Critical,
                ..report.clone()
            },
            Report {
                confidence: 48,
                ..report.clone()
            },
            // A suppression or rule mode was changed.
            Report {
                policy: "q".into(),
                ..report.clone()
            },
        ] {
            assert!(!next.is_known(&condition, &other), "{other:?}");
        }
    }

    #[test]
    fn a_doubtful_file_silences_nothing() {
        let path = after_one_run("doubt");
        let (condition, _) = teams();
        let known = |now| Reported::load(&path, "agent-1", now).has(&condition);
        assert!(known(NOW + MAX_AGE_SECS));
        assert!(!known(NOW + MAX_AGE_SECS + 1), "too old");
        assert!(!known(NOW - 1), "from the future");
        assert!(!Reported::load(&path, "agent-2", NOW).has(&condition));

        let good = std::fs::read_to_string(&path).unwrap();
        for bad in [
            "",
            "{",
            "[]",
            &good[..good.len() / 2],
            &good.replace("\"version\":1", "\"version\":2"),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(!known(NOW), "{bad}");
        }
        std::fs::write(&path, " ".repeat(MAX_FILE_BYTES as usize) + &good).unwrap();
        assert!(!known(NOW), "oversized");
        std::fs::remove_file(&path).unwrap();
        assert!(!known(NOW), "missing");
    }

    #[test]
    fn a_report_that_may_not_have_been_sent_is_not_kept() {
        let path = temp("unsent");
        let (condition, report) = teams();
        let start = Instant::now();
        let mut run = Reported::load(&path, "agent-1", NOW);
        run.note(condition, report, NOW, start);
        run.settle(start + SETTLE - Duration::from_secs(1));
        assert!(!path.exists());
        assert!(!run.has(&condition));
    }

    #[test]
    fn a_new_report_replaces_the_old_one_and_ended_processes_leave() {
        let path = after_one_run("replace");
        let (condition, report) = teams();
        let changed = Report {
            sha256: Some("sha256:cd".into()),
            ..report.clone()
        };
        let start = Instant::now();
        let mut run = Reported::load(&path, "agent-1", NOW);
        run.note(condition, changed.clone(), NOW, start);
        run.settle(start + SETTLE);
        let mut next = Reported::load(&path, "agent-1", NOW);
        assert!(next.is_known(&condition, &changed));
        assert!(!next.is_known(&condition, &report));
        next.retain(&HashSet::from([(7, 1)]));
        assert!(!next.has(&condition));
    }

    #[test]
    fn the_file_stays_within_its_bounds() {
        let path = temp("bounds");
        let (condition, report) = teams();
        let start = Instant::now();
        let mut run = Reported::load(&path, "agent-1", NOW);
        let long = |fill: &str, n| Report {
            image: Some(fill.repeat(n)),
            ..report.clone()
        };
        run.note(condition, long("x", MAX_IMAGE_BYTES + 1), NOW, start);
        assert!(run.fresh.is_empty(), "path too long to keep");
        for pid in 1..=(MAX_ENTRIES as i32 + 10) {
            let c = Condition { pid, ..condition };
            // Backslashes are the character that grows in JSON.
            run.note(c, long("\\", MAX_IMAGE_BYTES), NOW, start);
        }
        run.settle(start + SETTLE);
        assert_eq!(run.settled.len(), MAX_ENTRIES);
        let next = Reported::load(&path, "agent-1", NOW);
        assert_eq!(next.settled.len(), MAX_ENTRIES, "a full file still loads");
    }

    #[test]
    fn the_policy_digest_follows_the_settings() {
        assert_eq!(policy_digest(&["a"]), policy_digest(&["a"]));
        assert_ne!(policy_digest(&["a"]), policy_digest(&["b"]));
    }
}
