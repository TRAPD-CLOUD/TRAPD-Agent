//! SHA256-based File Integrity Monitoring (FIM).
//!
//! The inotify-driven [`super::filesystem`] collector says *that* a watched path
//! changed; FIM says *what* changed and *whether it matters*, cryptographically.
//! It hashes a configurable set of critical files (system binaries, boot, and
//! `/etc`), persists a **baseline** to the state directory, and on every rescan
//! emits a `filesystem/integrity_violation` for any file that was **modified**,
//! **added** or **removed** versus that baseline.
//!
//! Because the baseline is persisted, a change made **while the agent was down**
//! is caught on the next start — the baseline survives restarts, and only a
//! genuine first run (no baseline yet) establishes silently.
//!
//! The config is followed while the agent runs. What was not watched is not a
//! violation: switching FIM off discards the baseline and switching it on takes
//! a new one, and after a change of `fim_paths` the files of a new root join the
//! baseline silently and those of a removed one leave it.
//!
//! Bounds (so a big `/usr` tree can't stall or bloat the agent):
//!   * per-file size cap [`MAX_FILE_BYTES`];
//!   * per-scan file cap [`MAX_FILES`];
//!   * runs on a slow background interval, never on the event hot path.
//!
//! Tunable via [`AgentConfig`] (`fim_enabled`, `fim_paths`, `fim_interval_secs`)
//! and disengaged entirely with `TRAPD_FIM=off`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration, Instant};
use tracing::{info, warn};
use walkdir::WalkDir;

use crate::collectors::Collector;
use crate::config::AgentConfig;
use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, FilesystemEventData, FilesystemOperation,
    FilesystemSource, IntegrityStatus, Severity,
};

/// Files larger than this are recorded by size/mtime only (not hashed).
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Hard cap on files hashed per scan, so a huge tree can't stall the agent.
const MAX_FILES: usize = 50_000;

/// Recorded state of one file in the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileState {
    sha256: String,
    size: u64,
    mtime: u64,
}

/// Persisted baseline: path → state.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Baseline {
    files: HashMap<String, FileState>,
    /// The roots it covers. Absent in a file of an older agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roots: Option<Vec<String>>,
}

/// What happened to a file versus the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeKind {
    Added,
    Modified,
    Removed,
}

/// One detected integrity change.
#[derive(Debug, Clone)]
struct Change {
    path: String,
    kind: ChangeKind,
    expected: String,
    actual: String,
    size_delta: i64,
}

/// How soon a change of the config takes effect.
const CONFIG_POLL: Duration = Duration::from_secs(1);

pub struct FimCollector {
    cfg: Arc<RwLock<AgentConfig>>,
    baseline_path: PathBuf,
    config_poll: Duration,
}

impl FimCollector {
    pub fn new(cfg: Arc<RwLock<AgentConfig>>) -> Self {
        Self {
            cfg,
            baseline_path: crate::paths::state_dir().join("fim_baseline.json"),
            config_poll: CONFIG_POLL,
        }
    }

    /// The roots to watch and the scan interval; `None` while there is nothing
    /// to do.
    fn settings(&self) -> Option<(Vec<String>, Duration)> {
        let c = self.cfg.read().unwrap_or_else(|e| e.into_inner());
        let every = Duration::from_secs(c.fim_interval_secs.clamp(60, 365 * 24 * 3600));
        (c.fim_enabled && !c.fim_paths.is_empty()).then(|| (c.fim_paths.clone(), every))
    }
}

/// `path` is one of `roots` or lies below one.
fn is_covered(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| Path::new(path).starts_with(root))
}

/// What the files are compared with, and its copy on disk.
struct Watched {
    path: PathBuf,
    known: HashMap<String, FileState>,
    roots: Option<Vec<String>>,
    established: bool,
}

impl Watched {
    fn load(path: &Path) -> Self {
        let Baseline { files, roots } = load_baseline(path).unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            established: !files.is_empty(),
            known: files,
            roots,
        }
    }

    /// FIM is off: from here on nobody knows what changed, so the baseline
    /// must not be compared with anything later, also not after a restart.
    fn discard(&mut self) {
        if !self.known.is_empty() {
            save_baseline(&self.path, &HashMap::new(), None);
        }
        self.known.clear();
        self.roots = None;
        self.established = false;
    }

    /// Bring the baseline to `roots` before `current`, a scan of them, is
    /// compared with it.
    fn cover(&mut self, roots: &[String], current: &HashMap<String, FileState>) {
        let old = self.roots.replace(roots.to_vec());
        let Some(old) = old.filter(|old| old != roots && self.established) else {
            return;
        };
        self.known.retain(|path, _| is_covered(path, roots));
        let mut added = 0usize;
        for (path, state) in current {
            if self.known.len() >= MAX_FILES {
                break;
            }
            if !is_covered(path, &old) && !self.known.contains_key(path) {
                self.known.insert(path.clone(), state.clone());
                added += 1;
            }
        }
        info!(
            ?roots,
            added, "FIM: watched paths changed, baseline adjusted"
        );
    }

    /// The changes in `current`, a scan of `roots`; none if it is the first.
    /// It becomes the baseline with [`Self::commit`].
    fn compare(
        &mut self,
        roots: &[String],
        current: &mut HashMap<String, FileState>,
        complete: bool,
    ) -> Vec<Change> {
        self.cover(roots, current);
        if !complete {
            preserve_unobserved(current, &self.known, MAX_FILES);
        }
        if self.established {
            diff(&self.known, current)
        } else {
            Vec::new()
        }
    }

    fn commit(&mut self, current: HashMap<String, FileState>, complete: bool) {
        if !self.established {
            if !complete && current.is_empty() {
                return;
            }
            info!(files = current.len(), "FIM baseline established");
            self.established = true;
        }
        save_baseline(&self.path, &current, self.roots.as_deref());
        self.known = current;
    }
}

fn size_delta(current: u64, previous: u64) -> i64 {
    (i128::from(current) - i128::from(previous)).clamp(i128::from(i64::MIN), i128::from(i64::MAX))
        as i64
}

/// Content changed. Files over [`MAX_FILE_BYTES`] carry no digest (empty on
/// both sides), so for them a size or mtime change is the modification signal.
fn is_modified(prev: &FileState, cur: &FileState) -> bool {
    if prev.sha256 != cur.sha256 {
        return true;
    }
    cur.sha256.is_empty() && (prev.size != cur.size || prev.mtime != cur.mtime)
}

/// Pure diff of two path→state maps.  Kept separate from I/O so it is trivially
/// unit-testable.  Returns modifications, additions and removals.
fn diff(known: &HashMap<String, FileState>, current: &HashMap<String, FileState>) -> Vec<Change> {
    let mut out = Vec::new();
    for (path, cur) in current {
        match known.get(path) {
            Some(prev) if is_modified(prev, cur) => out.push(Change {
                path: path.clone(),
                kind: ChangeKind::Modified,
                expected: prev.sha256.clone(),
                actual: cur.sha256.clone(),
                size_delta: size_delta(cur.size, prev.size),
            }),
            Some(_) => {}
            None => out.push(Change {
                path: path.clone(),
                kind: ChangeKind::Added,
                expected: String::new(),
                actual: cur.sha256.clone(),
                size_delta: size_delta(cur.size, 0),
            }),
        }
    }
    for (path, prev) in known {
        if !current.contains_key(path) {
            out.push(Change {
                path: path.clone(),
                kind: ChangeKind::Removed,
                expected: prev.sha256.clone(),
                actual: String::new(),
                size_delta: size_delta(0, prev.size),
            });
        }
    }
    out
}

/// Hash every regular file under `roots` into a path→state map (bounded).
fn scan(roots: &[String]) -> (HashMap<String, FileState>, bool) {
    let mut out = HashMap::new();
    let mut complete = true;
    for root in roots {
        if out.len() >= MAX_FILES {
            warn!(
                cap = MAX_FILES,
                "FIM: file cap reached — remaining paths skipped this scan"
            );
            complete = false;
            break;
        }
        for entry in WalkDir::new(root).follow_links(false) {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    if !error
                        .io_error()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    {
                        complete = false;
                    }
                    continue;
                }
            };
            if out.len() >= MAX_FILES {
                complete = false;
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            let size = meta.len();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // Files over the cap are tracked by size/mtime only (sha left empty);
            // `is_modified` reports a size/mtime change of such a file.
            let sha256 = if size <= MAX_FILE_BYTES {
                let Some(digest) = super::exehash::sha256_file(path) else {
                    complete = false;
                    continue;
                };
                digest
            } else {
                String::new()
            };
            out.insert(
                path.to_string_lossy().into_owned(),
                FileState {
                    sha256,
                    size,
                    mtime,
                },
            );
        }
    }
    (out, complete)
}

/// Missing entries in a partial scan cannot prove a deletion. Prioritize
/// previously tracked files when the combined evidence reaches the budget.
fn preserve_unobserved(
    observed: &mut HashMap<String, FileState>,
    previous: &HashMap<String, FileState>,
    limit: usize,
) {
    let mut new_slots = limit.saturating_sub(previous.len());
    observed.retain(|path, _| {
        if previous.contains_key(path) {
            return true;
        }
        if new_slots == 0 {
            return false;
        }
        new_slots -= 1;
        true
    });
    for (path, state) in previous {
        if !observed.contains_key(path) {
            observed.insert(path.clone(), state.clone());
        }
    }
}

fn load_baseline(path: &Path) -> Option<Baseline> {
    let bytes = crate::collectors::read_capped(path, 8 * 1024 * 1024).ok()?;
    let baseline: Baseline = serde_json::from_slice(&bytes).ok()?;
    (baseline.files.len() <= MAX_FILES).then_some(baseline)
}

fn save_baseline(path: &Path, files: &HashMap<String, FileState>, roots: Option<&[String]>) {
    #[derive(Serialize)]
    struct Snapshot<'a> {
        files: &'a HashMap<String, FileState>,
        #[serde(skip_serializing_if = "Option::is_none")]
        roots: Option<&'a [String]>,
    }
    let result = serde_json::to_vec(&Snapshot { files, roots })
        .map_err(anyhow::Error::from)
        .and_then(|bytes| crate::paths::write_atomic(path, &bytes, 0o600));
    crate::telemetry::coverage::set_collector_failed("FimCollector/persistence", result.is_err());
    if let Err(error) = result {
        warn!(%error, "FIM: failed to persist baseline");
    }
}

/// Severity for a change — modifications/removals of tracked critical files are
/// high-signal; additions are noteworthy but lower.
fn severity_for(kind: ChangeKind) -> Severity {
    match kind {
        ChangeKind::Modified | ChangeKind::Removed => Severity::High,
        ChangeKind::Added => Severity::Medium,
    }
}

#[async_trait]
impl Collector for FimCollector {
    fn name(&self) -> &'static str {
        "FimCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let env_off = std::env::var("TRAPD_FIM")
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(false);

        let mut watched = Watched::load(&self.baseline_path);
        if env_off {
            info!("FIM disabled by TRAPD_FIM — skipping file-integrity monitoring");
            watched.discard();
            return Ok(());
        }

        let mut scan_status =
            crate::telemetry::coverage::SourceCoverage::new("FimCollector/scan".into());
        // The loop stays while FIM is off, so that the signed config can
        // switch it on again.
        let mut ticker = interval(self.config_poll);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut active: Option<bool> = None;
        let mut last_scan: Option<(Instant, Vec<String>)> = None;
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticker.tick() => {}
            }
            let settings = self.settings();
            if active != Some(settings.is_some()) {
                active = Some(settings.is_some());
                crate::telemetry::detectors::set_policy_enabled(self.name(), settings.is_some());
                match &settings {
                    Some((paths, every)) => info!(
                        ?paths,
                        interval_secs = every.as_secs(),
                        baseline_files = watched.known.len(),
                        "FIM started"
                    ),
                    None => {
                        info!("FIM is off or has no paths — the baseline is discarded");
                        watched.discard();
                        scan_status.set_failed(false);
                        last_scan = None;
                    }
                }
            }
            let Some((paths, every)) = settings else {
                continue;
            };
            if last_scan
                .as_ref()
                .is_some_and(|(at, scanned)| at.elapsed() < every && *scanned == paths)
            {
                continue;
            }
            last_scan = Some((Instant::now(), paths.clone()));

            // Hashing a large tree can take a while — keep it off the async
            // executor's worker so other tasks aren't starved.
            let roots = paths.clone();
            let (mut current, complete) =
                match tokio::task::spawn_blocking(move || scan(&roots)).await {
                    Ok(c) => c,
                    Err(e) => {
                        scan_status.set_failed(true);
                        warn!(error = %e, "FIM: scan task failed");
                        continue;
                    }
                };
            // Switched off during the scan: nothing of it is reported.
            if self.settings().is_none() {
                continue;
            }

            scan_status.set_failed(!complete);
            let changes = watched.compare(&paths, &mut current, complete);
            if !changes.is_empty() {
                info!(count = changes.len(), "FIM: integrity changes detected");
            }
            for ch in changes {
                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Filesystem,
                    match ch.kind {
                        ChangeKind::Added => EventAction::Create,
                        ChangeKind::Modified => EventAction::Modify,
                        ChangeKind::Removed => EventAction::Delete,
                    },
                    severity_for(ch.kind),
                    EventData::Filesystem(FilesystemEventData {
                        path: ch.path,
                        operation: match ch.kind {
                            ChangeKind::Added => FilesystemOperation::Created,
                            ChangeKind::Modified => FilesystemOperation::Modified,
                            ChangeKind::Removed => FilesystemOperation::Deleted,
                        },
                        source: FilesystemSource::PeriodicScan,
                        integrity: match ch.kind {
                            ChangeKind::Added => IntegrityStatus::BaselineAdded,
                            ChangeKind::Modified | ChangeKind::Removed => {
                                IntegrityStatus::Violation
                            }
                        },
                        expected_hash: (!ch.expected.is_empty()).then_some(ch.expected),
                        actual_hash: (!ch.actual.is_empty()).then_some(ch.actual),
                        size_delta: Some(ch.size_delta),
                        actor: None,
                        actor_evidence: None,
                        change_summary: None,
                        content_kind: None,
                    }),
                );
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }

            watched.commit(current, complete);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f87_unhashed_large_file_change_is_reported() {
        let st = |size, mtime| FileState {
            sha256: String::new(),
            size,
            mtime,
        };
        let known: HashMap<_, _> = [("/boot/initrd".to_string(), st(40 << 20, 1))].into();
        for cur in [st(41 << 20, 1), st(40 << 20, 2)] {
            let current: HashMap<_, _> = [("/boot/initrd".to_string(), cur)].into();
            let d = diff(&known, &current);
            assert_eq!(d.len(), 1);
            assert_eq!(d[0].kind, ChangeKind::Modified);
        }
        let same: HashMap<_, _> = [("/boot/initrd".to_string(), st(40 << 20, 1))].into();
        assert!(diff(&known, &same).is_empty());
    }

    #[test]
    fn corrupt_sizes_saturate_in_both_directions() {
        assert_eq!(size_delta(u64::MAX, 1), i64::MAX);
        assert_eq!(size_delta(0, 1u64 << 63), i64::MIN);
    }

    fn state(sha: &str, size: u64) -> FileState {
        FileState {
            sha256: sha.into(),
            size,
            mtime: 0,
        }
    }

    #[test]
    fn partial_scan_keeps_unseen_files_and_observed_changes_within_budget() {
        let known = HashMap::from([
            ("unreadable".into(), state("old", 1)),
            ("readable".into(), state("old", 1)),
        ]);
        let mut scan = HashMap::from([
            ("new".into(), state("new", 3)),
            ("readable".into(), state("changed", 2)),
        ]);
        preserve_unobserved(&mut scan, &known, 2);
        assert_eq!(scan.len(), 2);
        assert_eq!(scan["unreadable"], known["unreadable"]);
        assert_eq!(scan["readable"], state("changed", 2));
    }

    #[test]
    fn diff_detects_modify_add_remove() {
        let mut known = HashMap::new();
        known.insert("/etc/passwd".to_string(), state("aaa", 100));
        known.insert("/bin/ls".to_string(), state("bbb", 200));

        let mut current = HashMap::new();
        // /etc/passwd modified
        current.insert("/etc/passwd".to_string(), state("ccc", 130));
        // /bin/ls removed (absent)
        // new file added
        current.insert("/etc/ld.so.preload".to_string(), state("ddd", 12));

        let changes = diff(&known, &current);
        let by_path = |p: &str| changes.iter().find(|c| c.path == p).cloned();

        let m = by_path("/etc/passwd").expect("modify");
        assert_eq!(m.kind, ChangeKind::Modified);
        assert_eq!(m.expected, "aaa");
        assert_eq!(m.actual, "ccc");
        assert_eq!(m.size_delta, 30);

        let r = by_path("/bin/ls").expect("remove");
        assert_eq!(r.kind, ChangeKind::Removed);
        assert_eq!(r.size_delta, -200);
        assert!(r.actual.is_empty());

        let a = by_path("/etc/ld.so.preload").expect("add");
        assert_eq!(a.kind, ChangeKind::Added);
        assert!(a.expected.is_empty());
        assert_eq!(a.size_delta, 12);
    }

    #[test]
    fn diff_is_empty_when_unchanged() {
        let mut m = HashMap::new();
        m.insert("/etc/hosts".to_string(), state("h", 10));
        assert!(diff(&m, &m.clone()).is_empty());
    }

    fn files(paths: &[(&str, &str)]) -> HashMap<String, FileState> {
        paths
            .iter()
            .map(|(path, sha)| (path.to_string(), state(sha, 1)))
            .collect()
    }

    fn roots(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| p.to_string()).collect()
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("trapd-fim-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_discarded_baseline_is_not_compared_even_after_a_restart() {
        let dir = TempDir::new();
        let path = dir.0.join("baseline.json");
        let etc = roots(&["/etc"]);
        let mut w = Watched::load(&path);
        let mut first = files(&[("/etc/a", "1")]);
        assert!(w.compare(&etc, &mut first, true).is_empty());
        w.commit(first, true);
        // It survives a restart as long as FIM is on.
        let mut again = Watched::load(&path);
        let mut changed = files(&[("/etc/a", "2")]);
        assert_eq!(again.compare(&etc, &mut changed, true).len(), 1);

        w.discard();
        for mut w in [w, Watched::load(&path)] {
            let mut later = files(&[("/etc/a", "3"), ("/etc/b", "1")]);
            assert!(w.compare(&etc, &mut later, true).is_empty());
        }
    }

    #[test]
    fn changed_roots_adjust_the_baseline_and_hide_no_change() {
        let dir = TempDir::new();
        let path = dir.0.join("baseline.json");
        let mut w = Watched::load(&path);
        let old = roots(&["/etc", "/boot"]);
        let mut first = files(&[("/etc/a", "1"), ("/etc/b", "1"), ("/boot/k", "1")]);
        w.compare(&old, &mut first, true);
        w.commit(first, true);

        // Also across a restart: the roots are kept with the files.
        for mut w in [w, Watched::load(&path)] {
            let new = roots(&["/etc", "/opt"]);
            let mut scan = files(&[("/etc/a", "2"), ("/etc/c", "1"), ("/opt/x", "1")]);
            let mut changes: Vec<_> = w
                .compare(&new, &mut scan, true)
                .into_iter()
                .map(|c| (c.path, c.kind))
                .collect();
            changes.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(
                changes,
                [
                    ("/etc/a".to_string(), ChangeKind::Modified),
                    ("/etc/b".to_string(), ChangeKind::Removed),
                    ("/etc/c".to_string(), ChangeKind::Added),
                ]
            );
        }
    }

    #[test]
    fn a_baseline_of_an_older_agent_is_still_compared() {
        let dir = TempDir::new();
        let path = dir.0.join("baseline.json");
        std::fs::write(
            &path,
            r#"{"files":{"/etc/a":{"sha256":"1","size":1,"mtime":0}}}"#,
        )
        .unwrap();
        let mut w = Watched::load(&path);
        let mut scan = files(&[("/etc/a", "2")]);
        assert_eq!(w.compare(&roots(&["/etc"]), &mut scan, true).len(), 1);
    }

    #[test]
    fn roots_match_whole_path_components() {
        let r = roots(&["/etc", "/boot/"]);
        assert!(is_covered("/etc/passwd", &r) && is_covered("/boot/vmlinuz", &r));
        assert!(!is_covered("/etcetera/x", &r));
    }

    #[tokio::test]
    async fn fim_follows_the_config_while_the_agent_runs() {
        let dir = TempDir::new();
        let (a, b) = (dir.0.join("a"), dir.0.join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::fs::write(a.join("file"), "1").unwrap();
        std::fs::write(b.join("other"), "1").unwrap();
        let name = |p: &Path| p.to_string_lossy().into_owned();
        let cfg = Arc::new(RwLock::new(AgentConfig {
            fim_enabled: false,
            fim_paths: vec![name(&a)],
            ..AgentConfig::default()
        }));
        let baseline = dir.0.join("baseline.json");
        let mut collector = FimCollector::new(Arc::clone(&cfg));
        collector.baseline_path = baseline.clone();
        collector.config_poll = Duration::from_millis(10);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let task = tokio::spawn(async move { collector.run(tx, "a".into(), "h".into()).await });
        let wait_for_files = |n: usize| {
            let baseline = baseline.clone();
            async move {
                for _ in 0..1000 {
                    if load_baseline(&baseline).is_some_and(|b| b.files.len() == n) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("the baseline never held {n} files");
            }
        };

        // Off at the start, then on.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished() && !baseline.exists());
        cfg.write().unwrap().fim_enabled = true;
        wait_for_files(1).await;

        // What changes while it is off is no violation.
        cfg.write().unwrap().fim_enabled = false;
        wait_for_files(0).await;
        std::fs::write(a.join("file"), "2").unwrap();
        std::fs::write(a.join("new"), "1").unwrap();
        cfg.write().unwrap().fim_enabled = true;
        wait_for_files(2).await;
        assert!(rx.try_recv().is_err(), "a stale baseline was compared");

        // New paths are read at once; only the real change is reported.
        std::fs::write(a.join("file"), "3").unwrap();
        cfg.write().unwrap().fim_paths = vec![name(&a), name(&b)];
        wait_for_files(3).await;
        let event = rx.try_recv().expect("the change was not reported");
        let EventData::Filesystem(data) = event.data else {
            panic!("unexpected event");
        };
        assert_eq!(data.path, name(&a.join("file")));
        assert!(rx.try_recv().is_err());

        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("did not end with the pipeline")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn severity_escalates_for_modify_and_remove() {
        assert!(matches!(severity_for(ChangeKind::Modified), Severity::High));
        assert!(matches!(severity_for(ChangeKind::Removed), Severity::High));
        assert!(matches!(severity_for(ChangeKind::Added), Severity::Medium));
    }
}
