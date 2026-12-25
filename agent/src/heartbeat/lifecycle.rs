//! Agent process lifecycle: when this process started, how long it has been
//! up, and how the previous run ended.
//!
//! The heartbeat used to carry only *host* uptime, so a service restart was
//! invisible in telemetry. This module records the process start once and
//! keeps a small marker file in the state directory:
//!
//! - written as `running` at start,
//! - rewritten as `clean` on an orderly shutdown (SIGTERM/SIGINT, SCM stop).
//!
//! At the next start, a marker still reading `running` means the previous run
//! was killed, crashed or lost power ([`PreviousShutdown::Unclean`]); no marker
//! at all is a first run or a wiped state dir ([`PreviousShutdown::Unknown`]).
//! The marker is a hint for operators, not an authenticated record: anyone who
//! can write the (owner-only) state dir can already do far worse.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;

const MARKER_FILE: &str = "run_state";
/// Beside the marker: which process the agent was, for the next run.
const IDENTITY_FILE: &str = "run_identity.json";
const RUNNING: &str = "running";
const CLEAN: &str = "clean";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviousShutdown {
    /// The previous run recorded an orderly shutdown.
    Clean,
    /// The previous run never recorded one: kill, crash, power loss.
    Unclean,
    /// No (readable) marker: first start or wiped state.
    Unknown,
}

impl PreviousShutdown {
    fn classify(marker: Option<&str>) -> Self {
        match marker.map(str::trim) {
            Some(CLEAN) => Self::Clean,
            Some(RUNNING) => Self::Unclean,
            _ => Self::Unknown,
        }
    }
}

/// Finding for a start that follows an unclean shutdown. The marker is a hint
/// (anyone who can write the state dir can forge it), so this is only a
/// low-severity signal the backend can fold, never a response trigger.
pub fn unclean_shutdown_finding(previous: PreviousShutdown) -> Option<trapd_schema::DetectionData> {
    (previous == PreviousShutdown::Unclean).then(|| trapd_schema::DetectionData {
        rule_id: "selfprotect.unclean_shutdown".into(),
        title: "Agent restarted after an unclean shutdown".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1562".into()),
        confidence: 40,
        subject: "trapd-agent".into(),
        detail: "The previous agent run ended without an orderly shutdown (killed, crashed or power loss)".into(),
        evidence: serde_json::json!({ "previous_shutdown": "unclean" }),
        ..Default::default()
    })
}

/// Which process one run of the agent was. The next run needs it to know the
/// reads of its predecessor in audit records that arrive late.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunIdentity {
    pub pid: i32,
    /// As `telemetry::identity::process_start_time` reports it.
    pub started: u64,
    pub exe: String,
}

impl RunIdentity {
    fn of_this_process() -> Option<Self> {
        let pid = i32::try_from(std::process::id()).ok()?;
        Some(Self {
            pid,
            started: crate::telemetry::identity::process_start_time(pid)?,
            exe: std::env::current_exe().ok()?.to_str()?.to_owned(),
        })
    }

    /// Read the identity the last run left, then leave the own one.
    fn exchange(path: &Path, own: Option<&Self>) -> Option<Self> {
        let previous = crate::paths::bounded_regular_bytes(path, 4096)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let written = match own.map(serde_json::to_vec) {
            Some(Ok(bytes)) => crate::paths::write_atomic(path, &bytes, 0o600).is_ok(),
            _ => false,
        };
        if !written {
            // An older identity must not pass for the run before the next.
            let _ = std::fs::remove_file(path);
        }
        previous
    }
}

/// Immutable facts about this process run.
#[derive(Debug, Clone)]
pub struct Lifecycle {
    started_at: DateTime<Utc>,
    started: Instant,
    previous: PreviousShutdown,
    /// Modification time of the marker this run replaced: the previous run's
    /// start (unclean end) or its orderly shutdown (clean end). A hint with
    /// the same trust as the marker itself.
    previous_marker_at: Option<DateTime<Utc>>,
    previous_run: Option<RunIdentity>,
    marker: PathBuf,
}

impl Lifecycle {
    /// Read the previous marker, then claim it for this run.
    fn begin(marker: PathBuf) -> Self {
        let marker_bytes = crate::paths::bounded_regular_bytes(&marker, 64).ok();
        let previous = PreviousShutdown::classify(
            marker_bytes
                .as_deref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok()),
        );
        let previous_marker_at = std::fs::metadata(&marker)
            .and_then(|m| m.modified())
            .ok()
            .map(DateTime::<Utc>::from);
        write_marker(&marker, RUNNING);
        let previous_run = RunIdentity::exchange(
            &marker.with_file_name(IDENTITY_FILE),
            RunIdentity::of_this_process().as_ref(),
        );
        Self {
            started_at: Utc::now(),
            started: Instant::now(),
            previous,
            previous_marker_at,
            previous_run,
            marker,
        }
    }

    /// RFC 3339 process start time.
    pub fn last_restart(&self) -> String {
        self.started_at.to_rfc3339()
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn previous_shutdown(&self) -> PreviousShutdown {
        self.previous
    }

    /// When the previous run's marker was last written, if there was one.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn previous_marker_at(&self) -> Option<DateTime<Utc>> {
        self.previous_marker_at
    }

    /// The process the agent was before this start, if it left its identity.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn previous_run(&self) -> Option<&RunIdentity> {
        self.previous_run.as_ref()
    }

    fn mark_clean(&self) {
        write_marker(&self.marker, CLEAN);
    }
}

fn write_marker(path: &Path, value: &str) {
    if let Err(e) = crate::paths::write_atomic(path, value.as_bytes(), 0o600) {
        // Losing the marker only costs the unclean-shutdown hint.
        warn!(error = %e, "could not write the run-state marker");
    }
}

static LIFECYCLE: OnceLock<Lifecycle> = OnceLock::new();

/// Record the process start. Idempotent: only the first call reads and
/// rewrites the marker, so the heartbeat can call it defensively.
pub fn begin_process() -> &'static Lifecycle {
    LIFECYCLE.get_or_init(|| Lifecycle::begin(crate::paths::state_dir().join(MARKER_FILE)))
}

/// Record an orderly shutdown. A no-op if the process never began.
pub fn mark_clean_shutdown() {
    if let Some(l) = LIFECYCLE.get() {
        l.mark_clean();
        crate::selfprotect::journal::record(
            "service_stop",
            serde_json::json!({ "uptime_seconds": l.uptime_seconds() }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_unclean_previous_run_yields_a_finding() {
        let f = unclean_shutdown_finding(PreviousShutdown::Unclean).unwrap();
        assert_eq!(f.rule_id, "selfprotect.unclean_shutdown");
        assert!(unclean_shutdown_finding(PreviousShutdown::Clean).is_none());
        assert!(unclean_shutdown_finding(PreviousShutdown::Unknown).is_none());
    }

    fn temp_marker(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trapd_lifecycle_{tag}_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        dir.join(MARKER_FILE)
    }

    #[test]
    fn classification() {
        assert_eq!(PreviousShutdown::classify(None), PreviousShutdown::Unknown);
        assert_eq!(
            PreviousShutdown::classify(Some("clean\n")),
            PreviousShutdown::Clean
        );
        assert_eq!(
            PreviousShutdown::classify(Some("running")),
            PreviousShutdown::Unclean
        );
        assert_eq!(
            PreviousShutdown::classify(Some("garbage")),
            PreviousShutdown::Unknown
        );
    }

    #[test]
    fn first_start_is_unknown_and_claims_the_marker() {
        let marker = temp_marker("first");
        let l = Lifecycle::begin(marker.clone());
        assert_eq!(l.previous_shutdown(), PreviousShutdown::Unknown);
        assert!(l.previous_marker_at().is_none());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), RUNNING);
        let _ = std::fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn restart_after_orderly_stop_is_clean() {
        let marker = temp_marker("clean");
        let first = Lifecycle::begin(marker.clone());
        first.mark_clean();
        let second = Lifecycle::begin(marker.clone());
        assert_eq!(second.previous_shutdown(), PreviousShutdown::Clean);
        assert!(second.previous_marker_at().is_some());
        let _ = std::fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn restart_without_orderly_stop_is_unclean() {
        let marker = temp_marker("unclean");
        let _killed = Lifecycle::begin(marker.clone());
        let second = Lifecycle::begin(marker.clone());
        assert_eq!(second.previous_shutdown(), PreviousShutdown::Unclean);
        let _ = std::fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn restart_time_is_the_process_start_in_rfc3339() {
        let marker = temp_marker("time");
        let l = Lifecycle::begin(marker.clone());
        let parsed = DateTime::parse_from_rfc3339(&l.last_restart()).unwrap();
        assert!((Utc::now() - parsed.with_timezone(&Utc)).num_seconds() < 5);
        assert!(!l.last_restart().is_empty());
        let _ = std::fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn uptime_grows_from_zero() {
        let marker = temp_marker("uptime");
        let l = Lifecycle::begin(marker.clone());
        assert!(l.uptime_seconds() < 5);
        let _ = std::fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn a_run_leaves_its_identity_for_the_next_one_only() {
        let dir = std::env::temp_dir().join(format!("trapd-runid-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(IDENTITY_FILE);
        let run = |pid| RunIdentity {
            pid,
            started: 100,
            exe: "/usr/bin/trapd-agent".into(),
        };
        assert_eq!(RunIdentity::exchange(&path, Some(&run(1))), None);
        assert_eq!(RunIdentity::exchange(&path, Some(&run(2))), Some(run(1)));
        // A run that cannot tell its identity leaves none, not the older one.
        assert_eq!(RunIdentity::exchange(&path, None), Some(run(2)));
        assert_eq!(RunIdentity::exchange(&path, Some(&run(4))), None);
        std::fs::write(&path, b"{\"pid\":1}").unwrap();
        assert_eq!(RunIdentity::exchange(&path, Some(&run(5))), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
