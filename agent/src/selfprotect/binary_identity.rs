//! Detects an agent binary that was rewritten while no agent was running.
//!
//! `binary_integrity::check` compares *content*: a binary swapped while the
//! agent is down and restored before the next start passes it, and whatever
//! ran in between (a `cp /bin/sleep /usr/bin/trapd-agent` while systemd
//! restarts the unit) never executed agent code, so nothing reports it. While
//! the agent runs, Linux refuses writes to its executable (`ETXTBSY`), so the
//! window is exactly the time the agent is not running.
//!
//! Every rewrite of the file leaves a trace content cannot hide: an in-place
//! write changes `ctime` (which user space cannot set back), a replacement by
//! rename changes the inode. Each healthy start records the identity of the
//! executable together with the identity of the baseline file it matched. On
//! the next start:
//!
//! * baseline unchanged and executable identity unchanged -> nothing to say;
//! * baseline file rewritten (deb postinst, signed self-update, signature
//!   refresh, an operator resetting it) -> the binary change is accounted for,
//!   the record is refreshed silently;
//! * baseline unchanged but the executable was rewritten ->
//!   `selfprotect.binary_replaced_while_down`.
//!
//! Limits (threat model: root on the host):
//! * root can also rewrite the baseline file or this record. That turns the
//!   signal off but is itself only possible while the agent is down; the
//!   remaining signal is the backend's heartbeat-gap finding
//!   (`agent.heartbeat_missing`).
//! * a binary replaced *permanently* by something that is not the agent never
//!   reaches this code. Only the backend can notice that, by silence.
//! * benign triggers: an administrator copying the same binary over itself,
//!   `chmod`/`chown`/hard links on it, restoring the file from backup. These
//!   are rare on a managed host and still worth a look, hence `medium`.
//!
//! The record lives in the private state dir and is parsed strictly; a missing
//! or unreadable record just starts a new one (first run, wiped state).

use std::path::Path;

use serde::{Deserialize, Serialize};
use trapd_schema::DetectionData;

pub const RULE_ID: &str = "selfprotect.binary_replaced_while_down";
const RECORD_FILE: &str = "binary_identity.json";
const MAX_RECORD_BYTES: u64 = 4096;

/// What changes whenever a file is rewritten, replaced or re-permissioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl FileId {
    #[cfg(unix)]
    pub fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path)?;
        let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_ns: ns(m.mtime(), m.mtime_nsec()),
            ctime_ns: ns(m.ctime(), m.ctime_nsec()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Content of the baseline file the binary matched (`sha256:<hex>`).
    pub baseline: String,
    pub baseline_id: FileId,
    pub binary_id: FileId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing recorded yet, or the baseline was legitimately refreshed.
    Record,
    Unchanged,
    /// Same baseline, but the executable file was rewritten.
    Replaced {
        previous: FileId,
        current: FileId,
    },
}

pub fn judge(previous: Option<&Record>, current: &Record) -> Verdict {
    match previous {
        Some(p) if p.baseline == current.baseline && p.baseline_id == current.baseline_id => {
            if p.binary_id == current.binary_id {
                Verdict::Unchanged
            } else {
                Verdict::Replaced {
                    previous: p.binary_id,
                    current: current.binary_id,
                }
            }
        }
        _ => Verdict::Record,
    }
}

pub fn read_record(dir: &Path) -> Option<Record> {
    let raw = crate::paths::bounded_regular_bytes(&dir.join(RECORD_FILE), MAX_RECORD_BYTES).ok()?;
    let r: Record = serde_json::from_slice(&raw).ok()?;
    valid_baseline(&r.baseline).then_some(r)
}

pub fn write_record(dir: &Path, record: &Record) {
    let Ok(raw) = serde_json::to_vec(record) else {
        return;
    };
    if let Err(e) = crate::paths::write_atomic(&dir.join(RECORD_FILE), &raw, 0o600) {
        tracing::warn!(error = %e, "could not persist the binary identity record");
    }
}

fn valid_baseline(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Identity of `exe` and of the baseline it matched. `None` when there is no
/// usable baseline (first run with a read-only config dir): nothing to anchor.
#[cfg(unix)]
pub fn current(exe: &Path, baseline: &Path) -> Option<Record> {
    let text = std::fs::read_to_string(baseline).ok()?;
    let text = text.trim();
    if !valid_baseline(text) {
        return None;
    }
    Some(Record {
        baseline: text.to_string(),
        baseline_id: FileId::of(baseline).ok()?,
        binary_id: FileId::of(exe).ok()?,
    })
}

pub fn detection(exe: &str, baseline: &str, previous: &FileId, current: &FileId) -> DetectionData {
    DetectionData {
        rule_id: RULE_ID.into(),
        title: "Agent binary was rewritten while the agent was not running".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1562.001".into()),
        confidence: 70,
        subject: "trapd-agent".into(),
        detail: "The agent executable was written or replaced since the previous run without \
                 an installer or signed update refreshing its integrity baseline. Its content \
                 matches the baseline again, so something else may have run in its place \
                 while sensors were down."
            .into(),
        evidence: serde_json::json!({
            "path": exe,
            "baseline_sha256": baseline,
            "inode_changed": previous.ino != current.ino || previous.dev != current.dev,
            "previous": { "inode": previous.ino, "size": previous.size,
                          "mtime_ns": previous.mtime_ns.to_string(),
                          "ctime_ns": previous.ctime_ns.to_string() },
            "current": { "inode": current.ino, "size": current.size,
                         "mtime_ns": current.mtime_ns.to_string(),
                         "ctime_ns": current.ctime_ns.to_string() },
        }),
        dedup_key: Some(format!("{RULE_ID}:{}:{}", current.ino, current.ctime_ns)),
        ..Default::default()
    }
}

/// Startup check. Call after `binary_integrity::check` passed. `emit` returns
/// whether the finding was handed off; on failure the old record is kept so
/// the next start reports it again.
#[cfg(unix)]
pub fn run(
    state_dir: &Path,
    exe: &Path,
    baseline: &Path,
    emit: impl FnOnce(DetectionData) -> bool,
) {
    let Some(now) = current(exe, baseline) else {
        return;
    };
    let previous = read_record(state_dir);
    match judge(previous.as_ref(), &now) {
        Verdict::Unchanged => {}
        Verdict::Record => write_record(state_dir, &now),
        Verdict::Replaced { previous, current } => {
            let det = detection(&exe.to_string_lossy(), &now.baseline, &previous, &current);
            tracing::warn!(
                rule = RULE_ID,
                "agent binary was rewritten while the agent was down"
            );
            if emit(det) {
                write_record(state_dir, &now);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const H: &str = "sha256:00000000000000000000000000000000000000000000000000000000000000aa";

    struct Fx {
        root: PathBuf,
    }
    impl Fx {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("trapd-binid-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(root.join("state")).unwrap();
            std::fs::write(root.join("agent"), b"agent-v1").unwrap();
            std::fs::write(root.join("binary.sha256"), format!("{H}\n")).unwrap();
            Self { root }
        }
        fn state(&self) -> PathBuf {
            self.root.join("state")
        }
        fn exe(&self) -> PathBuf {
            self.root.join("agent")
        }
        fn baseline(&self) -> PathBuf {
            self.root.join("binary.sha256")
        }
        /// Runs the startup check, returning the emitted findings.
        fn start(&self, deliver: bool) -> Vec<DetectionData> {
            let mut out = Vec::new();
            run(&self.state(), &self.exe(), &self.baseline(), |d| {
                out.push(d);
                deliver
            });
            out
        }
        /// ctime has coarse granularity on some file systems; make sure a
        /// rewrite is observable.
        fn tick() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn first_start_records_and_unchanged_restart_is_quiet() {
        let fx = Fx::new();
        assert!(fx.start(true).is_empty());
        assert!(read_record(&fx.state()).is_some());
        assert!(fx.start(true).is_empty());
    }

    #[test]
    fn swap_and_restore_in_place_is_reported() {
        // The field case: `cp /bin/sleep agent`, later `cp original agent`.
        let fx = Fx::new();
        fx.start(true);
        Fx::tick();
        std::fs::write(fx.exe(), b"sleep").unwrap();
        Fx::tick();
        std::fs::write(fx.exe(), b"agent-v1").unwrap();
        let found = fx.start(true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, RULE_ID);
        assert_eq!(found[0].evidence["inode_changed"], false);
        // Reported once, then the new identity is the reference.
        assert!(fx.start(true).is_empty());
    }

    #[test]
    fn replacement_by_rename_is_reported() {
        let fx = Fx::new();
        fx.start(true);
        let tmp = fx.root.join("agent.new");
        std::fs::write(&tmp, b"agent-v1").unwrap();
        std::fs::rename(&tmp, fx.exe()).unwrap();
        let found = fx.start(true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence["inode_changed"], true);
    }

    #[test]
    fn installer_refreshing_the_baseline_is_not_reported() {
        // deb postinst / signed update: new binary *and* rewritten baseline.
        let fx = Fx::new();
        fx.start(true);
        let tmp = fx.root.join("agent.new");
        std::fs::write(&tmp, b"agent-v2").unwrap();
        std::fs::rename(&tmp, fx.exe()).unwrap();
        let tmp = fx.root.join("baseline.new");
        std::fs::write(&tmp, format!("{H}\n")).unwrap(); // same-version reinstall
        std::fs::rename(&tmp, fx.baseline()).unwrap();
        assert!(fx.start(true).is_empty());
        assert!(fx.start(true).is_empty());
    }

    #[test]
    fn undelivered_finding_is_reported_again() {
        let fx = Fx::new();
        fx.start(true);
        Fx::tick();
        std::fs::write(fx.exe(), b"agent-v1").unwrap();
        assert_eq!(fx.start(false).len(), 1);
        assert_eq!(fx.start(true).len(), 1);
        assert!(fx.start(true).is_empty());
    }

    #[test]
    fn no_or_malformed_baseline_does_nothing() {
        let fx = Fx::new();
        std::fs::write(fx.baseline(), b"garbage").unwrap();
        assert!(fx.start(true).is_empty());
        assert!(read_record(&fx.state()).is_none());
        std::fs::remove_file(fx.baseline()).unwrap();
        assert!(fx.start(true).is_empty());
    }

    #[test]
    fn corrupt_record_is_replaced_not_trusted() {
        let fx = Fx::new();
        std::fs::write(fx.state().join(RECORD_FILE), b"{not json").unwrap();
        assert!(fx.start(true).is_empty());
        assert!(read_record(&fx.state()).is_some());
    }

    #[test]
    fn judge_requires_same_baseline_identity() {
        let id = |ino| FileId {
            dev: 1,
            ino,
            size: 1,
            mtime_ns: 1,
            ctime_ns: 1,
        };
        let rec = |b: u64, x: u64| Record {
            baseline: H.into(),
            baseline_id: id(b),
            binary_id: id(x),
        };
        assert_eq!(judge(None, &rec(1, 1)), Verdict::Record);
        assert_eq!(judge(Some(&rec(1, 1)), &rec(1, 1)), Verdict::Unchanged);
        assert_eq!(judge(Some(&rec(1, 1)), &rec(2, 2)), Verdict::Record);
        assert!(matches!(
            judge(Some(&rec(1, 1)), &rec(1, 2)),
            Verdict::Replaced { .. }
        ));
    }
}
