//! Crash journal of the running validation run (`<state>/validation/journal.json`).
//!
//! Written before the first scenario starts and removed when the run is over.
//! If the agent dies mid-run, the next start finds the journal, reports the
//! run as `interrupted` (with the scenarios that never finished) and removes
//! leftovers. Scenario children die with the agent (`PR_SET_PDEATHSIG`), so
//! nothing of the run keeps running.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Journal {
    pub run_id: Uuid,
    pub trigger: trapd_validation::Trigger,
    pub scenarios: Vec<String>,
    /// Scenarios already finished (in order).
    pub done: Vec<String>,
    pub started_at: DateTime<Utc>,
}

pub fn dir(state: &Path) -> PathBuf {
    state.join("validation")
}

fn file(state: &Path) -> PathBuf {
    dir(state).join("journal.json")
}

/// Write the journal atomically with mode `0600`.
pub fn write(state: &Path, j: &Journal) -> std::io::Result<()> {
    let d = dir(state);
    std::fs::create_dir_all(&d)?;
    let tmp = d.join("journal.json.tmp");
    let body = serde_json::to_vec(j).map_err(std::io::Error::other)?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, file(state))
}

pub fn clear(state: &Path) {
    let _ = std::fs::remove_file(file(state));
}

/// At start-up: the run a previous agent process left unfinished, if any.
/// Removes the journal and the scratch directory either way.
pub fn recover(state: &Path) -> Option<Journal> {
    let _ = std::fs::remove_dir_all(dir(state).join("tmp"));
    super::runner::remove_stale_decoys();
    let _ = std::fs::remove_file(dir(state).join("journal.json.tmp"));
    let raw = std::fs::read(file(state)).ok()?;
    clear(state);
    serde_json::from_slice(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempState(PathBuf);
    impl TempState {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("trapd-val-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn interrupted_run_is_recovered_once_and_scratch_is_removed() {
        let state = TempState::new();
        assert!(recover(state.path()).is_none());
        let j = Journal {
            run_id: Uuid::new_v4(),
            trigger: trapd_validation::Trigger::Manual,
            scenarios: vec!["lnx.a.b".into(), "lnx.c.d".into()],
            done: vec!["lnx.a.b".into()],
            started_at: Utc::now(),
        };
        write(state.path(), &j).unwrap();
        std::fs::create_dir_all(dir(state.path()).join("tmp/x")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(file(state.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(recover(state.path()), Some(j));
        assert!(!dir(state.path()).join("tmp").exists());
        assert!(recover(state.path()).is_none());
    }

    #[test]
    fn garbage_journal_is_dropped() {
        let state = TempState::new();
        std::fs::create_dir_all(dir(state.path())).unwrap();
        std::fs::write(file(state.path()), b"{not json").unwrap();
        assert!(recover(state.path()).is_none());
        assert!(!file(state.path()).exists());
    }
}
