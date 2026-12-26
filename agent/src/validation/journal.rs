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
    let body = serde_json::to_vec(j).map_err(std::io::Error::other)?;
    write_private(state, "journal.json", &body)
}

/// Writes `<state>/validation/<name>` durably and owner-only: into
/// `<name>.tmp` (mode `0600`, synced), then renamed into place.
pub fn write_private(state: &Path, name: &str, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let d = dir(state);
    std::fs::create_dir_all(&d)?;
    let tmp = d.join(format!("{name}.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, d.join(name))
}

pub fn clear(state: &Path) {
    let _ = std::fs::remove_file(file(state));
}

/// Removes the journal once the finish report of `run_id` is stored; a
/// journal of another run (or an unreadable one) is not this caller's to keep.
pub fn clear_run(state: &Path, run_id: Uuid) {
    let Ok(raw) = std::fs::read(file(state)) else {
        return;
    };
    match serde_json::from_slice::<Journal>(&raw) {
        Ok(j) if j.run_id != run_id => {}
        _ => clear(state),
    }
}

/// At start-up: the run a previous agent process left unfinished, if any.
/// Removes the scratch directory and an unreadable journal. A readable one
/// stays until its report is stored ([`clear_run`]), so a stop in between
/// recovers it again.
pub fn recover(state: &Path) -> Option<Journal> {
    let _ = std::fs::remove_dir_all(dir(state).join("tmp"));
    super::runner::remove_stale_decoys();
    let _ = std::fs::remove_file(dir(state).join("journal.json.tmp"));
    let raw = std::fs::read(file(state)).ok()?;
    match serde_json::from_slice(&raw) {
        Ok(j) => Some(j),
        Err(_) => {
            clear(state);
            None
        }
    }
}

/// [`recover`] for tests. It removes the decoy directory all tests share, so
/// it must not run while a runner test uses that directory.
#[cfg(test)]
pub(super) fn recover_alone(state: &Path) -> Option<Journal> {
    let _g = super::registry::SERIAL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    recover(state)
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
        assert!(recover_alone(state.path()).is_none());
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
        assert_eq!(recover_alone(state.path()), Some(j.clone()));
        assert!(!dir(state.path()).join("tmp").exists());
        // Kept until the report is stored: a stop before that recovers it again.
        assert_eq!(recover_alone(state.path()), Some(j.clone()));
        clear_run(state.path(), Uuid::new_v4());
        assert_eq!(
            recover_alone(state.path()),
            Some(j.clone()),
            "another run's journal stays"
        );
        clear_run(state.path(), j.run_id);
        assert!(recover_alone(state.path()).is_none());
    }

    #[test]
    fn garbage_journal_is_dropped() {
        let state = TempState::new();
        std::fs::create_dir_all(dir(state.path())).unwrap();
        std::fs::write(file(state.path()), b"{not json").unwrap();
        assert!(recover_alone(state.path()).is_none());
        assert!(!file(state.path()).exists());
    }
}
