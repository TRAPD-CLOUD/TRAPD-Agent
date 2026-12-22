//! Running a recovery on this host (B-0041 D8, wire contract §7).
//!
//! The trust helper verifies and consumes; this side only acts on what the
//! helper confirmed, and records the outcome. The order is fixed:
//!
//! 1. the helper commits challenge and authorisation as consumed (a raised
//!    trust generation is in the same commit),
//! 2. the action runs, once,
//! 3. the outcome is written as an audit note,
//! 4. the entry in the record is closed.
//!
//! A crash after 1 leaves the entry open. The next run or agent start reports
//! it ([`settle_open`]) and never runs the action again.
//!
//! Audit notes are files in the state directory because usually no agent
//! pipeline is reachable when a recovery is needed. The running agent turns
//! them into events ([`spawn_reporter`]). The helper logs every consumption to
//! the journal on its own.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;
use trapd_command::trust::protocol::{
    Answer, OpenCommand, RecoveryChallenge, RecoveryGrant, Request,
};
use trapd_schema::{AgentEvent, EventAction, EventClass, EventData, PreventionEventData, Severity};
use trapd_sig::policy_trust::{RecoveryAction, RecoveryPurpose};
use uuid::Uuid;

use super::{decide, Decided};

const LOCK_FILE: &str = "recovery.lock";
const MAX_NOTE_BYTES: u64 = 8 * 1024;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// What the helper decided about a request.
#[derive(Debug, PartialEq)]
pub enum Decision<T> {
    Granted(T),
    /// Contract code of the refusal. Nothing was consumed.
    Refused(String),
}

fn ask(request: Request) -> Result<Answer> {
    match decide(request, || ())? {
        Decided::Record(answer) => Ok(answer),
        Decided::Legacy(()) => {
            bail!("the trust helper is not running; check `systemctl status trapd-trust.socket`")
        }
    }
}

pub fn challenge(action: RecoveryPurpose) -> Result<Decision<RecoveryChallenge>> {
    match ask(Request::RecoveryChallenge { action })? {
        Answer::RecoveryChallenge(c) => Ok(Decision::Granted(*c)),
        Answer::RecoveryRefused { reason } => Ok(Decision::Refused(reason)),
        _ => bail!("trust state: unexpected answer"),
    }
}

/// After [`Decision::Granted`] the message is used up, whatever follows.
pub fn consume(message: Value) -> Result<Decision<RecoveryGrant>> {
    match ask(Request::Recover { message })? {
        Answer::Recovery(grant) => Ok(Decision::Granted(grant)),
        Answer::RecoveryRefused { reason } => Ok(Decision::Refused(reason)),
        _ => bail!("trust state: unexpected answer"),
    }
}

/// Run the granted action through the same release path as a signed command.
pub fn execute(action: RecoveryAction) -> Result<()> {
    use crate::prevention::{isolation_state, network};
    match action {
        // In force since the helper's commit.
        RecoveryAction::RaiseTrustGeneration { .. } => Ok(()),
        RecoveryAction::Deisolate {} => {
            let backend = network::detect_backend();
            isolation_state::release(&isolation_state::path(), || network::deisolate(backend))
        }
    }
}

// ── One recovery at a time ──────────────────────────────────────────────────

/// Held from consumption to the closed entry. Without it a second run would
/// take the first one's open entry for an interrupted one.
pub struct Exclusive {
    _file: std::fs::File,
}

impl Exclusive {
    /// For `trapdctl`. `None`: another run is active.
    pub fn acquire() -> Result<Option<Self>> {
        Self::acquire_in(&super::trust_dir())
    }

    fn acquire_in(dir: &Path) -> Result<Option<Self>> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))
            .context("cannot open the recovery lock; is the trust helper installed?")?;
        Self::lock(file)
    }

    /// For the agent, which cannot write there. Without the file no recovery
    /// ever ran on this host.
    fn acquire_existing_in(dir: &Path) -> Result<Option<Self>> {
        match std::fs::File::open(dir.join(LOCK_FILE)) {
            Ok(file) => Self::lock(file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("cannot open the recovery lock"),
        }
    }

    fn lock(file: std::fs::File) -> Result<Option<Self>> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(e).context("cannot take the recovery lock"),
        }
    }
}

// ── Outcome ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Failed,
    /// Stopped after consumption; whether the action took effect is unknown.
    Interrupted,
}

/// No free text: the file lies where the agent can write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    /// Nonce of the authorisation, by which the backend knows it. Also the id
    /// of the event, so a repeated delivery is recognised.
    recovery_id: Uuid,
    action: RecoveryPurpose,
    outcome: Outcome,
    at: DateTime<Utc>,
    membership_epoch: Option<u64>,
}

fn notes_dir() -> PathBuf {
    #[cfg(test)]
    return super::trust_dir()
        .with_file_name("state")
        .join("recoveries");
    #[cfg(not(test))]
    crate::paths::state_dir().join("recoveries")
}

/// Record how a consumed recovery ended, then close it. If this fails the entry
/// stays open and is reported as interrupted later.
pub fn close(recovery_id: Uuid, action: RecoveryPurpose, outcome: Outcome) -> Result<()> {
    let note = Note {
        recovery_id,
        action,
        outcome,
        at: Utc::now(),
        membership_epoch: super::membership_epoch(),
    };
    let dir = notes_dir();
    crate::paths::private_directory(&dir).context("cannot record the recovery")?;
    crate::paths::write_atomic(
        &dir.join(format!("{recovery_id}.json")),
        &serde_json::to_vec(&note)?,
        0o600,
    )
    .context("cannot record the recovery")?;
    ask(Request::Finish {
        command_id: recovery_id,
        interrupted: outcome == Outcome::Interrupted,
    })
    .map(|_| ())
}

/// Close what an earlier run consumed and did not finish. Returns the ones
/// whose effect is unknown. The caller holds [`Exclusive`].
pub fn settle_open(_held: &Exclusive) -> Result<Vec<Uuid>> {
    let open = match ask(Request::OpenRecoveries {})? {
        Answer::OpenRecoveries(open) => open,
        _ => bail!("trust state: unexpected answer"),
    };
    let mut unknown = Vec::new();
    for OpenCommand { command_id, action } in open {
        let action = RecoveryPurpose::ALL
            .into_iter()
            .find(|p| p.as_str() == action)
            .context("trust state: unknown recovery action")?;
        let outcome = match action {
            // Part of the commit that consumed it, so it did take effect.
            RecoveryPurpose::RaiseTrustGeneration => Outcome::Succeeded,
            RecoveryPurpose::Deisolate => {
                unknown.push(command_id);
                Outcome::Interrupted
            }
        };
        close(command_id, action, outcome)?;
    }
    Ok(unknown)
}

// ── Reporting by the agent ──────────────────────────────────────────────────

fn event(note: &Note, agent_id: &str, hostname: &str) -> AgentEvent {
    let (action, kind, target, done) = match note.action {
        RecoveryPurpose::Deisolate => (
            EventAction::NetworkDeisolated,
            "network_deisolate",
            "host",
            "host isolation lifted",
        ),
        RecoveryPurpose::RaiseTrustGeneration => (
            EventAction::CommandAccepted,
            "trust_generation_raise",
            "agent",
            "trust generation raised",
        ),
    };
    let reason = match note.outcome {
        Outcome::Succeeded => format!("{done} by offline recovery"),
        Outcome::Failed => "offline recovery failed after its authorisation was used".into(),
        Outcome::Interrupted => {
            "offline recovery was interrupted; whether it took effect is unknown".into()
        }
    };
    let mut event = AgentEvent::new(
        agent_id.into(),
        hostname.into(),
        EventClass::Prevention,
        action,
        Severity::High,
        EventData::Prevention(PreventionEventData {
            kind: kind.into(),
            target: target.into(),
            success: note.outcome == Outcome::Succeeded,
            reason,
            rule_id: None,
            command_id: None,
            details: json!({
                "source": "offline_recovery",
                "recovery_id": note.recovery_id,
                "outcome": note.outcome,
            }),
        }),
    );
    event.event_id = note.recovery_id;
    event.timestamp = note.at;
    event.membership_epoch = note.membership_epoch;
    event
}

/// Send every note once per process; delete it one round later, when the event
/// has long reached the spool. A crash in between only repeats the event id.
fn report(
    dir: &Path,
    sent: &mut HashSet<PathBuf>,
    mut emit: impl FnMut(&Note) -> bool,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context("cannot list the recovery notes"),
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        if sent.remove(&path) {
            std::fs::remove_file(&path).context("cannot remove a reported recovery note")?;
            continue;
        }
        let note = crate::paths::bounded_regular_bytes(&path, MAX_NOTE_BYTES)
            .map_err(anyhow::Error::from)
            .and_then(|b| Ok(serde_json::from_slice::<Note>(&b)?));
        match note {
            Ok(note) => {
                if emit(&note) {
                    sent.insert(path);
                }
            }
            Err(e) => warn!(error = %e, "a recovery note is unreadable"),
        }
    }
    Ok(())
}

/// Report interrupted recoveries once, then forward notes as they appear.
pub fn spawn_reporter(
    tx: tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) {
    tokio::spawn(async move {
        // `None` also while `trapdctl` runs: it closes its own entry.
        match Exclusive::acquire_existing_in(&super::trust_dir()) {
            Ok(Some(held)) => {
                if let Err(e) = settle_open(&held) {
                    warn!(error = %e, "cannot tell whether a recovery was interrupted");
                }
            }
            Ok(None) => {}
            Err(e) => warn!(error = %e, "cannot tell whether a recovery was interrupted"),
        }
        let mut sent = HashSet::new();
        loop {
            let done = report(&notes_dir(), &mut sent, |note| {
                crate::pipeline::try_emit(&tx, event(note, &agent_id, &hostname), "recovery")
            });
            if let Err(e) = done {
                warn!(error = %e, "recovery use not reported");
            }
            tokio::time::sleep(REPORT_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(outcome: Outcome, action: RecoveryPurpose) -> Note {
        Note {
            recovery_id: Uuid::new_v4(),
            action,
            outcome,
            at: Utc::now(),
            membership_epoch: Some(3),
        }
    }

    #[test]
    fn events_name_the_outcome_and_are_valid_on_the_wire() {
        for action in RecoveryPurpose::ALL {
            for outcome in [Outcome::Succeeded, Outcome::Failed, Outcome::Interrupted] {
                let note = note(outcome, action);
                let e = event(&note, "agent_1", "host");
                assert_eq!((e.event_id, e.timestamp), (note.recovery_id, note.at));
                assert_eq!(e.membership_epoch, Some(3));
                let wire = trapd_schema::ocsf::encode_event(&e).unwrap();
                let wire = serde_json::from_slice(&wire).unwrap();
                trapd_schema::ocsf::validate(&wire).unwrap();
                let EventData::Prevention(p) = e.data else {
                    panic!("not a prevention event");
                };
                assert_eq!(p.success, outcome == Outcome::Succeeded);
                assert!(p.command_id.is_none(), "not a backend command");
            }
        }
    }

    #[test]
    fn the_agent_leaves_a_running_recovery_alone() {
        let dir = std::env::temp_dir().join(format!("trapd-lock-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Exclusive::acquire_existing_in(&dir).unwrap().is_none());
        let running = Exclusive::acquire_in(&dir).unwrap();
        assert!(running.is_some());
        assert!(Exclusive::acquire_existing_in(&dir).unwrap().is_none());
        assert!(Exclusive::acquire_in(&dir).unwrap().is_none());
        drop(running);
        assert!(Exclusive::acquire_existing_in(&dir).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn notes_are_kept_until_they_were_accepted_and_sent_once() {
        let dir = std::env::temp_dir().join(format!("trapd-notes-{}", Uuid::new_v4()));
        let mut sent = HashSet::new();
        report(&dir, &mut sent, |_| panic!("no directory, no note")).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let n = note(Outcome::Succeeded, RecoveryPurpose::Deisolate);
        let path = dir.join("a.json");
        std::fs::write(&path, serde_json::to_vec(&n).unwrap()).unwrap();
        std::fs::write(dir.join("bad.json"), b"{").unwrap();
        report(&dir, &mut sent, |_| false).unwrap();
        assert!(path.exists(), "the pipeline was full");
        let mut seen = Vec::new();
        for _ in 0..2 {
            report(&dir, &mut sent, |n| {
                seen.push(n.clone());
                true
            })
            .unwrap();
        }
        assert_eq!(seen, [n]);
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
