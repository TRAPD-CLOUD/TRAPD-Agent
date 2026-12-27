//! The only writer of the trust record.
//!
//! Every request is untrusted: signatures are verified again from the pinned
//! keys and the decision is made here, on this side's own record. Each change
//! is built as a new record, committed durably and only then adopted and
//! confirmed, so a failure at any point leaves the previous state in force.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;
use trapd_sig::policy_trust::{
    admit_policy_statement, check_binding, content_sha256, verify_recovery, verify_time, Admission,
    PolicyRefusal, PolicyStatement, RecoveryAction, RecoveryMessage, RecoveryPurpose,
    RecoveryRefusal, RecoveryState, StoredChallenge,
};
use trapd_sig::{RootSet, SignedEnvelope};
use uuid::Uuid;

use super::control_keys::{self, ControlKeysReport};
use super::protocol::{
    Answer, CommandOutcome, ConfigOutcome, ControlDelegationOutcome, OpenCommand,
    RecoveryChallenge, RecoveryGrant, Request, Response, Status, TrustReport, MAX_RECOVERY_BYTES,
};
use super::record::{
    AcceptedPolicy, Consumed, ConsumedKind, ConsumedState, LegacyConfig, PolicyConflict,
    TrustRecord,
};
use super::store::{LegacyFiles, RecordStore};
use super::time::{Clock, TimeState, TimeView};
use crate::commands::{
    authenticate, check_window, CommandEnvelope, CommandPayload, WireCommand, MAX_COMMAND_TTL_SECS,
};

/// Longest lifetime of a destructive command (B-0041 D6).
const MAX_DESTRUCTIVE_TTL_SECS: i64 = 15 * 60;

/// What this endpoint pins: its identity and the keys it verifies with.
pub struct Keys {
    pub agent_id: String,
    pub v1: VerifyingKey,
    pub v2: Option<Arc<trapd_sig::Verifier>>,
    /// Which control keys `v2` trusts, and why.
    pub control: ControlKeysReport,
}

/// A config whose signature and recipient were checked.
pub struct AuthenticConfig {
    pub issued_at: DateTime<Utc>,
    /// Exactly as received; this is what the statement's hash covers.
    pub config: Value,
    /// `policy` of a v2 payload, unparsed.
    pub policy: Option<Value>,
}

/// The parts of the host the service depends on.
pub trait Authority: Send {
    /// Read afresh for every request: identity and pinned keys can change.
    fn keys(&self) -> Result<Keys>;
    /// Authenticate a config response and check that this build can apply it.
    fn authenticate_config(
        &self,
        keys: &Keys,
        wire: &Value,
        now: DateTime<Utc>,
    ) -> std::result::Result<AuthenticConfig, String>;
    /// `config` as this build applies it (defaults filled in), so that two
    /// configs written by different versions can be compared.
    fn normalize(&self, config: &Value) -> Option<Value>;
    /// The pinned root of this installation (B-0020), never one that arrived
    /// with a message. `None`: nothing is pinned and every recovery is refused.
    fn installation_root(&self) -> Result<Option<RootSet>> {
        Ok(None)
    }
}

/// What a command may do decides how much actuality it needs (B-0041 D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandClass {
    /// At most 15 minutes, and a signed time newer than its issue time.
    Destructive,
    /// The general ceiling, and a signed time newer than its issue time.
    TimeCritical,
    /// The general ceiling. Includes everything that lifts a restriction, so
    /// recovery never depends on the time channel.
    Normal,
}

impl CommandClass {
    pub fn of(payload: &CommandPayload) -> Self {
        match payload {
            CommandPayload::KillPid { .. }
            | CommandPayload::FreezePid { .. }
            | CommandPayload::IsolateNetwork { .. }
            | CommandPayload::QuarantineFile { .. }
            | CommandPayload::RemovePackage { .. }
            // Arbitrary code can do all of the above.
            | CommandPayload::RunScript { .. } => Self::Destructive,
            CommandPayload::BlockIp { .. }
            | CommandPayload::UpdatePolicy { .. }
            | CommandPayload::InstallPackage { .. }
            | CommandPayload::UpgradePackage { .. } => Self::TimeCritical,
            CommandPayload::DeisolateNetwork
            | CommandPayload::RestoreFile { .. }
            | CommandPayload::UnblockIp { .. }
            | CommandPayload::ThawPid { .. }
            | CommandPayload::DeployHoneytoken { .. }
            | CommandPayload::RevokeHoneytoken { .. }
            | CommandPayload::SelftestHoneytoken { .. }
            | CommandPayload::RunValidation { .. }
            | CommandPayload::CollectFile { .. }
            | CommandPayload::ListDirectory { .. }
            | CommandPayload::CollectProcessMemory { .. } => Self::Normal,
        }
    }

    fn max_lifetime_secs(self) -> i64 {
        match self {
            Self::Destructive => MAX_DESTRUCTIVE_TTL_SECS,
            Self::TimeCritical | Self::Normal => MAX_COMMAND_TTL_SECS,
        }
    }

    fn needs_fresh_time(self) -> bool {
        self != Self::Normal
    }
}

struct Loaded {
    record: TrustRecord,
    time: TimeState,
}

pub struct TrustService<A: Authority, C: Clock> {
    authority: A,
    clock: C,
    legacy: LegacyFiles,
    pub(super) store: RecordStore,
    loaded: Option<Loaded>,
    control: Option<ControlKeysReport>,
}

impl<A: Authority, C: Clock> TrustService<A, C> {
    /// `dir` is the protected directory; it must exist.
    pub fn open(dir: &Path, legacy: LegacyFiles, authority: A, clock: C) -> Result<Self> {
        Ok(Self {
            authority,
            clock,
            legacy,
            store: RecordStore::open(dir)?,
            loaded: None,
            control: None,
        })
    }

    pub fn handle(&mut self, request: Request) -> Response {
        let answer = self
            .decide(request)
            .unwrap_or_else(|e| Answer::Failed(format!("{e:#}")));
        Response {
            status: self.status(),
            answer,
        }
    }

    fn decide(&mut self, request: Request) -> Result<Answer> {
        self.control = None;
        let keys = self.authority.keys()?;
        self.control = Some(keys.control.clone());
        self.load(&keys.agent_id)?;
        Ok(match request {
            Request::Status {} => Answer::Done,
            Request::OpenCommands {} => {
                Answer::OpenCommands(self.open_entries(ConsumedKind::Command)?)
            }
            Request::NewTimeNonce {} => {
                let loaded = self.loaded()?;
                // A response names the installation, which only an accepted
                // statement pins; before that there is nothing to check it by.
                Answer::TimeNonce(
                    loaded
                        .record
                        .accepted
                        .is_some()
                        .then(|| loaded.time.new_challenge()),
                )
            }
            Request::SignedTime { envelope } => {
                self.accept_time(&keys, envelope)?;
                Answer::Done
            }
            Request::Config { wire } => Answer::Config(self.admit_config(&keys, &wire)?),
            Request::Command { wire, last_try } => {
                Answer::Command(self.consume_command(&keys, &wire, last_try)?)
            }
            Request::Finish {
                command_id,
                interrupted,
            } => {
                self.finish(command_id, interrupted)?;
                Answer::Done
            }
            Request::RecoveryChallenge { action } => self.open_challenge(action)?,
            Request::Recover { message } => self.recover(&keys, message)?,
            Request::OpenRecoveries {} => {
                Answer::OpenRecoveries(self.open_entries(ConsumedKind::Recovery)?)
            }
            Request::ControlDelegation { envelope } => {
                Answer::ControlDelegation(self.accept_control_delegation(&keys.agent_id, envelope)?)
            }
        })
    }

    fn load(&mut self, agent_id: &str) -> Result<()> {
        if self
            .loaded
            .as_ref()
            .is_some_and(|l| l.record.agent_id == agent_id)
        {
            return Ok(());
        }
        // Another identity, or the first request: never keep deciding on the
        // previous record if this one cannot be read.
        self.loaded = None;
        let record = self.store.load_or_create(agent_id, &self.legacy)?;
        self.loaded = Some(Loaded {
            time: TimeState::new(record.time_anchor.clone()),
            record,
        });
        Ok(())
    }

    fn loaded(&mut self) -> Result<&mut Loaded> {
        self.loaded
            .as_mut()
            .context("the trust record is not loaded")
    }

    /// Make `next` durable, then current.
    fn commit(&mut self, mut next: TrustRecord) -> Result<()> {
        let loaded = self
            .loaded
            .as_mut()
            .context("the trust record is not loaded")?;
        next.time_anchor = loaded.time.anchor().cloned();
        self.store.commit(&next)?;
        loaded.record = next;
        Ok(())
    }

    fn view(&mut self) -> Result<TimeView> {
        let loaded = self
            .loaded
            .as_mut()
            .context("the trust record is not loaded")?;
        Ok(loaded.time.view(&self.clock))
    }

    fn status(&mut self) -> Option<Status> {
        let time = self.view().ok()?;
        let boot_ms = self.clock.boot_ms();
        let record = &self.loaded.as_ref()?.record;
        Some(Status {
            report: record.statement().map(|s| TrustReport {
                control_epoch: s.control_epoch,
                revision: s.revision,
                content_sha256: s.content_sha256.clone(),
                membership_epoch: s.membership_epoch,
                trust_generation: s.trust_generation,
                counter: record.counter,
                conflict: record.conflict.clone(),
            }),
            time,
            boot_ms,
            control_keys: self.control.clone(),
        })
    }

    // ── Policy (contract §3) ────────────────────────────────────────────────

    fn admit_config(&mut self, keys: &Keys, wire: &Value) -> Result<ConfigOutcome> {
        let refused = |reason: &str| {
            Ok(ConfigOutcome::Refused {
                reason: reason.into(),
            })
        };
        let now = self.view()?.effective_at();
        let offered = match self.authority.authenticate_config(keys, wire, now) {
            Ok(c) => c,
            Err(reason) => return refused(&reason),
        };
        let record = &self.loaded()?.record;
        let Some(policy) = &offered.policy else {
            if record.accepted.is_some() {
                return refused("policy_statement_required");
            }
            return self.admit_unstated_config(offered, now);
        };
        let statement = match PolicyStatement::parse(policy) {
            Ok(s) => s,
            Err(_) => return refused("policy_statement_invalid"),
        };
        let hash = match content_sha256(&offered.config) {
            Ok(h) => h,
            // Content without a canonical form cannot match any hash.
            Err(_) => return refused(PolicyRefusal::ContentMismatch.code()),
        };
        match admit_policy_statement(record.statement(), &keys.agent_id, &statement, &hash) {
            Ok(Admission::AlreadyApplied) => Ok(ConfigOutcome::AlreadyApplied {}),
            Ok(Admission::Accept) => {
                let mut next = record.clone();
                next.accepted = Some(AcceptedPolicy {
                    statement,
                    content: offered.config,
                });
                next.conflict = None;
                next.legacy = None;
                next.raise_counter()?;
                self.commit(next)?;
                Ok(ConfigOutcome::Accepted {})
            }
            Err(refusal) => {
                if refusal == PolicyRefusal::Conflict {
                    let conflict = Some(PolicyConflict {
                        control_epoch: statement.control_epoch,
                        revision: statement.revision,
                        content_sha256: statement.content_sha256,
                    });
                    if record.conflict != conflict {
                        let mut next = record.clone();
                        next.conflict = conflict;
                        self.commit(next)?;
                    }
                }
                refused(refusal.code())
            }
        }
    }

    /// `issued_at` ordering, for backends that send no statements.
    fn admit_unstated_config(
        &mut self,
        offered: AuthenticConfig,
        now: DateTime<Utc>,
    ) -> Result<ConfigOutcome> {
        let refused = |reason: String| Ok(ConfigOutcome::Refused { reason });
        if offered.issued_at > now + chrono::Duration::minutes(5) {
            return refused(format!(
                "config issued in the future ({})",
                offered.issued_at
            ));
        }
        let Some(normalized) = self.authority.normalize(&offered.config) else {
            return refused("config cannot be applied by this agent version".into());
        };
        let record = self.loaded()?.record.clone();
        if let Some(last) = &record.legacy {
            let known = last
                .config
                .as_ref()
                .and_then(|c| self.authority.normalize(c));
            if offered.issued_at == last.issued_at && known.as_ref() == Some(&normalized) {
                return Ok(ConfigOutcome::AlreadyApplied {});
            }
            if offered.issued_at <= last.issued_at {
                return refused(format!(
                    "stale config: issued_at {} not newer than last accepted {}",
                    offered.issued_at, last.issued_at
                ));
            }
        }
        let mut next = record;
        next.legacy = Some(LegacyConfig {
            issued_at: offered.issued_at,
            config: Some(normalized),
        });
        self.commit(next)?;
        Ok(ConfigOutcome::Accepted {})
    }

    // ── Commands (contract §4, B-0041 D6) ───────────────────────────────────

    fn consume_command(
        &mut self,
        keys: &Keys,
        wire: &WireCommand,
        last_try: bool,
    ) -> Result<CommandOutcome> {
        let time = self.view()?;
        let now = time.effective_at();
        let authentic = match authenticate(&keys.v1, keys.v2.as_deref(), &keys.agent_id, wire, now)
            .and_then(|a| check_window(&a.envelope, now).map(|()| a))
        {
            Ok(a) => a,
            Err(r) => {
                return Ok(CommandOutcome::Refused {
                    reason: r.reason,
                    command_id: r.command_id,
                })
            }
        };
        let env = &authentic.envelope;
        let record = &self.loaded()?.record;
        if record.is_consumed(&env.nonce.simple().to_string(), Some(env.command_id)) {
            return Ok(CommandOutcome::Refused {
                reason: "command or nonce already seen".into(),
                command_id: None,
            });
        }
        let refusal = match record.statement() {
            // No statement was ever accepted: today's rules, and a binding has
            // nothing to be compared with.
            None => None,
            Some(statement) => {
                let class = CommandClass::of(&env.payload);
                if let Err(refusal) = check_binding(Some(statement), authentic.binding.as_ref()) {
                    Some(refusal.code().to_string())
                } else if authentic.lifetime_secs > class.max_lifetime_secs() {
                    Some(format!(
                        "command lifetime {}s exceeds {}s",
                        authentic.lifetime_secs,
                        class.max_lifetime_secs()
                    ))
                } else if class.needs_fresh_time() && !time.proves_newer_than(authentic.issued_at) {
                    if !last_try {
                        return Ok(CommandOutcome::NeedsTime {});
                    }
                    Some("rejected_time_uncertain".to_string())
                } else {
                    None
                }
            }
        };
        let state = if refusal.is_some() {
            ConsumedState::Refused
        } else {
            ConsumedState::Consumed
        };
        self.consume(env, state, time)?;
        Ok(match refusal {
            Some(reason) => CommandOutcome::Refused {
                reason,
                command_id: Some(env.command_id),
            },
            None => CommandOutcome::Execute {
                now: time.effective,
            },
        })
    }

    fn consume(
        &mut self,
        env: &CommandEnvelope,
        state: ConsumedState,
        time: TimeView,
    ) -> Result<()> {
        let mut next = self.loaded()?.record.clone();
        let proven = Self::proven_now(&next, time);
        next.consume(
            Consumed {
                kind: ConsumedKind::Command,
                nonce: env.nonce.simple().to_string(),
                action_id: Some(env.command_id),
                action: Some(env.payload.kind()),
                expires_at: env.expires_at.timestamp(),
                state,
            },
            proven,
        )?;
        self.commit(next)
    }

    /// The time that may expire replay entries: with statements only signed
    /// time, before that the wall clock as in the previous store.
    fn proven_now(record: &TrustRecord, time: TimeView) -> Option<i64> {
        if record.accepted.is_some() {
            time.lower_bound
        } else {
            Some(time.effective)
        }
    }

    fn open_entries(&mut self, kind: ConsumedKind) -> Result<Vec<OpenCommand>> {
        Ok(self
            .loaded()?
            .record
            .consumed
            .iter()
            .filter(|c| c.kind == kind && c.state == ConsumedState::Consumed)
            .filter_map(|c| {
                Some(OpenCommand {
                    command_id: c.action_id?,
                    action: c.action.clone().unwrap_or_default(),
                })
            })
            .collect())
    }

    /// Only an open entry can be closed, and a closed one stays consumed.
    fn finish(&mut self, command_id: Uuid, interrupted: bool) -> Result<()> {
        let mut next = self.loaded()?.record.clone();
        let Some(entry) = next
            .consumed
            .iter_mut()
            .find(|c| c.action_id == Some(command_id) && c.state == ConsumedState::Consumed)
        else {
            return Ok(());
        };
        entry.state = if interrupted {
            ConsumedState::Interrupted
        } else {
            ConsumedState::Finished
        };
        self.commit(next)
    }

    // ── Time (contract §5) ──────────────────────────────────────────────────

    fn accept_time(&mut self, keys: &Keys, envelope: Value) -> Result<()> {
        let loaded = self
            .loaded
            .as_mut()
            .context("the trust record is not loaded")?;
        // Spent by any answer, valid or not.
        let nonce = loaded
            .time
            .take_challenge()
            .context("unsolicited signed time ignored")?;
        let installation = loaded
            .record
            .statement()
            .map(|s| s.installation_id.clone())
            .context("signed time before the first policy statement ignored")?;
        let v2 = keys.v2.as_ref().context("no v2 verifier")?;
        let envelope: SignedEnvelope =
            serde_json::from_value(envelope).context("signed time is not an envelope")?;
        let statement = verify_time(&envelope, v2, &installation, &nonce)
            .map_err(|e| anyhow::anyhow!("signed time refused: {e}"))?;
        let anchor = loaded.time.anchor_for(statement.server_time, &self.clock);
        if TimeState::must_persist(loaded.record.time_anchor.as_ref(), &anchor) {
            let mut next = loaded.record.clone();
            next.time_anchor = Some(anchor.clone());
            self.store.commit(&next)?;
            loaded.record = next;
        }
        loaded
            .time
            .adopt(anchor, statement.server_time, &self.clock);
        Ok(())
    }

    // ── Control keys (B-0020 §3-§5) ─────────────────────────────────────────

    /// No control key takes part in this: only the pinned installation root
    /// decides, so it also works with an expired or a damaged delegation.
    fn accept_control_delegation(
        &mut self,
        agent_id: &str,
        envelope: Value,
    ) -> Result<ControlDelegationOutcome> {
        let refused = |reason: &str| {
            Ok(ControlDelegationOutcome::Refused {
                reason: reason.into(),
            })
        };
        let Some(root) = self.authority.installation_root()? else {
            return refused("installation_root_missing");
        };
        let now = self.view()?.effective;
        let Some(installation) = self
            .loaded()?
            .record
            .statement()
            .map(|s| s.installation_id.clone())
        else {
            // Only an accepted statement pins the installation. It also proves
            // that the backend signs v2, which a delegation makes mandatory.
            return refused("policy_statement_required");
        };
        let Ok(envelope) = serde_json::from_value::<SignedEnvelope>(envelope) else {
            return refused("malformed");
        };
        let stored = self.store.control_keys(agent_id, Some(&root));
        let admitted = control_keys::verify(&envelope, &root, &installation, now)
            .and_then(|offered| Ok((control_keys::admit(&stored, &offered)?, offered)));
        Ok(match admitted {
            Err(refusal) => return refused(refusal.code()),
            Ok((true, offered)) => {
                self.store
                    .commit_control_keys(agent_id, &envelope, &offered)?;
                self.control = Some(self.authority.keys()?.control);
                ControlDelegationOutcome::Accepted {}
            }
            Ok((false, offered)) => {
                self.store.commit_control_floor(agent_id, &offered)?;
                ControlDelegationOutcome::AlreadyInForce {}
            }
        })
    }

    // ── Recovery (contract §7) ──────────────────────────────────────────────

    /// The challenge for one intended action, durable before it is shown. There
    /// is one at a time. While the open one can still be answered it is shown
    /// again, so that a second look does not invalidate an answer on its way.
    fn open_challenge(&mut self, purpose: RecoveryPurpose) -> Result<Answer> {
        let Some(root) = self.authority.installation_root()? else {
            return Ok(recovery_refused("installation_root_missing"));
        };
        let record = &self.loaded()?.record;
        let Some(statement) = record.statement().cloned() else {
            return Ok(recovery_refused("recovery_not_ready"));
        };
        let action = match purpose {
            RecoveryPurpose::Deisolate => RecoveryAction::Deisolate {},
            RecoveryPurpose::RaiseTrustGeneration => RecoveryAction::RaiseTrustGeneration {
                new_trust_generation: statement.trust_generation + 1,
            },
        };
        let open = record
            .challenge
            .clone()
            .filter(|c| c.counter == record.counter && c.action == action);
        let challenge = match open {
            Some(c) => c,
            None => {
                let mut next = record.clone();
                let challenge = StoredChallenge {
                    counter: next.counter,
                    value: Uuid::new_v4().simple().to_string(),
                    action,
                };
                next.challenge = Some(challenge.clone());
                self.commit(next)?;
                challenge
            }
        };
        Ok(Answer::RecoveryChallenge(Box::new(RecoveryChallenge {
            installation_id: statement.installation_id,
            agent_id: statement.agent_id,
            control_epoch: statement.control_epoch,
            membership_epoch: statement.membership_epoch,
            trust_generation: statement.trust_generation,
            counter: challenge.counter,
            value: challenge.value,
            action: challenge.action,
            root_key_ids: root.key_ids().to_vec(),
        })))
    }

    /// Verify a recovery message and consume it. Challenge, authorisation and a
    /// raised trust generation are one commit. The entry stays open until the
    /// caller closes it, so a crash after this point is reported, not repeated.
    fn recover(&mut self, keys: &Keys, message: Value) -> Result<Answer> {
        const INVALID: &str = "recovery_message_invalid";
        if serde_json::to_vec(&message)?.len() > MAX_RECOVERY_BYTES {
            return Ok(recovery_refused(INVALID));
        }
        let Ok(message) = serde_json::from_value::<RecoveryMessage>(message) else {
            return Ok(recovery_refused(INVALID));
        };
        let Some(root) = self.authority.installation_root()? else {
            return Ok(recovery_refused("installation_root_missing"));
        };
        let time = self.view()?;
        let v2 = keys.v2.as_ref().context("no v2 verifier")?;
        let record = &self.loaded()?.record;
        let Some(accepted) = record.statement() else {
            return Ok(recovery_refused("recovery_not_ready"));
        };
        let verified = match verify_recovery(
            &message,
            &root,
            v2.policy(),
            &RecoveryState {
                identity: v2.identity(),
                accepted,
                counter: record.counter,
                open_challenge: record.challenge.as_ref(),
                delegation: record.recovery_key.as_ref(),
                time: time.into(),
            },
        ) {
            Ok(v) => v,
            Err(refusal) => {
                // Which signature check failed stays in the helper's own log.
                tracing::warn!(reason = refusal.code(), "recovery message refused");
                return Ok(recovery_refused(match &refusal {
                    RecoveryRefusal::Envelope(_) => INVALID,
                    other => other.code(),
                }));
            }
        };
        // Messages without a challenge belong to the online channel, which
        // does not exist yet.
        let Some(challenge) = record.challenge.clone().filter(|_| verified.offline) else {
            return Ok(recovery_refused(RecoveryRefusal::Challenge.code()));
        };
        if record.is_consumed(&verified.nonce, None) {
            return Ok(recovery_refused("recovery_already_used"));
        }

        let recovery_id = Uuid::parse_str(&verified.nonce)?;
        let mut next = record.clone();
        let proven = Self::proven_now(&next, time);
        next.challenge = None;
        next.consume(
            Consumed {
                kind: ConsumedKind::Challenge,
                nonce: challenge.value,
                action_id: None,
                action: None,
                expires_at: verified.expires_at,
                state: ConsumedState::Finished,
            },
            proven,
        )?;
        next.consume(
            Consumed {
                kind: ConsumedKind::Recovery,
                nonce: verified.nonce,
                action_id: Some(recovery_id),
                action: Some(verified.action.purpose().as_str().into()),
                expires_at: verified.expires_at,
                state: ConsumedState::Consumed,
            },
            proven,
        )?;
        next.recovery_key = Some(verified.delegation);
        if let (
            RecoveryAction::RaiseTrustGeneration {
                new_trust_generation,
            },
            Some(accepted),
        ) = (verified.action, next.accepted.as_mut())
        {
            accepted.statement.trust_generation = new_trust_generation;
        }
        self.commit(next)?;
        tracing::info!(%recovery_id, action = verified.action.purpose().as_str(), "recovery consumed");
        Ok(Answer::Recovery(RecoveryGrant {
            recovery_id,
            action: verified.action,
        }))
    }

    /// For a caller that needs the record itself (tests, diagnostics).
    pub fn record(&self) -> Option<&TrustRecord> {
        self.loaded.as_ref().map(|l| &l.record)
    }
}

fn recovery_refused(reason: &str) -> Answer {
    Answer::RecoveryRefused {
        reason: reason.into(),
    }
}

/// Where the replay state of older agents lives.
impl LegacyFiles {
    pub fn in_state_dir(state: &Path) -> Self {
        Self {
            config_issued_at: PathBuf::from(state).join("config_issued_at.json"),
            command_nonces: PathBuf::from(state).join("command_nonces.json"),
        }
    }
}
