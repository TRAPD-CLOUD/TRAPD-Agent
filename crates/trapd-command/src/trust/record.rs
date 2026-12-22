//! The trust record: one JSON document per agent identity.

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use trapd_sig::policy_trust::{
    content_sha256, is_nonce, AcceptedDelegation, PolicyStatement, StoredChallenge, FORMAT_VERSION,
};
use uuid::Uuid;

use super::time::TimeAnchor;
use crate::commands::MIN_RETAINED_NONCES;

/// Consumed entries kept at most. Reaching it means thousands of commands that
/// are not provably expired; refusing further ones is safer than forgetting.
pub const MAX_CONSUMED: usize = 8192;

/// Ordering state of configs without a policy statement (`issued_at`), as
/// migrated from `config_issued_at.json`. Dropped with the first statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyConfig {
    pub issued_at: DateTime<Utc>,
    /// Absent only when migrated from the original timestamp-only record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Value>,
}

/// The accepted policy: tuple, hash, epochs and content in one place, so they
/// can never disagree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPolicy {
    /// As accepted; an authorised recovery raises `trust_generation` in here.
    pub statement: PolicyStatement,
    pub content: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConflict {
    pub control_epoch: u64,
    pub revision: u64,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumedKind {
    Command,
    Recovery,
    Challenge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumedState {
    /// Execution was confirmed; the outcome is not known yet.
    Consumed,
    Finished,
    /// The agent stopped between consumption and completion.
    Interrupted,
    /// Terminally refused. Kept so that a later replay cannot run what the
    /// backend was told did not run.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consumed {
    pub kind: ConsumedKind,
    /// 32 lowercase hex characters.
    pub nonce: String,
    /// The command id; absent for recoveries and the oldest migrated entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<Uuid>,
    /// Payload kind, to report an interrupted command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub expires_at: i64,
    pub state: ConsumedState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRecord {
    pub v: u64,
    pub agent_id: String,
    /// Raised by every consumption and every accepted statement.
    pub counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy: Option<LegacyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<AcceptedPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<PolicyConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key: Option<AcceptedDelegation>,
    pub consumed: Vec<Consumed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<StoredChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_anchor: Option<TimeAnchor>,
}

impl TrustRecord {
    pub fn new(agent_id: &str) -> Self {
        Self {
            v: FORMAT_VERSION,
            agent_id: agent_id.into(),
            counter: 0,
            legacy: None,
            accepted: None,
            conflict: None,
            recovery_key: None,
            consumed: Vec::new(),
            challenge: None,
            time_anchor: None,
        }
    }

    /// Parse and check a stored record. Any doubt is an error: a record that
    /// cannot be trusted must never be treated as an empty one.
    pub fn decode(bytes: &[u8], agent_id: &str) -> Result<Self> {
        let record: Self = serde_json::from_slice(bytes).context("trust record is corrupt")?;
        ensure!(
            record.v == FORMAT_VERSION,
            "trust record has an unknown format"
        );
        ensure!(
            record.agent_id == agent_id,
            "trust record belongs to another agent"
        );
        ensure!(
            record.consumed.iter().all(|c| is_nonce(&c.nonce)),
            "trust record is corrupt"
        );
        if let Some(accepted) = &record.accepted {
            let s = PolicyStatement::parse(&serde_json::to_value(&accepted.statement)?)
                .map_err(|_| anyhow::anyhow!("trust record holds an invalid statement"))?;
            ensure!(
                s.agent_id == agent_id
                    && content_sha256(&accepted.content).is_ok_and(|h| h == s.content_sha256),
                "trust record content does not match its hash"
            );
        }
        Ok(record)
    }

    pub fn statement(&self) -> Option<&PolicyStatement> {
        self.accepted.as_ref().map(|a| &a.statement)
    }

    /// The config in force according to this record.
    pub fn config(&self) -> Option<&Value> {
        match (&self.accepted, &self.legacy) {
            (Some(a), _) => Some(&a.content),
            (None, Some(l)) => l.config.as_ref(),
            (None, None) => None,
        }
    }

    pub fn is_consumed(&self, nonce: &str, action_id: Option<Uuid>) -> bool {
        self.consumed
            .iter()
            .any(|c| c.nonce == nonce || (action_id.is_some() && c.action_id == action_id))
    }

    /// Record `entry` and raise the counter. `proven_now` is the time that is
    /// allowed to expire old entries; `None` expires nothing.
    ///
    /// Entries survive their expiry while they are among the most recent
    /// [`MIN_RETAINED_NONCES`], so one manipulated clock cannot empty the
    /// list, and as long as their outcome is unknown.
    pub fn consume(&mut self, entry: Consumed, proven_now: Option<i64>) -> Result<()> {
        ensure!(
            !self.is_consumed(&entry.nonce, entry.action_id),
            "already consumed"
        );
        let droppable = |c: &Consumed| {
            c.state != ConsumedState::Consumed && proven_now.is_some_and(|now| c.expires_at <= now)
        };
        let expired = self.consumed.iter().filter(|c| droppable(c)).count();
        let live = self.consumed.len() - expired;
        let mut drop = expired.saturating_sub(MIN_RETAINED_NONCES.saturating_sub(live));
        self.consumed.retain(|c| {
            if drop > 0 && droppable(c) {
                drop -= 1;
                false
            } else {
                true
            }
        });
        ensure!(
            self.consumed.len() < MAX_CONSUMED,
            "replay state is full; refusing to forget unexpired entries"
        );
        self.consumed.push(entry);
        self.raise_counter()
    }

    pub fn raise_counter(&mut self) -> Result<()> {
        self.counter = self
            .counter
            .checked_add(1)
            .context("trust counter overflow")?;
        Ok(())
    }
}
