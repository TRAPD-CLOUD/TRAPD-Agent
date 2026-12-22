//! Requests to the trust service and its answers.
//!
//! The agent passes on what it received; it never tells the service what to
//! store. A length-prefixed JSON frame each way, one request per connection.

use std::io::{Read, Write};

use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::{record::PolicyConflict, time::TimeView};
use crate::commands::WireCommand;

/// A config response is at most 4 MiB on the wire.
pub const MAX_REQUEST_BYTES: u32 = 6 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: u32 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Also creates the record on first contact.
    Status {},
    /// Commands whose execution was confirmed but never finished.
    OpenCommands {},
    /// Nonce for the next heartbeat.
    NewTimeNonce {},
    SignedTime {
        envelope: Value,
    },
    Config {
        wire: Value,
    },
    /// `last_try`: refuse instead of asking for a newer signed time.
    Command {
        wire: Box<WireCommand>,
        last_try: bool,
    },
    Finish {
        command_id: Uuid,
        interrupted: bool,
    },
}

/// What the heartbeat reports (contract §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustReport {
    pub control_epoch: u64,
    pub revision: u64,
    pub content_sha256: String,
    pub membership_epoch: u64,
    pub trust_generation: u64,
    pub counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<PolicyConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Absent until a policy statement was accepted. Its presence is the
    /// switch to the strict rules.
    pub report: Option<TrustReport>,
    pub time: TimeView,
    /// Monotonic clock at which `time` was taken.
    pub boot_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ConfigOutcome {
    /// Committed; apply it now.
    Accepted {},
    /// Exactly the committed config again.
    AlreadyApplied {},
    Refused {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum CommandOutcome {
    /// Consumed durably; execute it, once, now. `now` is the effective time
    /// the command was judged at.
    Execute { now: i64 },
    /// Needs a signed time newer than its issue time. Not consumed.
    NeedsTime {},
    Refused {
        reason: String,
        command_id: Option<Uuid>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCommand {
    pub command_id: Uuid,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Done,
    OpenCommands(Vec<OpenCommand>),
    TimeNonce(Option<String>),
    Config(ConfigOutcome),
    Command(CommandOutcome),
    /// Nothing was decided or changed. For the local log only.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// Absent when the record itself is unavailable.
    pub status: Option<Status>,
    pub answer: Answer,
}

pub fn write_frame(to: &mut impl Write, value: &impl Serialize, max: u32) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let len = u32::try_from(bytes.len()).context("frame too large")?;
    ensure!(len <= max, "frame too large");
    to.write_all(&len.to_be_bytes())?;
    to.write_all(&bytes)?;
    to.flush()?;
    Ok(())
}

pub fn read_frame<T: DeserializeOwned>(from: &mut impl Read, max: u32) -> Result<T> {
    let mut len = [0u8; 4];
    from.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);
    ensure!(len <= max, "frame too large");
    // Grows with what really arrives, not with what the peer announces.
    let mut bytes = Vec::new();
    from.take(u64::from(len)).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == len as usize, "truncated frame");
    serde_json::from_slice(&bytes).context("malformed frame")
}
