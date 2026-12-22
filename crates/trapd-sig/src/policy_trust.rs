//! Policy and trust wire contract (B-0041, B-0038, B-0028 §11): the types the
//! console, the signer and the agent share, the canonical content hash, and the
//! decisions on them as pure functions.
//!
//! Nothing here does I/O or reads a clock. The caller (the agent's privileged
//! trust helper) owns the stored state, passes it in and commits the result.
//!
//! Every type refuses unknown fields: a field this build does not know could
//! change the meaning of a security decision, so it is an error, not a detail.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::delegation::{decode_parts, root_policy};
use crate::{
    claimed_issued_at, Context, Error, Identity, PublicKeyPart, RootSet, SignedEnvelope,
    TrustStore, TrustedKey, Verified, Verifier, VerifierPolicy, ROOT_ALGS,
};

/// `v` of every object in this module.
pub const FORMAT_VERSION: u64 = 1;
/// Largest integer that JavaScript and Rust represent identically.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Upper bound of a recovery authorisation's lifetime.
pub const MAX_RECOVERY_LIFETIME_SECS: i64 = 15 * 60;
/// Upper bound of an agent recovery key delegation's lifetime.
pub const MAX_RECOVERY_DELEGATION_LIFETIME_SECS: i64 = 90 * 24 * 3600;

// ── Canonical content hash (contract §2) ────────────────────────────────────

/// Why a value has no canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalError {
    NonAsciiKey,
    /// A fraction, an exponent, `-0` or an integer outside ±(2^53 − 1).
    Number,
}

impl std::fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CanonicalError::NonAsciiKey => "object key is not ASCII",
            CanonicalError::Number => "number is not a safe integer",
        })
    }
}
impl std::error::Error for CanonicalError {}

fn write_string(s: &str, out: &mut String) {
    use std::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                // Writing to a String cannot fail.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::String(s) => write_string(s, out),
        Value::Number(n) => {
            // serde_json keeps `1.0`, `1e2` and `-0` as floats, so exactly the
            // integer spellings reach the two integer accessors.
            let safe = match (n.as_u64(), n.as_i64()) {
                (Some(u), _) => u <= MAX_SAFE_INTEGER,
                (None, Some(i)) => i.unsigned_abs() <= MAX_SAFE_INTEGER,
                (None, None) => false,
            };
            if !safe {
                return Err(CanonicalError::Number);
            }
            out.push_str(&n.to_string());
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Sorted here rather than relying on the map type: the
            // `preserve_order` feature of serde_json would change its order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if !key.is_ascii() {
                    return Err(CanonicalError::NonAsciiKey);
                }
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_canonical(&map[key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The canonical text of a JSON value (contract §2).
pub fn canonical_text(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

/// `content_sha256` of a `config` object: lowercase hex SHA-256 over its
/// canonical text.
pub fn content_sha256(config: &Value) -> Result<String, CanonicalError> {
    let digest = Sha256::digest(canonical_text(config)?.as_bytes());
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

// ── Shared field shapes ─────────────────────────────────────────────────────

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 32 lowercase hex characters (time nonce, recovery nonce, challenge value).
pub fn is_nonce(s: &str) -> bool {
    lower_hex(s, 32)
}

/// Lowercase hyphenated UUID, the only spelling the identifiers are compared in.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn is_counter(n: u64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&n)
}

/// Shape check after decoding; an ill-formed object is never evaluated.
fn shape(ok: bool, what: &'static str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

// ── Policy statement (contract §3) ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    pub v: u64,
    pub installation_id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub control_epoch: u64,
    pub revision: u64,
    pub membership_epoch: u64,
    pub trust_generation: u64,
    pub content_sha256: String,
}

impl PolicyStatement {
    pub fn parse(v: &Value) -> Result<Self, Error> {
        let s: Self =
            serde_json::from_value(v.clone()).map_err(|_| Error::Malformed("policy statement"))?;
        shape(
            s.v == FORMAT_VERSION
                && is_uuid(&s.installation_id)
                && is_uuid(&s.tenant_id)
                && !s.agent_id.is_empty()
                && [
                    s.control_epoch,
                    s.revision,
                    s.membership_epoch,
                    s.trust_generation,
                ]
                .into_iter()
                .all(is_counter)
                && lower_hex(&s.content_sha256, 64),
            "policy statement",
        )?;
        Ok(s)
    }

    /// Ordering key: control epoch first, then revision.
    pub fn tuple(&self) -> (u64, u64) {
        (self.control_epoch, self.revision)
    }
}

/// What a policy statement leads to when it is not refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Exactly the accepted statement again: nothing changes.
    AlreadyApplied,
    /// Newer: commit tuple, hash, content and epoch in one record, then apply.
    Accept,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyRefusal {
    ContentMismatch,
    ScopeMismatch,
    TrustGenerationMismatch,
    Stale,
    Conflict,
    MembershipEpochRollback,
}

impl PolicyRefusal {
    /// Contract code. Never rename one.
    pub fn code(self) -> &'static str {
        match self {
            PolicyRefusal::ContentMismatch => "policy_content_mismatch",
            PolicyRefusal::ScopeMismatch => "policy_scope_mismatch",
            PolicyRefusal::TrustGenerationMismatch => "trust_generation_mismatch",
            PolicyRefusal::Stale => "policy_stale",
            PolicyRefusal::Conflict => "trust_conflict",
            PolicyRefusal::MembershipEpochRollback => "membership_epoch_rollback",
        }
    }
}

/// The agent's decision on a statement, rows in contract order (first match
/// wins). `stored` is the statement accepted last, with the trust generation
/// currently in force (a recovery raises it there); it also pins installation
/// and tenant. `config_sha256` is the hash of the config actually received.
pub fn admit_policy_statement(
    stored: Option<&PolicyStatement>,
    agent_id: &str,
    offered: &PolicyStatement,
    config_sha256: &str,
) -> Result<Admission, PolicyRefusal> {
    if offered.content_sha256 != config_sha256 {
        return Err(PolicyRefusal::ContentMismatch);
    }
    if offered.agent_id != agent_id {
        return Err(PolicyRefusal::ScopeMismatch);
    }
    let Some(stored) = stored else {
        // The first statement pins installation, tenant and trust generation.
        return Ok(Admission::Accept);
    };
    if offered.installation_id != stored.installation_id || offered.tenant_id != stored.tenant_id {
        return Err(PolicyRefusal::ScopeMismatch);
    }
    if offered.trust_generation != stored.trust_generation {
        return Err(PolicyRefusal::TrustGenerationMismatch);
    }
    match offered.tuple().cmp(&stored.tuple()) {
        std::cmp::Ordering::Less => Err(PolicyRefusal::Stale),
        std::cmp::Ordering::Equal => {
            if offered.content_sha256 == stored.content_sha256
                && offered.membership_epoch == stored.membership_epoch
            {
                Ok(Admission::AlreadyApplied)
            } else {
                Err(PolicyRefusal::Conflict)
            }
        }
        std::cmp::Ordering::Greater if offered.membership_epoch < stored.membership_epoch => {
            Err(PolicyRefusal::MembershipEpochRollback)
        }
        std::cmp::Ordering::Greater => Ok(Admission::Accept),
    }
}

// ── Command binding (contract §4) ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBinding {
    pub v: u64,
    pub installation_id: String,
    pub control_epoch: u64,
    pub membership_epoch: u64,
    pub trust_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingRefusal {
    /// No binding although a statement was accepted.
    Missing,
    /// A binding that is not a well-formed v1 object.
    Invalid,
    EpochMismatch,
    TrustGeneration,
}

impl BindingRefusal {
    pub fn code(self) -> &'static str {
        match self {
            BindingRefusal::Missing => "rejected_binding_missing",
            BindingRefusal::Invalid => "rejected_binding_invalid",
            BindingRefusal::EpochMismatch => "rejected_epoch_mismatch",
            BindingRefusal::TrustGeneration => "rejected_trust_generation",
        }
    }
}

/// Check the raw `binding` of a command against the accepted statement.
/// Without one there is nothing to compare with, so a binding is ignored.
pub fn check_binding(
    stored: Option<&PolicyStatement>,
    binding: Option<&Value>,
) -> Result<(), BindingRefusal> {
    let Some(stored) = stored else {
        return Ok(());
    };
    let binding = binding.ok_or(BindingRefusal::Missing)?;
    let b: CommandBinding =
        serde_json::from_value(binding.clone()).map_err(|_| BindingRefusal::Invalid)?;
    if b.v != FORMAT_VERSION {
        return Err(BindingRefusal::Invalid);
    }
    if b.installation_id != stored.installation_id
        || b.control_epoch != stored.control_epoch
        || b.membership_epoch != stored.membership_epoch
    {
        return Err(BindingRefusal::EpochMismatch);
    }
    if b.trust_generation != stored.trust_generation {
        return Err(BindingRefusal::TrustGeneration);
    }
    Ok(())
}

// ── Signed time (contract §5) ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeStatement {
    pub v: u64,
    pub installation_id: String,
    pub agent_id: String,
    pub nonce: String,
    /// The signer's clock, Unix seconds.
    pub server_time: i64,
}

/// Verify a signed time response: signature by a control key, scope, own
/// identifiers and the nonce of the outstanding request. The caller drops that
/// nonce whatever the outcome, so each request is answered at most once.
///
/// The envelope is checked at the time it claims, not at the local wall clock:
/// a clock that is far behind is exactly what the response has to repair, and
/// freshness comes from the nonce.
pub fn verify_time(
    env: &SignedEnvelope,
    verifier: &Verifier,
    installation_id: &str,
    outstanding_nonce: &str,
) -> Result<TimeStatement, Error> {
    let at = claimed_issued_at(env).ok_or(Error::Malformed("time statement"))?;
    let t: TimeStatement = verifier.verify(env, Context::Time, at)?.payload_as()?;
    shape(
        t.v == FORMAT_VERSION
            && is_nonce(&t.nonce)
            && (0..=MAX_SAFE_INTEGER as i64).contains(&t.server_time),
        "time statement",
    )?;
    if t.agent_id != verifier.identity().agent_id {
        return Err(Error::ScopeMismatch("agent"));
    }
    if t.installation_id != installation_id {
        return Err(Error::ScopeMismatch("installation"));
    }
    if t.nonce != outstanding_nonce {
        return Err(Error::ScopeMismatch("time nonce"));
    }
    Ok(t)
}

// ── Recovery (contract §7) ──────────────────────────────────────────────────

/// `role` of the only delegation this module accepts.
pub const RECOVERY_ROLE: &str = "agent_recovery";

/// The explicit allow-list of recovery actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPurpose {
    Deisolate,
    RaiseTrustGeneration,
}

impl RecoveryPurpose {
    pub const ALL: [Self; 2] = [Self::Deisolate, Self::RaiseTrustGeneration];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            RecoveryPurpose::Deisolate => "deisolate",
            RecoveryPurpose::RaiseTrustGeneration => "raise_trust_generation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryDelegation {
    pub v: u64,
    pub role: String,
    pub installation_id: String,
    pub tenant_id: String,
    pub epoch: u64,
    pub not_before: i64,
    pub not_after: i64,
    pub purposes: Vec<RecoveryPurpose>,
    pub key: Vec<PublicKeyPart>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeAnswer {
    pub counter: u64,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAuthorization {
    pub v: u64,
    pub installation_id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub control_epoch: u64,
    pub membership_epoch: u64,
    pub trust_generation: u64,
    pub nonce: String,
    pub action: RecoveryPurpose,
    pub target: String,
    pub parameters: Value,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<ChallengeAnswer>,
}

/// A recovery message as delivered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryMessage {
    pub delegation: SignedEnvelope,
    pub authorization: SignedEnvelope,
}

/// A recovery action with its parameters checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryAction {
    Deisolate {},
    RaiseTrustGeneration { new_trust_generation: u64 },
}

impl RecoveryAction {
    pub fn purpose(&self) -> RecoveryPurpose {
        match self {
            RecoveryAction::Deisolate {} => RecoveryPurpose::Deisolate,
            RecoveryAction::RaiseTrustGeneration { .. } => RecoveryPurpose::RaiseTrustGeneration,
        }
    }

    fn parse(purpose: RecoveryPurpose, parameters: &Value) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct None_ {}
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raise {
            new_trust_generation: u64,
        }
        if !parameters.is_object() {
            return None;
        }
        match purpose {
            RecoveryPurpose::Deisolate => serde_json::from_value::<None_>(parameters.clone())
                .ok()
                .map(|_| RecoveryAction::Deisolate {}),
            RecoveryPurpose::RaiseTrustGeneration => {
                serde_json::from_value::<Raise>(parameters.clone())
                    .ok()
                    .map(|p| RecoveryAction::RaiseTrustGeneration {
                        new_trust_generation: p.new_trust_generation,
                    })
            }
        }
    }
}

/// The challenge the agent stored for one intended action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredChallenge {
    pub counter: u64,
    pub value: String,
    pub action: RecoveryAction,
}

/// The recovery key accepted last (B-0020 4a: epoch and key belong together).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedDelegation {
    pub epoch: u64,
    pub key_id: String,
}

/// What the endpoint knows about time when it evaluates a recovery message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryTime {
    /// `max(wall clock, lower bound)`, Unix seconds.
    pub effective: i64,
    /// Trusted lower bound, if there is one.
    pub lower_bound: Option<i64>,
    /// Server time of the current fresh signed response, if time is certain.
    pub fresh_signed: Option<i64>,
}

/// The agent state a recovery message is checked against.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryState<'a> {
    /// Identity for the envelope scope check; carries the agent id.
    pub identity: &'a Identity,
    pub accepted: &'a PolicyStatement,
    pub counter: u64,
    pub open_challenge: Option<&'a StoredChallenge>,
    pub delegation: Option<&'a AcceptedDelegation>,
    pub time: RecoveryTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryRefusal {
    /// Signature, envelope or shape.
    Envelope(Error),
    /// Installation, tenant, agent or target is not ours.
    Scope,
    /// Delegation outside its validity, or longer than 90 days.
    DelegationValidity,
    /// A lower delegation epoch than the accepted one.
    DelegationEpoch,
    /// The accepted delegation epoch again, with another key (B-0020 4a).
    DelegationConflict,
    /// The delegation does not cover the action.
    Purpose,
    EpochMismatch,
    TrustGeneration,
    Parameters,
    Expired,
    /// Online recovery without a signed time newer than its issue time.
    TimeUncertain,
    /// No, another or an outdated challenge.
    Challenge,
}

impl RecoveryRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            RecoveryRefusal::Envelope(e) => e.code(),
            RecoveryRefusal::Scope => "recovery_scope_mismatch",
            RecoveryRefusal::DelegationValidity => "recovery_delegation_not_valid",
            RecoveryRefusal::DelegationEpoch => "recovery_delegation_stale",
            RecoveryRefusal::DelegationConflict => "trust_conflict",
            RecoveryRefusal::Purpose => "recovery_purpose_not_delegated",
            RecoveryRefusal::EpochMismatch => "rejected_epoch_mismatch",
            RecoveryRefusal::TrustGeneration => "rejected_trust_generation",
            RecoveryRefusal::Parameters => "recovery_parameters_invalid",
            RecoveryRefusal::Expired => "recovery_expired",
            RecoveryRefusal::TimeUncertain => "rejected_time_uncertain",
            RecoveryRefusal::Challenge => "recovery_challenge_mismatch",
        }
    }
}

impl From<Error> for RecoveryRefusal {
    fn from(e: Error) -> Self {
        RecoveryRefusal::Envelope(e)
    }
}

/// A recovery message that passed every check. The caller commits the nonce,
/// the delegation and the consumed challenge before it acts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecovery {
    pub action: RecoveryAction,
    pub nonce: String,
    pub delegation: AcceptedDelegation,
    pub offline: bool,
    pub expires_at: i64,
}

fn verify_delegation(
    env: &SignedEnvelope,
    root: &RootSet,
    state: &RecoveryState<'_>,
    issued_at: i64,
    offline: bool,
) -> Result<(RecoveryDelegation, TrustedKey), RecoveryRefusal> {
    // The envelope is evaluated at the time it claims; its validity window is
    // checked below against what the endpoint really knows about time.
    let at = claimed_issued_at(env).ok_or(Error::Malformed("recovery delegation"))?;
    let verified: Verified = Verifier::new(
        root.trust_store().clone(),
        root_policy(),
        state.identity.clone(),
    )
    .verify(env, Context::RecoveryDelegation, at)?;
    if let Some(missing) = ROOT_ALGS.iter().find(|a| !verified.algorithms.contains(a)) {
        return Err(Error::MissingSignature(*missing).into());
    }
    let d: RecoveryDelegation = verified.payload_as()?;
    let mut purposes = d.purposes.clone();
    purposes.sort_unstable();
    purposes.dedup();
    shape(
        d.v == FORMAT_VERSION
            && d.role == RECOVERY_ROLE
            && is_counter(d.epoch)
            && !purposes.is_empty()
            && purposes.len() == d.purposes.len()
            // One window, stated twice: envelope and payload must agree.
            && verified.issued_at == d.not_before
            && verified.expires_at == Some(d.not_after),
        "recovery delegation",
    )?;
    if d.installation_id != state.accepted.installation_id
        || d.tenant_id != state.accepted.tenant_id
    {
        return Err(RecoveryRefusal::Scope);
    }
    let window = d.not_before..d.not_after;
    // Offline the wall clock is no evidence in either direction; only the
    // signed lower bound can prove that a delegation is over.
    let now_ok = if offline {
        state.time.lower_bound.is_none_or(|b| b < d.not_after)
    } else {
        window.contains(&state.time.effective)
    };
    if !now_ok || !window.contains(&issued_at) {
        return Err(RecoveryRefusal::DelegationValidity);
    }
    let key = TrustedKey::new(decode_parts(&d.key)?, [Context::Recovery], None)?;
    if let Some(known) = state.delegation {
        if d.epoch < known.epoch {
            return Err(RecoveryRefusal::DelegationEpoch);
        }
        if d.epoch == known.epoch && key.key_id() != known.key_id {
            return Err(RecoveryRefusal::DelegationConflict);
        }
    }
    Ok((d, key))
}

/// Verify a recovery message against the pinned installation root and the
/// agent's trust state. Pure: neither replay (the nonce) nor the commit is
/// handled here.
///
/// `control_policy` is the agent's current verifier policy: a raised control
/// epoch requires both algorithms here too. Independent of it, every algorithm
/// the delegated key has must have signed, so no part can be stripped.
pub fn verify_recovery(
    msg: &RecoveryMessage,
    root: &RootSet,
    control_policy: &VerifierPolicy,
    state: &RecoveryState<'_>,
) -> Result<VerifiedRecovery, RecoveryRefusal> {
    if root.is_empty() {
        return Err(Error::UnknownKey.into());
    }
    // Unverified, only to select the evaluation time of the delegation; the
    // verified payload is compared with it below.
    let issued_at =
        claimed_issued_at(&msg.authorization).ok_or(Error::Malformed("recovery authorization"))?;
    let claimed_offline = claims_challenge(&msg.authorization);
    let (delegation, key) =
        verify_delegation(&msg.delegation, root, state, issued_at, claimed_offline)?;

    let key_id = key.key_id().to_string();
    let key_algs: Vec<_> = key.algorithms().collect();
    let mut trust = TrustStore::new();
    trust.insert(key);
    let verified = Verifier::new(trust, control_policy.clone(), state.identity.clone()).verify(
        &msg.authorization,
        Context::Recovery,
        issued_at,
    )?;
    if let Some(missing) = key_algs.iter().find(|a| !verified.algorithms.contains(a)) {
        return Err(Error::MissingSignature(*missing).into());
    }
    let a: RecoveryAuthorization = verified.payload_as()?;
    shape(
        a.v == FORMAT_VERSION
            && is_nonce(&a.nonce)
            && a.challenge.as_ref().is_none_or(|c| is_nonce(&c.value))
            && a.challenge.is_some() == claimed_offline
            && verified.issued_at == a.issued_at
            && verified.expires_at == Some(a.expires_at)
            && a.expires_at > a.issued_at
            && a.expires_at - a.issued_at <= MAX_RECOVERY_LIFETIME_SECS,
        "recovery authorization",
    )?;
    let own = state.accepted;
    if a.installation_id != own.installation_id
        || a.tenant_id != own.tenant_id
        || a.agent_id != state.identity.agent_id
        || a.target != a.agent_id
    {
        return Err(RecoveryRefusal::Scope);
    }
    if !delegation.purposes.contains(&a.action) {
        return Err(RecoveryRefusal::Purpose);
    }
    if a.control_epoch != own.control_epoch || a.membership_epoch != own.membership_epoch {
        return Err(RecoveryRefusal::EpochMismatch);
    }
    if a.trust_generation != own.trust_generation {
        return Err(RecoveryRefusal::TrustGeneration);
    }
    let action =
        RecoveryAction::parse(a.action, &a.parameters).ok_or(RecoveryRefusal::Parameters)?;
    if let RecoveryAction::RaiseTrustGeneration {
        new_trust_generation,
    } = action
    {
        if !is_counter(new_trust_generation) || new_trust_generation != own.trust_generation + 1 {
            return Err(RecoveryRefusal::Parameters);
        }
    }
    match &a.challenge {
        Some(answer) => {
            let open = state.open_challenge.ok_or(RecoveryRefusal::Challenge)?;
            if open.counter != state.counter
                || answer.counter != open.counter
                || answer.value != open.value
                || action != open.action
            {
                return Err(RecoveryRefusal::Challenge);
            }
        }
        None => {
            if state.time.fresh_signed.is_none_or(|t| t <= a.issued_at) {
                return Err(RecoveryRefusal::TimeUncertain);
            }
            if a.expires_at <= state.time.effective {
                return Err(RecoveryRefusal::Expired);
            }
        }
    }
    Ok(VerifiedRecovery {
        action,
        nonce: a.nonce,
        delegation: AcceptedDelegation {
            epoch: delegation.epoch,
            key_id,
        },
        offline: claimed_offline,
        expires_at: a.expires_at,
    })
}

/// Whether the (unverified) payload carries a challenge answer.
fn claims_challenge(env: &SignedEnvelope) -> bool {
    crate::alg::b64_decode(&env.protected, "protected")
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v.pointer("/payload/challenge").is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const INST: &str = "11111111-1111-4111-8111-111111111111";
    const TENANT: &str = "22222222-2222-4222-8222-222222222222";
    const OTHER: &str = "33333333-3333-4333-8333-333333333333";
    const AGENT: &str = "agent_1";

    fn hash(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn stmt(epoch: u64, rev: u64, member: u64, gen: u64, h: char) -> PolicyStatement {
        PolicyStatement {
            v: 1,
            installation_id: INST.into(),
            tenant_id: TENANT.into(),
            agent_id: AGENT.into(),
            control_epoch: epoch,
            revision: rev,
            membership_epoch: member,
            trust_generation: gen,
            content_sha256: hash(h),
        }
    }

    fn admit(
        stored: &PolicyStatement,
        offered: &PolicyStatement,
    ) -> Result<Admission, PolicyRefusal> {
        admit_policy_statement(Some(stored), AGENT, offered, &offered.content_sha256)
    }

    #[test]
    fn every_contract_row_of_the_policy_decision() {
        let s = stmt(2, 7, 3, 4, 'a');
        // Row 1 wins over everything else, here a foreign agent.
        let mut foreign = s.clone();
        foreign.agent_id = "agent_2".into();
        assert_eq!(
            admit_policy_statement(Some(&s), AGENT, &foreign, &hash('b')),
            Err(PolicyRefusal::ContentMismatch)
        );
        assert_eq!(admit(&s, &foreign), Err(PolicyRefusal::ScopeMismatch));
        for f in [
            |p: &mut PolicyStatement| p.installation_id = OTHER.into(),
            |p: &mut PolicyStatement| p.tenant_id = OTHER.into(),
        ] {
            let mut p = stmt(9, 9, 9, 9, 'a');
            f(&mut p);
            assert_eq!(admit(&s, &p), Err(PolicyRefusal::ScopeMismatch));
        }
        // A wrong generation beats staleness, in both directions.
        for gen in [3, 5] {
            assert_eq!(
                admit(&s, &stmt(1, 1, 3, gen, 'a')),
                Err(PolicyRefusal::TrustGenerationMismatch)
            );
            assert_eq!(
                admit(&s, &stmt(9, 9, 9, gen, 'a')),
                Err(PolicyRefusal::TrustGenerationMismatch)
            );
        }
        assert_eq!(admit(&s, &stmt(2, 6, 9, 4, 'a')), Err(PolicyRefusal::Stale));
        assert_eq!(
            admit(&s, &stmt(1, 99, 3, 4, 'a')),
            Err(PolicyRefusal::Stale)
        );
        assert_eq!(admit(&s, &s), Ok(Admission::AlreadyApplied));
        assert_eq!(
            admit(&s, &stmt(2, 7, 3, 4, 'b')),
            Err(PolicyRefusal::Conflict)
        );
        assert_eq!(
            admit(&s, &stmt(2, 7, 4, 4, 'a')),
            Err(PolicyRefusal::Conflict)
        );
        assert_eq!(
            admit(&s, &stmt(2, 8, 2, 4, 'a')),
            Err(PolicyRefusal::MembershipEpochRollback)
        );
        assert_eq!(admit(&s, &stmt(2, 8, 3, 4, 'b')), Ok(Admission::Accept));
        // A new control epoch restarts the revision.
        assert_eq!(admit(&s, &stmt(3, 1, 3, 4, 'b')), Ok(Admission::Accept));
        // First statement: whatever generation it names is adopted.
        let first = stmt(5, 5, 5, 5, 'c');
        assert_eq!(
            admit_policy_statement(None, AGENT, &first, &first.content_sha256),
            Ok(Admission::Accept)
        );
        assert_eq!(
            admit_policy_statement(None, "agent_2", &first, &first.content_sha256),
            Err(PolicyRefusal::ScopeMismatch)
        );
    }

    #[test]
    fn statements_and_bindings_are_strict() {
        let good = serde_json::to_value(stmt(1, 1, 1, 1, 'a')).unwrap();
        assert!(PolicyStatement::parse(&good).is_ok());
        for (key, value) in [
            ("extra", json!(1)),
            ("v", json!(2)),
            ("control_epoch", json!(0)),
            ("revision", json!(0)),
            ("revision", json!(MAX_SAFE_INTEGER + 1)),
            ("membership_epoch", json!(-1)),
            ("trust_generation", json!(1.5)),
            ("content_sha256", json!("AB")),
            ("content_sha256", json!(hash('A'))),
            (
                "installation_id",
                json!("11111111-1111-4111-8111-11111111111G"),
            ),
            ("tenant_id", json!("")),
            ("agent_id", json!("")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(PolicyStatement::parse(&bad).is_err(), "{key}");
        }
        assert!(PolicyStatement::parse(&Value::Null).is_err());

        let s = stmt(2, 7, 3, 4, 'a');
        let b = json!({"v":1,"installation_id":INST,"control_epoch":2,
                       "membership_epoch":3,"trust_generation":4});
        assert_eq!(check_binding(Some(&s), Some(&b)), Ok(()));
        // Nothing to compare with yet: even a malformed binding is ignored.
        assert_eq!(check_binding(None, None), Ok(()));
        assert_eq!(check_binding(None, Some(&json!("x"))), Ok(()));
        assert_eq!(check_binding(Some(&s), None), Err(BindingRefusal::Missing));
        for (key, value, want) in [
            (
                "installation_id",
                json!(OTHER),
                BindingRefusal::EpochMismatch,
            ),
            ("control_epoch", json!(1), BindingRefusal::EpochMismatch),
            ("control_epoch", json!(3), BindingRefusal::EpochMismatch),
            ("membership_epoch", json!(4), BindingRefusal::EpochMismatch),
            (
                "trust_generation",
                json!(3),
                BindingRefusal::TrustGeneration,
            ),
            (
                "trust_generation",
                json!(5),
                BindingRefusal::TrustGeneration,
            ),
            ("v", json!(2), BindingRefusal::Invalid),
            ("tenant_id", json!(TENANT), BindingRefusal::Invalid),
        ] {
            let mut bad = b.clone();
            bad[key] = value;
            assert_eq!(check_binding(Some(&s), Some(&bad)), Err(want), "{key}");
        }
    }

    /// Deterministic xorshift: no dependency for a few thousand cases.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    #[test]
    fn no_sequence_of_statements_ever_lowers_the_accepted_state() {
        for seed in 1..200u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut stored: Option<PolicyStatement> = None;
            for _ in 0..200 {
                let h = ['a', 'b'][rng.below(2) as usize];
                let offered = stmt(
                    1 + rng.below(4),
                    1 + rng.below(6),
                    1 + rng.below(4),
                    1 + rng.below(2),
                    h,
                );
                let out = admit_policy_statement(
                    stored.as_ref(),
                    AGENT,
                    &offered,
                    &offered.content_sha256,
                );
                if out == Ok(Admission::Accept) {
                    if let Some(s) = &stored {
                        assert!(offered.tuple() > s.tuple());
                        assert!(offered.membership_epoch >= s.membership_epoch);
                        assert_eq!(offered.trust_generation, s.trust_generation);
                    }
                    stored = Some(offered);
                } else if out == Ok(Admission::AlreadyApplied) {
                    assert_eq!(stored.as_ref(), Some(&offered));
                }
            }
        }
    }

    #[test]
    fn numbers_and_keys_without_a_canonical_form_are_refused() {
        for text in [
            "1.0",
            "1e2",
            "-0",
            "0.5",
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551616",
        ] {
            let v: Value = serde_json::from_str(&format!("{{\"a\":[{text}]}}")).unwrap();
            assert_eq!(canonical_text(&v), Err(CanonicalError::Number), "{text}");
        }
        assert_eq!(
            canonical_text(&json!({"ü": 1})),
            Err(CanonicalError::NonAsciiKey)
        );
        assert_eq!(
            canonical_text(&json!([9007199254740991u64, -9007199254740991i64, 0])).unwrap(),
            "[9007199254740991,-9007199254740991,0]"
        );
    }

    #[test]
    fn canonical_text_matches_serde_json_for_strings_and_sorts_keys() {
        let all: String = (0u32..0x250)
            .chain([0x2028, 0x2029, 0xfeff, 0x1f600])
            .filter_map(char::from_u32)
            .collect();
        assert_eq!(
            canonical_text(&json!(all)).unwrap(),
            serde_json::to_string(&all).unwrap()
        );
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"_":null,"Z":[true]},"B":""}"#).unwrap();
        assert_eq!(
            canonical_text(&v).unwrap(),
            r#"{"B":"","a":{"Z":[true],"_":null},"b":1}"#
        );
    }
}
