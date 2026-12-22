use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::alg::{b64_decode, b64_encode};
use crate::scope::check_scope;
use crate::trust::valid_key_id;
use crate::{Error, Identity, Scope, SigAlg, TrustStore, VerifierPolicy};
use crate::{CLOCK_SKEW_SECS, SIGNED_MESSAGE_PREFIX};

pub const ENVELOPE_VERSION: u64 = 2;

/// Upper bound on signature parts; no policy needs more than a few.
const MAX_SIG_PARTS: usize = 4;

/// Purpose of a signed object. The string form is part of every signed
/// message (domain separation) and must never change for a given variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Context {
    #[serde(rename = "trapd/cmd/v1")]
    Command,
    #[serde(rename = "trapd/config/v1")]
    Config,
    #[serde(rename = "trapd/update/v1")]
    UpdateDirective,
    #[serde(rename = "trapd/maint/v1")]
    Maintenance,
    #[serde(rename = "trapd/release/v1")]
    Release,
    #[serde(rename = "trapd/delegation/v1")]
    Delegation,
    #[serde(rename = "trapd/audit/v1")]
    Audit,
    /// Signed time lower bound answering one agent request (B-0041 D5).
    #[serde(rename = "trapd/time/v1")]
    Time,
    /// One recovery action for one agent, signed by a delegated agent
    /// recovery key (B-0041 D8).
    #[serde(rename = "trapd/recovery/v1")]
    Recovery,
    /// Delegation of an agent recovery key, signed by the installation root
    /// (B-0020, B-0041 D9).
    #[serde(rename = "trapd/recovery-delegation/v1")]
    RecoveryDelegation,
}

impl Context {
    pub const ALL: [Context; 10] = [
        Context::Command,
        Context::Config,
        Context::UpdateDirective,
        Context::Maintenance,
        Context::Release,
        Context::Delegation,
        Context::Audit,
        Context::Time,
        Context::Recovery,
        Context::RecoveryDelegation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Context::Command => "trapd/cmd/v1",
            Context::Config => "trapd/config/v1",
            Context::UpdateDirective => "trapd/update/v1",
            Context::Maintenance => "trapd/maint/v1",
            Context::Release => "trapd/release/v1",
            Context::Delegation => "trapd/delegation/v1",
            Context::Audit => "trapd/audit/v1",
            Context::Time => "trapd/time/v1",
            Context::Recovery => "trapd/recovery/v1",
            Context::RecoveryDelegation => "trapd/recovery-delegation/v1",
        }
    }
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One signature part on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigPart {
    /// Numeric [`SigAlg`] id. Kept as a number here so an unknown id is a
    /// clean [`Error::UnknownAlgorithm`] rather than a parse failure.
    pub alg: u64,
    /// Standard base64 of the raw signature.
    pub sig: String,
}

/// Wire form of a v2 envelope.
///
/// ```json
/// {"v":2,"key_id":"k1-…","protected":"<base64 of the exact signed JSON>",
///  "sigs":[{"alg":1,"sig":"…"},{"alg":2,"sig":"…"}]}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope {
    pub v: u64,
    /// Selects the trusted key *before* anything signed is parsed; repeated
    /// inside `protected` and compared after verification.
    pub key_id: String,
    pub protected: String,
    pub sigs: Vec<SigPart>,
}

/// The signed body (exact bytes are base64 in [`SignedEnvelope::protected`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protected {
    pub v: u64,
    pub context: Context,
    pub key_id: String,
    pub scope: Scope,
    /// Unix seconds.
    pub issued_at: i64,
    /// Unix seconds; mandatory where the context policy sets a max TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Channel payload (command envelope, config, directive, …).
    pub payload: serde_json::Value,
}

/// Result of a successful verification.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub context: Context,
    pub key_id: String,
    pub scope: Scope,
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    pub payload: serde_json::Value,
    /// Algorithms whose signatures were verified.
    pub algorithms: Vec<SigAlg>,
}

impl Verified {
    /// Decode the payload into the channel's own type.
    pub fn payload_as<T: serde::de::DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_value(self.payload.clone()).map_err(|_| Error::Malformed("payload"))
    }
}

/// The exact message every part signs.
pub(crate) fn signed_message(context: Context, key_id: &str, protected: &[u8]) -> Vec<u8> {
    let ctx = context.as_str().as_bytes();
    let mut m = Vec::with_capacity(
        SIGNED_MESSAGE_PREFIX.len() + ctx.len() + key_id.len() + protected.len() + 2,
    );
    m.extend_from_slice(SIGNED_MESSAGE_PREFIX);
    m.extend_from_slice(ctx);
    m.push(0);
    m.extend_from_slice(key_id.as_bytes());
    m.push(0);
    m.extend_from_slice(protected);
    m
}

/// The exact byte string every signature part of an envelope covers. Public
/// for offline signing (root ceremony: OpenSSL signs these bytes) and interop
/// tests; normal callers use [`crate::CompositeSigner`].
pub fn signing_input(context: Context, key_id: &str, protected: &[u8]) -> Vec<u8> {
    signed_message(context, key_id, protected)
}

impl SignedEnvelope {
    /// Assemble an envelope from detached signatures made elsewhere (offline
    /// root ceremony). Nothing is verified here; verify the result with a
    /// [`Verifier`] before publishing it.
    pub fn from_detached(key_id: String, protected: &[u8], sigs: Vec<(SigAlg, Vec<u8>)>) -> Self {
        Self::assemble(key_id, protected, sigs)
    }

    /// Build an envelope from already-produced parts (used by the signer).
    pub(crate) fn assemble(key_id: String, protected: &[u8], sigs: Vec<(SigAlg, Vec<u8>)>) -> Self {
        SignedEnvelope {
            v: ENVELOPE_VERSION,
            key_id,
            protected: b64_encode(protected),
            sigs: sigs
                .into_iter()
                .map(|(alg, sig)| SigPart {
                    alg: u64::from(alg.id()),
                    sig: b64_encode(&sig),
                })
                .collect(),
        }
    }
}

/// Verifies v2 envelopes for one agent (or any verifying party).
#[derive(Debug, Clone)]
pub struct Verifier {
    trust: TrustStore,
    policy: VerifierPolicy,
    identity: Identity,
}

impl Verifier {
    /// `policy` must already have passed [`crate::admit_policy`].
    pub fn new(trust: TrustStore, policy: VerifierPolicy, identity: Identity) -> Self {
        Verifier {
            trust,
            policy,
            identity,
        }
    }

    pub fn policy(&self) -> &VerifierPolicy {
        &self.policy
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Verify `env` for the `expected` context at `now` (unix seconds).
    ///
    /// Order: size and shape → key lookup → every signature part → only then
    /// parse `protected` → context/key binding → time → scope.
    pub fn verify(
        &self,
        env: &SignedEnvelope,
        expected: Context,
        now: i64,
    ) -> Result<Verified, Error> {
        let cp = self
            .policy
            .context(expected)
            .ok_or(Error::NoPolicyForContext(expected))?;

        if env.v != ENVELOPE_VERSION {
            return Err(Error::UnsupportedVersion(env.v));
        }
        // Bound the work before decoding (base64 expands by 4/3).
        if env.protected.len() > cp.max_protected_bytes / 3 * 4 + 4 {
            return Err(Error::TooLarge {
                limit: cp.max_protected_bytes,
            });
        }
        let protected = b64_decode(&env.protected, "protected")?;
        if protected.len() > cp.max_protected_bytes {
            return Err(Error::TooLarge {
                limit: cp.max_protected_bytes,
            });
        }
        if !valid_key_id(&env.key_id) {
            return Err(Error::Malformed("key_id"));
        }
        if env.sigs.len() > MAX_SIG_PARTS {
            return Err(Error::TooManySignatures);
        }

        let key = self.trust.get(&env.key_id).ok_or(Error::UnknownKey)?;
        if !key.allows(expected) {
            return Err(Error::KeyNotAllowedForContext(expected));
        }
        if key.not_after().is_some_and(|na| now > na) {
            return Err(Error::KeyExpired);
        }
        for alg in &cp.required_algs {
            if key.public_key(*alg).is_none() {
                return Err(Error::PolicyUnsatisfiable(*alg));
            }
        }

        // Decode parts: known algorithm, no duplicates, key has that alg.
        let mut parts: Vec<(SigAlg, Vec<u8>)> = Vec::with_capacity(env.sigs.len());
        let mut seen = BTreeSet::new();
        for p in &env.sigs {
            let alg = SigAlg::from_id(p.alg).ok_or(Error::UnknownAlgorithm(p.alg))?;
            if !seen.insert(alg) {
                return Err(Error::DuplicateSignature(alg));
            }
            if key.public_key(alg).is_none() {
                return Err(Error::UnexpectedSignature(alg));
            }
            // Length bound before decoding a possibly huge string.
            if p.sig.len() > alg.signature_len() / 3 * 4 + 4 {
                return Err(Error::BadSignature(alg));
            }
            parts.push((alg, b64_decode(&p.sig, "sig")?));
        }
        for alg in &cp.required_algs {
            if !seen.contains(alg) {
                return Err(Error::MissingSignature(*alg));
            }
        }

        // Every present part must verify (not just the required ones), so an
        // attacker cannot attach a garbage part that a later, stricter policy
        // would then trip over in a confusing way.
        let msg = signed_message(expected, &env.key_id, &protected);
        for (alg, sig) in &parts {
            let pk = key
                .public_key(*alg)
                .ok_or(Error::UnexpectedSignature(*alg))?;
            alg.verify(pk, &msg, sig)?;
        }

        // Authenticated from here on.
        let body: Protected =
            serde_json::from_slice(&protected).map_err(|_| Error::Malformed("protected json"))?;
        if body.v != ENVELOPE_VERSION {
            return Err(Error::UnsupportedVersion(body.v));
        }
        if body.context != expected {
            return Err(Error::ContextMismatch);
        }
        if body.key_id != env.key_id {
            return Err(Error::KeyIdMismatch);
        }
        if body.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Error::NotYetValid);
        }
        if let Some(exp) = body.expires_at {
            if exp <= body.issued_at {
                return Err(Error::Malformed("expires_at before issued_at"));
            }
            if exp <= now {
                return Err(Error::Expired);
            }
        }
        if let Some(max) = cp.max_ttl_secs {
            match body.expires_at {
                Some(exp) if exp - body.issued_at <= max => {}
                _ => return Err(Error::LifetimeTooLong),
            }
        }
        check_scope(
            &body.scope,
            &self.identity,
            cp.scope,
            self.policy.require_tenant_and_cell,
        )?;

        Ok(Verified {
            context: body.context,
            key_id: body.key_id,
            scope: body.scope,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            payload: body.payload,
            algorithms: parts.into_iter().map(|(a, _)| a).collect(),
        })
    }
}
