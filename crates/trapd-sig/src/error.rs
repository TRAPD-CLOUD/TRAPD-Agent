use std::fmt;

use crate::{Context, SigAlg};

/// Why an envelope, key or policy was refused. The variants are stable so a
/// caller can map them to audit reasons; none of them carries secret data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Outer or protected structure is not valid JSON / base64 / shape.
    Malformed(&'static str),
    /// Envelope version is not 2.
    UnsupportedVersion(u64),
    /// A signature part names an algorithm id this build does not know.
    UnknownAlgorithm(u64),
    /// The algorithm is known but this build cannot verify it (feature off).
    AlgorithmUnavailable(SigAlg),
    /// Protected bytes exceed the context's size limit.
    TooLarge { limit: usize },
    /// More signature parts than any policy can require.
    TooManySignatures,
    /// The same algorithm appears twice.
    DuplicateSignature(SigAlg),
    /// No trusted key has this id.
    UnknownKey,
    /// The key exists but is not trusted for this context.
    KeyNotAllowedForContext(Context),
    /// The key's validity ended.
    KeyExpired,
    /// The policy requires an algorithm the key does not have.
    PolicyUnsatisfiable(SigAlg),
    /// A required signature part is missing.
    MissingSignature(SigAlg),
    /// A part names an algorithm the key has no public key for.
    UnexpectedSignature(SigAlg),
    /// A part failed cryptographic verification.
    BadSignature(SigAlg),
    /// Protected `context` differs from what the caller expected.
    ContextMismatch,
    /// Protected `key_id` differs from the outer one.
    KeyIdMismatch,
    /// No policy for this context.
    NoPolicyForContext(Context),
    /// `issued_at` lies in the future beyond the allowed skew.
    NotYetValid,
    /// `expires_at` has passed.
    Expired,
    /// Lifetime missing or longer than the context allows.
    LifetimeTooLong,
    /// Scope does not address this agent / cell / tenant / project.
    ScopeMismatch(&'static str),
    /// A policy with a lower epoch than the persisted one was offered.
    EpochDowngrade { offered: u64, current: u64 },
    /// Persisting the epoch failed (fail closed).
    EpochStore(String),
    /// Key material could not be loaded or used for signing.
    Key(&'static str),
}

impl Error {
    /// Stable, language-neutral code (used by the golden vectors and for
    /// audit events). Never rename a code.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Malformed(_) => "malformed",
            Error::UnsupportedVersion(_) => "unsupported_version",
            Error::UnknownAlgorithm(_) => "unknown_algorithm",
            Error::AlgorithmUnavailable(_) => "algorithm_unavailable",
            Error::TooLarge { .. } => "too_large",
            Error::TooManySignatures => "too_many_signatures",
            Error::DuplicateSignature(_) => "duplicate_signature",
            Error::UnknownKey => "unknown_key",
            Error::KeyNotAllowedForContext(_) => "key_not_allowed_for_context",
            Error::KeyExpired => "key_expired",
            Error::PolicyUnsatisfiable(_) => "policy_unsatisfiable",
            Error::MissingSignature(_) => "missing_signature",
            Error::UnexpectedSignature(_) => "unexpected_signature",
            Error::BadSignature(_) => "bad_signature",
            Error::ContextMismatch => "context_mismatch",
            Error::KeyIdMismatch => "key_id_mismatch",
            Error::NoPolicyForContext(_) => "no_policy_for_context",
            Error::NotYetValid => "not_yet_valid",
            Error::Expired => "expired",
            Error::LifetimeTooLong => "lifetime_too_long",
            Error::ScopeMismatch(_) => "scope_mismatch",
            Error::EpochDowngrade { .. } => "epoch_downgrade",
            Error::EpochStore(_) => "epoch_store",
            Error::Key(_) => "key",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(w) => write!(f, "malformed envelope ({w})"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported envelope version {v}"),
            Error::UnknownAlgorithm(id) => write!(f, "unknown signature algorithm id {id}"),
            Error::AlgorithmUnavailable(a) => {
                write!(f, "algorithm {a} not available in this build")
            }
            Error::TooLarge { limit } => write!(f, "protected payload exceeds {limit} bytes"),
            Error::TooManySignatures => f.write_str("too many signature parts"),
            Error::DuplicateSignature(a) => write!(f, "duplicate {a} signature part"),
            Error::UnknownKey => f.write_str("signing key is not trusted"),
            Error::KeyNotAllowedForContext(c) => write!(f, "key is not trusted for {c}"),
            Error::KeyExpired => f.write_str("signing key has expired"),
            Error::PolicyUnsatisfiable(a) => write!(f, "policy requires {a}, key has none"),
            Error::MissingSignature(a) => write!(f, "required {a} signature missing"),
            Error::UnexpectedSignature(a) => write!(f, "{a} signature without a trusted {a} key"),
            Error::BadSignature(a) => write!(f, "{a} signature invalid"),
            Error::ContextMismatch => f.write_str("envelope context does not match"),
            Error::KeyIdMismatch => f.write_str("protected key_id does not match"),
            Error::NoPolicyForContext(c) => write!(f, "no verifier policy for {c}"),
            Error::NotYetValid => f.write_str("envelope issued in the future"),
            Error::Expired => f.write_str("envelope expired"),
            Error::LifetimeTooLong => f.write_str("envelope lifetime missing or too long"),
            Error::ScopeMismatch(w) => write!(f, "envelope not addressed to us ({w})"),
            Error::EpochDowngrade { offered, current } => {
                write!(f, "policy epoch {offered} below accepted epoch {current}")
            }
            Error::EpochStore(e) => write!(f, "cannot persist policy epoch: {e}"),
            Error::Key(w) => write!(f, "key error ({w})"),
        }
    }
}

impl std::error::Error for Error {}
