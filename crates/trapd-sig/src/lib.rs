//! TRAPD signed envelope v2.
//!
//! One wire format for every signed control-plane object (response commands,
//! agent config, update directives, maintenance tokens, release statements,
//! delegations, audit checkpoints), built for crypto agility:
//!
//! * **Algorithms are data.** Every signature part names its [`SigAlg`] by a
//!   stable numeric id. Which algorithms must be present is decided by the
//!   verifier's [`VerifierPolicy`], never by the message. A hybrid policy
//!   (e.g. Ed25519 + ML-DSA-65) accepts a message only if **every** required
//!   part verifies, and any part that is present must verify too.
//! * **Domain separation.** The signed message is
//!   `"trapd-sig/v2\0" || context || "\0" || key_id || "\0" || protected`, so a
//!   signature made for one [`Context`] can never be accepted for another, and
//!   never for a different key. aws-lc-rs 1.18 only offers "pure" ML-DSA with
//!   an *empty* FIPS 204 context string, so the separation is an explicit
//!   prefix for all algorithms alike (it plays the role of the context string).
//! * **Scope.** Every envelope carries a mandatory [`Scope`] (cell, tenant,
//!   project, target). The verifier compares it with the local [`Identity`];
//!   the per-context [`ScopeRule`] says which targets are acceptable.
//! * **No canonicaliser.** The signature covers the exact bytes of the
//!   base64-decoded `protected` field. Nothing is re-serialised, so signer
//!   and verifier in different languages only have to agree on bytes, not on
//!   JSON formatting. `protected` is parsed only *after* the signatures have
//!   been checked.
//! * **Monotone policy epoch.** [`admit_policy`] refuses a policy whose epoch
//!   is lower than the highest epoch ever accepted (persisted through an
//!   [`EpochStore`] the caller provides), so a downgrade to a weaker policy
//!   (e.g. back to Ed25519-only or legacy v1) is impossible once a stricter
//!   epoch has been seen.
//!
//! Signing goes through the [`PartSigner`] trait (one per algorithm) and
//! [`CompositeSigner`], so a file-, TPM- or PKCS#11-backed key can be plugged
//! in without touching the envelope code.

mod alg;
mod delegation;
mod envelope;
mod epoch;
mod error;
mod policy;
pub mod policy_trust;
mod scope;
mod sign;
mod trust;

#[cfg(test)]
mod differential_tests;

pub use alg::SigAlg;
pub use delegation::{
    claimed_issued_at, release_policy, verify_delegation, verify_release_bundle, DelegatedKey,
    Delegation, PublicKeyPart, ReleaseBundle, Role, RootSet, VerifiedDelegation,
    MAX_DELEGATION_LIFETIME_SECS, RELEASE_ALGS, RELEASE_EPOCH_V2_ONLY, ROOT_ALGS, ROOT_SET_FORMAT,
};
pub use envelope::{
    signing_input, Context, Protected, SigPart, SignedEnvelope, Verified, Verifier,
    ENVELOPE_VERSION,
};
pub use epoch::{admit_policy, EpochStore, FileEpochStore, MemoryEpochStore};
pub use error::Error;
pub use policy::{
    ContextPolicy, ScopeRule, VerifierPolicy, CONTROL_CONTEXTS, CONTROL_HYBRID_EPOCH,
    DEFAULT_MAX_PROTECTED_BYTES, MAX_COMMAND_PROTECTED_BYTES, MAX_CONFIG_PROTECTED_BYTES,
};
pub use scope::{Identity, Scope, Target};
#[cfg(feature = "slh-dsa-sign")]
pub use sign::SlhDsaSigner;
pub use sign::{CompositeSigner, Ed25519Signer, MlDsaSigner, PartSigner};
pub use trust::{key_id_for, TrustStore, TrustedKey};

/// Prefix of every signed message (domain separation from any other use of
/// the same key material).
pub const SIGNED_MESSAGE_PREFIX: &[u8] = b"trapd-sig/v2\0";

/// Allowed clock skew between signer and verifier, seconds.
pub const CLOCK_SKEW_SECS: i64 = 300;
