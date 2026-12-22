//! Offline root, delegation and release chain (plan phase 4).
//!
//! ```text
//! root set (SLH-DSA-SHAKE-192s AND Ed25519, pinned in the agent binary)
//!  └─ delegation  (context trapd/delegation/v1, signed by a root key)
//!      ├─ release key     (role release:     trapd/release/v1)
//!      ├─ control key     (role control:     cmd, config, update directive, time)
//!      └─ maintenance key (role maintenance: trapd/maint/v1)
//! ```
//!
//! * A **global** delegation (`cell: null`) may only delegate release keys;
//!   releases are the same for every cell. A **cell** delegation
//!   (`cell: "<id>"`, one per cell, self-hosted = one cell) delegates that
//!   cell's control and maintenance keys (and may repeat the release key).
//! * Every delegation **expires** (at most [`MAX_DELEGATION_LIFETIME_SECS`]).
//!   An agent that is fed an old delegation by a freeze attacker stops
//!   accepting anything signed under it once it expires. Delegated keys never
//!   outlive their delegation.
//! * Every delegation carries a monotone `epoch`. The caller persists the
//!   highest epoch it accepted and passes it back as `min_epoch`, so an older
//!   delegation (e.g. one listing a since-revoked key) is refused for good.
//! * `release_policy_epoch` >= [`RELEASE_EPOCH_V2_ONLY`] tells agents to
//!   refuse legacy (v1, Ed25519-only) release statements from then on.
//!
//! A [`ReleaseBundle`] carries the delegation together with the release
//! statement, so an agent or a customer (`trapd-verify`) can check a release
//! offline against nothing but the pinned root set.

use std::collections::BTreeSet;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::alg::{b64_decode, b64_encode};
use crate::{
    Context, Error, Identity, Protected, SigAlg, SignedEnvelope, TrustStore, TrustedKey, Verified,
    Verifier, VerifierPolicy,
};

/// `format` tag of a root set file.
pub const ROOT_SET_FORMAT: &str = "trapd/root-set/v1";

/// Algorithms every root key must have, all of which must verify (D1).
pub const ROOT_ALGS: [SigAlg; 2] = [SigAlg::SlhDsaShake192s, SigAlg::Ed25519];

/// Algorithms a v2 release statement must carry, all of which must verify.
pub const RELEASE_ALGS: [SigAlg; 2] = [SigAlg::Ed25519, SigAlg::MlDsa65];

/// Upper bound for `expires_at - issued_at` of a delegation (~13 months: a
/// yearly ceremony plus slack).
pub const MAX_DELEGATION_LIFETIME_SECS: i64 = 400 * 24 * 3600;

/// `release_policy_epoch` from which legacy v1 release statements are refused.
pub const RELEASE_EPOCH_V2_ONLY: u64 = 1;

/// Upper bound on keys in one delegation (overlap windows need a few).
const MAX_DELEGATED_KEYS: usize = 16;

/// Role of a delegated key. Decides which envelope contexts it may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Release,
    Control,
    Maintenance,
}

impl Role {
    pub const fn contexts(self) -> &'static [Context] {
        match self {
            Role::Release => &[Context::Release],
            Role::Control => &[
                Context::Command,
                Context::Config,
                Context::UpdateDirective,
                Context::Time,
            ],
            Role::Maintenance => &[Context::Maintenance],
        }
    }
}

/// One public key part on the wire: algorithm id + base64 raw public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyPart {
    pub alg: u64,
    pub pk: String,
}

impl PublicKeyPart {
    pub fn new(alg: SigAlg, pk: &[u8]) -> Self {
        PublicKeyPart {
            alg: u64::from(alg.id()),
            pk: b64_encode(pk),
        }
    }
}

pub(crate) fn decode_parts(parts: &[PublicKeyPart]) -> Result<Vec<(SigAlg, Vec<u8>)>, Error> {
    parts
        .iter()
        .map(|p| {
            let alg = SigAlg::from_id(p.alg).ok_or(Error::UnknownAlgorithm(p.alg))?;
            Ok((alg, b64_decode(&p.pk, "public key")?))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedKey {
    pub role: Role,
    pub parts: Vec<PublicKeyPart>,
    /// Unix seconds. Clamped to the delegation's own expiry.
    pub not_after: i64,
}

/// Payload of a `trapd/delegation/v1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    /// `None`: global delegation (release keys only). `Some(cell)`: the
    /// delegation of one cell.
    pub cell: Option<String>,
    /// Monotone; an agent never goes back to a lower epoch.
    pub epoch: u64,
    /// >= [`RELEASE_EPOCH_V2_ONLY`]: refuse legacy v1 release statements.
    #[serde(default)]
    pub release_policy_epoch: u64,
    pub keys: Vec<DelegatedKey>,
}

/// The pinned offline root keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootSet {
    trust: TrustStore,
    key_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSetFile {
    format: String,
    keys: Vec<RootKeyFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootKeyFile {
    parts: Vec<PublicKeyPart>,
}

impl RootSet {
    /// Build from raw key parts. Every root key must consist of exactly
    /// [`ROOT_ALGS`].
    pub fn from_keys(keys: Vec<Vec<(SigAlg, Vec<u8>)>>) -> Result<Self, Error> {
        let mut set = RootSet::default();
        for parts in keys {
            let algs: BTreeSet<SigAlg> = parts.iter().map(|(a, _)| *a).collect();
            if algs != ROOT_ALGS.into_iter().collect() || parts.len() != ROOT_ALGS.len() {
                return Err(Error::Key("root key must be SLH-DSA-SHAKE-192s + Ed25519"));
            }
            let key = TrustedKey::new(
                parts,
                [Context::Delegation, Context::RecoveryDelegation],
                None,
            )?;
            if set.trust.get(key.key_id()).is_some() {
                return Err(Error::Key("duplicate root key"));
            }
            set.key_ids.push(key.key_id().to_string());
            set.trust.insert(key);
        }
        Ok(set)
    }

    /// Parse a `trapd/root-set/v1` JSON document. An empty `keys` list is a
    /// valid, empty root set (no chain configured yet).
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let file: RootSetFile =
            serde_json::from_slice(bytes).map_err(|_| Error::Malformed("root set"))?;
        if file.format != ROOT_SET_FORMAT {
            return Err(Error::Malformed("root set format"));
        }
        Self::from_keys(
            file.keys
                .iter()
                .map(|k| decode_parts(&k.parts))
                .collect::<Result<_, _>>()?,
        )
    }

    pub fn to_json(&self) -> String {
        let keys = self
            .key_ids
            .iter()
            .filter_map(|id| self.trust.get(id))
            .map(|k| RootKeyFile {
                parts: k
                    .algorithms()
                    .filter_map(|a| k.public_key(a).map(|pk| PublicKeyPart::new(a, pk)))
                    .collect(),
            })
            .collect();
        let file = RootSetFile {
            format: ROOT_SET_FORMAT.to_string(),
            keys,
        };
        serde_json::to_string_pretty(&file).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.key_ids.is_empty()
    }

    pub(crate) fn trust_store(&self) -> &TrustStore {
        &self.trust
    }

    /// Key ids of the root keys (`k1-…`), the fingerprints published for
    /// customers.
    pub fn key_ids(&self) -> &[String] {
        &self.key_ids
    }
}

/// A delegation whose root signature, lifetime, epoch and cell were checked.
#[derive(Debug, Clone)]
pub struct VerifiedDelegation {
    pub delegation: Delegation,
    pub root_key_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    trust: TrustStore,
}

impl VerifiedDelegation {
    /// Trust store of the delegated keys, each limited to its role's contexts
    /// and to the delegation's expiry.
    pub fn trust_store(&self) -> &TrustStore {
        &self.trust
    }

    /// Public key parts of all delegated keys with `role`.
    pub fn keys_with_role(&self, role: Role) -> impl Iterator<Item = &DelegatedKey> {
        self.delegation.keys.iter().filter(move |k| k.role == role)
    }
}

pub(crate) fn root_policy() -> VerifierPolicy {
    VerifierPolicy::hybrid(0)
}

/// The `issued_at` an envelope claims, **unverified**. For re-checking an
/// object that was already accepted at that time (e.g. the installed
/// release's delegation at agent start, after it may have expired).
pub fn claimed_issued_at(env: &SignedEnvelope) -> Option<i64> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&env.protected)
        .ok()?;
    serde_json::from_slice::<Protected>(&bytes)
        .ok()
        .map(|p| p.issued_at)
}

/// Verify a delegation against the root set.
///
/// * `cell`: the expected `cell` field (`None` = the global delegation).
/// * `now`: time for the expiry (freeze) check.
/// * `min_epoch`: highest delegation epoch the caller accepted before.
pub fn verify_delegation(
    env: &SignedEnvelope,
    root: &RootSet,
    cell: Option<&str>,
    now: i64,
    min_epoch: u64,
) -> Result<VerifiedDelegation, Error> {
    if root.is_empty() {
        return Err(Error::UnknownKey);
    }
    let verifier = Verifier::new(root.trust.clone(), root_policy(), Identity::default());
    let v = verifier.verify(env, Context::Delegation, now)?;
    // Defense in depth: the root policy must really have required both parts.
    let got: BTreeSet<SigAlg> = v.algorithms.iter().copied().collect();
    if !ROOT_ALGS.iter().all(|a| got.contains(a)) {
        return Err(Error::MissingSignature(SigAlg::SlhDsaShake192s));
    }
    let expires_at = match v.expires_at {
        Some(exp) if exp - v.issued_at <= MAX_DELEGATION_LIFETIME_SECS => exp,
        _ => return Err(Error::LifetimeTooLong),
    };
    let delegation: Delegation = v.payload_as()?;
    if delegation.epoch < min_epoch {
        return Err(Error::EpochDowngrade {
            offered: delegation.epoch,
            current: min_epoch,
        });
    }
    if delegation.cell.as_deref() != cell {
        return Err(Error::ScopeMismatch("delegation cell"));
    }
    if v.scope.cell.is_some() && v.scope.cell != delegation.cell {
        return Err(Error::ScopeMismatch("delegation cell"));
    }
    if delegation.keys.is_empty() || delegation.keys.len() > MAX_DELEGATED_KEYS {
        return Err(Error::Malformed("delegation keys"));
    }
    let mut trust = TrustStore::new();
    for k in &delegation.keys {
        if delegation.cell.is_none() && k.role != Role::Release {
            return Err(Error::Malformed(
                "global delegation may only delegate release keys",
            ));
        }
        let key = TrustedKey::new(
            decode_parts(&k.parts)?,
            k.role.contexts().iter().copied(),
            Some(k.not_after.min(expires_at)),
        )?;
        // One key in two roles (or listed twice) would merge trust domains.
        if trust.get(key.key_id()).is_some() || root.trust.get(key.key_id()).is_some() {
            return Err(Error::Malformed(
                "delegated key listed twice or equal to a root key",
            ));
        }
        trust.insert(key);
    }
    Ok(VerifiedDelegation {
        delegation,
        root_key_id: v.key_id,
        issued_at: v.issued_at,
        expires_at,
        trust,
    })
}

/// A v2 release as shipped: the global delegation plus the release statement
/// signed by a delegated release key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBundle {
    pub delegation: SignedEnvelope,
    pub statement: SignedEnvelope,
}

/// Policy for v2 release statements: hybrid Ed25519 + ML-DSA-65.
pub fn release_policy() -> VerifierPolicy {
    VerifierPolicy::hybrid(0)
}

/// Root -> delegation -> release. Returns the verified statement (payload is
/// the release description, parsed by the caller) and the delegation.
pub fn verify_release_bundle(
    bundle: &ReleaseBundle,
    root: &RootSet,
    now: i64,
    min_delegation_epoch: u64,
) -> Result<(Verified, VerifiedDelegation), Error> {
    let d = verify_delegation(&bundle.delegation, root, None, now, min_delegation_epoch)?;
    let verifier = Verifier::new(d.trust.clone(), release_policy(), Identity::default());
    let v = verifier.verify(&bundle.statement, Context::Release, now)?;
    let got: BTreeSet<SigAlg> = v.algorithms.iter().copied().collect();
    if !RELEASE_ALGS.iter().all(|a| got.contains(a)) {
        return Err(Error::MissingSignature(SigAlg::MlDsa65));
    }
    Ok((v, d))
}
