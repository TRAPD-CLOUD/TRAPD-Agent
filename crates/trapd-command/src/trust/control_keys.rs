//! Control keys delegated by the installation root (B-0020 §3-§5).
//!
//! Until a delegation was accepted the agent verifies commands and configs with
//! the one key file it got at enrolment. The first accepted delegation replaces
//! that file for good: from then on exactly the listed keys count, at most
//! [`MAX_KEYS`] of them (the current one and the next). Leaving a key out of a
//! delegation with a higher epoch retires it.
//!
//! The wire object is `trapd-sig`'s cell delegation (`trapd/delegation/v1`) with
//! the installation id as cell, verified against the **installation** root. The
//! vendor's release root is never consulted here, and neither is any control
//! key: a stolen control key cannot introduce its own successor.
//!
//! On disk there are two files per agent identity next to the trust record: the
//! delegation as received, which carries its own proof and is verified again on
//! every load, and a floor with the highest accepted epoch and its key ids. They
//! are not part of the record, so that a build without this feature can still
//! read the record. The delegation is written first; [`load`] resolves a crash
//! in between, and a delegation below its floor never counts.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use trapd_platform::paths::bounded_regular_bytes;
use trapd_sig::policy_trust::MAX_SAFE_INTEGER;
use trapd_sig::{
    claimed_issued_at, verify_delegation, Delegation, Error, Role, RootSet, SigAlg, SignedEnvelope,
    TrustedKey,
};

use super::store;

/// The current key and the next one.
pub const MAX_KEYS: usize = 2;
/// Upper bound of a control key delegation's lifetime (B-0020 §3).
pub const MAX_LIFETIME_SECS: i64 = 90 * 24 * 3600;
/// About 30 KiB for two hybrid keys, most of it the root's SLH-DSA signature.
pub const MAX_BYTES: usize = 64 * 1024;
const FLOOR_VERSION: u64 = 1;

pub(super) const PREFIX: &str = "control-keys-";

/// Where the trusted control keys come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// The key file of the enrolment; no delegation was ever accepted.
    #[default]
    Pinned,
    Delegated,
    /// A delegation was accepted but cannot be used any more: no control key is
    /// trusted until the delegation is delivered again.
    Damaged,
}

/// What the heartbeat reports. It names a key only once that is durable, so
/// the backend may retire the previous one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlKeysReport {
    pub source: KeySource,
    /// Highest accepted delegation epoch; 0 without a delegation.
    pub epoch: u64,
    /// Every key id a control message may name now, sorted.
    pub key_ids: Vec<String>,
    /// Fingerprints of the pinned installation root. Empty: this agent cannot
    /// accept a delegation.
    #[serde(default)]
    pub root_key_ids: Vec<String>,
}

/// Highest accepted epoch. Epoch and keys belong together (B-0020 §4a).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Floor {
    v: u64,
    pub epoch: u64,
    /// Ids of the delegated keys, sorted.
    pub key_ids: Vec<String>,
}

/// A verified control key delegation.
#[derive(Debug, Clone)]
pub struct ControlKeys {
    floor: Floor,
    keys: Vec<TrustedKey>,
}

impl ControlKeys {
    pub fn floor(&self) -> &Floor {
        &self.floor
    }
    /// The delegated keys as the root named them, limited to the control
    /// contexts and to the end of the delegation.
    pub fn keys(&self) -> &[TrustedKey] {
        &self.keys
    }

    /// [`Self::keys`] plus the Ed25519 half of each hybrid key under its own
    /// id, exactly as for the pinned key files: whether that half is enough is
    /// the signature policy's decision (control epoch), not the delegation's.
    pub fn verifying_keys(&self) -> Vec<TrustedKey> {
        let mut out = self.keys.clone();
        for k in &self.keys {
            let Some(ed) = k.public_key(SigAlg::Ed25519) else {
                continue;
            };
            let half = TrustedKey::new(
                vec![(SigAlg::Ed25519, ed.to_vec())],
                Role::Control.contexts().iter().copied(),
                k.not_after(),
            );
            match half {
                Ok(half) if out.iter().all(|o| o.key_id() != half.key_id()) => out.push(half),
                _ => {}
            }
        }
        out
    }
}

/// What is stored for one agent identity.
#[derive(Debug, Clone)]
pub enum Stored {
    /// No delegation was ever accepted: the key file counts.
    None,
    Active(ControlKeys),
    /// Neither the delegation nor the key file may be used. `floor` is absent
    /// when that file is damaged too; then only an administrator can help.
    Damaged {
        floor: Option<Floor>,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Root signature, installation, validity or shape.
    Delegation(Error),
    /// Not a delegation of one or two control keys for at most 90 days.
    Shape,
    /// A lower epoch than the accepted one.
    Stale,
    /// The accepted epoch again with other keys.
    Conflict,
    /// The stored floor is unreadable, so nothing proves that this is newer.
    StateDamaged,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Delegation(e) => e.code(),
            Refusal::Shape => "control_delegation_invalid",
            Refusal::Stale => "control_delegation_stale",
            Refusal::Conflict => "trust_conflict",
            Refusal::StateDamaged => "control_delegation_state_damaged",
        }
    }
}

/// Verify a delegation for `installation` at `now`. Pure; the epoch is compared
/// by [`admit`].
pub fn verify(
    env: &SignedEnvelope,
    root: &RootSet,
    installation: &str,
    now: i64,
) -> Result<ControlKeys, Refusal> {
    let v =
        verify_delegation(env, root, Some(installation), now, 0).map_err(Refusal::Delegation)?;
    let d = &v.delegation;
    let shape = v.expires_at - v.issued_at <= MAX_LIFETIME_SECS
        && (1..=MAX_SAFE_INTEGER).contains(&d.epoch)
        && d.keys.len() <= MAX_KEYS
        && d.keys.iter().all(|k| k.role == Role::Control)
        // Release rules belong to the vendor's chain.
        && d.release_policy_epoch == 0;
    if !shape {
        return Err(Refusal::Shape);
    }
    let mut keys = Vec::new();
    for k in &d.keys {
        let parts = k
            .parts
            .iter()
            .map(|p| {
                use base64::Engine as _;
                let alg = SigAlg::from_id(p.alg)?;
                let pk = base64::engine::general_purpose::STANDARD
                    .decode(&p.pk)
                    .ok()?;
                Some((alg, pk))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Refusal::Shape)?;
        // Every signature policy asks for Ed25519, alone or with ML-DSA-65.
        if !parts.iter().any(|(alg, _)| *alg == SigAlg::Ed25519) {
            return Err(Refusal::Shape);
        }
        keys.push(
            TrustedKey::new(
                parts,
                Role::Control.contexts().iter().copied(),
                Some(k.not_after.min(v.expires_at)),
            )
            .map_err(Refusal::Delegation)?,
        );
    }
    let mut key_ids: Vec<String> = keys.iter().map(|k| k.key_id().to_string()).collect();
    key_ids.sort_unstable();
    Ok(ControlKeys {
        floor: Floor {
            v: FLOOR_VERSION,
            epoch: d.epoch,
            key_ids,
        },
        keys,
    })
}

/// Whether `offered` must be written. `false`: exactly this is in force.
pub fn admit(stored: &Stored, offered: &ControlKeys) -> Result<bool, Refusal> {
    let (floor, usable) = match stored {
        Stored::None => return Ok(true),
        Stored::Active(keys) => (keys.floor(), true),
        Stored::Damaged {
            floor: Some(floor), ..
        } => (floor, false),
        Stored::Damaged { floor: None, .. } => return Err(Refusal::StateDamaged),
    };
    match offered.floor.epoch.cmp(&floor.epoch) {
        std::cmp::Ordering::Less => Err(Refusal::Stale),
        std::cmp::Ordering::Equal if offered.floor.key_ids != floor.key_ids => {
            Err(Refusal::Conflict)
        }
        // The same again repairs a damaged file without a new ceremony.
        std::cmp::Ordering::Equal => Ok(!usable),
        std::cmp::Ordering::Greater => Ok(true),
    }
}

pub fn delegation_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{PREFIX}{}.json", store::identity_hash(agent_id)))
}

pub fn floor_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{PREFIX}{}.floor", store::identity_hash(agent_id)))
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match bounded_regular_bytes(path, MAX_BYTES as u64) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn read_floor(path: &Path) -> Result<Option<Floor>> {
    let Some(bytes) = read(path)? else {
        return Ok(None);
    };
    let floor: Floor =
        serde_json::from_slice(&bytes).context("the control key floor is corrupt")?;
    anyhow::ensure!(
        floor.v == FLOOR_VERSION && floor.epoch > 0,
        "the control key floor is corrupt"
    );
    Ok(Some(floor))
}

/// The installation a stored delegation names. It was compared with the trust
/// record when it was accepted; the root signature is what protects it since.
fn stored_delegation(bytes: &[u8], root: Option<&RootSet>) -> Result<ControlKeys> {
    let root = root.context("the installation root is missing")?;
    let env: SignedEnvelope =
        serde_json::from_slice(bytes).context("the control key delegation is corrupt")?;
    // An expired delegation stays readable, its keys do not verify any more.
    let at = claimed_issued_at(&env).context("the control key delegation is corrupt")?;
    let cell = claimed_cell(&env).context("the control key delegation names no installation")?;
    verify(&env, root, &cell, at)
        .map_err(|r| anyhow::anyhow!("the control key delegation is refused: {}", r.code()))
}

fn claimed_cell(env: &SignedEnvelope) -> Option<String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&env.protected)
        .ok()?;
    let p: trapd_sig::Protected = serde_json::from_slice(&bytes).ok()?;
    serde_json::from_value::<Delegation>(p.payload).ok()?.cell
}

/// The state of `agent_id`, read-only. Never an error: what cannot be used is
/// [`Stored::Damaged`], so a caller cannot mistake it for "no delegation".
pub fn load(dir: &Path, agent_id: &str, root: Option<&RootSet>) -> Stored {
    let floor = read_floor(&floor_path(dir, agent_id));
    let delegation = read(&delegation_path(dir, agent_id));
    let keys = match (&floor, delegation) {
        (Ok(None), Ok(None)) => return Stored::None,
        (_, Ok(None)) => Err(anyhow::anyhow!("the control key delegation is missing")),
        (_, Ok(Some(bytes))) => stored_delegation(&bytes, root),
        (_, Err(e)) => Err(e),
    };
    let known = floor.as_ref().ok().and_then(Option::as_ref);
    match keys {
        Ok(keys) => match known {
            Some(f)
                if keys.floor.epoch < f.epoch
                    || (keys.floor.epoch == f.epoch && keys.floor.key_ids != f.key_ids) =>
            {
                Stored::Damaged {
                    floor: Some(f.clone()),
                    reason: "the control key delegation is older than its floor".into(),
                }
            }
            // A missing, lower or unreadable floor is what a crash between the
            // two writes leaves, or damage to a file the delegation does not
            // need: it proves its own epoch.
            _ => Stored::Active(keys),
        },
        Err(e) => Stored::Damaged {
            floor: known.cloned(),
            reason: format!("{e:#}"),
        },
    }
}

/// Whether the floor on disk already says what `keys` says.
pub(super) fn floor_is_current(dir: &Path, agent_id: &str, keys: &ControlKeys) -> bool {
    matches!(read_floor(&floor_path(dir, agent_id)), Ok(Some(f)) if f == keys.floor)
}
