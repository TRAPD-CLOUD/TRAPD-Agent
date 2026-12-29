//! The guard's memory of the agent's release signature.
//!
//! The hash baseline (`binary.sha256`) can be rewritten together with the
//! program, and a missing `binary.sig` alone is no violation: hosts installed
//! without one must keep starting. What gives a manipulation away is the
//! *change*: once this host ran a program signed by the release key, it must
//! not continue with an unsigned one. The guard remembers the last valid
//! signature, looks again every [`CHECK_INTERVAL`] and
//!
//! * reports a signature that disappeared or no longer verifies,
//! * reports a program that was replaced by an unsigned one, even if the
//!   baseline was rewritten to match it, and
//! * does not restart the agent from such a program.
//!
//! The memory is kept in the state directory so it survives a restart, and it
//! doubles as the copy the MSI repair restores `binary.sig` from. It cannot be
//! forged: it counts only if its signature verifies. It can be deleted, which a
//! running guard does not depend on.
//!
//! Limits (threat model: root / SYSTEM on the host): who stops both processes,
//! deletes this record and installs a program that never runs this code is not
//! seen from here. Only the backend can notice that.

use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(2 * 60);
/// A problem counts only if it is still there after this long: an installer or
/// update replaces program, signature and baseline one after the other.
pub const CONFIRM_DELAY: Duration = Duration::from_secs(30);

const FILE: &str = "binary_signature.json";
const MAX_FILE_BYTES: u64 = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// The program is unchanged but `binary.sig` is gone.
    SignatureMissing,
    /// The program is unchanged but `binary.sig` does not verify.
    SignatureInvalid,
    /// Another program without a valid signature took its place.
    UnsignedReplacement,
}

impl Problem {
    pub fn detail(self) -> &'static str {
        match self {
            Self::SignatureMissing => {
                "The release signature of the agent program was removed. The program itself is \
                 unchanged. Without the signature a later replacement is harder to notice."
            }
            Self::SignatureInvalid => {
                "The release signature of the agent program no longer verifies: the signature or \
                 the release key on this host was changed. The program itself is unchanged."
            }
            Self::UnsignedReplacement => {
                "The agent program was replaced by one without a valid release signature. The \
                 guard does not restart the agent from it."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureState {
    Valid([u8; 64]),
    Missing,
    Invalid,
}

/// The installed program as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// `sha256:<hex>`.
    pub hash: String,
    pub signature: SignatureState,
    /// The Debian package ships a signature of its own that verifies for this
    /// program: dpkg has unpacked it, its postinst has yet to install it.
    pub packaged: bool,
}

impl Observation {
    fn is_signed(&self) -> bool {
        matches!(self.signature, SignatureState::Valid(_)) || self.packaged
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    hash: String,
    /// Base64 of the raw signature over the digest in `hash`.
    signature: String,
    /// What was already reported since the last valid state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reported: Option<(Problem, String)>,
}

impl Saved {
    fn signature_bytes(&self) -> Option<[u8; 64]> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.signature)
            .ok()?
            .try_into()
            .ok()
    }

    fn verifies(&self, keys: &[VerifyingKey]) -> bool {
        let digest = self
            .hash
            .strip_prefix("sha256:")
            .and_then(|h| hex::decode(h).ok())
            .filter(|d| d.len() == 32);
        match (digest, self.signature_bytes()) {
            (Some(digest), Some(signature)) => verifies(&digest, &signature, keys),
            _ => false,
        }
    }
}

pub fn verifies(digest: &[u8], signature: &[u8; 64], keys: &[VerifyingKey]) -> bool {
    let signature = Signature::from_bytes(signature);
    keys.iter()
        .any(|k| k.verify_strict(digest, &signature).is_ok())
}

fn read(state_dir: &Path, keys: &[VerifyingKey]) -> Option<Saved> {
    let raw = crate::paths::bounded_regular_bytes(&state_dir.join(FILE), MAX_FILE_BYTES).ok()?;
    serde_json::from_slice::<Saved>(&raw)
        .ok()
        .filter(|s| s.verifies(keys))
}

/// The remembered signature if it belongs to the program with this digest.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn saved_signature(state_dir: &Path, digest: &[u8], keys: &[VerifyingKey]) -> Option<[u8; 64]> {
    let signature = read(state_dir, keys)?.signature_bytes()?;
    verifies(digest, &signature, keys).then_some(signature)
}

/// An installer put another program in place: what came before is no reference.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn forget(state_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(state_dir.join(FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub problem: Problem,
    pub expected: String,
    pub current: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Signed, or never seen signed.
    Fine,
    /// Look again after [`CONFIRM_DELAY`].
    Recheck,
    Report(Finding),
    AlreadyReported,
}

#[derive(Debug, Default)]
pub struct Witness {
    /// The release key on this host when the guard started.
    pub pinned: Option<VerifyingKey>,
    saved: Option<Saved>,
    pending: Option<(Problem, String)>,
}

impl Witness {
    pub fn load(state_dir: &Path, keys: &[VerifyingKey]) -> Self {
        Self {
            pinned: None,
            saved: read(state_dir, keys),
            pending: None,
        }
    }

    fn problem(&self, now: &Observation) -> Option<(Problem, &Saved)> {
        let saved = self.saved.as_ref()?;
        let problem = match now.signature {
            SignatureState::Valid(_) => return None,
            _ if now.hash != saved.hash => {
                if now.packaged {
                    return None;
                }
                Problem::UnsignedReplacement
            }
            SignatureState::Missing => Problem::SignatureMissing,
            SignatureState::Invalid => Problem::SignatureInvalid,
        };
        Some((problem, saved))
    }

    pub fn observe(&mut self, now: &Observation) -> Verdict {
        if let SignatureState::Valid(signature) = now.signature {
            self.pending = None;
            self.saved = Some(Saved {
                hash: now.hash.clone(),
                signature: base64::engine::general_purpose::STANDARD.encode(signature),
                reported: None,
            });
            return Verdict::Fine;
        }
        let Some((problem, saved)) = self.problem(now) else {
            self.pending = None;
            return Verdict::Fine;
        };
        let seen = (problem, now.hash.clone());
        if saved.reported.as_ref() == Some(&seen) {
            return Verdict::AlreadyReported;
        }
        if self.pending.as_ref() != Some(&seen) {
            self.pending = Some(seen);
            return Verdict::Recheck;
        }
        Verdict::Report(Finding {
            problem,
            expected: saved.hash.clone(),
            current: seen.1,
        })
    }

    /// The finding is on disk for the agent to ship: do not repeat it.
    pub fn reported(&mut self, finding: &Finding) {
        self.pending = None;
        if let Some(saved) = &mut self.saved {
            saved.reported = Some((finding.problem, finding.current.clone()));
        }
    }

    /// The program that must not be started: `(expected, current)`. No
    /// confirmation here; refusing one restart is retried anyway.
    pub fn refuses(&self, now: &Observation) -> Option<(String, String)> {
        let saved = self.saved.as_ref()?;
        (now.hash != saved.hash && !now.is_signed()).then(|| (saved.hash.clone(), now.hash.clone()))
    }

    /// Write the memory if the file does not already say the same.
    pub fn persist(&self, state_dir: &Path) -> anyhow::Result<()> {
        let Some(saved) = &self.saved else {
            return Ok(());
        };
        let path = state_dir.join(FILE);
        let bytes = serde_json::to_vec(saved)?;
        if crate::paths::bounded_regular_bytes(&path, MAX_FILE_BYTES).is_ok_and(|b| b == bytes) {
            return Ok(());
        }
        crate::paths::write_atomic(&path, &bytes, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    fn release() -> SigningKey {
        SigningKey::from_bytes(&[9; 32])
    }
    fn hash(program: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(program)))
    }
    fn signed(program: &[u8]) -> Observation {
        let signature = release().sign(&Sha256::digest(program)).to_bytes();
        Observation {
            hash: hash(program),
            signature: SignatureState::Valid(signature),
            packaged: false,
        }
    }
    fn unsigned(program: &[u8]) -> Observation {
        Observation {
            hash: hash(program),
            signature: SignatureState::Missing,
            packaged: false,
        }
    }
    fn reported(w: &mut Witness, now: &Observation) -> Finding {
        assert_eq!(w.observe(now), Verdict::Recheck);
        match w.observe(now) {
            Verdict::Report(f) => f,
            other => panic!("{other:?}"),
        }
    }
    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("trapd-witness-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_host_that_was_never_signed_is_left_alone() {
        let mut w = Witness::default();
        for program in [&b"a"[..], b"b"] {
            assert_eq!(w.observe(&unsigned(program)), Verdict::Fine);
            assert_eq!(w.refuses(&unsigned(program)), None);
        }
    }

    #[test]
    fn a_removed_or_changed_signature_is_reported_once_but_does_not_stop_the_agent() {
        for (state, problem) in [
            (SignatureState::Missing, Problem::SignatureMissing),
            (SignatureState::Invalid, Problem::SignatureInvalid),
        ] {
            let mut w = Witness::default();
            w.observe(&signed(b"agent"));
            let now = Observation {
                signature: state,
                ..unsigned(b"agent")
            };
            let finding = reported(&mut w, &now);
            assert_eq!(finding.problem, problem);
            w.reported(&finding);
            assert_eq!(w.observe(&now), Verdict::AlreadyReported);
            assert_eq!(w.refuses(&now), None, "the genuine program may restart");
            // Back to normal and removed again: a new episode.
            assert_eq!(w.observe(&signed(b"agent")), Verdict::Fine);
            reported(&mut w, &now);
        }
    }

    #[test]
    fn an_unsigned_replacement_is_reported_and_never_started() {
        let mut w = Witness::default();
        w.observe(&signed(b"agent"));
        let now = unsigned(b"evil");
        assert_eq!(w.refuses(&now), Some((hash(b"agent"), hash(b"evil"))));
        let finding = reported(&mut w, &now);
        assert_eq!(finding.problem, Problem::UnsignedReplacement);
        assert_eq!(
            (finding.expected, finding.current),
            (hash(b"agent"), hash(b"evil"))
        );
    }

    #[test]
    fn a_signed_update_is_accepted_even_while_its_files_are_being_replaced() {
        let mut w = Witness::default();
        w.observe(&signed(b"v1"));
        assert_eq!(w.observe(&unsigned(b"v2")), Verdict::Recheck);
        assert_eq!(w.observe(&signed(b"v2")), Verdict::Fine);
        assert_eq!(w.refuses(&signed(b"v2")), None);
        // dpkg can take minutes between unpacking and configuring.
        let unpacked = Observation {
            packaged: true,
            signature: SignatureState::Invalid,
            ..unsigned(b"v3")
        };
        for _ in 0..3 {
            assert_eq!(w.observe(&unpacked), Verdict::Fine);
        }
        assert_eq!(w.refuses(&unpacked), None);
    }

    #[test]
    fn the_packaged_signature_does_not_hide_a_removed_one() {
        let mut w = Witness::default();
        w.observe(&signed(b"agent"));
        let now = Observation {
            packaged: true,
            ..unsigned(b"agent")
        };
        assert_eq!(reported(&mut w, &now).problem, Problem::SignatureMissing);
    }

    #[test]
    fn the_memory_survives_a_restart_and_cannot_be_forged() {
        let (d, keys) = (dir(), [release().verifying_key()]);
        let mut w = Witness::default();
        w.observe(&signed(b"agent"));
        w.persist(&d).unwrap();
        let mut w = Witness::load(&d, &keys);
        let finding = reported(&mut w, &unsigned(b"evil"));
        w.reported(&finding);
        w.persist(&d).unwrap();
        let mut w = Witness::load(&d, &keys);
        assert_eq!(w.observe(&unsigned(b"evil")), Verdict::AlreadyReported);

        // Rewritten to vouch for another program: ignored, not trusted.
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        std::fs::write(d.join(FILE), text.replace(&hash(b"agent"), &hash(b"evil"))).unwrap();
        assert!(Witness::load(&d, &keys).saved.is_none());
        assert_eq!(saved_signature(&d, &Sha256::digest(b"evil"), &keys), None);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_running_guard_restores_its_deleted_memory() {
        let (d, keys) = (dir(), [release().verifying_key()]);
        let mut w = Witness::default();
        w.observe(&signed(b"agent"));
        w.persist(&d).unwrap();
        forget(&d).unwrap();
        forget(&d).unwrap();
        assert_eq!(saved_signature(&d, &Sha256::digest(b"agent"), &keys), None);
        w.persist(&d).unwrap();
        assert!(saved_signature(&d, &Sha256::digest(b"agent"), &keys).is_some());
        std::fs::remove_dir_all(d).unwrap();
    }
}
