//! Envelope-v2 signature verification for this agent (plan phase 2).
//!
//! Builds one [`trapd_sig::Verifier`] from the keys the agent already pins:
//!
//! | file | contexts |
//! |---|---|
//! | `<config>/command_signing.pub` | command, config, update directive |
//! | `<release dir>/release_signing.pub` | release statement |
//! | `<release dir>/maintenance_signing.pub` | maintenance token |
//!
//! Each file is still a raw 32-byte Ed25519 key, so every key is a one-part
//! key here; its v2 key id is [`trapd_sig::key_id_for`] of that key, which
//! the backend signer derives identically. Hybrid keys arrive with the root
//! delegation (phase 4); until then the policy is
//! [`VerifierPolicy::production_default`] (v2 with Ed25519, v1 still accepted).
//!
//! **Epoch / downgrade.** The highest policy epoch ever accepted is persisted
//! in `<state>/sig_policy_epoch`. If the stored epoch is higher than the
//! policy this build would use, or the file is unreadable, the agent does not
//! fall back to the weaker policy: it uses a *lockdown* policy (hybrid
//! algorithms required, legacy v1 refused). That fails closed, at the price of
//! refusing Ed25519-only traffic until a matching policy is delivered.
//!
//! **Identity.** The agent knows its agent id and project id from enrollment,
//! but not its tenant or cell, so scope checks compare agent and project only
//! (`require_tenant_and_cell` stays off). Enrollment must return tenant id and
//! cell before a policy may require them.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context as _, Result};
use tracing::{error, info, warn};
use trapd_sig::{
    admit_policy, Context, EpochStore, Identity, SigAlg, TrustStore, TrustedKey, Verifier,
    VerifierPolicy,
};

static VERIFIER: OnceLock<Arc<Verifier>> = OnceLock::new();

/// The policy epoch lives in the tamper-protected trust state
/// (`update::trust_state`), not in the agent-writable state dir: a
/// compromised agent must not be able to reset it to 0 and re-enable
/// Ed25519-only / legacy v1 objects. Only the privileged helper or the
/// installer can raise it on Linux.
#[cfg(test)]
const EPOCH_FILE: &str = crate::update::trust_state::SIG_POLICY_EPOCH_FILE;

/// The process-wide v2 verifier, once [`init`] succeeded.
pub fn get() -> Option<Arc<Verifier>> {
    VERIFIER.get().cloned()
}

/// Build and install the verifier for this enrolled agent. Idempotent: later
/// calls return the first instance. Returns `None` (v2 refused, v1 handled as
/// before) when the command key itself is missing.
pub fn init(agent_id: &str, project_id: &str) -> Option<Arc<Verifier>> {
    if let Some(v) = VERIFIER.get() {
        return Some(Arc::clone(v));
    }
    let v = build_for(agent_id, project_id)?;
    Some(Arc::clone(VERIFIER.get_or_init(|| v)))
}

fn build_for(agent_id: &str, project_id: &str) -> Option<Arc<Verifier>> {
    match build(
        agent_id,
        project_id,
        &crate::prevention::command_pubkey_path(),
        &crate::update::release_key_dir(),
        &crate::update::trust_state::TrustState::open().sig_policy_epochs(),
    ) {
        Ok(v) => {
            info!(
                epoch = v.policy().epoch,
                legacy_v1 = v.policy().accept_legacy_v1,
                "envelope-v2 verifier ready"
            );
            Some(Arc::new(v))
        }
        Err(e) => {
            warn!(error = %e, "envelope-v2 verifier unavailable — v2 signed objects will be refused");
            None
        }
    }
}

/// For short-lived helper processes (maintenance CLI, Windows service
/// control path): the installed verifier, or one built from the persisted
/// enrollment credentials. A verifier built here is **not** installed
/// process-wide: only the agent runtime's [`init`] does that, before it builds
/// the command and config consumers, so the heartbeat (which advertises v2 from
/// [`get`]) can never claim v2 while those consumers were built without it.
pub fn get_or_init_persisted() -> Option<Arc<Verifier>> {
    get().or_else(|| {
        let creds = crate::enrollment::load_persisted_blocking()?;
        build_for(&creds.agent_id, &creds.project_id)
    })
}

fn read_ed25519(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(raw) if raw.len() == 32 => Ok(Some(raw)),
        Ok(_) => anyhow::bail!("{} is not a raw 32-byte Ed25519 key", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

pub(crate) fn build(
    agent_id: &str,
    project_id: &str,
    command_key: &Path,
    release_dir: &Path,
    epochs: &dyn EpochStore,
) -> Result<Verifier> {
    let command = read_ed25519(command_key)?
        .with_context(|| format!("command key {} missing", command_key.display()))?;
    let mut keys: Vec<(Vec<u8>, Vec<Context>)> = vec![(
        command,
        vec![Context::Command, Context::Config, Context::UpdateDirective],
    )];
    let optional: [(PathBuf, Context); 2] = [
        (release_dir.join("release_signing.pub"), Context::Release),
        (
            release_dir.join("maintenance_signing.pub"),
            Context::Maintenance,
        ),
    ];
    for (path, ctx) in optional {
        match read_ed25519(&path) {
            Ok(Some(pk)) => keys.push((pk, vec![ctx])),
            Ok(None) => {}
            // A malformed optional key only disables that context.
            Err(e) => warn!(error = %e, "ignoring malformed key for envelope v2"),
        }
    }

    let mut trust = TrustStore::new();
    for (i, (pk, contexts)) in keys.iter().enumerate() {
        // The same key in two roles would merge trust domains; refuse that
        // configuration instead of silently widening one key's contexts.
        if keys[..i].iter().any(|(other, _)| other == pk) {
            anyhow::bail!("the same Ed25519 key is pinned for two roles");
        }
        trust.insert(
            TrustedKey::new(
                vec![(SigAlg::Ed25519, pk.clone())],
                contexts.iter().copied(),
                None,
            )
            .map_err(|e| anyhow::anyhow!("trusted key: {e}"))?,
        );
    }

    let policy = admitted_policy(epochs);
    let identity = Identity {
        agent_id: agent_id.to_string(),
        project_id: Some(project_id.to_string()),
        ..Identity::default()
    };
    Ok(Verifier::new(trust, policy, identity))
}

/// The policy this build runs with, or the lockdown policy if that would be a
/// downgrade or the epoch cannot be read/persisted.
fn admitted_policy(epochs: &dyn EpochStore) -> VerifierPolicy {
    let policy = VerifierPolicy::production_default();
    match admit_policy(epochs, &policy) {
        Ok(()) => policy,
        Err(e) => {
            error!(error = %e, "signature policy epoch check failed — locking down to hybrid-only, no legacy v1");
            let epoch = epochs.load().unwrap_or(u64::MAX);
            VerifierPolicy::hybrid(epoch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_sig::{CompositeSigner, Ed25519Signer, MemoryEpochStore, Scope};

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("trapd_sigv2_{}_{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn signer(seed: u8) -> CompositeSigner {
        CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[seed; 32]))]).unwrap()
    }

    fn write_key(path: &Path, s: &CompositeSigner) {
        let k = s.trusted_key([Context::Command], None).unwrap();
        std::fs::write(path, k.public_key(SigAlg::Ed25519).unwrap()).unwrap();
    }

    #[test]
    fn pinned_keys_map_to_their_contexts_only() {
        let d = dir("ctx");
        let (cmd, rel, maint) = (signer(1), signer(2), signer(3));
        write_key(&d.join("command_signing.pub"), &cmd);
        write_key(&d.join("release_signing.pub"), &rel);
        write_key(&d.join("maintenance_signing.pub"), &maint);
        let v = build(
            "a1",
            "p1",
            &d.join("command_signing.pub"),
            &d,
            &MemoryEpochStore::new(0),
        )
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        let sign = |s: &CompositeSigner, ctx, scope| {
            s.sign(ctx, scope, now, Some(now + 60), &serde_json::json!({}))
                .unwrap()
        };
        let agent = || Scope::agent("p1", "a1");
        assert!(v
            .verify(
                &sign(&cmd, Context::Command, agent()),
                Context::Command,
                now
            )
            .is_ok());
        assert!(v
            .verify(&sign(&cmd, Context::Config, agent()), Context::Config, now)
            .is_ok());
        assert!(v
            .verify(
                &sign(&rel, Context::Release, Scope::global()),
                Context::Release,
                now
            )
            .is_ok());
        assert!(v
            .verify(
                &sign(&maint, Context::Maintenance, agent()),
                Context::Maintenance,
                now
            )
            .is_ok());
        // Release key cannot sign commands, command key cannot sign releases.
        assert!(v
            .verify(
                &sign(&rel, Context::Command, agent()),
                Context::Command,
                now
            )
            .is_err());
        assert!(v
            .verify(
                &sign(&cmd, Context::Release, Scope::global()),
                Context::Release,
                now
            )
            .is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn missing_command_key_disables_v2_and_shared_keys_are_refused() {
        let d = dir("missing");
        assert!(build(
            "a",
            "p",
            &d.join("command_signing.pub"),
            &d,
            &MemoryEpochStore::new(0)
        )
        .is_err());
        let s = signer(1);
        write_key(&d.join("command_signing.pub"), &s);
        write_key(&d.join("release_signing.pub"), &s);
        assert!(build(
            "a",
            "p",
            &d.join("command_signing.pub"),
            &d,
            &MemoryEpochStore::new(0)
        )
        .is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn higher_stored_epoch_locks_down_instead_of_downgrading() {
        let d = dir("epoch");
        write_key(&d.join("command_signing.pub"), &signer(1));
        let v = build(
            "a",
            "p",
            &d.join("command_signing.pub"),
            &d,
            &MemoryEpochStore::new(7),
        )
        .unwrap();
        assert!(!v.policy().accept_legacy_v1);
        assert!(v.policy().epoch >= 7);
        // Corrupt epoch file: also lockdown, never back to epoch 0.
        let f = d.join(EPOCH_FILE);
        std::fs::write(&f, "junk").unwrap();
        let v = build(
            "a",
            "p",
            &d.join("command_signing.pub"),
            &d,
            &trapd_sig::FileEpochStore::new(&f),
        )
        .unwrap();
        assert!(!v.policy().accept_legacy_v1);
        std::fs::remove_dir_all(d).unwrap();
    }
}
