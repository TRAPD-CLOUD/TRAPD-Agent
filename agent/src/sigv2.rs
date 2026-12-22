//! Envelope-v2 signature verification for this agent (plan phase 2).
//!
//! Builds one [`trapd_sig::Verifier`] from the keys the agent already pins:
//!
//! | file | contexts |
//! |---|---|
//! | `<config>/command_signing.pub` | command, config, update directive, signed time |
//! | `<release dir>/release_signing.pub` | release statement |
//! | `<release dir>/maintenance_signing.pub` | maintenance token |
//!
//! Each file is still a raw 32-byte Ed25519 key, so every key is a one-part
//! key here; its v2 key id is [`trapd_sig::key_id_for`] of that key, which
//! the backend signer derives identically. Hybrid keys arrive with the root
//! delegation (phase 4); until then the policy is
//! [`VerifierPolicy::production_default`] (v2 with Ed25519, v1 still accepted).
//!
//! **Hybrid control keys (plan phase 5).** Next to an Ed25519 key the agent
//! may pin the ML-DSA-65 half of the same signer role as a raw 1952-byte
//! public key: `<config>/command_signing.mldsa65.pub` (command, config,
//! update directive) and `<release dir>/maintenance_signing.mldsa65.pub`. The
//! pair is trusted as one hybrid key (both parts must verify). With both
//! files present the agent reports `sig_hybrid` in its heartbeat and the
//! backend signs its control messages hybrid. The Ed25519-only key stays
//! trusted until the control epoch is reached.
//!
//! **Control epoch (phase 5.3).** [`trapd_sig::CONTROL_HYBRID_EPOCH`] makes
//! the agent refuse Ed25519-only and legacy v1 control messages
//! ([`VerifierPolicy::hybrid_control`]). It is only stored after a
//! hybrid-verified config asked for it *and* both hybrid keys are pinned, and
//! only takes effect on the next start. Nothing enables it by default. The
//! agent never writes it: it spools the signed config, and the privileged
//! update helper re-verifies it and raises `sig_control_epoch` in the trust
//! state ([`crate::update::trust_request`]).
//!
//! **Epoch / downgrade.** Two separate monotone floors live in the
//! tamper-protected trust state ([`crate::update::trust_state`]):
//! `sig_policy_epoch` and `sig_control_epoch`. If a stored epoch is higher than
//! what this build can honour, or a file is unreadable, the agent does not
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
    admit_policy, Context, EpochStore, Identity, SigAlg, SignedEnvelope, TrustStore, TrustedKey,
    Verifier, VerifierPolicy, CONTROL_CONTEXTS, CONTROL_HYBRID_EPOCH,
};

static VERIFIER: OnceLock<Arc<Verifier>> = OnceLock::new();
static HYBRID_READY: OnceLock<bool> = OnceLock::new();

/// The policy epochs live in the tamper-protected trust state
/// (`update::trust_state`), not in the agent-writable state dir: a
/// compromised agent must not be able to reset them to 0 and re-enable
/// Ed25519-only / legacy v1 objects. On Linux only the privileged update
/// helper (or the installer) writes them.
#[cfg(test)]
const EPOCH_FILE: &str = crate::update::trust_state::SIG_POLICY_EPOCH_FILE;
const COMMAND_MLDSA: &str = "command_signing.mldsa65.pub";
const MAINTENANCE_MLDSA: &str = "maintenance_signing.mldsa65.pub";

/// What the pinned command key signs, on its own or as a hybrid pair.
const CONTROL_KEY_CONTEXTS: [Context; 4] = [
    Context::Command,
    Context::Config,
    Context::UpdateDirective,
    Context::Time,
];

/// True when the installed verifier trusts hybrid keys for every control
/// context (reported as `sig_hybrid` in the heartbeat).
pub fn hybrid_ready() -> bool {
    get().is_some() && HYBRID_READY.get().copied().unwrap_or(false)
}

/// An authenticated config asked for control epoch `requested`.
///
/// The agent does not write the trust state itself (on Linux it cannot: the
/// directory is read-only for its unit). If the request is admissible it
/// spools the signed config to the update staging dir; the privileged update
/// helper re-verifies that signature against the pinned keys and only then
/// raises `sig_control_epoch` (see [`crate::update::trust_request`]). The new
/// policy takes effect on the next start.
pub fn request_control_epoch(
    requested: u64,
    verified_algs: &[SigAlg],
    signed: Option<&SignedEnvelope>,
) {
    let store = crate::update::trust_state::TrustState::open().sig_control_epochs();
    match check_control_epoch(&store, requested, verified_algs, hybrid_ready()) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "control epoch request ignored");
            return;
        }
    }
    let Some(signed) = signed else {
        return;
    };
    crate::update::trust_request::submit(signed);
}

/// Whether a control-epoch request should raise the stored epoch: only
/// [`CONTROL_HYBRID_EPOCH`], only when the message asking for it was
/// hybrid-verified, only when the agent trusts hybrid keys for all control
/// contexts, and only upwards. Any other epoch value is ignored (`Ok(false)`):
/// higher epochs belong to the delegation chain (phase 4), not to a config
/// field.
pub(crate) fn check_control_epoch(
    store: &dyn EpochStore,
    requested: u64,
    verified_algs: &[SigAlg],
    hybrid_ready: bool,
) -> Result<bool> {
    if requested != CONTROL_HYBRID_EPOCH {
        return Ok(false);
    }
    if !hybrid_ready {
        anyhow::bail!("hybrid control keys are not all pinned");
    }
    if !(verified_algs.contains(&SigAlg::Ed25519) && verified_algs.contains(&SigAlg::MlDsa65)) {
        anyhow::bail!("epoch request was not hybrid-signed");
    }
    Ok(store.load()? < requested)
}

/// [`check_control_epoch`], then store. Returns whether it was stored. Only
/// the privileged helper calls this with the real trust-state store.
pub(crate) fn raise_control_epoch(
    store: &dyn EpochStore,
    requested: u64,
    verified_algs: &[SigAlg],
    hybrid_ready: bool,
) -> Result<bool> {
    if !check_control_epoch(store, requested, verified_algs, hybrid_ready)? {
        return Ok(false);
    }
    store.store(requested)?;
    Ok(true)
}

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
        &EpochFiles::open(),
    ) {
        Ok((v, hybrid)) => {
            let _ = HYBRID_READY.set(hybrid);
            info!(
                hybrid,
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

/// A verifier from the keys pinned right now, for the trust service: it must
/// not depend on what this process installed at its start.
pub(crate) fn build_from_pins(agent_id: &str, project_id: &str) -> Result<Verifier> {
    build(
        agent_id,
        project_id,
        &crate::prevention::command_pubkey_path(),
        &crate::update::release_key_dir(),
        &EpochFiles::open(),
    )
    .map(|(verifier, _)| verifier)
}

fn read_ed25519(path: &Path) -> Result<Option<Vec<u8>>> {
    read_raw_key(path, SigAlg::Ed25519)
}

fn read_raw_key(path: &Path, alg: SigAlg) -> Result<Option<Vec<u8>>> {
    let len = alg.public_key_len();
    match crate::paths::bounded_regular_bytes(path, len as u64 + 1) {
        Ok(raw) if raw.len() == len => Ok(Some(raw)),
        Ok(_) => anyhow::bail!("{} is not a raw {len}-byte {alg:?} key", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

pub(crate) fn build(
    agent_id: &str,
    project_id: &str,
    command_key: &Path,
    release_dir: &Path,
    epochs: &EpochFiles,
) -> Result<(Verifier, bool)> {
    let command = read_ed25519(command_key)?
        .with_context(|| format!("command key {} missing", command_key.display()))?;
    let mut keys: Vec<(Vec<u8>, Vec<Context>)> = vec![(command, CONTROL_KEY_CONTEXTS.to_vec())];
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

    // Hybrid halves: one ML-DSA-65 key per role, paired with that role's
    // Ed25519 key. A malformed or unpaired file only disables hybrid.
    /// (ML-DSA pin path, paired Ed25519 key, contexts the pair signs)
    type HybridPair<'a> = (PathBuf, Option<&'a Vec<u8>>, Vec<Context>);
    let hybrid_pairs: [HybridPair<'_>; 2] = [
        (
            command_key.with_file_name(COMMAND_MLDSA),
            Some(&keys[0].0),
            CONTROL_KEY_CONTEXTS.to_vec(),
        ),
        (
            release_dir.join(MAINTENANCE_MLDSA),
            keys.iter()
                .find(|(_, c)| c == &[Context::Maintenance])
                .map(|(pk, _)| pk),
            vec![Context::Maintenance],
        ),
    ];
    let mut hybrid_contexts = Vec::new();
    for (path, ed, contexts) in hybrid_pairs {
        let ml = match read_raw_key(&path, SigAlg::MlDsa65) {
            Ok(Some(ml)) => ml,
            Ok(None) => continue,
            Err(e) => {
                warn!(error = %e, "ignoring malformed hybrid key");
                continue;
            }
        };
        let Some(ed) = ed else {
            warn!(path = %path.display(), "hybrid key without its Ed25519 half — ignored");
            continue;
        };
        trust.insert(
            TrustedKey::new(
                vec![(SigAlg::Ed25519, ed.clone()), (SigAlg::MlDsa65, ml)],
                contexts.iter().copied(),
                None,
            )
            .map_err(|e| anyhow::anyhow!("trusted hybrid key: {e}"))?,
        );
        hybrid_contexts.extend(contexts);
    }
    let hybrid = CONTROL_CONTEXTS.iter().all(|c| hybrid_contexts.contains(c));

    let policy = admitted_policy(epochs, hybrid);
    let identity = Identity {
        agent_id: agent_id.to_string(),
        project_id: Some(project_id.to_string()),
        ..Identity::default()
    };
    Ok((Verifier::new(trust, policy, identity), hybrid))
}

/// The two separate floors the verifier policy is derived from, both in the
/// tamper-protected trust state: the general signature policy epoch
/// (`sig_policy_epoch`) and the control-channel epoch (`sig_control_epoch`,
/// raised by a hybrid-signed config through the update helper).
pub(crate) struct EpochFiles {
    pub policy: Box<dyn EpochStore>,
    pub control: Box<dyn EpochStore>,
}

impl EpochFiles {
    fn open() -> Self {
        let trust = crate::update::trust_state::TrustState::open();
        EpochFiles {
            policy: Box::new(trust.sig_policy_epochs()),
            control: Box::new(trust.sig_control_epochs()),
        }
    }
}

/// The policy this build runs with, or the lockdown policy if that would be a
/// downgrade or an epoch cannot be read.
fn admitted_policy(epochs: &EpochFiles, hybrid: bool) -> VerifierPolicy {
    let lockdown = |epoch: u64, why: &dyn std::fmt::Display| {
        error!(error = %why, "signature policy epoch check failed — locking down to hybrid-only, no legacy v1");
        VerifierPolicy::hybrid(epoch)
    };
    let control = match epochs.control.load() {
        Ok(c) => c,
        Err(e) => return lockdown(u64::MAX, &e),
    };
    if control > 0 {
        // A control epoch this build knows, with all hybrid keys pinned:
        // control channels require hybrid, releases keep their own rules.
        // Anything else (unknown higher epoch, hybrid pins missing) must not
        // fall back to accepting Ed25519-only control messages.
        let policy_floor = epochs.policy.load().unwrap_or(u64::MAX);
        if control == CONTROL_HYBRID_EPOCH && hybrid && policy_floor <= CONTROL_HYBRID_EPOCH {
            return VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH);
        }
        return lockdown(
            control.max(policy_floor),
            &format!("control epoch {control} cannot be honoured (hybrid pins: {hybrid})"),
        );
    }
    let policy = VerifierPolicy::production_default();
    match admit_policy(epochs.policy.as_ref(), &policy) {
        Ok(()) => policy,
        Err(e) => lockdown(epochs.policy.load().unwrap_or(u64::MAX), &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_sig::{CompositeSigner, Ed25519Signer, MemoryEpochStore, MlDsaSigner, Scope};

    fn ep(policy: u64, control: u64) -> EpochFiles {
        EpochFiles {
            policy: Box::new(MemoryEpochStore::new(policy)),
            control: Box::new(MemoryEpochStore::new(control)),
        }
    }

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
        let v = build("a1", "p1", &d.join("command_signing.pub"), &d, &ep(0, 0))
            .unwrap()
            .0;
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
        assert!(build("a", "p", &d.join("command_signing.pub"), &d, &ep(0, 0)).is_err());
        let s = signer(1);
        write_key(&d.join("command_signing.pub"), &s);
        write_key(&d.join("release_signing.pub"), &s);
        assert!(build("a", "p", &d.join("command_signing.pub"), &d, &ep(0, 0)).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn higher_stored_epoch_locks_down_instead_of_downgrading() {
        let d = dir("epoch");
        write_key(&d.join("command_signing.pub"), &signer(1));
        let v = build("a", "p", &d.join("command_signing.pub"), &d, &ep(7, 0))
            .unwrap()
            .0;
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
            &EpochFiles {
                policy: Box::new(trapd_sig::FileEpochStore::new(&f)),
                control: Box::new(MemoryEpochStore::new(0)),
            },
        )
        .unwrap()
        .0;
        assert!(!v.policy().accept_legacy_v1);
        std::fs::remove_dir_all(d).unwrap();
    }

    fn hybrid_signer(ed_seed: u8, ml_seed: u8) -> CompositeSigner {
        CompositeSigner::new(vec![
            Box::new(Ed25519Signer::from_seed(&[ed_seed; 32])),
            Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[ml_seed; 32]).unwrap()),
        ])
        .unwrap()
    }

    fn write_ml(path: &Path, s: &CompositeSigner) {
        let k = s.trusted_key([Context::Command], None).unwrap();
        std::fs::write(path, k.public_key(SigAlg::MlDsa65).unwrap()).unwrap();
    }

    /// Command + maintenance keys, each with its ML-DSA half when `hybrid`.
    fn pin_all(d: &Path, hybrid: bool) -> (CompositeSigner, CompositeSigner) {
        let (cmd, maint) = (hybrid_signer(1, 11), hybrid_signer(3, 13));
        write_key(&d.join("command_signing.pub"), &cmd);
        write_key(&d.join("maintenance_signing.pub"), &maint);
        if hybrid {
            write_ml(&d.join(COMMAND_MLDSA), &cmd);
            write_ml(&d.join(MAINTENANCE_MLDSA), &maint);
        }
        (cmd, maint)
    }

    #[test]
    fn hybrid_keys_verify_hybrid_control_messages_alongside_ed25519() {
        let d = dir("hybrid");
        let (cmd, _) = pin_all(&d, true);
        let (v, hybrid) = build("a1", "p1", &d.join("command_signing.pub"), &d, &ep(0, 0)).unwrap();
        assert!(hybrid);
        // Epoch 0: both the hybrid and the Ed25519-only key are trusted.
        assert!(v.policy().accept_legacy_v1);
        let now = chrono::Utc::now().timestamp();
        let env = cmd
            .sign(
                Context::Command,
                Scope::agent("p1", "a1"),
                now,
                Some(now + 60),
                &serde_json::json!({}),
            )
            .unwrap();
        let ok = v.verify(&env, Context::Command, now).unwrap();
        assert!(ok.algorithms.contains(&SigAlg::MlDsa65));
        let classic = signer(1)
            .sign(
                Context::Command,
                Scope::agent("p1", "a1"),
                now,
                Some(now + 60),
                &serde_json::json!({}),
            )
            .unwrap();
        assert!(v.verify(&classic, Context::Command, now).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn partial_or_malformed_hybrid_pins_do_not_claim_hybrid() {
        let d = dir("partial");
        let (cmd, _) = pin_all(&d, false);
        write_ml(&d.join(COMMAND_MLDSA), &cmd);
        let b = |d: &Path| {
            build("a", "p", &d.join("command_signing.pub"), d, &ep(0, 0))
                .unwrap()
                .1
        };
        // Maintenance has no ML-DSA half: not all control contexts covered.
        assert!(!b(&d));
        std::fs::write(d.join(MAINTENANCE_MLDSA), [0u8; 10]).unwrap();
        assert!(!b(&d));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn control_epoch_is_raised_only_by_hybrid_requests_with_hybrid_pins() {
        let both = [SigAlg::Ed25519, SigAlg::MlDsa65];
        let store = MemoryEpochStore::new(0);
        assert!(
            raise_control_epoch(&store, CONTROL_HYBRID_EPOCH, &[SigAlg::Ed25519], true).is_err()
        );
        assert!(raise_control_epoch(&store, CONTROL_HYBRID_EPOCH, &both, false).is_err());
        // Other epochs are not this channel's to set.
        assert!(!raise_control_epoch(&store, 7, &both, true).unwrap());
        assert_eq!(store.load().unwrap(), 0);
        assert!(raise_control_epoch(&store, CONTROL_HYBRID_EPOCH, &both, true).unwrap());
        assert_eq!(store.load().unwrap(), CONTROL_HYBRID_EPOCH);
        assert!(!raise_control_epoch(&store, CONTROL_HYBRID_EPOCH, &both, true).unwrap());
    }

    #[test]
    fn stored_control_epoch_refuses_ed25519_only_control_but_keeps_releases() {
        let d = dir("ctlepoch");
        let (cmd, _) = pin_all(&d, true);
        let rel = signer(2);
        write_key(&d.join("release_signing.pub"), &rel);
        let epochs = ep(0, CONTROL_HYBRID_EPOCH);
        let (v, _) = build("a1", "p1", &d.join("command_signing.pub"), &d, &epochs).unwrap();
        assert_eq!(
            v.policy(),
            &VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH)
        );
        let now = chrono::Utc::now().timestamp();
        let sign = |s: &CompositeSigner, ctx, scope| {
            s.sign(ctx, scope, now, Some(now + 60), &serde_json::json!({}))
                .unwrap()
        };
        let agent = || Scope::agent("p1", "a1");
        assert!(v
            .verify(&sign(&cmd, Context::Config, agent()), Context::Config, now)
            .is_ok());
        assert!(v
            .verify(
                &sign(&signer(1), Context::Config, agent()),
                Context::Config,
                now
            )
            .is_err());
        assert!(v
            .verify(
                &sign(&rel, Context::Release, Scope::global()),
                Context::Release,
                now
            )
            .is_ok());
        // Without the hybrid pins the stored epoch still never downgrades:
        // the existing lockdown applies.
        std::fs::remove_file(d.join(COMMAND_MLDSA)).unwrap();
        let (v, hybrid) = build("a1", "p1", &d.join("command_signing.pub"), &d, &epochs).unwrap();
        assert!(!hybrid);
        assert!(!v.policy().accept_legacy_v1);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn control_epoch_check_never_stores_and_unknown_control_epochs_lock_down() {
        let both = [SigAlg::Ed25519, SigAlg::MlDsa65];
        let store = MemoryEpochStore::new(0);
        assert!(check_control_epoch(&store, CONTROL_HYBRID_EPOCH, &both, true).unwrap());
        assert_eq!(
            store.load().unwrap(),
            0,
            "the agent-side check must not write"
        );

        let d = dir("ctlunknown");
        pin_all(&d, true);
        // A control epoch above what this build knows: lockdown, no v1.
        let (v, _) = build(
            "a1",
            "p1",
            &d.join("command_signing.pub"),
            &d,
            &ep(0, CONTROL_HYBRID_EPOCH + 1),
        )
        .unwrap();
        assert!(!v.policy().accept_legacy_v1);
        assert_ne!(
            v.policy(),
            &VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH)
        );
        // The two floors are independent files: a policy floor alone does not
        // switch control channels to hybrid_control.
        let (v, _) = build("a1", "p1", &d.join("command_signing.pub"), &d, &ep(0, 0)).unwrap();
        assert_eq!(v.policy(), &VerifierPolicy::production_default());
        std::fs::remove_dir_all(d).unwrap();
    }
}
