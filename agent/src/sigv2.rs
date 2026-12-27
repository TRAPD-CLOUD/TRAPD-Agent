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
//! **Delegated control keys (B-0020).** Once the trust service accepted a
//! control key delegation of the installation root, its keys replace
//! `command_signing.pub` and `command_signing.mldsa65.pub`: those files are not
//! read for v2 any more and legacy v1, which only knows that file, is refused.
//! A stored delegation that cannot be used leaves *no* control key; releases
//! and maintenance are not affected. The consumers ask [`get`] for every
//! message, so a rotation takes effect without a restart ([`refresh`]).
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

use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context as _, Result};
use tracing::{error, info, warn};
use trapd_command::trust::control_keys::{self, ControlKeysReport, KeySource, Stored};
use trapd_sig::{
    admit_policy, Context, EpochStore, Identity, SigAlg, SignedEnvelope, TrustStore, TrustedKey,
    Verifier, VerifierPolicy, CONTROL_HYBRID_EPOCH,
};

static INSTALLED: RwLock<Option<Built>> = RwLock::new(None);

/// A verifier and what it was built from.
#[derive(Clone)]
pub(crate) struct Built {
    pub verifier: Arc<Verifier>,
    /// Hybrid keys are trusted for every control context.
    pub hybrid: bool,
    pub control: ControlKeysReport,
}

fn installed() -> Option<Built> {
    INSTALLED.read().unwrap_or_else(|p| p.into_inner()).clone()
}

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
    installed().is_some_and(|b| b.hybrid)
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
    installed().map(|b| b.verifier)
}

/// The control keys the installed verifier trusts.
pub fn control_keys() -> Option<ControlKeysReport> {
    installed().map(|b| b.control)
}

/// Build and install the verifier for this enrolled agent. Idempotent: later
/// calls return the first instance. Returns `None` (v2 refused, v1 handled as
/// before) when the command key itself is missing.
pub fn init(agent_id: &str, project_id: &str) -> Option<Arc<Verifier>> {
    if let Some(v) = get() {
        return Some(v);
    }
    let built = build_for(agent_id, project_id)?;
    let mut slot = INSTALLED.write().unwrap_or_else(|p| p.into_inner());
    Some(Arc::clone(&slot.get_or_insert(built).verifier))
}

/// Install the control keys the trust service has now, if they differ from the
/// ones in use. Does nothing before [`init`]. When the new verifier cannot be
/// built the previous one stays; the trust service, which decides on every
/// command and config again, does not depend on it.
pub fn refresh(now: &ControlKeysReport) {
    if installed().is_none_or(|b| b.control == *now) {
        return;
    }
    let Some(creds) = crate::enrollment::load_persisted_blocking() else {
        return;
    };
    if let Some(built) = build_for(&creds.agent_id, &creds.project_id) {
        info!(epoch = built.control.epoch, key_ids = ?built.control.key_ids, "control keys changed");
        *INSTALLED.write().unwrap_or_else(|p| p.into_inner()) = Some(built);
    }
}

fn build_for(agent_id: &str, project_id: &str) -> Option<Built> {
    match build_from_pins(agent_id, project_id) {
        Ok(b) => {
            info!(
                hybrid = b.hybrid,
                epoch = b.verifier.policy().epoch,
                legacy_v1 = b.verifier.policy().accept_legacy_v1,
                control_keys = ?b.control.source,
                "envelope-v2 verifier ready"
            );
            Some(b)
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
        build_for(&creds.agent_id, &creds.project_id).map(|b| b.verifier)
    })
}

/// A verifier from the keys pinned or delegated right now, for the trust
/// service: it must not depend on what this process installed at its start.
pub(crate) fn build_from_pins(agent_id: &str, project_id: &str) -> Result<Built> {
    let root = crate::trust::installation_root();
    let stored = control_keys::load(
        &crate::update::trust_state::trust_state_dir(),
        agent_id,
        root.as_ref(),
    );
    build_with(
        agent_id,
        project_id,
        &crate::prevention::command_pubkey_path(),
        &crate::update::release_key_dir(),
        &EpochFiles::open(),
        &stored,
    )
    .map(|mut b| {
        b.control.root_key_ids = root.map(|r| r.key_ids().to_vec()).unwrap_or_default();
        b
    })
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

/// Without a delegation.
#[cfg(test)]
pub(crate) fn build(
    agent_id: &str,
    project_id: &str,
    command_key: &Path,
    release_dir: &Path,
    epochs: &EpochFiles,
) -> Result<(Verifier, bool)> {
    build_with(
        agent_id,
        project_id,
        command_key,
        release_dir,
        epochs,
        &Stored::None,
    )
    .map(|b| (Verifier::clone(&b.verifier), b.hybrid))
}

fn trusted(parts: Vec<(SigAlg, Vec<u8>)>, contexts: &[Context]) -> Result<TrustedKey> {
    TrustedKey::new(parts, contexts.iter().copied(), None)
        .map_err(|e| anyhow::anyhow!("trusted key: {e}"))
}

/// The ML-DSA half next to an Ed25519 pin. A malformed or unpaired file only
/// disables hybrid.
fn hybrid_pin(
    path: &Path,
    ed: Option<&Vec<u8>>,
    contexts: &[Context],
) -> Result<Option<TrustedKey>> {
    let ml = match read_raw_key(path, SigAlg::MlDsa65) {
        Ok(Some(ml)) => ml,
        Ok(None) => return Ok(None),
        Err(e) => {
            warn!(error = %e, "ignoring malformed hybrid key");
            return Ok(None);
        }
    };
    let Some(ed) = ed else {
        warn!(path = %path.display(), "hybrid key without its Ed25519 half — ignored");
        return Ok(None);
    };
    trusted(
        vec![(SigAlg::Ed25519, ed.clone()), (SigAlg::MlDsa65, ml)],
        contexts,
    )
    .map(Some)
}

/// The control keys of the enrolment files; whether they are a hybrid pair.
fn pinned_control(command_key: &Path) -> Result<(Vec<TrustedKey>, bool)> {
    let command = read_ed25519(command_key)?
        .with_context(|| format!("command key {} missing", command_key.display()))?;
    let pair = hybrid_pin(
        &command_key.with_file_name(COMMAND_MLDSA),
        Some(&command),
        &CONTROL_KEY_CONTEXTS,
    )?;
    let mut keys = vec![trusted(
        vec![(SigAlg::Ed25519, command)],
        &CONTROL_KEY_CONTEXTS,
    )?];
    let hybrid = pair.is_some();
    keys.extend(pair);
    Ok((keys, hybrid))
}

pub(crate) fn build_with(
    agent_id: &str,
    project_id: &str,
    command_key: &Path,
    release_dir: &Path,
    epochs: &EpochFiles,
    stored: &Stored,
) -> Result<Built> {
    let mut control = ControlKeysReport::default();
    let (mut control_keys, control_hybrid) = match stored {
        Stored::None => pinned_control(command_key)?,
        Stored::Active(delegated) => {
            control.source = KeySource::Delegated;
            control.epoch = delegated.floor().epoch;
            let hybrid = delegated
                .keys()
                .iter()
                .all(|k| k.public_key(SigAlg::MlDsa65).is_some());
            (delegated.verifying_keys(), hybrid)
        }
        Stored::Damaged { floor, reason } => {
            error!(%reason, "control key delegation unusable — no command or config is accepted until it is delivered again");
            control.source = KeySource::Damaged;
            control.epoch = floor.as_ref().map_or(0, |f| f.epoch);
            (Vec::new(), false)
        }
    };

    // The same key in two roles would merge trust domains.
    let mut role_keys: Vec<(Vec<u8>, Context)> = Vec::new();
    for (file, ctx) in [
        ("release_signing.pub", Context::Release),
        ("maintenance_signing.pub", Context::Maintenance),
    ] {
        match read_ed25519(&release_dir.join(file)) {
            Ok(Some(pk)) => {
                if role_keys.iter().any(|(other, _)| *other == pk) {
                    anyhow::bail!("the same Ed25519 key is pinned for two roles");
                }
                role_keys.push((pk, ctx));
            }
            Ok(None) => {}
            // A malformed optional key only disables that context.
            Err(e) => warn!(error = %e, "ignoring malformed key for envelope v2"),
        }
    }
    let before = control_keys.len();
    control_keys.retain(|k| {
        role_keys
            .iter()
            .all(|(pk, _)| k.public_key(SigAlg::Ed25519) != Some(pk.as_slice()))
    });
    if control_keys.len() != before {
        if matches!(stored, Stored::None) {
            anyhow::bail!("the same Ed25519 key is pinned for two roles");
        }
        // Not an error for the whole verifier: that would also refuse the next
        // delegation, the only thing that can correct this one.
        error!("a delegated control key is already pinned for another role — ignored");
    }

    let maintenance = hybrid_pin(
        &release_dir.join(MAINTENANCE_MLDSA),
        role_keys
            .iter()
            .find(|(_, c)| *c == Context::Maintenance)
            .map(|(pk, _)| pk),
        &[Context::Maintenance],
    )?;
    let hybrid = control_hybrid && maintenance.is_some();

    let mut trust = TrustStore::new();
    for key in control_keys {
        control.key_ids.push(key.key_id().to_string());
        trust.insert(key);
    }
    control.key_ids.sort_unstable();
    for (pk, ctx) in role_keys {
        trust.insert(trusted(vec![(SigAlg::Ed25519, pk)], &[ctx])?);
    }
    if let Some(pair) = maintenance {
        trust.insert(pair);
    }

    let mut policy = admitted_policy(epochs, hybrid);
    if !matches!(stored, Stored::None) {
        // v1 knows only the replaced key file.
        policy.accept_legacy_v1 = false;
    }
    let identity = Identity {
        agent_id: agent_id.to_string(),
        project_id: Some(project_id.to_string()),
        ..Identity::default()
    };
    Ok(Built {
        verifier: Arc::new(Verifier::new(trust, policy, identity)),
        hybrid,
        control,
    })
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
    use std::path::PathBuf;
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

    // ── Delegated control keys (B-0020) ─────────────────────────────────────

    const INSTALLATION: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";

    /// `keys` delegated by an installation root, as the trust service stores it.
    fn delegated(keys: &[&CompositeSigner]) -> Stored {
        use trapd_sig::{
            DelegatedKey, Delegation, PartSigner, PublicKeyPart, Role, RootSet, SlhDsaSigner,
        };
        let parts = |s: &CompositeSigner| -> Vec<(SigAlg, Vec<u8>)> {
            let k = s.trusted_key([Context::Command], None).unwrap();
            k.algorithms()
                .map(|a| (a, k.public_key(a).unwrap().to_vec()))
                .collect()
        };
        let s = [9u8; 24];
        let root_parts: Vec<Box<dyn PartSigner>> = vec![
            Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
            Box::new(Ed25519Signer::from_seed(&[9; 32])),
        ];
        let root = CompositeSigner::new(root_parts).unwrap();
        let now = chrono::Utc::now().timestamp();
        let env = root
            .sign(
                Context::Delegation,
                Scope::global(),
                now,
                Some(now + 3600),
                &Delegation {
                    cell: Some(INSTALLATION.into()),
                    epoch: 4,
                    release_policy_epoch: 0,
                    keys: keys
                        .iter()
                        .map(|k| DelegatedKey {
                            role: Role::Control,
                            parts: parts(k)
                                .iter()
                                .map(|(a, pk)| PublicKeyPart::new(*a, pk))
                                .collect(),
                            not_after: now + 3600,
                        })
                        .collect(),
                },
            )
            .unwrap();
        let set = RootSet::from_keys(vec![parts(&root)]).unwrap();
        Stored::Active(control_keys::verify(&env, &set, INSTALLATION, now).unwrap())
    }

    /// A host enrolled with key 1; 3 is its maintenance key.
    fn enrolled(tag: &str) -> PathBuf {
        let d = dir(tag);
        write_key(&d.join("command_signing.pub"), &signer(1));
        write_key(&d.join("maintenance_signing.pub"), &signer(3));
        d
    }

    fn built(d: &Path, stored: &Stored) -> Built {
        let command = d.join("command_signing.pub");
        build_with("a1", "p1", &command, d, &ep(0, 0), stored).unwrap()
    }

    fn trusts(b: &Built, key: &CompositeSigner, context: Context) -> bool {
        let now = chrono::Utc::now().timestamp();
        let scope = Scope::agent("p1", "a1");
        let env = key
            .sign(context, scope, now, Some(now + 60), &serde_json::json!({}))
            .unwrap();
        b.verifier.verify(&env, context, now).is_ok()
    }

    #[test]
    fn a_delegation_replaces_the_key_file_and_nothing_else() {
        let d = enrolled("delegated");
        let b = built(&d, &delegated(&[&signer(7)]));
        for c in CONTROL_KEY_CONTEXTS {
            assert!(trusts(&b, &signer(7), c), "{c}");
            assert!(!trusts(&b, &signer(1), c), "the key file still counts: {c}");
        }
        assert!(!trusts(&b, &signer(7), Context::Maintenance));
        assert!(!trusts(&b, &signer(7), Context::Release));
        assert!(trusts(&b, &signer(3), Context::Maintenance));
        // v1 is verified with the replaced file, so it is over.
        assert!(!b.verifier.policy().accept_legacy_v1);
        assert_eq!(
            (b.control.source, b.control.epoch),
            (KeySource::Delegated, 4)
        );
        assert_eq!(b.control.key_ids, [signer(7).key_id()]);
        // A manipulated or missing file has no effect (B-0020, exit criteria).
        write_key(&d.join("command_signing.pub"), &signer(8));
        assert!(!trusts(
            &built(&d, &delegated(&[&signer(7)])),
            &signer(8),
            Context::Command
        ));
        std::fs::remove_file(d.join("command_signing.pub")).unwrap();
        assert!(trusts(
            &built(&d, &delegated(&[&signer(7)])),
            &signer(7),
            Context::Command
        ));
    }

    #[test]
    fn a_damaged_delegation_leaves_no_control_key_but_keeps_maintenance() {
        let d = enrolled("damaged");
        let damaged = Stored::Damaged {
            floor: None,
            reason: "test".into(),
        };
        let b = built(&d, &damaged);
        assert!(!trusts(&b, &signer(1), Context::Command));
        assert!(!b.verifier.policy().accept_legacy_v1);
        assert!(trusts(&b, &signer(3), Context::Maintenance));
        assert_eq!(b.control.source, KeySource::Damaged);
        assert!(b.control.key_ids.is_empty());
    }

    #[test]
    fn a_delegated_key_of_another_role_is_ignored_without_losing_the_verifier() {
        let d = enrolled("role-clash");
        let b = built(&d, &delegated(&[&signer(3), &signer(7)]));
        assert!(!trusts(&b, &signer(3), Context::Command));
        assert!(trusts(&b, &signer(3), Context::Maintenance));
        assert!(trusts(&b, &signer(7), Context::Command));
        assert_eq!(b.control.key_ids, [signer(7).key_id()]);
    }

    #[test]
    fn without_a_delegation_the_key_file_and_v1_count_as_before() {
        let d = enrolled("pinned");
        let b = built(&d, &Stored::None);
        assert!(trusts(&b, &signer(1), Context::Command));
        assert!(b.verifier.policy().accept_legacy_v1);
        assert_eq!((b.control.source, b.control.epoch), (KeySource::Pinned, 0));
        assert_eq!(b.control.key_ids, [signer(1).key_id()]);
    }
}
