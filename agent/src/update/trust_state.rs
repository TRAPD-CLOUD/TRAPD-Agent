//! Offline root set and the tamper-protected trust state of the update chain
//! (plan phase 4).
//!
//! * The **root set** (SLH-DSA-SHAKE-192s + Ed25519 per key, D1) is compiled
//!   into the binary from `agent/trust/root-set.json`. It is empty until the
//!   root ceremony (`deploy/ROOT-CEREMONY.md`); while it is empty, a
//!   `root-set.json` next to `release_signing.pub` in [`release_key_dir`]
//!   (root-owned, read-only for the agent) is used instead, for dev and
//!   self-hosted test installs. A non-empty compiled set always wins.
//! * The **trust state** holds the monotone floors (delegation epoch, release
//!   policy epoch, envelope-v2 policy epoch) and the last verified release
//!   delegation. It lives in [`trust_state_dir`], which only the privileged
//!   apply helper (or the installer) can write:
//!   - Linux: `/var/lib/trapd-trust`, created by the helper unit's
//!     `StateDirectory=trapd-trust` (0700 root). The agent unit runs with
//!     `ProtectSystem=strict` and that path is not in its `ReadWritePaths`, so
//!     even a compromised agent process cannot lower a floor.
//!   - Windows: `<config>\trust`, inside the data tree whose DACL grants write
//!     only to SYSTEM (Administrators read). The agent itself runs as SYSTEM,
//!     so there this protects against unprivileged users, not against code
//!     running in the agent process.
//!
//! The previous location (`<state>/sig_policy_epoch`, writable by the agent)
//! is no longer read: every deployed value there is 0, the floor every build
//! starts from anyway.
//!
//! [`release_key_dir`]: super::release_key_dir

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use trapd_sig::{EpochStore, FileEpochStore, RootSet, SignedEnvelope};

/// Compiled root set. Replaced by the ceremony output (public keys only).
const COMPILED_ROOT_SET: &str = include_str!("../../trust/root-set.json");

/// Release policy epoch this build enforces regardless of stored state.
///
/// * `0` — transition release: accepts v1 (Ed25519-only) release statements
///   and v2 bundles.
/// * `1` ([`trapd_sig::RELEASE_EPOCH_V2_ONLY`]) — set in the first release
///   after the transition; from then on only v2 bundles are accepted.
pub const BUILD_RELEASE_EPOCH: u64 = 0;

pub const SIG_POLICY_EPOCH_FILE: &str = "sig_policy_epoch";
/// Control-channel epoch (plan phase 5.3), raised only by the privileged
/// helper after it re-verified a hybrid-signed request
/// ([`super::trust_request`]). Separate from the other floors.
pub const SIG_CONTROL_EPOCH_FILE: &str = "sig_control_epoch";
const DELEGATION_EPOCH_FILE: &str = "delegation_epoch";
const RELEASE_EPOCH_FILE: &str = "release_epoch";
const DELEGATION_FILE: &str = "release-delegation.json";
/// Delegation of an update that is installed but not yet confirmed healthy.
const PENDING_DELEGATION_FILE: &str = "release-delegation.pending.json";
/// Committed delegation replaced by an update whose completion is not yet
/// durably recorded; keeps the rollback binary authorized until then.
const PREVIOUS_DELEGATION_FILE: &str = "release-delegation.previous.json";
/// Floors a committed delegation still has to raise once its update's
/// completion is durable (see [`TrustState::finalize_pending`]).
const PENDING_FINALIZATION_FILE: &str = "release-delegation.finalize.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PendingFinalization {
    delegation_epoch: u64,
    release_policy_epoch: u64,
}

/// Directory of the tamper-protected trust state (see module docs).
///
/// `TRAPD_TRUST_STATE_DIR` overrides it in debug builds only. Release builds
/// ignore it: the agent unit reads `/etc/trapd/agent.env`, which the agent
/// itself can write, so an override there would let a compromised agent point
/// its floors at a directory it controls.
pub fn trust_state_dir() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Some(dir) = std::env::var_os("TRAPD_TRUST_STATE_DIR") {
            return PathBuf::from(dir);
        }
    }
    if cfg!(target_os = "linux") {
        PathBuf::from("/var/lib/trapd-trust")
    } else if cfg!(windows) {
        crate::paths::config_dir().join("trust")
    } else {
        crate::paths::state_dir().join("trust")
    }
}

/// Key ids of the vendor's compiled root, which signs releases only.
#[cfg(target_os = "linux")]
pub fn vendor_root_key_ids() -> Result<Vec<String>> {
    let set =
        RootSet::from_json(COMPILED_ROOT_SET.as_bytes()).context("compiled root set is invalid")?;
    Ok(set.key_ids().to_vec())
}

/// The pinned root set: compiled first, then the file fallback.
pub fn root_set() -> Result<RootSet> {
    root_set_from(COMPILED_ROOT_SET.as_bytes(), &super::release_key_dir())
}

fn root_set_from(compiled: &[u8], release_dir: &Path) -> Result<RootSet> {
    let compiled = RootSet::from_json(compiled).context("compiled root set is invalid")?;
    if !compiled.is_empty() {
        return Ok(compiled);
    }
    let path = release_dir.join("root-set.json");
    match std::fs::read(&path) {
        Ok(bytes) => RootSet::from_json(&bytes)
            .map_err(|e| anyhow::anyhow!("{} is invalid: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RootSet::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Everything [`super::manifest::verify_offer`] needs for v2 release bundles.
#[derive(Debug, Clone, Default)]
pub struct ReleaseChain {
    pub root: RootSet,
    /// Highest delegation epoch accepted before.
    pub min_delegation_epoch: u64,
    /// `>= RELEASE_EPOCH_V2_ONLY` refuses v1 release statements.
    pub release_epoch_floor: u64,
}

/// Root set plus the persisted floors. Fails closed on corrupt state.
pub fn load_release_chain() -> Result<ReleaseChain> {
    TrustState::open().chain(root_set()?)
}

/// Monotone floors in one directory.
pub struct TrustState {
    dir: PathBuf,
}

impl TrustState {
    pub fn new(dir: PathBuf) -> Self {
        TrustState { dir }
    }

    pub fn open() -> Self {
        Self::new(trust_state_dir())
    }

    pub fn sig_policy_epochs(&self) -> FileEpochStore {
        FileEpochStore::new(self.dir.join(SIG_POLICY_EPOCH_FILE))
    }

    pub fn sig_control_epochs(&self) -> FileEpochStore {
        FileEpochStore::new(self.dir.join(SIG_CONTROL_EPOCH_FILE))
    }

    fn store(&self, name: &str) -> FileEpochStore {
        FileEpochStore::new(self.dir.join(name))
    }

    /// Load the chain state. A corrupt floor file fails closed.
    pub fn chain(&self, root: RootSet) -> Result<ReleaseChain> {
        let min_delegation_epoch = self
            .store(DELEGATION_EPOCH_FILE)
            .load()
            .context("trust state: delegation epoch unreadable")?;
        let stored_release = self
            .store(RELEASE_EPOCH_FILE)
            .load()
            .context("trust state: release epoch unreadable")?;
        Ok(ReleaseChain {
            root,
            min_delegation_epoch,
            // BUILD_RELEASE_EPOCH is 0 in the transition release; the next
            // release raises it, which makes this max() meaningful.
            #[allow(clippy::unnecessary_min_or_max)]
            release_epoch_floor: stored_release.max(BUILD_RELEASE_EPOCH),
        })
    }

    /// Raise the floors after a v2 release was verified (privileged helper
    /// only) and cache its delegation, in one step (tests). The apply helper uses the
    /// split [`Self::commit_delegation`] / [`Self::finalize_delegation`].
    #[cfg(test)]
    pub fn record_delegation(
        &self,
        delegation: &SignedEnvelope,
        epoch: u64,
        release_policy_epoch: u64,
    ) -> Result<()> {
        self.commit_delegation(delegation, epoch, release_policy_epoch)?;
        self.finalize_pending().map(|_| ())
    }

    /// Make `delegation` the committed one after a healthy start. The one it
    /// replaces is kept as "previous" (still trusted, floors unchanged) until
    /// [`Self::finalize_delegation`], so a crash before the update's completion
    /// is durable cannot strand a rollback binary signed by the old key.
    ///
    /// The floors it must raise are recorded first, in the trust directory, so
    /// that finalization survives a crash or I/O error between the update's
    /// completion and [`Self::finalize_pending`]: the helper retries it on
    /// every start. A rollback drops the record ([`Self::discard_finalization`]).
    pub fn commit_delegation(
        &self,
        delegation: &SignedEnvelope,
        epoch: u64,
        release_policy_epoch: u64,
    ) -> Result<()> {
        self.ensure_dir()?;
        let record = serde_json::to_vec(&PendingFinalization {
            delegation_epoch: epoch,
            release_policy_epoch,
        })
        .context("serialize pending finalization")?;
        crate::paths::write_atomic(&self.dir.join(PENDING_FINALIZATION_FILE), &record, 0o600)
            .context("trust state: cannot record pending finalization")?;
        let current = self.dir.join(DELEGATION_FILE);
        let previous = self.dir.join(PREVIOUS_DELEGATION_FILE);
        // Never overwrite an existing "previous": it belongs to an earlier
        // update that was not finalized and may still be the installed key.
        if !previous.exists() {
            match std::fs::rename(&current, &previous) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("trust state: cannot keep previous delegation"),
            }
        }
        let json = serde_json::to_vec(delegation).context("serialize delegation")?;
        crate::paths::write_atomic(&current, &json, 0o600)
            .context("trust state: cannot cache delegation")?;
        self.discard_pending_delegation()
    }

    /// After the update's completion is durably recorded: apply the recorded
    /// finalization, if any. Idempotent: the floors only rise, the record is
    /// removed last, so a repeat after a crash in between is harmless.
    /// Returns whether a record was applied.
    pub fn finalize_pending(&self) -> Result<bool> {
        let path = self.dir.join(PENDING_FINALIZATION_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).context("trust state: read pending finalization"),
        };
        let record: PendingFinalization =
            serde_json::from_slice(&bytes).context("trust state: parse pending finalization")?;
        self.finalize_delegation(record.delegation_epoch, record.release_policy_epoch)?;
        remove_if_present(&path).context("trust state: clear pending finalization")?;
        Ok(true)
    }

    /// Whether a committed delegation still waits for [`Self::finalize_pending`].
    pub fn has_pending_finalization(&self) -> bool {
        self.dir.join(PENDING_FINALIZATION_FILE).exists()
    }

    /// Drop a recorded finalization (the update it belongs to was rolled back).
    pub fn discard_finalization(&self) -> Result<()> {
        remove_if_present(self.dir.join(PENDING_FINALIZATION_FILE))
            .context("trust state: discard pending finalization")
    }

    /// Raise the floors (never lowers a value) and retire the previous delegation.
    fn finalize_delegation(&self, epoch: u64, release_policy_epoch: u64) -> Result<()> {
        self.ensure_dir()?;
        for (name, value) in [
            (DELEGATION_EPOCH_FILE, epoch),
            (RELEASE_EPOCH_FILE, release_policy_epoch),
        ] {
            let store = self.store(name);
            let current = store
                .load()
                .with_context(|| format!("trust state: {name} unreadable"))?;
            if value > current {
                store
                    .store(value)
                    .with_context(|| format!("trust state: cannot persist {name}"))?;
            }
        }
        remove_if_present(self.dir.join(PREVIOUS_DELEGATION_FILE))
            .context("trust state: cannot retire previous delegation")
    }

    /// The delegation kept by [`Self::commit_delegation`], if any (unverified).
    pub fn previous_delegation(&self) -> Option<SignedEnvelope> {
        Self::read_delegation(&self.dir.join(PREVIOUS_DELEGATION_FILE))
    }

    /// The cached release delegation, if any (unverified: callers verify it
    /// against the root set).
    pub fn cached_delegation(&self) -> Option<SignedEnvelope> {
        Self::read_delegation(&self.dir.join(DELEGATION_FILE))
    }

    /// The delegation of an update in flight, if any (unverified).
    pub fn pending_delegation(&self) -> Option<SignedEnvelope> {
        Self::read_delegation(&self.dir.join(PENDING_DELEGATION_FILE))
    }

    fn read_delegation(path: &Path) -> Option<SignedEnvelope> {
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Make a verified delegation's release keys available to the startup
    /// binary check *before* the new binary starts, without touching the
    /// committed delegation or any floor. The installed (rollback) binary stays
    /// authorized by the committed delegation until [`Self::record_delegation`]
    /// commits the new one after a healthy start.
    pub fn stage_delegation(&self, delegation: &SignedEnvelope) -> Result<()> {
        self.ensure_dir()?;
        let json = serde_json::to_vec(delegation).context("serialize delegation")?;
        crate::paths::write_atomic(&self.dir.join(PENDING_DELEGATION_FILE), &json, 0o600)
            .context("trust state: cannot stage delegation")
    }

    /// Drop a staged delegation (update rolled back or committed).
    pub fn discard_pending_delegation(&self) -> Result<()> {
        remove_if_present(self.dir.join(PENDING_DELEGATION_FILE))
            .context("trust state: cannot discard staged delegation")
    }

    /// Apply the trust directory's descriptor if the directory exists
    /// (Windows service start); never creates it.
    #[cfg(windows)]
    pub fn secure_existing_dir(&self) -> Result<()> {
        if self.dir.exists() {
            secure_windows_trust_dir(&self.dir)?;
        }
        Ok(())
    }

    pub(crate) fn ensure_dir(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            crate::paths::private_directory(&self.dir)
                .with_context(|| format!("trust state dir {}", self.dir.display()))?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::fs::create_dir_all(&self.dir)
                .with_context(|| format!("trust state dir {}", self.dir.display()))?;
            crate::paths::secure_data_tree();
            #[cfg(windows)]
            secure_windows_trust_dir(&self.dir)?;
        }
        Ok(())
    }
}

/// Owner SYSTEM, protected DACL: SYSTEM full control, Administrators read and
/// execute, `OWNER RIGHTS` read-control only (the data-directory descriptor,
/// `DIR_SDDL`). Its ACEs are inheritable, so files written later get the same
/// access.
#[cfg_attr(not(windows), allow(dead_code))]
fn trust_dir_sddl() -> String {
    format!("O:SY{}", crate::paths::acl_sddl::DIR_SDDL)
}

/// Descriptor re-applied to every file already in the trust directory.
#[cfg_attr(not(windows), allow(dead_code))]
const TRUST_FILE_SDDL: &str = "O:SYD:P(A;;FA;;;SY)(A;;FRFX;;;BA)(A;;RC;;;OW)";

/// Lock the trust directory to SYSTEM (finding from a live test): on hosts
/// installed by older MSIs the config folder grants Administrators full
/// control, and the trust directory used to inherit it, so an administrator
/// could lower the epoch floors. The directory therefore gets its own
/// protected descriptor, independent of the parent and of the legacy-ACL
/// switch, and every file in it is reset as well.
///
/// Only the SYSTEM service applies it (an elevated console run would lock
/// itself out). For the service it fails closed: the floors are not written
/// into a directory an administrator could change.
#[cfg(windows)]
fn secure_windows_trust_dir(dir: &Path) -> Result<()> {
    if !crate::winacl::is_local_system() {
        return Ok(());
    }
    if std::fs::symlink_metadata(dir)
        .with_context(|| format!("trust state dir {}", dir.display()))?
        .file_type()
        .is_symlink()
    {
        anyhow::bail!("trust state dir {} is a reparse point", dir.display());
    }
    crate::winacl::set_file_security(dir, &trust_dir_sddl())
        .with_context(|| format!("cannot secure trust state dir {}", dir.display()))?;
    for entry in std::fs::read_dir(dir).with_context(|| format!("list {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            // A planted link could redirect a floor write; remove the link
            // itself (never its target).
            tracing::warn!(path = %path.display(), "removing a reparse point from the trust state dir");
            std::fs::remove_file(&path)
                .or_else(|_| std::fs::remove_dir(&path))
                .with_context(|| format!("remove {}", path.display()))?;
            continue;
        }
        if kind.is_dir() {
            // The trust state is flat: refuse rather than guess.
            anyhow::bail!(
                "unexpected folder {} in the trust state dir",
                path.display()
            );
        }
        if let Err(e) = crate::winacl::set_file_security(&path, TRUST_FILE_SDDL) {
            // The owner of the policy trust record may have renamed its temp
            // file meanwhile.
            if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            return Err(e)
                .with_context(|| format!("cannot secure trust state file {}", path.display()));
        }
    }
    Ok(())
}

/// Whether `dir` really carries the trust descriptor. A file system without
/// ACLs, for example, accepts files but protects nothing.
#[cfg(windows)]
pub(crate) fn verify_windows_trust_dir(dir: &Path) -> Result<()> {
    use crate::paths::acl_sddl::{dacl_matches, owner_of};
    let actual = crate::winacl::get_file_security(dir)?;
    anyhow::ensure!(
        owner_of(&actual).as_deref() == Some("SY")
            && dacl_matches(&actual, &trust_dir_sddl(), true),
        "trust state dir {} is not protected",
        dir.display()
    );
    Ok(())
}

/// Ed25519 halves of the release keys in the committed, staged and previous
/// delegations, each verified against the root set. All are needed while an
/// update is in flight: the new binary is signed by a staged (later committed)
/// key, the rollback binary by the committed (later previous) one. A delegation is checked at the time it claims to
/// have been issued, not now: it was already accepted when the binary was
/// installed, and the binary's signature does not stop being valid when the
/// delegation expires. Its epoch must still meet the stored floor.
pub fn delegated_release_ed25519_keys(
    state: &TrustState,
    root: &RootSet,
) -> Vec<ed25519_dalek::VerifyingKey> {
    let floor = state
        .store(DELEGATION_EPOCH_FILE)
        .load()
        .unwrap_or(u64::MAX);
    let mut keys = Vec::new();
    for env in [
        state.cached_delegation(),
        state.pending_delegation(),
        state.previous_delegation(),
    ]
    .into_iter()
    .flatten()
    {
        let Some(issued_at) = trapd_sig::claimed_issued_at(&env) else {
            continue;
        };
        match trapd_sig::verify_delegation(&env, root, None, issued_at, floor) {
            Ok(d) => keys.extend(ed25519_release_keys(&d)),
            Err(e) => {
                tracing::warn!(error = %e, "cached release delegation does not verify; ignored");
            }
        }
    }
    keys
}

/// Ed25519 parts of all release keys of a verified delegation.
pub fn ed25519_release_keys(d: &trapd_sig::VerifiedDelegation) -> Vec<ed25519_dalek::VerifyingKey> {
    use base64::Engine as _;
    d.keys_with_role(trapd_sig::Role::Release)
        .flat_map(|k| k.parts.iter())
        .filter(|p| p.alg == u64::from(trapd_sig::SigAlg::Ed25519.id()))
        .filter_map(|p| {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&p.pk)
                .ok()?;
            ed25519_dalek::VerifyingKey::from_bytes(&raw.try_into().ok()?).ok()
        })
        .collect()
}

/// Remove a file, treating an already-absent file as success.
fn remove_if_present(path: impl AsRef<Path>) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: the Windows trust directory must not inherit an
    /// Administrators-writable parent ACL.
    #[test]
    fn windows_trust_dir_descriptor_is_protected_and_admin_read_only() {
        let dir = trust_dir_sddl();
        assert!(dir.starts_with("O:SYD:P("), "{dir}");
        assert!(dir.contains("(A;OICI;FA;;;SY)"));
        assert!(dir.contains("(A;OICI;FRFX;;;BA)"));
        assert!(dir.contains("(A;OICI;RC;;;OW)"));
        assert!(!dir.contains(";FA;;;BA)"));
        assert!(TRUST_FILE_SDDL.starts_with("O:SYD:P("));
        assert!(TRUST_FILE_SDDL.contains("(A;;FA;;;SY)"));
        assert!(TRUST_FILE_SDDL.contains("(A;;FRFX;;;BA)"));
        assert!(!TRUST_FILE_SDDL.contains(";FA;;;BA)"));
        assert!(!TRUST_FILE_SDDL.contains("OICI"));
    }

    fn tmp() -> PathBuf {
        // 0700 like the real state dir: private_directory refuses
        // group-writable ancestors.
        let p = std::env::temp_dir().join(format!("trapd-trust-{}", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&p)
            .unwrap();
        #[cfg(not(unix))]
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// The agent and guard units must never be able to write the trust state
    /// or the release key dir (which holds the root-set fallback): both rely
    /// on `ProtectSystem=strict` plus `ReadWritePaths` not covering them.
    #[test]
    fn agent_units_cannot_write_trust_state_or_release_keys() {
        let protected = [
            Path::new("/var/lib/trapd-trust"),
            Path::new("/etc/trapd-release"),
        ];
        for (name, unit) in [
            (
                "trapd-agent.service",
                include_str!("../../../deploy/trapd-agent.service"),
            ),
            (
                "trapd-guard.service",
                include_str!("../../../deploy/trapd-guard.service"),
            ),
        ] {
            assert!(
                unit.lines().any(|l| l.trim() == "ProtectSystem=strict"),
                "{name} must use ProtectSystem=strict"
            );
            for line in unit.lines().map(str::trim) {
                let Some(paths) = line.strip_prefix("ReadWritePaths=") else {
                    continue;
                };
                for p in paths.split_whitespace() {
                    let p = Path::new(p.trim_start_matches(['-', '+']));
                    for prot in protected {
                        assert!(
                            !prot.starts_with(p),
                            "{name}: ReadWritePaths {} covers {}",
                            p.display(),
                            prot.display()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn compiled_root_set_parses() {
        RootSet::from_json(COMPILED_ROOT_SET.as_bytes()).unwrap();
    }

    #[test]
    fn file_fallback_only_when_compiled_set_is_empty() {
        let dir = tmp();
        let empty = br#"{"format":"trapd/root-set/v1","keys":[]}"#;
        assert!(root_set_from(empty, &dir).unwrap().is_empty());
        std::fs::write(dir.join("root-set.json"), b"garbage").unwrap();
        assert!(root_set_from(empty, &dir).is_err());
    }

    #[test]
    fn floors_only_rise_and_build_epoch_applies() {
        let dir = tmp();
        let state = TrustState::new(dir.join("trust"));
        let chain = state.chain(RootSet::default()).unwrap();
        assert_eq!(chain.min_delegation_epoch, 0);
        assert_eq!(chain.release_epoch_floor, BUILD_RELEASE_EPOCH);

        let env: SignedEnvelope = serde_json::from_value(serde_json::json!({
            "v": 2, "key_id": "k1-00", "protected": "", "sigs": []
        }))
        .unwrap();
        state.record_delegation(&env, 5, 1).unwrap();
        state.record_delegation(&env, 3, 0).unwrap();
        let chain = state.chain(RootSet::default()).unwrap();
        assert_eq!(chain.min_delegation_epoch, 5);
        assert_eq!(chain.release_epoch_floor, 1);

        std::fs::write(dir.join("trust").join(RELEASE_EPOCH_FILE), "x").unwrap();
        assert!(state.chain(RootSet::default()).is_err());
    }
}
