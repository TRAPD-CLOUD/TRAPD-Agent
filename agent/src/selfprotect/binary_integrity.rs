//! Binary self-integrity verification.
//!
//! On first run the SHA256 hash of the running executable is written to the
//! baseline (`binary.sha256`).  On every subsequent start the hash is
//! re-computed and compared against it.  A mismatch aborts startup.
//!
//! Trust model (what may refresh a stale baseline):
//!   * the MSI / deb installer (removes the baseline inside its transaction; the
//!     MSI then stores the release's signature if it was given the statements),
//!   * signed self-update (`update::apply` rewrites binary + `binary.sig` +
//!     baseline together after verifying the release signature),
//!   * a binary whose digest carries a valid Ed25519 signature (`binary.sig`)
//!     under the pinned release key: the baseline is then refreshed atomically,
//!   * an operator who deliberately deletes the baseline (see the error text).
//!
//! Nothing else does.  An unsigned binary with a stale baseline is refused,
//! and is never trusted just because it is "newer" or claims a version.
//!
//! Verification key resolution (`resolve_signing_key`):
//!   1. `release_signing.pub` in the release key dir (Linux
//!      `/etc/trapd-release`, read-only for the agent; Windows `config\`),
//!   2. legacy `config/signing.pub`, only if (1) is absent.  The release key
//!      always wins so an agent-writable legacy file can never override the
//!      pinned anchor.
//!
//! If no key exists, or the key exists but there is no `binary.sig`, signature
//! verification is skipped (warning) and only the hash baseline protects the
//! binary.  A key + `binary.sig` that do not verify is always fatal.
//!
//! Restart-loop guard: an integrity violation is not transient, so retrying
//! quickly can never help.  Each consecutive failure for the same binary hash
//! is counted in the state dir and the process holds for an exponentially
//! growing delay (30 s .. 15 min) before exiting, so the service manager does
//! not spin.  A later fixed baseline is still picked up automatically.
//!
//! Layout:
//!   config/binary.sha256 - "sha256:<hex>" baseline (written on first run)
//!   config/binary.sig    - 64-byte raw Ed25519 signature over the raw digest

use std::io::Read as IoRead;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::guard::witness;
use crate::paths;
use crate::paths::binary_baseline_line as baseline_line;

/// Location of the baseline. Also used by the update helper, which must rewrite
/// it whenever it swaps the binary (see `update::apply`).
pub(crate) fn hash_store_path() -> PathBuf {
    paths::config_dir().join("binary.sha256")
}

fn sig_path() -> PathBuf {
    paths::config_dir().join("binary.sig")
}

fn guard_path() -> PathBuf {
    paths::state_dir().join("integrity_guard")
}

/// Pinned verification key for `binary.sig`; see the module docs.
pub(crate) fn resolve_signing_key(release_dir: &Path, config_dir: &Path) -> Option<PathBuf> {
    let release = release_dir.join("release_signing.pub");
    if release.exists() {
        return Some(release);
    }
    let legacy = config_dir.join("signing.pub");
    if legacy.exists() {
        warn!(
            path = %legacy.display(),
            "using legacy signing.pub; provision release_signing.pub instead"
        );
        return Some(legacy);
    }
    None
}

pub(crate) fn load_signing_key(path: &Path) -> Result<ed25519_dalek::VerifyingKey> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("Cannot read Ed25519 public key from {}", path.display()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "{} must be exactly 32 raw bytes (Ed25519 verifying key)",
            path.display()
        )
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr).with_context(|| {
        format!(
            "{} contains an invalid Ed25519 verifying key",
            path.display()
        )
    })
}

/// Typed so callers can tell a (non-transient) integrity violation apart from
/// an I/O error and hold off before exiting.
#[derive(Debug)]
pub struct IntegrityViolation {
    message: String,
    pub hold: Duration,
    /// Consecutive failures for this binary hash (1 on the first).
    pub failures: u32,
    /// `sha256:<hex>` of the running executable that failed the check.
    pub hash: String,
}

impl std::fmt::Display for IntegrityViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for IntegrityViolation {}

/// How long the caller should wait before exiting after `err`, if it is an
/// integrity violation. Callers sleep (stop-aware where possible) then exit.
pub fn hold_duration(err: &anyhow::Error) -> Option<Duration> {
    err.downcast_ref::<IntegrityViolation>().map(|v| v.hold)
}

/// 30 s, 60 s, 120 s ... capped at 15 min.
fn backoff(consecutive_failures: u32) -> Duration {
    let exp = consecutive_failures.saturating_sub(1).min(5);
    Duration::from_secs((30u64 << exp).min(15 * 60))
}

fn read_guard(path: &Path) -> Option<(String, u32)> {
    let text = std::fs::read_to_string(path).ok()?;
    let (hash, count) = text.trim().rsplit_once(' ')?;
    Some((hash.to_string(), count.parse().ok()?))
}

/// Count this failure (per distinct binary hash). Best-effort: a guard that
/// cannot be written degrades to the minimum delay, never to a skipped check.
fn record_failure(path: &Path, hash_str: &str) -> u32 {
    let count = match read_guard(path) {
        Some((h, n)) if h == hash_str => n.saturating_add(1),
        _ => 1,
    };
    if let Err(e) = paths::write_atomic(path, format!("{hash_str} {count}").as_bytes(), 0o600) {
        warn!(error = %e, "could not persist integrity failure counter");
    }
    count
}

fn clear_guard(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[derive(Debug, PartialEq, Eq)]
enum SignatureStatus {
    /// `binary.sig` verified under the pinned key.
    Verified,
    /// No key or no signature: only the baseline protects the binary.
    NotChecked,
}

/// Run all binary integrity checks.  Call this once at agent startup,
/// before any network connections or sensitive operations.
///
/// Hard failures (the agent refuses to start):
///   * the stored baseline does not match the running binary and the binary
///     is not covered by a valid signature, OR
///   * an Ed25519 signature is present but does not verify.
///
/// Soft failures (warn and continue) cover the *absence* of a writable baseline
/// location, e.g. a non-root test run where the config directory is read-only.
pub fn check() -> Result<()> {
    let exe = exe_path()?;
    let (hash_hex, hash_bytes) = sha256_of_file(&exe)?;
    let hash_str = baseline_line(&hash_hex);

    super::binary_report::note_running(&hash_hex);

    info!(binary = %exe.display(), hash = %hash_str, "Binary integrity check started");

    let (key, delegated) = trusted_keys();
    run_check(
        &exe,
        &hash_str,
        &hash_bytes,
        key.as_deref(),
        &delegated,
        &sig_path(),
        &hash_store_path(),
        &guard_path(),
    )
}

/// The keys `binary.sig` may be made with: the pinned one and those delegated by
/// the offline root. The startup check and the installer import must agree on
/// them, or the import could store a signature the next start refuses.
fn trusted_keys() -> (Option<PathBuf>, Vec<ed25519_dalek::VerifyingKey>) {
    let key = resolve_signing_key(&crate::update::release_key_dir(), paths::config_dir());
    // Release keys delegated by the offline root (v2 releases sign binary.sig
    // with the Ed25519 half of a delegated release key).
    let delegated = match crate::update::trust_state::root_set() {
        Ok(root) if !root.is_empty() => crate::update::trust_state::delegated_release_ed25519_keys(
            &crate::update::trust_state::TrustState::open(),
            &root,
        ),
        Ok(_) => Vec::new(),
        Err(e) => {
            warn!(error = %e, "root set unavailable; delegated release keys ignored");
            Vec::new()
        }
    };
    (key, delegated)
}

#[allow(clippy::too_many_arguments)]
fn run_check(
    exe: &Path,
    hash_str: &str,
    hash_bytes: &[u8],
    key: Option<&Path>,
    delegated: &[ed25519_dalek::VerifyingKey],
    sig: &Path,
    baseline: &Path,
    guard: &Path,
) -> Result<()> {
    // A failed signature must never leave a new trusted baseline behind.
    let status = match verify_ed25519_signature(hash_bytes, key, delegated, sig) {
        Ok(status) => status,
        Err(e) => return Err(violation(guard, hash_str, format!("{e:#}"))),
    };
    match check_baseline(exe, baseline, hash_str, status == SignatureStatus::Verified) {
        Ok(()) => {
            clear_guard(guard);
            Ok(())
        }
        Err(e) => Err(violation(guard, hash_str, format!("{e:#}"))),
    }
}

fn violation(guard: &Path, hash_str: &str, message: String) -> anyhow::Error {
    let failures = record_failure(guard, hash_str);
    anyhow::Error::new(IntegrityViolation {
        message,
        hold: backoff(failures),
        failures,
        hash: hash_str.to_string(),
    })
}

/// Outcome of a read-only recheck while the agent is running.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Drift {
    Unchanged,
    /// No baseline to compare against (never written or removed by an update).
    NoBaseline,
    /// The file at the executable's path no longer matches the baseline.
    Modified {
        expected: String,
        current: String,
    },
}

/// Re-hash the executable path and compare with the recorded baseline without
/// ever writing it. Blocking: call from `spawn_blocking`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn recheck() -> Result<Drift> {
    let exe = exe_path()?;
    let (hash_hex, _) = sha256_of_file(&exe)?;
    compare_to_baseline(&hash_store_path(), &baseline_line(&hash_hex))
}

/// The keys of [`trusted_keys`], loaded. An unreadable pinned key is left out;
/// the startup check is the place that refuses to run with one.
pub(crate) fn trusted_key_set() -> Vec<ed25519_dalek::VerifyingKey> {
    let (pinned, mut keys) = trusted_keys();
    keys.extend(load_pinned(pinned));
    keys
}

/// The release key pinned on this host.
pub(crate) fn pinned_key() -> Option<ed25519_dalek::VerifyingKey> {
    load_pinned(trusted_keys().0)
}

fn load_pinned(path: Option<PathBuf>) -> Option<ed25519_dalek::VerifyingKey> {
    match path.map(|path| load_signing_key(&path)).transpose() {
        Ok(key) => key,
        Err(e) => {
            warn!(error = %e, "pinned release key ignored");
            None
        }
    }
}

/// Signature state of the installed program for the heartbeat.
pub fn signature_now() -> Result<super::binary_report::Signature> {
    let now = observe_installed(None)?;
    Ok(super::binary_report::classify(
        &now,
        !trusted_key_set().is_empty(),
    ))
}

/// Where the Debian package keeps the signature its postinst installs.
const PACKAGED_SIGNATURE: &str = "/usr/share/trapd-agent/binary.sig";

/// The installed program and the state of its signature, for the guard.
/// Read-only and independent of the hash baseline. `pinned` is the release key
/// the guard started with: a key file replaced since then vouches for nothing.
pub fn observe_installed(
    pinned: Option<ed25519_dalek::VerifyingKey>,
) -> Result<witness::Observation> {
    let (hash_hex, digest) = sha256_of_file(&installed_path()?)?;
    let keys = match pinned {
        Some(key) => {
            let mut keys = trusted_keys().1;
            keys.push(key);
            keys
        }
        None => trusted_key_set(),
    };
    Ok(observe(
        baseline_line(&hash_hex),
        &digest,
        &keys,
        &sig_path(),
        Path::new(PACKAGED_SIGNATURE),
    ))
}

fn observe(
    hash: String,
    digest: &[u8],
    keys: &[ed25519_dalek::VerifyingKey],
    sig: &Path,
    packaged: &Path,
) -> witness::Observation {
    let valid = |path: &Path| -> std::io::Result<Option<[u8; 64]>> {
        Ok(paths::bounded_regular_bytes(path, 64)?
            .try_into()
            .ok()
            .filter(|signature| witness::verifies(digest, signature, keys)))
    };
    let signature = match valid(sig) {
        Ok(Some(signature)) => witness::SignatureState::Valid(signature),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => witness::SignatureState::Missing,
        _ => witness::SignatureState::Invalid,
    };
    witness::Observation {
        hash,
        signature,
        packaged: cfg!(target_os = "linux") && matches!(valid(packaged), Ok(Some(_))),
    }
}

/// Like [`recheck`], for a process that may outlive a binary replacement (the
/// guard). On Linux `/proc/self/exe` then reads `<path> (deleted)`; the path
/// without that suffix is the installed file, which is what a restart would run.
pub fn recheck_installed() -> Result<Drift> {
    let (hash_hex, _) = sha256_of_file(&installed_path()?)?;
    compare_to_baseline(&hash_store_path(), &baseline_line(&hash_hex))
}

fn installed_path() -> Result<PathBuf> {
    let exe = exe_path()?;
    let text = exe.to_string_lossy();
    Ok(text
        .strip_suffix(" (deleted)")
        .map_or(exe.clone(), PathBuf::from))
}

fn compare_to_baseline(hash_file: &Path, current: &str) -> Result<Drift> {
    let stored = match std::fs::read_to_string(hash_file) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Drift::NoBaseline),
        Err(e) => return Err(e).with_context(|| format!("read baseline {}", hash_file.display())),
    };
    let stored = stored.trim();
    Ok(if stored == current {
        Drift::Unchanged
    } else {
        Drift::Modified {
            expected: stored.to_string(),
            current: current.to_string(),
        }
    })
}

fn check_baseline(exe: &Path, hash_file: &Path, hash_str: &str, signed: bool) -> Result<()> {
    if hash_file.exists() {
        let stored = std::fs::read_to_string(hash_file).with_context(|| {
            format!(
                "Cannot read binary hash baseline from {}",
                hash_file.display()
            )
        })?;
        let stored = stored.trim();

        if stored != hash_str {
            if signed {
                // The binary is covered by a valid signature from the pinned
                // key, so it is authentic regardless of the stale baseline.
                write_baseline(hash_file, hash_str)?;
                warn!(
                    previous = %stored,
                    current = %hash_str,
                    "Binary replaced out of band but its signature verifies - \
                     integrity baseline refreshed"
                );
                return Ok(());
            }
            bail!(
                "BINARY INTEGRITY VIOLATION: {} does not match the recorded baseline\n  \
                 baseline: {stored}\n  \
                 current:  {hash_str}\n  \
                 The binary was replaced outside an installer or signed update and carries \
                 no valid signature, so it is NOT trusted. Remediation, in order of preference:\n  \
                 1. Install the release MSI/deb, or let signed self-update replace it.\n  \
                 2. Place the release's binary.sig next to the baseline (the signature must \
                 verify under release_signing.pub).\n  \
                 3. If you replaced it deliberately and the current SHA-256 above matches the \
                 published release hash: stop the service, delete {}, start the service.\n  \
                 Otherwise treat the binary as tampered with. The agent retries with growing \
                 delays (max 15 min) and does not restart-loop.",
                exe.display(),
                hash_file.display()
            );
        }
        info!("Binary SHA256 ok (matches stored baseline)");
    } else {
        // First run: create the baseline directory + file.  Best-effort: if the
        // config directory is not writable (non-root test run) we warn rather
        // than abort, so the agent still comes up.
        match write_baseline(hash_file, hash_str) {
            Ok(()) => {
                info!(path = %hash_file.display(), "Binary hash baseline written (first run)");
            }
            Err(e) => warn!(
                path = %hash_file.display(),
                error = %e,
                "Could not write binary hash baseline - self-integrity not yet enforced \
                 (config dir not writable?). Agent continues."
            ),
        }
    }

    Ok(())
}

/// Installer step (`trapd-agent reset-baseline`): forget the recorded digest and
/// the signature that belongs to it, so the next start records the new binary.
///
/// The MSI already declares `RemoveFile` for both files, but a field upgrade
/// (0.7.4 -> 0.7.5, issue #153) left the old baseline in place and the service
/// crash-looped. A deferred custom action does not depend on how Windows
/// Installer decides a component's state, so the reset no longer relies on it.
/// The release trust anchor (`release_signing.pub`) is never touched. Deleting
/// these files needs the rights the elevated installer has; it grants nothing
/// an administrator did not already have.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn reset_baseline() -> Result<()> {
    reset_baseline_in(paths::config_dir())?;
    // A repair keeps the program, so its signature stays valid. Without this an
    // administrator could strip it with `msiexec /f`.
    let (_, digest) = sha256_of_file(&exe_path()?)?;
    if let Err(e) = restore_signature(paths::state_dir(), &digest, &trusted_key_set(), &sig_path())
    {
        warn!(error = %e, "could not restore the release signature");
    }
    Ok(())
}

/// Put back the signature the guard remembered if it is the one of this
/// program; otherwise drop the memory, because the installer replaced the
/// program on purpose.
#[cfg_attr(not(windows), allow(dead_code))]
fn restore_signature(
    state_dir: &Path,
    digest: &[u8],
    keys: &[ed25519_dalek::VerifyingKey],
    sig: &Path,
) -> Result<()> {
    match witness::saved_signature(state_dir, digest, keys) {
        Some(signature) => paths::write_atomic(sig, &signature, 0o600),
        None => witness::forget(state_dir).context("drop the remembered signature"),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn reset_baseline_in(config_dir: &Path) -> Result<()> {
    for name in ["binary.sha256", "binary.sig"] {
        remove_if_present(&config_dir.join(name))?;
    }
    Ok(())
}

/// A release publishes a handful of statements of about 1 KiB each.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_STATEMENTS_BYTES: u64 = 64 * 1024;

/// Installer step (`trapd-agent import-signature <file>`): store the release's
/// signature for the running executable as `binary.sig`.
///
/// The MSI is built before the release is signed, so it cannot carry the
/// signature itself. The installer passes the release's
/// `release-statements.ndjson` instead. The file is untrusted: a signature is
/// stored only if it verifies for this executable under a key this host already
/// trusts, because the startup check treats any other `binary.sig` as fatal.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn import_signature(statements: &Path) -> Result<()> {
    let bytes = paths::bounded_regular_bytes(statements, MAX_STATEMENTS_BYTES)
        .with_context(|| format!("cannot read release statements {}", statements.display()))?;
    let (_, digest) = sha256_of_file(&exe_path()?)?;
    import_signature_to(&bytes, &digest, &trusted_key_set(), &sig_path())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn import_signature_to(
    statements: &[u8],
    digest: &[u8],
    keys: &[ed25519_dalek::VerifyingKey],
    sig: &Path,
) -> Result<()> {
    anyhow::ensure!(!keys.is_empty(), "no release verification key on this host");
    let signature = crate::update::manifest::binary_signatures(statements)
        .into_iter()
        .find(|candidate| witness::verifies(digest, candidate, keys))
        .context("no release statement carries a valid signature for this executable")?;
    paths::write_atomic(sig, &signature, 0o600)
        .with_context(|| format!("write binary signature to {}", sig.display()))?;
    info!(path = %sig.display(), "stored the release signature of this executable");
    Ok(())
}

/// Rollback counterpart of [`import_signature`]: the new signature must not stay
/// behind next to the restored executable, which would then refuse to start.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn clear_signature() -> Result<()> {
    remove_if_present(&sig_path())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => info!(path = %path.display(), "removed integrity record"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
    }
    Ok(())
}

fn write_baseline(hash_file: &Path, hash_str: &str) -> Result<()> {
    // Shared atomic writer (temp sibling, then rename) at mode 0600: a crash
    // mid-write can never leave a half-written baseline that would trigger a
    // false violation on the next start.
    paths::write_atomic(hash_file, hash_str.as_bytes(), 0o600)
        .with_context(|| format!("write binary hash baseline to {}", hash_file.display()))
}

fn verify_ed25519_signature(
    hash_bytes: &[u8],
    key: Option<&Path>,
    delegated: &[ed25519_dalek::VerifyingKey],
    sig_path: &Path,
) -> Result<SignatureStatus> {
    use ed25519_dalek::Signature;

    if key.is_none() && delegated.is_empty() {
        warn!(
            "No Ed25519 verification key (release_signing.pub) found - \
             binary signature verification skipped; only the hash baseline applies."
        );
        return Ok(SignatureStatus::NotChecked);
    }
    if !sig_path.exists() {
        warn!(
            "Verification key present but no signature at {} - \
             signature verification skipped.",
            sig_path.display()
        );
        return Ok(SignatureStatus::NotChecked);
    }

    let mut keys = delegated.to_vec();
    if let Some(key_path) = key {
        keys.insert(0, load_signing_key(key_path)?);
    }
    let sig_bytes = std::fs::read(sig_path)
        .with_context(|| format!("Cannot read Ed25519 signature from {}", sig_path.display()))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        anyhow::anyhow!("binary.sig must be exactly 64 raw bytes (Ed25519 signature)")
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    // The signature covers the 32-byte raw SHA256 digest of the binary.
    if !keys
        .iter()
        .any(|k| k.verify_strict(hash_bytes, &signature).is_ok())
    {
        anyhow::bail!(
            "Ed25519 signature verification FAILED - binary may have been replaced or tampered with"
        );
    }

    info!("Ed25519 signature ok");
    Ok(SignatureStatus::Verified)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub(crate) fn exe_path() -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link("/proc/self/exe")
            .context("Cannot resolve /proc/self/exe - are we running on Linux?")
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::current_exe().context("Cannot resolve the running executable's path")
    }
}

/// Returns `(hex_string, raw_32_bytes)`.
fn sha256_of_file(path: &Path) -> Result<(String, Vec<u8>)> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Cannot open {} for integrity hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .context("I/O error while hashing binary")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok((hex::encode(digest.as_slice()), digest.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    struct Fx {
        root: PathBuf,
        delegated: Vec<ed25519_dalek::VerifyingKey>,
    }
    impl Fx {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("trapd-integrity-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(root.join("config")).unwrap();
            std::fs::create_dir_all(root.join("release")).unwrap();
            Fx {
                root,
                delegated: Vec::new(),
            }
        }
        fn baseline(&self) -> PathBuf {
            self.root.join("config/binary.sha256")
        }
        fn sig(&self) -> PathBuf {
            self.root.join("config/binary.sig")
        }
        fn guard(&self) -> PathBuf {
            self.root.join("state_guard")
        }
        fn key_file(&self) -> PathBuf {
            self.root.join("release/release_signing.pub")
        }
        fn run(&self, bytes: &[u8], key: Option<&Path>) -> Result<()> {
            let digest = Sha256::digest(bytes);
            run_check(
                &self.root.join("agent.exe"),
                &baseline_line(&hex::encode(digest)),
                &digest,
                key,
                &self.delegated,
                &self.sig(),
                &self.baseline(),
                &self.guard(),
            )
        }
    }
    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn line(bytes: &[u8]) -> String {
        baseline_line(&hex::encode(Sha256::digest(bytes)))
    }

    #[test]
    fn a_self_reported_version_change_cannot_authorize_different_bytes() {
        let fx = Fx::new();
        std::fs::write(fx.baseline(), line(b"trusted v0.6.9")).unwrap();
        std::fs::write(fx.root.join("config/binary.version"), "0.6.9").unwrap();
        let err = fx
            .run(b"replacement declaring version 99.0.0", None)
            .unwrap_err();
        assert!(err.to_string().contains("BINARY INTEGRITY VIOLATION"));
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"trusted v0.6.9")
        );
    }

    #[test]
    fn recheck_reports_drift_without_touching_the_baseline() {
        let root = std::env::temp_dir().join(format!("trapd-integrity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let baseline = root.join("binary.sha256");
        let good = baseline_line(&hex::encode(Sha256::digest(b"good")));
        let bad = baseline_line(&hex::encode(Sha256::digest(b"bad")));
        assert_eq!(
            compare_to_baseline(&baseline, &good).unwrap(),
            Drift::NoBaseline
        );
        assert!(!baseline.exists());
        std::fs::write(&baseline, &good).unwrap();
        assert_eq!(
            compare_to_baseline(&baseline, &good).unwrap(),
            Drift::Unchanged
        );
        assert_eq!(
            compare_to_baseline(&baseline, &bad).unwrap(),
            Drift::Modified {
                expected: good.clone(),
                current: bad
            }
        );
        assert_eq!(std::fs::read_to_string(&baseline).unwrap(), good);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn installer_reset_records_new_baseline_then_rejects_later_changes() {
        let fx = Fx::new();
        fx.run(b"installed bytes", None).unwrap();
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"installed bytes")
        );
        fx.run(b"installed bytes", None).unwrap();
        assert!(fx.run(b"other bytes", None).is_err());
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"installed bytes")
        );
    }

    #[test]
    fn validly_signed_manual_copy_refreshes_the_baseline_atomically() {
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        std::fs::write(fx.key_file(), signer.verifying_key().to_bytes()).unwrap();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        std::fs::write(
            fx.sig(),
            signer.sign(&Sha256::digest(b"new release")).to_bytes(),
        )
        .unwrap();
        fx.run(b"new release", Some(&fx.key_file())).unwrap();
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"new release")
        );
        assert!(!fx.guard().exists());
    }

    #[test]
    fn tampered_binary_is_rejected_even_with_a_signature_for_other_bytes() {
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        std::fs::write(fx.key_file(), signer.verifying_key().to_bytes()).unwrap();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        std::fs::write(
            fx.sig(),
            signer.sign(&Sha256::digest(b"genuine")).to_bytes(),
        )
        .unwrap();
        let err = fx.run(b"tampered", Some(&fx.key_file())).unwrap_err();
        assert!(format!("{err:#}").contains("signature verification FAILED"));
        assert!(hold_duration(&err).is_some());
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"old")
        );
    }

    #[test]
    fn signature_from_an_untrusted_key_does_not_refresh_the_baseline() {
        let fx = Fx::new();
        let pinned = SigningKey::from_bytes(&[9; 32]);
        let attacker = SigningKey::from_bytes(&[4; 32]);
        std::fs::write(fx.key_file(), pinned.verifying_key().to_bytes()).unwrap();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        std::fs::write(fx.sig(), attacker.sign(&Sha256::digest(b"evil")).to_bytes()).unwrap();
        assert!(fx.run(b"evil", Some(&fx.key_file())).is_err());
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"old")
        );
    }

    #[test]
    fn delegated_release_key_verifies_a_new_baseline() {
        // v2 release: binary.sig is made by a delegated release key that is
        // not the pinned legacy key; the cached delegation supplies it.
        let mut fx = Fx::new();
        let pinned = SigningKey::from_bytes(&[9; 32]);
        let delegated = SigningKey::from_bytes(&[5; 32]);
        std::fs::write(fx.key_file(), pinned.verifying_key().to_bytes()).unwrap();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        std::fs::write(fx.sig(), delegated.sign(&Sha256::digest(b"new")).to_bytes()).unwrap();
        assert!(fx.run(b"new", Some(&fx.key_file())).is_err());
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        fx.delegated = vec![delegated.verifying_key()];
        fx.run(b"new", Some(&fx.key_file())).unwrap();
        assert_eq!(
            std::fs::read_to_string(fx.baseline()).unwrap(),
            line(b"new")
        );
        // Without any pinned key file the delegated key alone suffices.
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        fx.run(b"new", None).unwrap();
    }

    #[test]
    fn unsigned_stale_baseline_error_names_the_remediation() {
        let fx = Fx::new();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        let err = fx.run(b"manual copy", None).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("binary.sig"));
        assert!(text.contains("release_signing.pub"));
        assert!(text.contains(&format!("delete {}", fx.baseline().display())));
        assert!(hold_duration(&err).is_some());
    }

    #[test]
    fn key_resolution_prefers_release_key_and_falls_back_to_legacy() {
        let fx = Fx::new();
        let (release, config) = (fx.root.join("release"), fx.root.join("config"));
        assert_eq!(resolve_signing_key(&release, &config), None);
        std::fs::write(config.join("signing.pub"), [1u8; 32]).unwrap();
        assert_eq!(
            resolve_signing_key(&release, &config),
            Some(config.join("signing.pub"))
        );
        std::fs::write(release.join("release_signing.pub"), [2u8; 32]).unwrap();
        assert_eq!(
            resolve_signing_key(&release, &config),
            Some(release.join("release_signing.pub"))
        );
    }

    #[test]
    fn absent_key_or_signature_skips_verification() {
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        std::fs::write(fx.key_file(), signer.verifying_key().to_bytes()).unwrap();
        // key but no binary.sig
        fx.run(b"bytes", Some(&fx.key_file())).unwrap();
        // no key at all
        fx.run(b"bytes", None).unwrap();
    }

    /// One line of `release-statements.ndjson`.
    fn statement(os: &str, signer: &SigningKey, bytes: &[u8]) -> String {
        use base64::Engine;
        let digest = Sha256::digest(bytes);
        let signature =
            base64::engine::general_purpose::STANDARD.encode(signer.sign(&digest).to_bytes());
        let payload = serde_json::json!({
            "version": "1.2.3", "os": os, "arch": "x86_64", "url": "https://example.invalid/a",
            "sha256": hex::encode(digest), "size": bytes.len(), "binary_signature": signature,
        });
        serde_json::json!({ "payload": payload.to_string(), "signature": "unused" }).to_string()
    }

    #[test]
    fn import_stores_the_signature_that_the_startup_check_accepts() {
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        std::fs::write(fx.key_file(), signer.verifying_key().to_bytes()).unwrap();
        let statements = format!(
            "{}\n{}\n",
            statement("linux", &signer, b"linux agent"),
            statement("windows", &signer, b"windows agent")
        );
        import_signature_to(
            statements.as_bytes(),
            &Sha256::digest(b"windows agent"),
            &[signer.verifying_key()],
            &fx.sig(),
        )
        .unwrap();
        fx.run(b"windows agent", Some(&fx.key_file())).unwrap();
        // Replacing the program together with its baseline is now refused.
        std::fs::write(fx.baseline(), line(b"evil")).unwrap();
        assert!(fx.run(b"evil", Some(&fx.key_file())).is_err());
    }

    #[test]
    fn import_never_stores_a_signature_that_would_stop_the_agent() {
        let fx = Fx::new();
        let pinned = SigningKey::from_bytes(&[9; 32]);
        let other = SigningKey::from_bytes(&[4; 32]);
        let digest = Sha256::digest(b"agent");
        let keys = [pinned.verifying_key()];
        for statements in [
            statement("windows", &other, b"agent"),
            statement("windows", &pinned, b"another build"),
            String::new(),
            "not json\n{}\n".to_string(),
        ] {
            assert!(
                import_signature_to(statements.as_bytes(), &digest, &keys, &fx.sig()).is_err(),
                "{statements}"
            );
            assert!(!fx.sig().exists());
        }
        let valid = statement("windows", &pinned, b"agent");
        assert!(import_signature_to(valid.as_bytes(), &digest, &[], &fx.sig()).is_err());
        assert!(!fx.sig().exists());
    }

    /// The import must run after the reset (which deletes `binary.sig`), and its
    /// rollback must be scheduled before it.
    #[test]
    fn msi_imports_the_signature_after_the_reset() {
        let wxs = include_str!("../../../deploy/windows/Package.wxs");
        assert!(wxs.contains(
            "ExeCommand=\"import-signature &quot;[RELEASESTATEMENTSFILE]&quot;\" Execute=\"deferred\""
        ));
        assert!(wxs.contains("ExeCommand=\"clear-signature\" Execute=\"rollback\""));
        assert!(wxs.contains(
            "<Custom Action=\"RollbackBinarySignature\" After=\"ResetBinaryBaselineAction\""
        ));
        assert!(wxs.contains(
            "<Custom Action=\"ImportBinarySignature\" After=\"RollbackBinarySignature\""
        ));
    }

    #[test]
    fn observation_ignores_the_baseline_and_checks_the_signature() {
        use witness::SignatureState;
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        let keys = [signer.verifying_key()];
        let digest = Sha256::digest(b"agent");
        let look = |packaged: &Path| observe(line(b"agent"), &digest, &keys, &fx.sig(), packaged);
        let none = fx.root.join("none");
        assert_eq!(look(&none).signature, SignatureState::Missing);
        let signature = signer.sign(&digest).to_bytes();
        std::fs::write(fx.sig(), signature).unwrap();
        assert_eq!(look(&none).signature, SignatureState::Valid(signature));
        assert_eq!(look(&fx.sig()).packaged, cfg!(target_os = "linux"));
        assert!(!look(&none).packaged);
        for bad in [&[0u8; 64][..], b"short", &[0u8; 65]] {
            std::fs::write(fx.sig(), bad).unwrap();
            assert_eq!(look(&none).signature, SignatureState::Invalid);
        }
    }

    #[test]
    fn a_repair_keeps_the_signature_and_an_upgrade_drops_the_old_memory() {
        use witness::{SignatureState, Witness};
        let fx = Fx::new();
        let signer = SigningKey::from_bytes(&[9; 32]);
        let keys = [signer.verifying_key()];
        let digest = Sha256::digest(b"agent");
        let signature = signer.sign(&digest).to_bytes();
        let mut memory = Witness::default();
        memory.observe(&witness::Observation {
            hash: line(b"agent"),
            signature: SignatureState::Valid(signature),
            packaged: false,
        });
        memory.persist(&fx.root).unwrap();
        restore_signature(&fx.root, &digest, &keys, &fx.sig()).unwrap();
        assert_eq!(std::fs::read(fx.sig()).unwrap(), signature);

        std::fs::remove_file(fx.sig()).unwrap();
        let other = Sha256::digest(b"another version");
        restore_signature(&fx.root, &other, &keys, &fx.sig()).unwrap();
        assert!(!fx.sig().exists());
        restore_signature(&fx.root, &digest, &keys, &fx.sig()).unwrap();
        assert!(!fx.sig().exists(), "the memory is gone");
    }

    #[test]
    fn restart_guard_backs_off_per_hash_and_resets_on_success() {
        let fx = Fx::new();
        std::fs::write(fx.baseline(), line(b"old")).unwrap();
        let hold = |bytes: &[u8]| hold_duration(&fx.run(bytes, None).unwrap_err()).unwrap();
        assert_eq!(hold(b"bad"), Duration::from_secs(30));
        assert_eq!(hold(b"bad"), Duration::from_secs(60));
        assert_eq!(hold(b"bad"), Duration::from_secs(120));
        // A different binary restarts the sequence.
        assert_eq!(hold(b"other"), Duration::from_secs(30));
        for _ in 0..20 {
            assert!(hold(b"other") <= Duration::from_secs(15 * 60));
        }
        assert_eq!(backoff(1_000_000), Duration::from_secs(15 * 60));
        fx.run(b"old", None).unwrap();
        assert!(!fx.guard().exists());
    }

    #[test]
    fn reset_removes_baseline_and_signature_but_keeps_the_trust_anchor() {
        let fx = Fx::new();
        let config = fx.root.join("config");
        for name in [
            "binary.sha256",
            "binary.sig",
            "release_signing.pub",
            "agent.env",
        ] {
            std::fs::write(config.join(name), b"x").unwrap();
        }
        reset_baseline_in(&config).unwrap();
        assert!(!config.join("binary.sha256").exists());
        assert!(!config.join("binary.sig").exists());
        assert!(config.join("release_signing.pub").exists());
        assert!(config.join("agent.env").exists());
        // Nothing to remove is not an error: the installer also runs on a first install.
        reset_baseline_in(&config).unwrap();
    }
}
