//! Signed, rollback-protected agent self-update.
//!
//! Flow: the agent polls the backend for an update offer ([`Updater`]),
//! verifies it ([`manifest`]), downloads and hash-checks the artifact
//! ([`download`]) into `<state>/update/`, then hands over to a separate helper
//! process ([`run_apply_helper`], `trapd-agent --apply-update`) that re-verifies,
//! swaps the binary, restarts the service and rolls back if the new version
//! does not report healthy ([`apply`]).

pub mod apply;
pub mod download;
pub mod manifest;
pub mod trust_request;
pub mod trust_state;
#[cfg(target_os = "linux")]
pub mod units;
#[cfg(windows)]
pub mod windows;

use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;
use tracing::{error, info, warn};

#[cfg(target_os = "linux")]
use apply::Platform;
use apply::{apply_staged, ApplyContext, Outcome};
use apply::{StagingPaths, UpdateState};
use manifest::{verify_offer, UpdateOffer, VerifyContext};

/// An offer is a manifest plus signatures; anything larger is refused before it
/// is buffered.
const MAX_OFFER_BYTES: usize = 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(3600);
/// A staged update younger than this is considered in flight.
const STAGED_RETRY_AFTER: Duration = Duration::from_secs(6 * 3600);
/// How long the helper waits for the new version's first good heartbeat.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
const RECOVERY_GRACE: Duration = Duration::from_secs(300);
/// Agent start: how often and how long to wait for an update in flight (its
/// staged offer or recovery) to finish before waking the helper. Covers the
/// helper's health wait plus a restart. Windows waits the same way before it
/// retries a pending trust finalization in-process.
#[cfg(any(target_os = "linux", windows))]
const WAKE_IDLE_STEP: Duration = Duration::from_secs(10);
#[cfg(any(target_os = "linux", windows))]
const WAKE_IDLE_ROUNDS: u32 = 60;

fn next_check_delay(paths: &StagingPaths, normal: Duration, windows: bool) -> Duration {
    if !windows {
        return normal;
    }
    if !paths.recovery().exists() {
        // Helper launch is asynchronous: its journal may appear immediately
        // after this check. Do not sleep an hour through that crash window.
        return if paths.offer().is_file() {
            RECOVERY_GRACE
        } else {
            normal
        };
    }
    // The next check must observe the guard's expiry, rather than the next
    // hourly backend poll. After a launch/failure keep five minutes between
    // attempts, giving a detached helper time to finish its health/SCM work.
    file_age(&paths.recovery())
        .and_then(|age| RECOVERY_GRACE.checked_sub(age))
        .filter(|remaining| !remaining.is_zero())
        .unwrap_or(RECOVERY_GRACE)
        .max(Duration::from_secs(1))
}

/// Where the release public key lives.
///
/// On Linux this is deliberately **outside** `/etc/trapd`: that directory is in
/// the agent unit's `ReadWritePaths`, so a compromised agent could replace a key
/// kept there (and `command_signing.pub`, which is also agent-writable) and get a
/// self-signed update installed by the root helper. `/etc/trapd-release` is
/// read-only for the agent under `ProtectSystem=strict`, so forging an update
/// needs the real release key. Override with `TRAPD_RELEASE_KEY_DIR` (tests,
/// non-standard layouts).
pub(crate) fn release_key_dir() -> std::path::PathBuf {
    // Debug builds only: the agent unit's EnvironmentFile (/etc/trapd/agent.env)
    // is agent-writable, and this directory holds the release key and the
    // root-set fallback, which must stay out of the agent's reach.
    std::env::var_os("TRAPD_RELEASE_KEY_DIR")
        .filter(|_| cfg!(debug_assertions))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            if cfg!(target_os = "linux") {
                std::path::PathBuf::from("/etc/trapd-release")
            } else {
                crate::paths::config_dir().to_path_buf()
            }
        })
}

fn release_pubkey_path() -> std::path::PathBuf {
    release_key_dir().join("release_signing.pub")
}

fn staging() -> StagingPaths {
    StagingPaths::new(crate::paths::state_dir())
}

pub struct Updater {
    control: crate::http::BackendClient,
    download: reqwest::Client,
    update_url: String,
    tokens: std::sync::Arc<crate::identity::SessionTokens>,
    agent_id: String,
    release_key: ed25519_dalek::VerifyingKey,
    command_key: ed25519_dalek::VerifyingKey,
    paths: StagingPaths,
}

impl Updater {
    /// Fails closed: without both pinned keys no update is ever accepted, and
    /// the caller should simply not start the updater.
    pub fn new(
        backend_url: &str,
        agent_id: String,
        tokens: std::sync::Arc<crate::identity::SessionTokens>,
    ) -> Result<Self> {
        let release_key = crate::prevention::commands::load_verifying_key(&release_pubkey_path())
            .context("update: release signing key unavailable")?;
        let command_key = crate::prevention::commands::load_verifying_key(
            &crate::prevention::command_pubkey_path(),
        )
        .context("update: command signing key unavailable")?;
        let base = crate::http::normalize_base_url(backend_url);
        Ok(Self {
            control: crate::http::control_client()?,
            download: download::download_client()?,
            update_url: format!("{base}/api/v1/agents/{agent_id}/update"),
            tokens,
            agent_id,
            release_key,
            command_key,
            paths: staging(),
        })
    }

    pub async fn run(self) {
        // Units written by an older installer, and a trust finalization a
        // crash left pending, are only fixed by the root helper; start it
        // once per agent start instead of waiting for the next release.
        // Right after a self-update the staged offer is still in place (the
        // old helper removes it only once this process reported healthy), so
        // wait for the staging area to settle first; until then `wake_helper`
        // would skip and stale units would stay until the next restart.
        #[cfg(target_os = "linux")]
        if wait_until_idle(&self.paths, WAKE_IDLE_STEP, WAKE_IDLE_ROUNDS).await {
            wake_helper(&self.paths);
        }
        // Re-lock a trust directory created under an older, inherited ACL
        // (Administrators full control on hosts from older MSIs).
        #[cfg(windows)]
        if let Err(e) = trust_state::TrustState::open().secure_existing_dir() {
            tracing::error!(error = %format!("{e:#}"), "update: cannot secure the trust state dir; trust state writes will be refused");
        }
        // Windows has no privilege split and no path unit to wake: the
        // service is SYSTEM like its helper, so it retries a pending trust
        // finalization itself, under the same in-flight rules as the helper.
        #[cfg(windows)]
        if wait_until_idle(&self.paths, WAKE_IDLE_STEP, WAKE_IDLE_ROUNDS).await {
            match apply::finalize_trust_when_idle(&self.paths, &trust_state::TrustState::open()) {
                Ok(true) => info!("update: pending release trust finalization applied"),
                Ok(false) => {}
                Err(e) => {
                    warn!(error = %format!("{e:#}"), "update: trust finalization retry failed")
                }
            }
        }
        // Stagger fleets so every agent does not poll on the hour.
        let jitter = Duration::from_secs(u64::from(rand_u32() % 300));
        tokio::time::sleep(jitter).await;
        loop {
            if let Err(e) = self.check_once().await {
                warn!(error = %e, "update: check failed");
            }
            tokio::time::sleep(next_check_delay(
                &self.paths,
                CHECK_INTERVAL + jitter,
                cfg!(windows),
            ))
            .await;
        }
    }

    async fn check_once(&self) -> Result<()> {
        // A completed transaction may still have staging after a crash or a
        // deletion failure. Finish that cleanup before recovery or helper
        // launch, then continue polling for the next release in this check.
        apply::resume_completed_staging(&self.paths)?;
        // A failed stop/restore/restart must keep its original signed offer and
        // artifact. A later release cannot supersede an unfinished recovery.
        if self.paths.recovery().exists() {
            #[cfg(windows)]
            if !file_is_fresh(&self.paths.recovery(), RECOVERY_GRACE) {
                windows::spawn_apply_helper(&self.paths.dir)
                    .context("update: relaunch pending recovery helper")?;
            }
            return Ok(());
        }

        // The replay watermark already covers this offer. Windows must retry
        // its staged artifact directly, before the fresh-offer skip or polling
        // for a directive that would be rejected as a replay.
        #[cfg(windows)]
        if resume_staged_update(&self.paths, windows::spawn_apply_helper)? {
            return Ok(());
        }

        // Linux's path unit watches a staged offer. Avoid re-downloading it
        // while the helper is expected to run; stale staging may be re-offered.
        // Windows relaunches its existing artifact in the branch above.
        if staged_within(&self.paths, STAGED_RETRY_AFTER) {
            return Ok(());
        }
        let state = UpdateState::load(&self.paths)?;
        let bearer = self.tokens.current().await;
        let mut req = self
            .control
            .get(&self.update_url)
            .bearer_auth(&bearer)
            .query(&[
                ("version", env!("CARGO_PKG_VERSION")),
                ("os", std::env::consts::OS),
                ("arch", std::env::consts::ARCH),
            ]);
        if trust_state::root_set().is_ok_and(|r| !r.is_empty()) {
            // Only with a pinned root set can this host verify v2 release
            // bundles; without the flag the backend keeps sending v1 blobs.
            req = req.query(&[("release_format", "2")]);
        }
        if let Some(bad) = &state.blocked_version {
            // Lets the backend pause a rollout that fails on real hosts.
            req = req.query(&[("last_failed", bad.as_str())]);
        }
        let resp = req.send().await.context("update: offer request failed")?;
        match resp.status().as_u16() {
            204 => return Ok(()),
            200 => {}
            401 => {
                self.tokens.report_unauthorized(&bearer).await;
                anyhow::bail!("update: offer endpoint returned HTTP 401")
            }
            s => anyhow::bail!("update: offer endpoint returned HTTP {s}"),
        }
        let body = crate::http::bounded_body(resp, MAX_OFFER_BYTES)
            .await
            .context("update: offer body")?;
        let offer: UpdateOffer =
            serde_json::from_slice(&body).context("update: malformed offer")?;

        let v2 = crate::sigv2::get();
        let chain = trust_state::load_release_chain().context("update: release trust state")?;
        let ctx = VerifyContext {
            release_key: &self.release_key,
            command_key: &self.command_key,
            agent_id: &self.agent_id,
            current_version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            last_issued_at: state.last_issued_at,
            v2: v2.as_deref(),
            now: chrono::Utc::now().timestamp(),
            chain: Some(&chain),
        };
        let verified = match verify_offer(&offer, &ctx) {
            Ok(v) => v,
            Err(reason) => {
                // A rejected offer is a security signal, not a routine miss.
                error!(%reason, "update: offer rejected");
                return Ok(());
            }
        };
        if state.blocked_version.as_deref() == Some(verified.version.as_str()) {
            warn!(version = %verified.version, "update: version previously failed its health check, skipping");
            return Ok(());
        }

        info!(version = %verified.version, "update: downloading verified release");
        std::fs::create_dir_all(&self.paths.dir)?;
        // Offer file is written last: it is what triggers the apply helper.
        let _ = std::fs::remove_file(self.paths.offer());
        let _ = std::fs::remove_file(self.paths.ebpf_artifact());
        let main = manifest::VerifiedArtifact {
            url: verified.url.clone(),
            sha256: verified.sha256,
            size: verified.size,
        };
        download::download_verified(&self.download, &main, &self.paths.artifact()).await?;
        if let Some(ebpf) = &verified.ebpf {
            download::download_verified(&self.download, ebpf, &self.paths.ebpf_artifact()).await?;
        }

        // Advance the replay watermark only once the artifact is safely staged,
        // so a transient download failure can retry the same offer.
        UpdateState {
            last_issued_at: verified.issued_at,
            completion: None,
            ..state
        }
        .save(&self.paths)?;
        crate::paths::write_atomic(
            &self.paths.offer(),
            // The exact wire form (v1 blob or v2 envelope) is staged; the
            // root helper re-verifies it before touching any file.
            serde_json::to_string(&offer)?.as_bytes(),
            0o600,
        )?;
        info!(version = %verified.version, "update: staged, waiting for the apply helper");
        // Linux has a root path unit watching the staged offer; Windows has no
        // equivalent, so the service starts the helper itself. The helper
        // re-verifies everything, so launching it grants a compromised agent
        // nothing it could not already stage.
        #[cfg(windows)]
        if let Err(e) = windows::spawn_apply_helper(&self.paths.dir) {
            warn!(error = %e, "update: could not start the apply helper; the staged update is retried later");
        }
        Ok(())
    }
}

/// Resume a Windows staged update after a failed launch or an early helper
/// exit. The helper re-verifies the existing offer, replay watermark and bytes;
/// retrying never changes the accepted directive or download state.
#[cfg_attr(not(windows), allow(dead_code))]
fn resume_staged_update(
    paths: &StagingPaths,
    launch: impl FnOnce(&std::path::Path) -> Result<()>,
) -> Result<bool> {
    if paths.recovery().exists() || !paths.offer().is_file() {
        return Ok(false);
    }
    launch(&paths.dir).context("update: relaunch staged apply helper")?;
    Ok(true)
}

fn staged_within(paths: &StagingPaths, window: Duration) -> bool {
    // An empty offer is a wake marker for the helper, not a staged update.
    let offer_staged = std::fs::metadata(paths.offer()).is_ok_and(|m| m.len() > 0);
    paths.recovery().exists() || (offer_staged && file_is_fresh(&paths.offer(), window))
}

fn file_is_fresh(path: &std::path::Path, window: Duration) -> bool {
    file_age(path).is_some_and(|age| age < window)
}

fn file_age(path: &std::path::Path) -> Option<Duration> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
}

fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    u32::from_le_bytes(b)
}

/// Called by the heartbeat after a successful beat. While an update is being
/// applied (staged offer still present) this tells the helper that the new
/// version came up and can reach the backend.
pub fn confirm_healthy() {
    let paths = staging();
    if !paths.offer().exists() {
        return;
    }
    let version = env!("CARGO_PKG_VERSION");
    if std::fs::read_to_string(paths.healthy_marker())
        .map(|v| v.trim() == version)
        .unwrap_or(false)
    {
        return;
    }
    if let Err(e) = crate::paths::write_atomic(&paths.healthy_marker(), version.as_bytes(), 0o600) {
        warn!(error = %e, "update: could not write health marker");
    }
}

#[cfg(target_os = "linux")]
struct SystemdPlatform;

#[cfg(target_os = "linux")]
impl Platform for SystemdPlatform {
    fn restart_service(&self) -> Result<()> {
        let status = std::process::Command::new("systemctl")
            .args(["restart", "trapd-agent.service"])
            .status()
            .context("update: run systemctl")?;
        anyhow::ensure!(status.success(), "systemctl restart exited with {status}");
        Ok(())
    }
}

/// Verify and apply a spooled control-epoch request (see [`trust_request`]).
/// Errors are logged, never fatal for the update that may follow.
fn process_trust_requests(paths: &StagingPaths, agent_id: &str, v2: Option<&trapd_sig::Verifier>) {
    match trust_request::process_pending(
        paths,
        agent_id,
        v2,
        crate::sigv2::hybrid_ready(),
        &trust_state::TrustState::open(),
        chrono::Utc::now().timestamp(),
    ) {
        Ok(Some(epoch)) => info!(epoch, "trust: control epoch raised"),
        Ok(None) => {}
        Err(e) => warn!(error = %e, "trust: control epoch request refused"),
    }
}

/// Windows / non-Linux: no separate privileged helper watches the spool; the
/// agent (SYSTEM) runs the same verification in-process.
#[cfg(not(target_os = "linux"))]
fn process_trust_requests_in_process(paths: &StagingPaths) {
    let Some(creds) = std::fs::read(crate::paths::credentials_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<CredentialsFile>(&b).ok())
    else {
        warn!("trust: cannot read agent credentials; control epoch request left for the helper");
        return;
    };
    process_trust_requests(paths, &creds.agent_id, crate::sigv2::get().as_deref());
}

#[derive(Deserialize)]
struct CredentialsFile {
    agent_id: String,
    /// Needed for the envelope-v2 scope check; older files may lack it, in
    /// which case only v1 directives can be applied.
    #[serde(default)]
    project_id: Option<String>,
}

/// An empty `staged.offer.json` is a wake-up, not an offer: it lets the agent
/// start the root helper through the path unit, including the 0.7.14 one that
/// watches nothing else (see [`wake_helper`]). It can never be applied; the
/// helper removes it and only repairs units, processes trust requests and
/// finalizes trust state, all of which need nothing from the agent.
fn take_wake_marker(paths: &StagingPaths) -> bool {
    match std::fs::symlink_metadata(paths.offer()) {
        Ok(m) if m.is_file() && m.len() == 0 => {
            if let Err(e) = std::fs::remove_file(paths.offer()) {
                warn!(error = %e, "update: cannot remove the wake marker");
            }
            true
        }
        _ => false,
    }
}

/// Whether the staging area holds no offer (not even a wake marker) and no
/// recovery, polling up to `rounds` more times `step` apart.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
async fn wait_until_idle(paths: &StagingPaths, step: Duration, rounds: u32) -> bool {
    for round in 0..=rounds {
        if !paths.offer().exists() && !paths.recovery().exists() {
            return true;
        }
        if round < rounds {
            tokio::time::sleep(step).await;
        }
    }
    false
}

/// Agent side: start the root apply helper without staging anything, so it
/// repairs stale units, processes a spooled trust request and retries a
/// pending trust finalization. Only on managed systemd hosts with the path
/// unit loaded (elsewhere nothing would remove the marker), and never over an
/// existing offer or an update in flight.
#[cfg(target_os = "linux")]
pub(crate) fn wake_helper(paths: &StagingPaths) {
    use std::os::unix::fs::OpenOptionsExt;
    if units::host_layout().is_none() || paths.offer().exists() || paths.recovery().exists() {
        return;
    }
    match units::UnitManager::fragment_path(&units::Systemctl, units::APPLY_PATH) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "update: cannot query the apply path unit; helper not woken");
            return;
        }
    }
    let result = std::fs::create_dir_all(&paths.dir).and_then(|()| {
        // `create_new`: never truncate an offer staged in the meantime.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(paths.offer())
            .map(drop)
    });
    match result {
        Ok(()) => info!("update: woke the apply helper (unit check, trust requests)"),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => warn!(error = %e, "update: cannot wake the apply helper"),
    }
}

/// `trapd-agent --apply-update`: run by a root unit (Linux) or spawned by the
/// service (Windows). Applies the staged update, or rolls it back.
pub fn run_apply_helper() -> Result<()> {
    let paths = staging();
    let woken = take_wake_marker(&paths);
    let has_offer = paths.offer().exists();
    let has_trust_request = trust_request::request_path(&paths).exists();
    let finalization_due = trust_state::TrustState::open().has_pending_finalization();
    if !has_offer && !has_trust_request && !woken && !finalization_due {
        info!("update: nothing staged");
        return Ok(());
    }
    // Units first: the v2 chain needs the newer helper unit (trust directory,
    // epoch-request path). Nothing is applied and no trust state is written
    // until they are current; see `units`.
    #[cfg(target_os = "linux")]
    if let Some(layout) = units::host_layout() {
        let trust_dir = trust_state::trust_state_dir();
        let host = units::Host {
            root: std::path::Path::new("/"),
            trust_dir: &trust_dir,
            layout,
            systemd: &units::Systemctl,
        };
        let plan = units::stale(&host).context("update: check systemd units")?;
        if !plan.is_current() {
            let files: Vec<_> = plan
                .files
                .iter()
                .map(|f| f.path.display().to_string())
                .collect();
            warn!(
                ?files,
                trust_dir_missing = plan.trust_dir_missing,
                "update: systemd units are stale; repairing them before applying anything"
            );
            let exe = std::env::current_exe().context("update: locate running binary")?;
            units::spawn_repair(&exe)?;
            return Ok(());
        }
        units::ensure_trust_socket(&units::Systemctl);
    }
    // The helper runs from, and trusts files in, the staging directory.
    #[cfg(windows)]
    windows::verify_private_staging(&paths.dir)?;
    let creds = std::fs::read(crate::paths::credentials_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<CredentialsFile>(&b).ok())
        .context("update: cannot read agent credentials")?;
    let agent_id = creds.agent_id;
    let v2 = creds
        .project_id
        .as_deref()
        .and_then(|project| crate::sigv2::init(&agent_id, project));
    if has_trust_request {
        process_trust_requests(&paths, &agent_id, v2.as_deref());
    }
    if !has_offer {
        // A crash after an update's completion may have left its floors
        // unraised; with an offer, `apply_staged` does the same first.
        apply::finalize_settled_trust(&paths, Some(&trust_state::TrustState::open()))?;
        return Ok(());
    }
    let release_key = crate::prevention::commands::load_verifying_key(&release_pubkey_path())?;
    let command_key =
        crate::prevention::commands::load_verifying_key(&crate::prevention::command_pubkey_path())?;

    // Linux replaces the binary the helper itself runs from; Windows runs the
    // helper from a copy and takes the install path from the SCM.
    #[cfg(target_os = "linux")]
    let target = std::env::current_exe().context("update: locate running binary")?;
    #[cfg(windows)]
    let target = windows::installed_binary_path()?;

    // Where `install.sh` puts the eBPF object (first entry of the loaders' search
    // path). Overridable for non-standard layouts. Linux only.
    #[cfg(target_os = "linux")]
    let ebpf_target = Some(
        std::env::var_os("TRAPD_EBPF_INSTALL_PATH")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/usr/lib/trapd-agent/trapd-agent-exec")),
    );
    #[cfg(not(target_os = "linux"))]
    let ebpf_target: Option<std::path::PathBuf> = None;

    let baseline = crate::selfprotect::binary_integrity::hash_store_path();
    let trust = trust_state::TrustState::open();
    // Finalize a pending trust state before the floors are read: the offer
    // must be verified against the raised ones. (With a recovery journal it is
    // deferred, and `apply_staged` then resumes or recovers without verifying.)
    apply::finalize_settled_trust(&paths, Some(&trust))?;
    let chain = trust_state::load_release_chain().context("update: release trust state")?;

    let ctx = ApplyContext {
        verify: VerifyContext {
            release_key: &release_key,
            command_key: &command_key,
            agent_id: &agent_id,
            current_version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            last_issued_at: 0,
            v2: v2.as_deref(),
            now: chrono::Utc::now().timestamp(),
            chain: Some(&chain),
        },
        trust: Some(&trust),
        target: &target,
        ebpf_target: ebpf_target.as_deref(),
        baseline: Some(&baseline),
        paths: &paths,
        health_timeout: HEALTH_TIMEOUT,
    };
    #[cfg(target_os = "linux")]
    let platform = SystemdPlatform;
    #[cfg(windows)]
    let platform = windows::ScmPlatform;
    match apply_staged(&ctx, &platform)? {
        Outcome::Applied { version } => info!(%version, "update: applied"),
        Outcome::RolledBack { attempted } => error!(%attempted, "update: rolled back"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codex P2: an offer-less wake (empty offer, the only trigger a 0.7.14
    /// path unit watches) is consumed by the helper and never treated as a
    /// staged update, by the helper or by the agent's poll.
    /// Live test 2026-12-06: the first start after a self-update found its own
    /// staged offer and skipped the wake, so stale units stayed until the next
    /// restart. The start now waits for the helper to clear the offer.
    #[tokio::test]
    async fn wake_waits_for_the_update_in_flight_to_clear() {
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-idle-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        let step = Duration::from_millis(10);
        assert!(wait_until_idle(&paths, step, 0).await, "nothing staged");

        std::fs::write(paths.offer(), b"{}").unwrap();
        assert!(
            !wait_until_idle(&paths, step, 3).await,
            "offer never cleared"
        );
        let offer = paths.offer();
        let clear = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            std::fs::remove_file(offer).unwrap();
        });
        assert!(
            wait_until_idle(&paths, step, 500).await,
            "offer cleared by the helper"
        );
        clear.await.unwrap();

        std::fs::write(paths.recovery(), b"{}").unwrap();
        assert!(!wait_until_idle(&paths, step, 3).await, "recovery pending");
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn empty_offer_is_a_wake_marker_not_an_update() {
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-wake-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        assert!(!take_wake_marker(&paths), "no marker");
        std::fs::write(paths.offer(), b"").unwrap();
        assert!(!staged_within(&paths, STAGED_RETRY_AFTER));
        assert!(take_wake_marker(&paths));
        assert!(!paths.offer().exists());
        // A real offer is left alone.
        std::fs::write(paths.offer(), b"{}").unwrap();
        assert!(!take_wake_marker(&paths));
        assert!(paths.offer().exists());
        assert!(staged_within(&paths, STAGED_RETRY_AFTER));
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn pending_windows_recovery_is_checked_at_grace_expiry_instead_of_next_hour() {
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-retry-delay-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        let journal = std::fs::File::create(paths.recovery()).unwrap();
        journal
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(100)),
            )
            .unwrap();
        let normal = CHECK_INTERVAL + Duration::from_secs(120);
        let delay = next_check_delay(&paths, normal, true);
        assert!(
            delay > Duration::from_secs(198) && delay <= Duration::from_secs(201),
            "delay={delay:?}"
        );
        assert_eq!(next_check_delay(&paths, normal, false), normal);
        journal
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(301)),
            )
            .unwrap();
        assert_eq!(next_check_delay(&paths, normal, true), RECOVERY_GRACE);
        drop(journal);
        std::fs::remove_file(paths.recovery()).unwrap();
        assert_eq!(next_check_delay(&paths, normal, true), normal);
        std::fs::write(paths.offer(), b"pending signed offer").unwrap();
        assert_eq!(next_check_delay(&paths, normal, true), RECOVERY_GRACE);
        assert_eq!(next_check_delay(&paths, normal, false), normal);
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[tokio::test]
    async fn completed_staging_is_cleaned_before_polling_for_the_next_update() {
        use sha2::{Digest, Sha256};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-completion-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(paths.offer(), b"completed signed offer").unwrap();
        std::fs::write(paths.recovery(), b"completed recovery").unwrap();
        std::fs::write(paths.artifact(), b"completed artifact").unwrap();
        UpdateState {
            last_issued_at: 500,
            completion: Some(apply::CompletedUpdate {
                offer_sha256: hex::encode(Sha256::digest(b"completed signed offer")),
                outcome: Outcome::Applied {
                    version: "0.5.0".into(),
                },
            }),
            ..Default::default()
        }
        .save(&paths)
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/update", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let mut n = 0;
            while !buf[..n].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                assert!(n < buf.len(), "request headers exceeded the test bound");
                let read = socket.read(&mut buf[n..]).await.unwrap();
                assert!(read > 0, "request ended before its headers");
                n += read;
            }
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(request.starts_with("GET /update?"));
            assert!(request
                .to_ascii_lowercase()
                .contains("authorization: bearer test-token"));
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let updater = Updater {
            control: crate::http::BackendClient::for_tests(),
            download: crate::http::test_plain_client(),
            update_url: url,
            tokens: crate::identity::SessionTokens::fixed("test-token"),
            agent_id: "agent-1".into(),
            release_key: key,
            command_key: key,
            paths,
        };
        tokio::time::timeout(Duration::from_secs(5), updater.check_once())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(!updater.paths.offer().exists());
        assert!(!updater.paths.recovery().exists());
        assert!(!updater.paths.artifact().exists());
        assert_eq!(
            UpdateState::load(&updater.paths).unwrap().last_issued_at,
            500
        );
        std::fs::remove_dir_all(updater.paths.dir).unwrap();
    }

    #[test]
    fn staged_helper_launch_failure_retries_without_changing_replay_watermark() {
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-relaunch-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(paths.offer(), b"existing signed offer").unwrap();
        std::fs::write(paths.artifact(), b"existing verified artifact").unwrap();
        UpdateState {
            last_issued_at: 500,
            blocked_version: None,
            completion: None,
        }
        .save(&paths)
        .unwrap();
        assert!(staged_within(&paths, STAGED_RETRY_AFTER));
        assert!(resume_staged_update(&paths, |dir| {
            assert_eq!(dir, paths.dir);
            anyhow::bail!("process launch failed")
        })
        .is_err());
        let launched = std::cell::Cell::new(false);
        assert!(resume_staged_update(&paths, |dir| {
            assert_eq!(dir, paths.dir);
            launched.set(true);
            Ok(())
        })
        .unwrap());
        assert!(launched.get());
        // Also retry an early helper exit before it can create recovery.json.
        assert!(!paths.recovery().exists());
        assert!(resume_staged_update(&paths, |_| Ok(())).unwrap());
        assert_eq!(UpdateState::load(&paths).unwrap().last_issued_at, 500);
        assert_eq!(
            std::fs::read(paths.offer()).unwrap(),
            b"existing signed offer"
        );
        assert_eq!(
            std::fs::read(paths.artifact()).unwrap(),
            b"existing verified artifact"
        );
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn staged_helper_retry_does_not_replace_pending_recovery_or_poll_empty_staging() {
        let paths = StagingPaths {
            dir: std::env::temp_dir().join(format!("trapd-relaunch-{}", uuid::Uuid::new_v4())),
        };
        std::fs::create_dir_all(&paths.dir).unwrap();
        assert!(!resume_staged_update(&paths, |_| panic!("no offer to apply")).unwrap());
        std::fs::write(paths.offer(), b"offer").unwrap();
        std::fs::write(paths.recovery(), b"recovery").unwrap();
        assert!(!resume_staged_update(&paths, |_| panic!(
            "recovery has a separate guarded launch path"
        ))
        .unwrap());
        assert_eq!(std::fs::read(paths.recovery()).unwrap(), b"recovery");
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn pending_recovery_never_expires_into_a_new_download() {
        let dir =
            std::env::temp_dir().join(format!("trapd-recovery-test-{}", uuid::Uuid::new_v4()));
        let paths = StagingPaths { dir };
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(paths.offer(), b"{}").unwrap();
        std::fs::write(paths.recovery(), b"{}").unwrap();
        assert!(
            staged_within(&paths, Duration::ZERO),
            "recovery must preserve its signed offer indefinitely"
        );
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn staged_update_is_in_flight_only_while_fresh() {
        let dir = std::env::temp_dir().join(format!("trapd-staged-test-{}", uuid::Uuid::new_v4()));
        let paths = StagingPaths { dir };
        std::fs::create_dir_all(&paths.dir).unwrap();

        assert!(
            !staged_within(&paths, Duration::from_secs(60)),
            "nothing staged"
        );
        std::fs::write(paths.offer(), b"{}").unwrap();
        assert!(staged_within(&paths, Duration::from_secs(60)));
        assert!(
            !staged_within(&paths, Duration::ZERO),
            "expired window retries"
        );
    }
}
