//! Control-epoch raise requests (plan phase 5.3 on the phase-4 trust state).
//!
//! A hybrid-signed config may ask the agent to raise the control epoch
//! (`sig_control_epoch`), after which Ed25519-only and legacy v1 control
//! messages are refused. The epoch lives in the tamper-protected trust state,
//! which the agent cannot write on Linux. So the two halves are split:
//!
//! 1. **Agent** ([`submit`]): after its own checks it writes the signed config
//!    envelope, byte for byte as received, to
//!    `<state>/update/control-epoch.request.json` (agent-writable spool).
//! 2. **Privileged helper** ([`process_pending`], run by
//!    `trapd-agent --apply-update`): reads the spool as untrusted input,
//!    re-verifies the signature against the pinned keys (hybrid required),
//!    checks recipient and requested value, and only then raises the floor in
//!    the trust state. The value only ever rises. The spool file is removed
//!    whatever the outcome, so a bad request cannot loop.
//!
//! Linux: the helper's `.path` unit watches the spool file next to the staged
//! offer, so writing it starts the root helper. Units from 0.7.14 watch only
//! the offer; for them the agent also writes an empty offer (a wake marker the
//! helper never applies), and the woken helper repairs its units first. Windows (and other non-Linux
//! builds): the agent runs as SYSTEM and the trust directory is protected by
//! the SYSTEM-only data-tree DACL; the same [`process_pending`] runs in the
//! agent process right after the spool is written. There is no extra privilege
//! boundary there, but the request still passes the same verification.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result};
use tracing::{info, warn};
use trapd_sig::{Context, SignedEnvelope, Target, Verifier};

use super::apply::StagingPaths;
use super::trust_state::TrustState;
use crate::config::ConfigEnvelope;

/// Spool file name inside the staging directory. The Linux `.path` units
/// (`deploy/deb/trapd-agent-update.path`, `deploy/install.sh`) watch it.
pub const CONTROL_EPOCH_REQUEST_FILE: &str = "control-epoch.request.json";

/// Upper bound for a spooled request: the largest v2 config envelope.
const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;

/// One request per agent process: the epoch only takes effect after a restart
/// anyway, and a request the helper refused must not be re-spooled on every
/// config poll.
static SUBMITTED: AtomicBool = AtomicBool::new(false);

pub fn request_path(paths: &StagingPaths) -> PathBuf {
    paths.dir.join(CONTROL_EPOCH_REQUEST_FILE)
}

/// Agent side: spool `signed` (an already verified, hybrid-signed config
/// that asks for the control epoch) for the privileged helper.
pub fn submit(signed: &SignedEnvelope) {
    if SUBMITTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let paths = super::staging();
    if let Err(e) = spool(&paths, signed) {
        warn!(error = %e, "control epoch request could not be spooled");
        return;
    }
    info!("control epoch raise requested; the update helper re-verifies and stores it");
    // Path units from 0.7.14 watch only the staged offer; wake the helper
    // through it (an empty offer applies nothing, see `wake_helper`).
    #[cfg(target_os = "linux")]
    super::wake_helper(&paths);
    #[cfg(not(target_os = "linux"))]
    super::process_trust_requests_in_process(&paths);
}

fn spool(paths: &StagingPaths, signed: &SignedEnvelope) -> Result<()> {
    let bytes = serde_json::to_vec(signed).context("serialize control epoch request")?;
    crate::paths::write_atomic(&request_path(paths), &bytes, 0o600)
        .context("write control epoch request")
}

/// Helper side: verify and apply a spooled request, if there is one. Returns
/// the epoch that was stored, `None` when there was nothing to do.
///
/// `verifier` must be built from the pinned keys only (never from anything in
/// the spool); `hybrid_ready` says whether it trusts hybrid keys for every
/// control context.
pub fn process_pending(
    paths: &StagingPaths,
    agent_id: &str,
    verifier: Option<&Verifier>,
    hybrid_ready: bool,
    trust: &TrustState,
    now: i64,
) -> Result<Option<u64>> {
    let path = request_path(paths);
    let bytes = match crate::paths::bounded_regular_bytes(&path, MAX_REQUEST_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            remove(&path);
            return Err(e).context("control epoch request unreadable");
        }
    };
    // Consumed exactly once, accepted or not.
    remove(&path);
    let verifier = verifier.context("no envelope-v2 verifier: control epoch request refused")?;
    let (algs, requested) = verify_request(&bytes, agent_id, verifier, now)?;
    trust.ensure_dir()?;
    let stored = crate::sigv2::raise_control_epoch(
        &trust.sig_control_epochs(),
        requested,
        &algs,
        hybrid_ready,
    )?;
    if stored {
        warn!(
            epoch = requested,
            "signature control epoch stored — Ed25519-only control messages are refused after restart"
        );
        Ok(Some(requested))
    } else {
        Ok(None)
    }
}

/// Signature (against the pinned keys), recipient and payload checks. Returns
/// the verified algorithms and the requested epoch.
fn verify_request(
    bytes: &[u8],
    agent_id: &str,
    verifier: &Verifier,
    now: i64,
) -> Result<(Vec<trapd_sig::SigAlg>, u64)> {
    let env: SignedEnvelope =
        serde_json::from_slice(bytes).context("control epoch request is not a v2 envelope")?;
    let verified = verifier
        .verify(&env, Context::Config, now)
        .map_err(|e| anyhow::anyhow!("control epoch request signature rejected: {e}"))?;
    let envelope: ConfigEnvelope = verified
        .payload_as()
        .map_err(|e| anyhow::anyhow!("control epoch request payload: {e}"))?;
    if envelope.agent_id != agent_id || verified.scope.target != Target::Agent(agent_id.into()) {
        anyhow::bail!("control epoch request is addressed to another agent");
    }
    let requested = envelope
        .sig_control_epoch
        .context("signed config does not ask for a control epoch")?;
    Ok((verified.algorithms, requested))
}

fn remove(path: &Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn!(error = %e, path = %path.display(), "cannot remove control epoch request");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use trapd_sig::{
        CompositeSigner, Ed25519Signer, EpochStore, MlDsaSigner, Scope, SigAlg, TrustStore,
        VerifierPolicy, CONTROL_CONTEXTS, CONTROL_HYBRID_EPOCH,
    };

    const AGENT: &str = "agent-1";
    const PROJECT: &str = "proj-1";

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("trapd-trustreq-{}", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .recursive(true)
            .create(&p)
            .unwrap();
        #[cfg(not(unix))]
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn hybrid() -> CompositeSigner {
        CompositeSigner::new(vec![
            Box::new(Ed25519Signer::from_seed(&[1; 32])),
            Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[11; 32]).unwrap()),
        ])
        .unwrap()
    }

    fn classic() -> CompositeSigner {
        CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[1; 32]))]).unwrap()
    }

    /// Verifier pinning the hybrid key and its Ed25519 half (epoch 0 state).
    fn verifier() -> Verifier {
        let mut trust = TrustStore::new();
        trust.insert(hybrid().trusted_key(CONTROL_CONTEXTS, None).unwrap());
        trust.insert(classic().trusted_key(CONTROL_CONTEXTS, None).unwrap());
        Verifier::new(
            trust,
            VerifierPolicy::production_default(),
            trapd_sig::Identity {
                agent_id: AGENT.into(),
                project_id: Some(PROJECT.into()),
                ..Default::default()
            },
        )
    }

    fn config(signer: &CompositeSigner, agent: &str, epoch: Option<u64>) -> SignedEnvelope {
        let now = chrono::Utc::now();
        let envelope = ConfigEnvelope {
            issued_at: now,
            agent_id: agent.into(),
            config: AgentConfig::default(),
            sig_control_epoch: epoch,
        };
        signer
            .sign(
                Context::Config,
                Scope::agent(PROJECT, agent),
                now.timestamp(),
                Some(now.timestamp() + 300),
                &envelope,
            )
            .unwrap()
    }

    struct Fixture {
        root: PathBuf,
        paths: StagingPaths,
        trust: TrustState,
    }

    fn fixture() -> Fixture {
        let root = tmp();
        let paths = StagingPaths::new(&root.join("state"));
        std::fs::create_dir_all(&paths.dir).unwrap();
        let trust = TrustState::new(root.join("trust"));
        Fixture { root, paths, trust }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn run(f: &Fixture, hybrid_ready: bool) -> Result<Option<u64>> {
        process_pending(
            &f.paths,
            AGENT,
            Some(&verifier()),
            hybrid_ready,
            &f.trust,
            chrono::Utc::now().timestamp(),
        )
    }

    fn stored(f: &Fixture) -> u64 {
        f.trust.sig_control_epochs().load().unwrap()
    }

    #[test]
    fn hybrid_request_is_reverified_and_raises_the_trust_state_once() {
        let f = fixture();
        spool(
            &f.paths,
            &config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH)),
        )
        .unwrap();
        assert_eq!(run(&f, true).unwrap(), Some(CONTROL_HYBRID_EPOCH));
        assert_eq!(stored(&f), CONTROL_HYBRID_EPOCH);
        assert!(!request_path(&f.paths).exists(), "request consumed");
        // Replay: monotone, nothing changes.
        spool(
            &f.paths,
            &config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH)),
        )
        .unwrap();
        assert_eq!(run(&f, true).unwrap(), None);
        assert_eq!(stored(&f), CONTROL_HYBRID_EPOCH);
        // The other floors are separate files and untouched.
        assert_eq!(f.trust.sig_policy_epochs().load().unwrap(), 0);
    }

    #[test]
    fn nothing_spooled_is_a_no_op() {
        let f = fixture();
        assert_eq!(run(&f, true).unwrap(), None);
        assert_eq!(stored(&f), 0);
    }

    #[test]
    fn refused_requests_never_touch_the_trust_state_and_are_consumed() {
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            (
                "ed25519-only",
                serde_json::to_vec(&config(&classic(), AGENT, Some(CONTROL_HYBRID_EPOCH))).unwrap(),
                true,
            ),
            (
                "other agent",
                serde_json::to_vec(&config(&hybrid(), "agent-2", Some(CONTROL_HYBRID_EPOCH)))
                    .unwrap(),
                true,
            ),
            (
                "no epoch field",
                serde_json::to_vec(&config(&hybrid(), AGENT, None)).unwrap(),
                true,
            ),
            (
                "hybrid pins missing",
                serde_json::to_vec(&config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH))).unwrap(),
                false,
            ),
            ("garbage", b"{not json".to_vec(), true),
        ];
        for (name, bytes, ready) in cases {
            let f = fixture();
            std::fs::write(request_path(&f.paths), &bytes).unwrap();
            assert!(run(&f, ready).is_err(), "{name} must be refused");
            assert_eq!(stored(&f), 0, "{name}");
            assert!(!request_path(&f.paths).exists(), "{name} consumed");
        }
    }

    #[test]
    fn unknown_epoch_values_are_ignored() {
        let f = fixture();
        spool(&f.paths, &config(&hybrid(), AGENT, Some(7))).unwrap();
        assert_eq!(run(&f, true).unwrap(), None);
        assert_eq!(stored(&f), 0);
    }

    #[test]
    fn tampered_request_fails_signature_check() {
        let f = fixture();
        let mut v =
            serde_json::to_value(config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH))).unwrap();
        let p = v["protected"].as_str().unwrap().to_string();
        let mut chars: Vec<char> = p.chars().collect();
        let i = chars.len() / 2;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        v["protected"] = serde_json::Value::String(chars.into_iter().collect());
        std::fs::write(request_path(&f.paths), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(run(&f, true).is_err());
        assert_eq!(stored(&f), 0);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_request_is_refused() {
        let f = fixture();
        let target = f.root.join("elsewhere.json");
        std::fs::write(
            &target,
            serde_json::to_vec(&config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH))).unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, request_path(&f.paths)).unwrap();
        assert!(run(&f, true).is_err());
        assert_eq!(stored(&f), 0);
    }

    #[test]
    fn no_verifier_refuses() {
        let f = fixture();
        spool(
            &f.paths,
            &config(&hybrid(), AGENT, Some(CONTROL_HYBRID_EPOCH)),
        )
        .unwrap();
        let r = process_pending(&f.paths, AGENT, None, true, &f.trust, 0);
        assert!(r.is_err());
        assert_eq!(stored(&f), 0);
    }
}
