//! Signed response commands.
//!
//! The backend issues commands wrapped in a `SignedCommand` envelope that we
//! verify against the operator-provisioned Ed25519 public key at
//! `/etc/trapd/command_signing.pub` (32 raw bytes).  No unsigned command is
//! ever executed.
//!
//! ## Wire format
//! ```json
//! {
//!   "envelope": {
//!     "command_id": "uuid",
//!     "issued_at":  "RFC3339",
//!     "expires_at": "RFC3339",
//!     "agent_id":   "this-agent",
//!     "nonce":      "uuid",
//!     "payload":    { "kind": "kill_pid", "pid": 1234 }
//!   },
//!   "signature": "base64(ed25519(canonical_json(envelope)))"
//! }
//! ```
//!
//! Signature input is the **canonical** JSON serialisation of `envelope`
//! (sorted keys, no whitespace) — both ends MUST produce the identical byte
//! sequence.  We rely on `serde_json::to_vec` which is deterministic for our
//! struct definitions, *and* re-serialise the deserialised envelope before
//! verification so attackers cannot smuggle extra fields.
//!
//! ## Replay protection
//! Every accepted command's nonce is appended to
//! `/var/lib/trapd/command_nonces.json` along with `expires_at`.  A nonce
//! seen before is rejected.  Stale entries (`expires_at` in the past) are
//! pruned on every accept.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};
use uuid::Uuid;

use super::policy::IocRule;

/// One cross-linking breadcrumb in a `DeployHoneytoken` command: an artefact
/// placed next to the token to make it discoverable (a config that names the
/// key, a "forgotten" `.bash_history` line, …).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreadcrumbSpec {
    /// Absolute path of the breadcrumb artefact.
    pub path: String,
    /// Base64 of the breadcrumb's bytes.
    pub content_b64: String,
    /// Octal file mode applied when the breadcrumb is *created* (0 → 0o600).
    #[serde(default)]
    pub mode: u32,
    /// When true, append to an existing file (e.g. shell history) instead of
    /// creating a new one — done safely, without truncation.
    #[serde(default)]
    pub append: bool,
}

/// Out-of-band canary declaration in a `DeployHoneytoken` command (issue #32,
/// point 2): the second, independent signal channel that fires when the token is
/// *used* off-host (a fake AWS key → CloudTrail alarm, a tracking DNS/HTTP domain,
/// a kube/SSH credential aimed at honeypot infra). Recorded locally and
/// republished in the deploy audit so the backend can correlate an inbound
/// foreign signal (the CloudTrail event, the domain hit, the honeypot login)
/// back to this token and host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutOfBandSpec {
    /// Channel that fires on use — `aws_cloudtrail` / `dns` / `http` / `kube_api`
    /// / `ssh_honeypot`. Validated by the agent before placement.
    pub channel: String,
    /// Stable id the backend assigned to this canary, echoed back in the foreign
    /// signal so it can be matched to this registration.
    pub tracking_id: String,
    /// Observable token(s) in the bait that trip the channel (fake AWS key id,
    /// tracking FQDN/URL, key fingerprint, kube endpoint).
    #[serde(default)]
    pub markers: Vec<String>,
}

/// Observed process generation, carried as a canonical decimal string because
/// Windows FILETIME values exceed what the JavaScript backend can hold in a
/// number. The string form is what gets signed, so any other spelling fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessGeneration(pub u64);

impl Serialize for ProcessGeneration {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ProcessGeneration {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let canonical = text.bytes().all(|b| b.is_ascii_digit()) && !text.starts_with('0');
        match text.parse::<u64>() {
            Ok(value) if canonical => Ok(Self(value)),
            _ => Err(serde::de::Error::custom("invalid process generation")),
        }
    }
}

/// Discriminated union of all response commands the backend can request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandPayload {
    /// Send SIGKILL to the given PID.
    KillPid {
        pid: i32,
        /// Observed generation; required on Windows. Omission preserves legacy signatures.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_generation: Option<ProcessGeneration>,
    },
    /// Enable full host isolation. `allowlist_ips` are the only destinations
    /// reachable in addition to the management channel.
    IsolateNetwork {
        #[serde(default)]
        allowlist_ips: Vec<IpAddr>,
    },
    /// Lift host isolation.
    DeisolateNetwork,
    /// Move the file to quarantine.
    QuarantineFile { path: String },
    /// Restore a previously quarantined file back to its original path.
    RestoreFile { quarantine_id: String },
    /// Add an IP or CIDR to the persistent deny-list.
    BlockIp {
        ip: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    /// Remove an IP/CIDR from the deny-list.
    UnblockIp { ip: String },
    /// Replace the entire IoC rule set.
    UpdatePolicy { rules: Vec<IocRule> },
    // ── Software / asset management ──────────────────────────────────────────
    /// Install a package via the host package manager (apt/dnf/yum/zypper).
    InstallPackage { name: String },
    /// Remove a package.
    RemovePackage { name: String },
    /// Upgrade a single package, or all packages when `name` is omitted.
    UpgradePackage {
        #[serde(default)]
        name: Option<String>,
    },
    // ── Deception / honeytokens ──────────────────────────────────────────────
    /// Place a host-tailored honeytoken whose content the backend generated.
    ///
    /// The agent writes `base64_decode(content_b64)` to `path` with camouflage:
    /// it refuses to overwrite an existing file, applies `mode`, and — when
    /// `mimic_neighbor` is set — copies owner/group + atime/mtime from a sibling
    /// so the bait blends in. `canary_marker`, when present, is the out-of-band
    /// tracking marker embedded in the content (recorded locally for later
    /// correlation; the agent does not parse it out of the content itself).
    DeployHoneytoken {
        path: String,
        content_b64: String,
        /// Octal file mode (e.g. 384 = 0o600). `0` means "mimic the neighbour".
        #[serde(default)]
        mode: u32,
        #[serde(default)]
        mimic_neighbor: bool,
        #[serde(default)]
        canary_marker: Option<String>,
        /// Optional structured out-of-band canary — the second, independent
        /// signal channel for this token (issue #32, point 2). Validated and
        /// recorded; its registration is published so the backend can correlate
        /// a foreign signal back to this token and host. Boxed so this rarely-set
        /// field does not inflate every `CommandPayload` variant.
        #[serde(default)]
        out_of_band: Option<Box<OutOfBandSpec>>,
        /// Optional token family echoed back from the recon candidate. Named
        /// `token_kind` because `kind` is the enum's own serde tag.
        #[serde(default)]
        token_kind: Option<String>,
        /// Optional cross-linking breadcrumbs placed alongside the token to make
        /// it discoverable (issue #32, point 3).
        #[serde(default)]
        breadcrumbs: Vec<BreadcrumbSpec>,
    },
    /// Remove a previously-deployed honeytoken. The agent only deletes a path
    /// that is present in its local register, so this can never remove a real
    /// file the agent did not plant.
    RevokeHoneytoken { path: String },
    /// Prove the alarm path of one deployed honeytoken: a child process of the
    /// agent opens the token and the sensor must report it (see
    /// `deception::selftest`). Only a path in the agent's own register is tested.
    SelftestHoneytoken { path: String },
    // ── Detection validation ("Proven Coverage") ─────────────────────────────
    /// Run catalogued, harmless attack simulations so the backend can prove
    /// which detections fire. Only scenario ids compiled into the agent can
    /// run; nothing here names a program or an argument. Empty `scenarios`
    /// means every scenario the agent's validation config allows. `reason` is
    /// `manual`, `change_rule` or `change_suppression`.
    RunValidation {
        run_id: Uuid,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scenarios: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    // ── Forensic response (issue #32, point 5) ───────────────────────────────
    /// Freeze a process by SIGSTOP — suspend it (without killing) so it cannot
    /// react or destroy evidence while it is investigated. A forensic snapshot is
    /// captured and audited. Resume with `ThawPid` or terminate with `KillPid`.
    FreezePid {
        pid: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_generation: Option<ProcessGeneration>,
    },
    /// Resume a previously-frozen process (SIGCONT).
    ThawPid {
        pid: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_generation: Option<ProcessGeneration>,
    },
    // ── Real-Time Response (RTR) ─────────────────────────────────────────────
    /// Execute a signed remediation script. `script_b64` is base64 of the script
    /// body, run via `interpreter` (default `/bin/sh -c`). Gated by `rtr_enabled`.
    /// Output (capped) is returned in the audited result event.
    RunScript {
        #[serde(default)]
        interpreter: Option<String>,
        script_b64: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Read a file and return its (capped) contents as a base64 artifact.
    CollectFile {
        path: String,
        #[serde(default)]
        max_bytes: Option<u64>,
    },
    /// List a directory for triage (names, types, sizes).
    ListDirectory { path: String },
    /// Dump a process's readable memory regions (anonymous-executable first) as
    /// a capped base64 artifact, for offline analysis.
    CollectProcessMemory {
        pid: i32,
        #[serde(default)]
        max_bytes: Option<u64>,
        /// Observed process generation: Windows creation FILETIME, Linux
        /// start ticks. Required on Windows; omission preserves legacy signatures.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_start_time: Option<u64>,
    },
}

impl CommandPayload {
    /// The wire name of this command (`kill_pid`, `isolate_network`, ...): the
    /// serde tag, so it cannot drift from the signed representation.
    pub fn kind(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "unknown".into())
    }
}

/// Envelope signed by the backend.  All fields are part of the signed body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub command_id: Uuid,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub agent_id: String,
    pub nonce: Uuid,
    pub payload: CommandPayload,
}

/// Wire-level signed command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCommand {
    pub envelope: CommandEnvelope,
    /// Base64-encoded 64-byte Ed25519 signature over canonical_json(envelope).
    pub signature: String,
}

/// All possible verification outcomes.
#[derive(Debug)]
pub enum Verdict {
    Ok(CommandEnvelope),
    Rejected(Rejection),
}

#[derive(Debug)]
pub struct Rejection {
    pub reason: String,
    /// Set only for an authenticated, locally addressed, terminal refusal.
    pub command_id: Option<Uuid>,
}

/// A polled command in either wire format.
///
/// * **v1**: [`SignedCommand`], Ed25519 over the canonical JSON envelope.
/// * **v2**: a `trapd-sig` [`trapd_sig::SignedEnvelope`] for context
///   `trapd/cmd/v1` whose payload is a [`CommandEnvelope`]; signature
///   algorithms and the accepted key are decided by the v2 verifier policy.
///
/// v2 is tried first; the shapes cannot be confused (v2 has
/// `v`/`key_id`/`protected`/`sigs` and rejects unknown fields).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireCommand {
    V2(trapd_sig::SignedEnvelope),
    V1(SignedCommand),
}

impl WireCommand {
    /// Identifier for a rejection audit record. For v1 the (unauthenticated)
    /// command id; for v2 nothing inside is trusted before verification, so
    /// only a bounded, sanitised key id is shown.
    pub fn audit_target(&self) -> String {
        match self {
            WireCommand::V1(c) => c.envelope.command_id.to_string(),
            WireCommand::V2(e) => {
                let id: String = e
                    .key_id
                    .chars()
                    .take(64)
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
                    .collect();
                format!("v2:{id}")
            }
        }
    }
}

/// Loads + caches the Ed25519 verifying key.  Cheap to clone.
#[derive(Clone)]
pub struct Verifier {
    key: VerifyingKey,
    agent_id: String,
    /// `None`: replay protection is not this verifier's job.
    nonces: Option<Arc<Mutex<NonceStore>>>,
    /// Envelope-v2 verifier (trust store + policy + identity). `None` means
    /// v2 commands are refused and only v1 is processed.
    v2: V2,
}

/// Where the current v2 verifier comes from. Asked for every message, so that
/// a rotated control key counts without a restart.
#[derive(Clone)]
pub enum V2 {
    None,
    Fixed(Arc<trapd_sig::Verifier>),
    Live(fn() -> Option<Arc<trapd_sig::Verifier>>),
}

impl V2 {
    pub fn current(&self) -> Option<Arc<trapd_sig::Verifier>> {
        match self {
            V2::None => None,
            V2::Fixed(v) => Some(Arc::clone(v)),
            V2::Live(get) => get(),
        }
    }
}

/// Load the operator-provisioned **raw 32-byte** Ed25519 verifying key from
/// `path`. Shared by the response-command channel and the (equally
/// security-critical) remote-config channel so both trust the exact same key
/// provisioned at `<config>/command_signing.pub`.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let raw = std::fs::read(path)
        .with_context(|| format!("cannot read signing pubkey from {}", path.display()))?;
    let key_bytes: [u8; 32] = raw.try_into().map_err(|_| {
        anyhow::anyhow!("signing pubkey must be exactly 32 raw bytes (Ed25519 verifying key)")
    })?;
    VerifyingKey::from_bytes(&key_bytes).context("invalid Ed25519 verifying key")
}

/// Verify a **detached** base64 Ed25519 signature over the *canonical* JSON
/// serialisation of `value` (sorted-key, whitespace-free `serde_json::to_vec`),
/// returning the rejection reason on failure so the caller can audit it.
///
/// This is the exact canonicalise-then-`verify_strict` routine the command
/// channel uses; the config channel reuses it so an unsigned/tampered config is
/// rejected identically to an unsigned/tampered command. Re-serialising `value`
/// here (rather than verifying received bytes) discards any extra wire fields an
/// attacker might smuggle in — the verifier sees exactly what the signer signed.
pub fn verify_canonical<T: Serialize>(
    key: &VerifyingKey,
    value: &T,
    signature_b64: &str,
) -> std::result::Result<(), String> {
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|e| format!("bad base64 signature: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    let canonical =
        serde_json::to_vec(value).map_err(|e| format!("canonicalisation failed: {e}"))?;
    key.verify_strict(&canonical, &signature)
        .map_err(|e| format!("Ed25519 verification failed: {e}"))
}

impl Verifier {
    pub fn new(pubkey_path: &Path, agent_id: String, nonce_store_path: &Path) -> Result<Self> {
        let key = load_verifying_key(pubkey_path)?;
        let nonces = Arc::new(Mutex::new(NonceStore::load(nonce_store_path)?));
        info!(path = %pubkey_path.display(), "Response-command verifier loaded");
        Ok(Self {
            key,
            agent_id,
            nonces: Some(nonces),
            v2: V2::None,
        })
    }

    /// Also accept envelope-v2 commands, verified by `v2`. The v2 policy
    /// decides whether legacy v1 commands are still accepted.
    pub fn with_v2(mut self, v2: Arc<trapd_sig::Verifier>) -> Self {
        self.v2 = V2::Fixed(v2);
        self
    }

    /// [`Self::with_v2`] with whatever `v2` returns when a command arrives.
    pub fn with_live_v2(mut self, v2: fn() -> Option<Arc<trapd_sig::Verifier>>) -> Self {
        self.v2 = V2::Live(v2);
        self
    }

    /// A verifier without its own replay store, for hosts whose replay state
    /// lives in the protected trust record ([`crate::trust`]). It only
    /// authenticates; [`Self::verify_wire`] refuses every command.
    pub fn without_replay_store(pubkey_path: &Path, agent_id: String) -> Result<Self> {
        Ok(Self {
            key: load_verifying_key(pubkey_path)?,
            agent_id,
            nonces: None,
            v2: V2::None,
        })
    }

    /// Signature, recipient and validity window at `now`, without consuming
    /// the command.
    pub fn authenticate_at(
        &self,
        cmd: &WireCommand,
        now: DateTime<Utc>,
    ) -> std::result::Result<CommandEnvelope, Rejection> {
        let authentic = authenticate(
            &self.key,
            self.v2.current().as_deref(),
            &self.agent_id,
            cmd,
            now,
        )?;
        check_window(&authentic.envelope, now)?;
        Ok(authentic.envelope)
    }

    /// Verify a command in either wire format.
    pub fn verify_wire(&self, cmd: &WireCommand) -> Verdict {
        self.consume_at(cmd, Utc::now())
    }

    /// Verify a `SignedCommand` end-to-end.  Failure reasons are returned so
    /// the caller can emit a `CommandRejected` audit event with context.
    pub fn verify(&self, cmd: &SignedCommand) -> Verdict {
        self.verify_at(cmd, Utc::now())
    }

    fn verify_at(&self, cmd: &SignedCommand, now: DateTime<Utc>) -> Verdict {
        match authenticate_v1(&self.key, &self.agent_id, cmd) {
            Ok(authentic) => self.check_envelope(&authentic.envelope, now),
            Err(rejection) => Verdict::Rejected(rejection),
        }
    }

    fn consume_at(&self, cmd: &WireCommand, now: DateTime<Utc>) -> Verdict {
        match authenticate(
            &self.key,
            self.v2.current().as_deref(),
            &self.agent_id,
            cmd,
            now,
        ) {
            Ok(authentic) => self.check_envelope(&authentic.envelope, now),
            Err(rejection) => Verdict::Rejected(rejection),
        }
    }

    /// Checks shared by v1 and v2 once the signature is authentic: freshness
    /// and single use.
    fn check_envelope(&self, envelope: &CommandEnvelope, now: DateTime<Utc>) -> Verdict {
        let reject = |reason, command_id| Verdict::Rejected(Rejection { reason, command_id });
        if let Err(rejection) = check_window(envelope, now) {
            return Verdict::Rejected(rejection);
        }
        let Some(nonces) = &self.nonces else {
            return reject("command replay state is held elsewhere".into(), None);
        };

        // Recover from a poisoned lock instead of panicking: the nonce store
        // only records already-seen nonces, so it stays internally consistent
        // even if another thread panicked while holding the guard. Crashing the
        // command path here would let an attacker who can provoke a panic in a
        // neighbouring thread disable the self-defence command/response channel.
        let mut store = nonces.lock().unwrap_or_else(|poison| poison.into_inner());
        match store.try_insert(
            envelope.command_id,
            envelope.nonce,
            envelope.expires_at,
            now,
        ) {
            Ok(true) => {}
            Ok(false) => return reject("command or nonce already seen".into(), None),
            Err(e) => return reject(format!("cannot persist replay protection: {e:#}"), None),
        }
        drop(store);

        debug!(
            command_id = %envelope.command_id,
            "signed command verified",
        );

        Verdict::Ok(envelope.clone())
    }
}

/// A command whose signature, recipient and maximum lifetime were checked.
#[derive(Debug, Clone)]
pub struct AuthenticCommand {
    pub envelope: CommandEnvelope,
    /// `binding` of a v2 payload, unparsed (B-0041; v1 cannot carry one).
    pub binding: Option<serde_json::Value>,
    /// Latest issue time the envelope and the payload state, Unix seconds.
    pub issued_at: i64,
    /// Longest lifetime the envelope or the payload claims, seconds.
    pub lifetime_secs: i64,
}

fn refuse<T>(reason: impl Into<String>) -> std::result::Result<T, Rejection> {
    Err(Rejection {
        reason: reason.into(),
        command_id: None,
    })
}

/// Authenticate a command in either wire format and check that it addresses
/// `agent_id`. Touches no state.
pub fn authenticate(
    key: &VerifyingKey,
    v2: Option<&trapd_sig::Verifier>,
    agent_id: &str,
    cmd: &WireCommand,
    now: DateTime<Utc>,
) -> std::result::Result<AuthenticCommand, Rejection> {
    match cmd {
        WireCommand::V1(c) => {
            if v2.is_some_and(|v| !v.policy().accept_legacy_v1) {
                return refuse("legacy v1 command refused by signature policy");
            }
            authenticate_v1(key, agent_id, c)
        }
        WireCommand::V2(env) => {
            let Some(v2) = v2 else {
                return refuse("v2 command but no v2 verifier is configured");
            };
            authenticate_v2(v2, agent_id, env, now)
        }
    }
}

fn authenticate_v2(
    v2: &trapd_sig::Verifier,
    agent_id: &str,
    env: &trapd_sig::SignedEnvelope,
    now: DateTime<Utc>,
) -> std::result::Result<AuthenticCommand, Rejection> {
    let verified = match v2.verify(env, trapd_sig::Context::Command, now.timestamp()) {
        Ok(v) => v,
        Err(e) => return refuse(format!("v2 command rejected: {e}")),
    };
    let envelope: CommandEnvelope = match verified.payload_as() {
        Ok(e) => e,
        Err(e) => return refuse(format!("v2 command payload: {e}")),
    };
    // The signed scope already addressed this agent; the inner envelope
    // must name the same agent so the two can never disagree.
    if verified.scope.target != trapd_sig::Target::Agent(envelope.agent_id.clone()) {
        return refuse("v2 command scope and envelope name different agents");
    }
    if envelope.agent_id != agent_id {
        return refuse("command addressed to another agent");
    }
    let lifetime = (envelope.expires_at - envelope.issued_at).num_seconds();
    Ok(AuthenticCommand {
        binding: verified.payload.get("binding").cloned(),
        issued_at: verified.issued_at.max(envelope.issued_at.timestamp()),
        lifetime_secs: verified
            .expires_at
            .map_or(lifetime, |e| lifetime.max(e - verified.issued_at)),
        envelope,
    })
}

fn authenticate_v1(
    key: &VerifyingKey,
    agent_id: &str,
    cmd: &SignedCommand,
) -> std::result::Result<AuthenticCommand, Rejection> {
    // Signature check (canonical-JSON, re-serialised) is shared with the
    // remote-config channel via `verify_canonical`.
    if let Err(reason) = verify_canonical(key, &cmd.envelope, &cmd.signature) {
        return refuse(reason);
    }
    // v2 enforces the lifetime through the signed policy; v1 has only the
    // envelope. Without a cap a long-lived v1 command stays replayable for
    // as long as the nonce store forgets it. The signer never issues more.
    let lifetime = cmd.envelope.expires_at - cmd.envelope.issued_at;
    if lifetime > chrono::Duration::seconds(MAX_COMMAND_TTL_SECS) {
        return Err(Rejection {
            reason: format!(
                "command lifetime {}s exceeds {MAX_COMMAND_TTL_SECS}s",
                lifetime.num_seconds()
            ),
            // Correlate only commands addressed to this agent.
            command_id: (cmd.envelope.agent_id == agent_id).then_some(cmd.envelope.command_id),
        });
    }
    if cmd.envelope.agent_id != agent_id {
        return refuse("command addressed to another agent");
    }
    Ok(AuthenticCommand {
        envelope: cmd.envelope.clone(),
        binding: None,
        issued_at: cmd.envelope.issued_at.timestamp(),
        lifetime_secs: lifetime.num_seconds(),
    })
}

/// Expiry and future check of an authentic command.
pub fn check_window(
    envelope: &CommandEnvelope,
    now: DateTime<Utc>,
) -> std::result::Result<(), Rejection> {
    let reject = |reason| {
        Err(Rejection {
            reason,
            command_id: Some(envelope.command_id),
        })
    };
    if envelope.expires_at < now {
        return reject(format!(
            "command expired at {} (now {})",
            envelope.expires_at, now
        ));
    }
    if envelope.issued_at > now + chrono::Duration::minutes(5) {
        return reject(format!(
            "command issued in the future ({})",
            envelope.issued_at
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct NonceRecord {
    // Older records carried only the nonce. Preserve its original replay protection.
    #[serde(default)]
    pub(crate) command_id: Option<Uuid>,
    pub(crate) nonce: Uuid,
    pub(crate) expires_at: DateTime<Utc>,
}

/// Longest lifetime any command may carry: the backend signer's cap (24 h).
pub(crate) const MAX_COMMAND_TTL_SECS: i64 = 24 * 3600;

/// Nonce records kept regardless of their expiry. Pruning by expiry alone
/// trusts the wall clock: whoever can step it forward once (NTP spoofing, a
/// local time change) drops the records, steps it back and replays a captured
/// command that is still inside its window. Commands are rare, so keeping the
/// most recent ones costs little and makes that need this many newer commands.
pub(crate) const MIN_RETAINED_NONCES: usize = 1024;

/// The records to keep before adding a new one: every unexpired record, plus
/// the most recent expired ones up to [`MIN_RETAINED_NONCES`] in total.
fn retained(records: &[NonceRecord], now: DateTime<Utc>) -> Vec<NonceRecord> {
    let expired = records.iter().filter(|r| r.expires_at <= now).count();
    let live = records.len() - expired;
    let mut drop = expired.saturating_sub(MIN_RETAINED_NONCES.saturating_sub(live));
    // Records are appended in arrival order: drop the oldest expired ones.
    records
        .iter()
        .filter(|r| {
            if drop > 0 && r.expires_at <= now {
                drop -= 1;
                false
            } else {
                true
            }
        })
        .cloned()
        .collect()
}

struct NonceStore {
    path: std::path::PathBuf,
    seen: HashSet<Uuid>,
    records: Vec<NonceRecord>,
}

impl NonceStore {
    fn load(path: &Path) -> Result<Self> {
        let records: Vec<NonceRecord> = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("invalid command nonce store")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).context("cannot read command nonce store"),
        };
        let seen = records.iter().map(|r| r.nonce).collect();
        Ok(Self {
            path: path.to_path_buf(),
            seen,
            records,
        })
    }

    fn try_insert(
        &mut self,
        command_id: Uuid,
        nonce: Uuid,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        anyhow::ensure!(
            self.path.parent().is_some_and(Path::is_dir),
            "command replay state directory is unavailable"
        );
        if self.seen.contains(&nonce)
            || self
                .records
                .iter()
                .any(|r| r.command_id == Some(command_id))
        {
            return Ok(false);
        }
        let mut records = retained(&self.records, now);
        records.push(NonceRecord {
            command_id: Some(command_id),
            nonce,
            expires_at,
        });

        // No command may execute before its nonce is durable. Stage changes so
        // a failed write does not consume the nonce and prevent a safe retry.
        let bytes = serde_json::to_vec(&records)?;
        trapd_platform::paths::write_atomic(&self.path, &bytes, 0o600)?;
        self.seen = records.iter().map(|r| r.nonce).collect();
        self.records = records;
        Ok(true)
    }
}

#[cfg(test)]
mod cross_lang_tests {
    //! Proves the TypeScript signer in the backend
    //! (`services/web/lib/api/commands/sign.ts`) produces signatures this
    //! verifier accepts. The vectors below are generated by signing canonical
    //! envelopes with a fixed Ed25519 seed (bytes 0x01..=0x20); regenerate with
    //! `services/web/scripts/gen-command-signing-key.mjs` logic if the wire
    //! format ever changes. A mismatch here means the two ends disagree on the
    //! canonical byte sequence — the exact bug this test exists to catch.
    use super::*;

    /// Inside the vectors' validity window (2020-01-01 00:00 to 12:00 UTC).
    fn vector_now() -> DateTime<Utc> {
        "2020-01-01T01:00:00Z".parse().unwrap()
    }

    fn signed_with_expiry(expires_at: &str) -> SignedCommand {
        let nonce = Uuid::new_v4();
        use ed25519_dalek::{Signer, SigningKey};
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let key = SigningKey::from_bytes(&seed);
        let env = format!(
            r#"{{"command_id":"{nonce}","issued_at":"2020-01-01T00:00:00Z","expires_at":"{expires_at}","agent_id":"agent-test","nonce":"{nonce}","payload":{{"kind":"freeze_pid","pid":4242}}}}"#
        );
        let sig =
            base64::engine::general_purpose::STANDARD.encode(key.sign(env.as_bytes()).to_bytes());
        serde_json::from_str(&format!(r#"{{"envelope":{env},"signature":"{sig}"}}"#)).unwrap()
    }

    #[test]
    fn a_v1_command_living_longer_than_the_signer_allows_is_rejected() {
        let (v, p, n) = verifier();
        let long = signed_with_expiry("2099-12-31T23:59:59Z");
        match v.verify_at(&long, vector_now()) {
            Verdict::Rejected(why) => assert!(why.reason.contains("lifetime"), "{why:?}"),
            Verdict::Ok(_) => panic!("century-long command accepted"),
        }
        let day = signed_with_expiry("2020-01-02T00:00:00Z");
        assert!(matches!(v.verify_at(&day, vector_now()), Verdict::Ok(_)));
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(n);
    }

    // Public key derived from the fixed test seed.
    const PUB_HEX: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

    // install_package "nginx"
    const ENV1: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"22222222-2222-2222-2222-222222222222","payload":{"kind":"install_package","name":"nginx"}}"#;
    const SIG1: &str =
        "DNYvXrV39Idyhvn36RdkJnKI/X0fMSufcFXrDsXQ633AAafmeUxP1+va/VWuUaooYr55GC2LxVIklwfwxq/RDA==";

    // upgrade_package, name=null (upgrade-all)
    const ENV2: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"33333333-3333-3333-3333-333333333333","payload":{"kind":"upgrade_package","name":null}}"#;
    const SIG2: &str =
        "igK/vF6FR35rP5Ihxsi9Rd/30A6jIfBor7sSKt3U2qhKez+oBAfzcw/Zy7rEn6aSdjROmltPDI0HQKCzl+wxAw==";

    #[test]
    fn memory_command_generation_is_signed_and_legacy_omission_is_preserved() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[42; 32]);
        const LEGACY: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"22222222-2222-2222-2222-222222222222","payload":{"kind":"collect_process_memory","pid":1234,"max_bytes":4096}}"#;
        let observed = LEGACY.replace(
            "\"max_bytes\":4096",
            "\"max_bytes\":4096,\"process_start_time\":123456789",
        );
        for wire in [LEGACY, observed.as_str()] {
            let envelope: CommandEnvelope = serde_json::from_str(wire).unwrap();
            assert_eq!(serde_json::to_string(&envelope).unwrap(), wire);
            let signature = base64::engine::general_purpose::STANDARD
                .encode(key.sign(wire.as_bytes()).to_bytes());
            assert!(verify_canonical(&key.verifying_key(), &envelope, &signature).is_ok());
            if wire != LEGACY {
                let changed: CommandEnvelope =
                    serde_json::from_str(&wire.replace("123456789", "123456790")).unwrap();
                assert!(verify_canonical(&key.verifying_key(), &changed, &signature).is_err());
            }
        }
    }

    #[test]
    fn process_commands_sign_generation_and_preserve_legacy_omission() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[43; 32]);
        for kind in ["kill_pid", "freeze_pid", "thaw_pid"] {
            let legacy = format!(
                r#"{{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"22222222-2222-2222-2222-222222222222","payload":{{"kind":"{kind}","pid":1234}}}}"#
            );
            let observed = legacy.replace(
                "\"pid\":1234",
                "\"pid\":1234,\"process_generation\":\"134383339161621469\"",
            );
            for wire in [&legacy, &observed] {
                let envelope: CommandEnvelope = serde_json::from_str(wire).unwrap();
                assert_eq!(serde_json::to_string(&envelope).unwrap(), *wire);
                let signature = base64::engine::general_purpose::STANDARD
                    .encode(key.sign(wire.as_bytes()).to_bytes());
                assert!(verify_canonical(&key.verifying_key(), &envelope, &signature).is_ok());
                if wire == &observed {
                    let tampered: CommandEnvelope = serde_json::from_str(
                        &wire.replace("134383339161621469", "134383339161621470"),
                    )
                    .unwrap();
                    assert!(verify_canonical(&key.verifying_key(), &tampered, &signature).is_err());
                }
            }
        }
    }

    #[test]
    fn run_validation_round_trips_byte_exact_and_omits_defaults() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[44; 32]);
        let bare = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"22222222-2222-2222-2222-222222222222","payload":{"kind":"run_validation","run_id":"44444444-4444-4444-4444-444444444444"}}"#;
        let full = bare.replace(
            r#""run_id":"44444444-4444-4444-4444-444444444444""#,
            r#""run_id":"44444444-4444-4444-4444-444444444444","scenarios":["lnx.exec.revshell_dev_tcp"],"reason":"change_rule""#,
        );
        for wire in [bare, full.as_str()] {
            let envelope: CommandEnvelope = serde_json::from_str(wire).unwrap();
            assert_eq!(envelope.payload.kind(), "run_validation");
            assert_eq!(serde_json::to_string(&envelope).unwrap(), wire);
            let signature = base64::engine::general_purpose::STANDARD
                .encode(key.sign(wire.as_bytes()).to_bytes());
            assert!(verify_canonical(&key.verifying_key(), &envelope, &signature).is_ok());
        }
    }

    #[test]
    fn process_generation_keeps_full_filetime_precision() {
        let parsed: ProcessGeneration = serde_json::from_str("\"134383339161621469\"").unwrap();
        assert_eq!(parsed.0, 134_383_339_161_621_469);
    }

    #[test]
    fn process_generation_rejects_every_non_canonical_form() {
        for wire in [
            "134383339161621469",
            "\"\"",
            "\"0\"",
            "\"0123\"",
            "\"+123\"",
            "\"-1\"",
            "\" 123\"",
            "\"1e17\"",
            "\"18446744073709551616\"",
        ] {
            assert!(
                serde_json::from_str::<ProcessGeneration>(wire).is_err(),
                "{wire}"
            );
        }
    }

    #[test]
    fn a_numeric_generation_field_cannot_verify() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[44; 32]);
        let wire = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"22222222-2222-2222-2222-222222222222","payload":{"kind":"kill_pid","pid":1234,"process_start_time":123456789}}"#;
        let envelope: CommandEnvelope = serde_json::from_str(wire).unwrap();
        let signature =
            base64::engine::general_purpose::STANDARD.encode(key.sign(wire.as_bytes()).to_bytes());
        assert!(verify_canonical(&key.verifying_key(), &envelope, &signature).is_err());
    }

    /// Unique per call: tests run in parallel and the Windows clock ticks in
    /// 100 ns steps, so a timestamp alone lets two tests share a nonce store
    /// (one of them turns it into a directory on purpose).
    fn temp_path(suffix: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "trapd_xlang_{}_{nanos}_{seq}_{suffix}",
            std::process::id()
        ))
    }

    fn verifier() -> (Verifier, std::path::PathBuf, std::path::PathBuf) {
        let pub_path = temp_path("pub");
        let nonce_path = temp_path("nonces.json");
        std::fs::write(&pub_path, hex::decode(PUB_HEX).unwrap()).unwrap();
        let v = Verifier::new(&pub_path, "agent-test".into(), &nonce_path).unwrap();
        (v, pub_path, nonce_path)
    }

    #[test]
    fn replay_state_rejects_corrupt_or_unreadable_nonce_store() {
        let (_, p, n) = verifier();
        std::fs::write(&n, b"not json").unwrap();
        assert!(Verifier::new(&p, "agent-test".into(), &n).is_err());
        std::fs::remove_file(&n).unwrap();
        std::fs::create_dir(&n).unwrap();
        assert!(Verifier::new(&p, "agent-test".into(), &n).is_err());
        std::fs::remove_dir(n).unwrap();
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn replay_state_rejects_failed_nonce_save_and_allows_retry_after_repair() {
        let (v, p, n) = verifier();
        let cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV1},"signature":"{SIG1}"}}"#))
                .unwrap();
        std::fs::create_dir(&n).unwrap();
        assert!(
            matches!(v.verify_at(&cmd, vector_now()), Verdict::Rejected(_)),
            "unsaved nonce accepted"
        );
        std::fs::remove_dir(&n).unwrap();
        assert!(
            matches!(v.verify_at(&cmd, vector_now()), Verdict::Ok(_)),
            "failed save consumed nonce"
        );
        let restarted = Verifier::new(&p, "agent-test".into(), &n).unwrap();
        assert!(
            matches!(
                restarted.verify_at(&cmd, vector_now()),
                Verdict::Rejected(_)
            ),
            "replay accepted after restart"
        );
        std::fs::remove_file(n).unwrap();
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn replay_state_does_not_create_missing_nonce_parent() {
        let parent = temp_path("absent-state");
        let mut store = NonceStore::load(&parent.join("nonces.json")).unwrap();
        assert!(store
            .try_insert(
                Uuid::new_v4(),
                Uuid::new_v4(),
                Utc::now() + chrono::Duration::hours(1),
                Utc::now()
            )
            .is_err());
        assert!(!parent.exists());
    }

    #[test]
    fn replay_state_retains_legacy_nonces_and_new_command_ids_across_restart() {
        let path = temp_path("command-ids");
        let legacy = Uuid::new_v4();
        let expiry = Utc::now() + chrono::Duration::minutes(15);
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!([
                {"nonce":legacy,"expires_at":expiry}
            ]))
            .unwrap(),
        )
        .unwrap();
        let mut store = NonceStore::load(&path).unwrap();
        let id = Uuid::new_v4();
        assert!(!store.try_insert(id, legacy, expiry, Utc::now()).unwrap());
        assert!(store
            .try_insert(id, Uuid::new_v4(), expiry, Utc::now())
            .unwrap());
        let mut reopened = NonceStore::load(&path).unwrap();
        assert!(!reopened
            .try_insert(id, Uuid::new_v4(), expiry, Utc::now())
            .unwrap());
        assert!(!reopened
            .try_insert(Uuid::new_v4(), legacy, expiry, Utc::now())
            .unwrap());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn accepts_ts_signed_install() {
        let (v, p, n) = verifier();
        let cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV1},"signature":"{SIG1}"}}"#))
                .unwrap();
        match v.verify_at(&cmd, vector_now()) {
            Verdict::Ok(env) => assert_eq!(env.agent_id, "agent-test"),
            Verdict::Rejected(why) => panic!("install vector rejected: {why:?}"),
        }
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(n);
    }

    #[test]
    fn foreign_forged_and_replayed_commands_cannot_complete_a_local_command() {
        let (local, key, state) = verifier();
        let mut cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV1},"signature":"{SIG1}"}}"#))
                .unwrap();
        let other = Verifier::new(&key, "different-agent".into(), &state).unwrap();
        let uncorrelated = |result| {
            matches!(
                result,
                Verdict::Rejected(Rejection {
                    command_id: None,
                    ..
                })
            )
        };
        assert!(uncorrelated(other.verify_at(&cmd, vector_now())));
        let long = signed_with_expiry("2099-12-31T23:59:59Z");
        assert!(uncorrelated(other.verify_at(&long, vector_now())));
        assert!(matches!(
            local.verify_at(&cmd, vector_now()),
            Verdict::Ok(_)
        ));
        assert!(uncorrelated(local.verify_at(&cmd, vector_now())));
        cmd.signature = "invalid".into();
        assert!(uncorrelated(local.verify_at(&cmd, vector_now())));
        std::fs::remove_file(key).unwrap();
        std::fs::remove_file(state).unwrap();
    }

    #[test]
    fn accepts_ts_signed_upgrade_all() {
        let (v, p, n) = verifier();
        let cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV2},"signature":"{SIG2}"}}"#))
                .unwrap();
        assert!(
            matches!(v.verify_at(&cmd, vector_now()), Verdict::Ok(_)),
            "upgrade-all vector rejected"
        );
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(n);
    }

    #[test]
    fn rejects_tampered_payload() {
        let (v, p, n) = verifier();
        // Flip the package name; signature must no longer verify.
        let tampered = ENV1.replace("nginx", "evilpkg");
        let cmd: SignedCommand = serde_json::from_str(&format!(
            r#"{{"envelope":{tampered},"signature":"{SIG1}"}}"#
        ))
        .unwrap();
        assert!(
            matches!(v.verify_at(&cmd, vector_now()), Verdict::Rejected(_)),
            "tampered payload accepted"
        );
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(n);
    }

    // ── Deception + forensic command vectors (backend P2) ────────────────────
    // Generated by services/web/scripts/command-canonical-vectors.ts with the
    // same fixed seed. Each pair proves the agent re-serialises the envelope to
    // the exact bytes the TS signer signed (byte-identical canonicalisation) and
    // that the signature verifies against PUB_HEX. The honeytoken fields use
    // serde `#[serde(default)]` without skip, so every field is present on the
    // wire (absent Options as `null`, empty Vecs as `[]`).

    // deploy_honeytoken (full: out_of_band + breadcrumb + all options set)
    const ENV3: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"44444444-4444-4444-4444-444444444444","payload":{"kind":"deploy_honeytoken","path":"/home/alice/.aws/credentials","content_b64":"QUtJQUVYQU1QTEU=","mode":384,"mimic_neighbor":true,"canary_marker":"AKIAEXAMPLE","out_of_band":{"channel":"aws_cloudtrail","tracking_id":"trk-abc-123","markers":["AKIAEXAMPLE"]},"token_kind":"aws_credentials","breadcrumbs":[{"path":"/home/alice/.bash_history","content_b64":"ZXhwb3J0IEFXUw==","mode":0,"append":true}]}}"#;
    const SIG3: &str =
        "4cdZHSd3xCRyFpQYlysny5/vjR2J64pANYreGq5XytUfyNY0+7Xjrcx9Ht9maMI1ba0yrRBk6fWLwkDhudnVAg==";

    // deploy_honeytoken (minimal: null options, empty breadcrumbs)
    const ENV4: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"55555555-5555-5555-5555-555555555555","payload":{"kind":"deploy_honeytoken","path":"/srv/app/.env","content_b64":"U0VDUkVUPTE=","mode":0,"mimic_neighbor":false,"canary_marker":null,"out_of_band":null,"token_kind":null,"breadcrumbs":[]}}"#;
    const SIG4: &str =
        "ha1RViaJ4JKAmq5U77zNI9cmZyqIe6vkQogDujzokROFUfAMd7ygN/UcYdrKHZ5QI+l47MXqke1xInJ+b1nGBQ==";

    // revoke_honeytoken
    const ENV5: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"66666666-6666-6666-6666-666666666666","payload":{"kind":"revoke_honeytoken","path":"/srv/app/.env"}}"#;
    const SIG5: &str =
        "tSPDUMN8e0oQYwUJSUzsofKDYfzyk0BOuWXIhcOsoA5JfzVD9vsmv/zm3YUK8mcwNn1V2iIruztT2RiFL78DAg==";

    // freeze_pid
    const ENV6: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"77777777-7777-7777-7777-777777777777","payload":{"kind":"freeze_pid","pid":4242}}"#;
    const SIG6: &str =
        "e1OC+AgotU5lEa6SGXbzqmSrXpllLGnSLH7gwUGKJaQux8cn8f4/WNaP1mlGu+JCawjc95XLWTTC8Oj13qXiCw==";

    // thaw_pid
    const ENV7: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"88888888-8888-8888-8888-888888888888","payload":{"kind":"thaw_pid","pid":4242}}"#;
    const SIG7: &str =
        "XgZz/TIMsw4KMTZTrY4pv1SUtjZVkne7j0UGCNFVb5Ol4VyFmLMhnY019SA7LceF3CoMoa3hRIGMIhDzzaj0Bw==";

    // kill_pid
    const ENV8: &str = r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"99999999-9999-9999-9999-999999999999","payload":{"kind":"kill_pid","pid":4242}}"#;
    const SIG8: &str =
        "aXEmmkM4jb8Gf1uC8mqB/VPdEXPn+o3PeWhCTOZdb6M60YQwoGMHUdpXQwfBMxXcBIrxcIv1IcsJf2AOYy3BAA==";

    // Generated by the TS signer (seed 0x01..=0x20): exact bytes for the string
    // process generation and for quarantine / restore with a Windows path.
    #[test]
    fn accepts_ts_signed_generation_and_quarantine_vectors() {
        for (env, sig) in [
            (r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"44444440-4444-4444-4444-444444444444","payload":{"kind":"kill_pid","pid":4242,"process_generation":"134383339161621469"}}"#, "umnKt3Tta0Q1pDPAvmoxQqKdr62yvlVHM2ywupeIOvmtZ08/KviembGzHi4/KiIknb9p3mqinXW7xx1Xqll2Aw=="),
            (r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"44444441-4444-4444-4444-444444444444","payload":{"kind":"quarantine_file","path":"C:\\Users\\a\\evil file.exe"}}"#, "hwvcr/yG+8ymmeZXh44hDTdX5WPVYoLLRdtcLDkGUtYfkFNM59BFPE45GavdCok0ZUk5nkQVWo0+lVaeK+7MAQ=="),
            (r#"{"command_id":"11111111-1111-1111-1111-111111111111","issued_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-01T12:00:00Z","agent_id":"agent-test","nonce":"44444442-4444-4444-4444-444444444444","payload":{"kind":"restore_file","quarantine_id":"22222222-2222-4222-8222-222222222222"}}"#, "OkPvzvxe7NoJK6y9M4SPKbFg6aiwTchZmCkOXBZdXhBxnyJqA8Dyq+3+uOwQM7pYvnR+yez+zfqHnPVzYkiqAA=="),
        ] {
            let (v, p, n) = verifier();
            let wire = format!(r#"{{"envelope":{env},"signature":"{sig}"}}"#);
            let cmd: SignedCommand = serde_json::from_str(&wire).unwrap();
            match v.verify_at(&cmd, vector_now()) {
                Verdict::Ok(_) => {}
                Verdict::Rejected(why) => panic!("vector rejected: {why:?}: {env}"),
            }
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(n);
        }
    }

    #[test]
    fn verifies_after_nonce_store_lock_poisoned() {
        // Poison the nonce-store mutex by panicking while holding the guard,
        // then prove command verification still succeeds (recovers the guard)
        // instead of panicking itself.
        let (v, p, n) = verifier();
        let poisoned = std::panic::catch_unwind({
            let nonces = Arc::clone(v.nonces.as_ref().unwrap());
            move || {
                let _guard = nonces.lock().unwrap();
                panic!("intentional panic to poison the nonce store");
            }
        });
        assert!(poisoned.is_err(), "the closure was expected to panic");
        assert!(
            v.nonces.as_ref().unwrap().is_poisoned(),
            "nonce store should now be poisoned"
        );

        let cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV1},"signature":"{SIG1}"}}"#))
                .unwrap();
        match v.verify_at(&cmd, vector_now()) {
            Verdict::Ok(env) => assert_eq!(env.agent_id, "agent-test"),
            Verdict::Rejected(why) => panic!("verification failed after poisoning: {why:?}"),
        }
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(n);
    }

    #[test]
    fn corrupt_nonce_store_refuses_commands_issued_before_the_loss() {
        let pub_path = temp_path("pub");
        let nonce_path = temp_path("nonces.json");
        std::fs::write(&pub_path, hex::decode(PUB_HEX).unwrap()).unwrap();
        std::fs::write(&nonce_path, b"{not json").unwrap();
        assert!(Verifier::new(&pub_path, "agent-test".into(), &nonce_path).is_err());
        let cmd: SignedCommand =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV1},"signature":"{SIG1}"}}"#))
                .unwrap();
        // A missing store is a first start, not a loss.
        let _ = std::fs::remove_file(&nonce_path);
        let v = Verifier::new(&pub_path, "agent-test".into(), &nonce_path).unwrap();
        assert!(matches!(v.verify_at(&cmd, vector_now()), Verdict::Ok(_)));
        // …and the nonce is now recorded, so a second delivery is a replay.
        assert!(matches!(
            v.verify_at(&cmd, vector_now()),
            Verdict::Rejected(_)
        ));
        let _ = std::fs::remove_file(pub_path);
        let _ = std::fs::remove_file(nonce_path);
    }

    #[test]
    fn accepts_ts_signed_deception_and_forensic_vectors() {
        for (label, env, sig) in [
            ("deploy_honeytoken/full", ENV3, SIG3),
            ("deploy_honeytoken/minimal", ENV4, SIG4),
            ("revoke_honeytoken", ENV5, SIG5),
            ("freeze_pid", ENV6, SIG6),
            ("thaw_pid", ENV7, SIG7),
            ("kill_pid", ENV8, SIG8),
        ] {
            // Fresh verifier per vector so each (distinct) nonce is unseen.
            let (v, p, n) = verifier();
            let cmd: SignedCommand =
                serde_json::from_str(&format!(r#"{{"envelope":{env},"signature":"{sig}"}}"#))
                    .unwrap_or_else(|e| panic!("{label}: envelope parse failed: {e}"));
            match v.verify_at(&cmd, vector_now()) {
                Verdict::Ok(_) => {}
                Verdict::Rejected(why) => panic!("{label} vector rejected: {why:?}"),
            }
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(n);
        }
    }
}

#[cfg(test)]
mod ed25519_semantics_tests {
    //! Pins the Ed25519 behaviour every signed channel (commands, config,
    //! maintenance tokens, release manifests, binary integrity) relies on, so
    //! an `ed25519-dalek` upgrade that changes it fails here.
    use ed25519_dalek::{Signature, VerifyingKey};

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    // RFC 8032 section 7.1, TEST 1 (empty message).
    const PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    #[test]
    fn rfc8032_vector_verifies_and_any_bit_flip_is_rejected() {
        let key = VerifyingKey::from_bytes(&arr(PK)).unwrap();
        let sig: [u8; 64] = arr(SIG);
        assert!(key.verify_strict(b"", &Signature::from_bytes(&sig)).is_ok());
        assert!(key
            .verify_strict(b"x", &Signature::from_bytes(&sig))
            .is_err());
        for i in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(
                key.verify_strict(b"", &Signature::from_bytes(&bad))
                    .is_err(),
                "flip at {i}"
            );
        }
    }

    #[test]
    fn non_canonical_s_is_rejected() {
        // S + L (group order) is the same scalar mod L: a malleated signature.
        const L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
        let key = VerifyingKey::from_bytes(&arr(PK)).unwrap();
        let mut sig: [u8; 64] = arr(SIG);
        let l: [u8; 32] = arr(L);
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            sig[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert!(key
            .verify_strict(b"", &Signature::from_bytes(&sig))
            .is_err());
    }

    #[test]
    fn small_order_key_and_r_are_rejected() {
        // Identity point: small order. With R = identity and S = 0 the plain
        // equation holds for every message; verify_strict must still refuse.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let key = VerifyingKey::from_bytes(&identity).unwrap();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity);
        assert!(key
            .verify_strict(b"any message", &Signature::from_bytes(&sig))
            .is_err());
    }
}

#[cfg(test)]
mod payload_kind_tests {
    use super::*;

    #[test]
    fn kind_is_the_serde_tag_of_every_payload_shape() {
        for (json, expected) in [
            (r#"{"kind":"kill_pid","pid":5}"#, "kill_pid"),
            (
                r#"{"kind":"isolate_network","allowlist_ips":[]}"#,
                "isolate_network",
            ),
            (r#"{"kind":"deisolate_network"}"#, "deisolate_network"),
            (
                r#"{"kind":"upgrade_package","name":null}"#,
                "upgrade_package",
            ),
            (
                r#"{"kind":"collect_process_memory","pid":5}"#,
                "collect_process_memory",
            ),
        ] {
            let payload: CommandPayload = serde_json::from_str(json).unwrap();
            assert_eq!(payload.kind(), expected);
        }
    }
}

#[cfg(test)]
mod v2_tests {
    //! Envelope-v2 commands next to v1: same post-signature checks (recipient,
    //! expiry, single use), v1 acceptance governed by the v2 policy.
    use super::*;
    use trapd_sig::{
        CompositeSigner, Context, Ed25519Signer, Identity, MlDsaSigner, PartSigner, Scope, SigAlg,
        TrustStore, VerifierPolicy,
    };

    const AGENT: &str = "agent-test";
    const PROJECT: &str = "proj-1";

    fn temp(suffix: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "trapd_cmd_v2_{}_{seq}_{suffix}",
            std::process::id()
        ))
    }

    fn signer(hybrid: bool) -> CompositeSigner {
        let mut parts: Vec<Box<dyn PartSigner>> =
            vec![Box::new(Ed25519Signer::from_seed(&[9; 32]))];
        if hybrid {
            parts.push(Box::new(
                MlDsaSigner::from_seed(SigAlg::MlDsa65, &[10; 32]).unwrap(),
            ));
        }
        CompositeSigner::new(parts).unwrap()
    }

    fn verifier(
        s: &CompositeSigner,
        policy: VerifierPolicy,
    ) -> (Verifier, Vec<std::path::PathBuf>) {
        let pub_path = temp("pub");
        let nonce_path = temp("nonces.json");
        // The v1 key file is still required; use the Ed25519 part of `s`.
        let ed = s.trusted_key([Context::Command], None).unwrap();
        std::fs::write(&pub_path, ed.public_key(SigAlg::Ed25519).unwrap()).unwrap();
        let mut trust = TrustStore::new();
        trust.insert(ed);
        let identity = Identity {
            agent_id: AGENT.into(),
            project_id: Some(PROJECT.into()),
            ..Identity::default()
        };
        let v2 = Arc::new(trapd_sig::Verifier::new(trust, policy, identity));
        let v = Verifier::new(&pub_path, AGENT.into(), &nonce_path)
            .unwrap()
            .with_v2(v2);
        (v, vec![pub_path, nonce_path])
    }

    fn envelope(agent: &str) -> CommandEnvelope {
        let now = Utc::now();
        CommandEnvelope {
            command_id: Uuid::new_v4(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(10),
            agent_id: agent.into(),
            nonce: Uuid::new_v4(),
            payload: CommandPayload::KillPid {
                pid: 1234,
                process_generation: None,
            },
        }
    }

    fn wire_v2(s: &CompositeSigner, scope_agent: &str, env: &CommandEnvelope) -> WireCommand {
        let now = Utc::now().timestamp();
        let signed = s
            .sign(
                Context::Command,
                Scope::agent(PROJECT, scope_agent),
                now,
                Some(now + 600),
                env,
            )
            .unwrap();
        // Round-trip through JSON like the puller does.
        serde_json::from_value(serde_json::to_value(signed).unwrap()).unwrap()
    }

    fn cleanup(paths: Vec<std::path::PathBuf>) {
        for p in paths {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn v2_command_is_accepted_once() {
        let s = signer(false);
        let (v, paths) = verifier(&s, VerifierPolicy::production_default());
        let wire = wire_v2(&s, AGENT, &envelope(AGENT));
        assert!(matches!(wire, WireCommand::V2(_)));
        assert!(matches!(v.verify_wire(&wire), Verdict::Ok(_)));
        assert!(
            matches!(v.verify_wire(&wire), Verdict::Rejected(_)),
            "v2 replay accepted"
        );
        cleanup(paths);
    }

    #[test]
    fn hybrid_policy_requires_ml_dsa_and_refuses_v1() {
        let s = signer(true);
        let pub_path = temp("pub");
        let nonce_path = temp("nonces.json");
        let key = s.trusted_key([Context::Command], None).unwrap();
        std::fs::write(&pub_path, key.public_key(SigAlg::Ed25519).unwrap()).unwrap();
        let mut trust = TrustStore::new();
        trust.insert(key);
        let identity = Identity {
            agent_id: AGENT.into(),
            project_id: Some(PROJECT.into()),
            ..Identity::default()
        };
        let v = Verifier::new(&pub_path, AGENT.into(), &nonce_path)
            .unwrap()
            .with_v2(Arc::new(trapd_sig::Verifier::new(
                trust,
                VerifierPolicy::hybrid(1),
                identity,
            )));

        assert!(matches!(
            v.verify_wire(&wire_v2(&s, AGENT, &envelope(AGENT))),
            Verdict::Ok(_)
        ));

        // Same Ed25519 key, legacy v1 wire: refused by the policy.
        let env = envelope(AGENT);
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let sig = {
            use ed25519_dalek::Signer as _;
            base64::engine::general_purpose::STANDARD
                .encode(ed.sign(&serde_json::to_vec(&env).unwrap()).to_bytes())
        };
        let v1 = WireCommand::V1(SignedCommand {
            envelope: env,
            signature: sig,
        });
        match v.verify_wire(&v1) {
            Verdict::Rejected(r) => assert!(r.reason.contains("legacy v1"), "{}", r.reason),
            Verdict::Ok(_) => panic!("v1 accepted under hybrid policy"),
        }
        cleanup(vec![pub_path, nonce_path]);
    }

    #[test]
    fn v1_still_accepted_under_production_policy() {
        let s = signer(false);
        let (v, paths) = verifier(&s, VerifierPolicy::production_default());
        let env = envelope(AGENT);
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let sig = {
            use ed25519_dalek::Signer as _;
            base64::engine::general_purpose::STANDARD
                .encode(ed.sign(&serde_json::to_vec(&env).unwrap()).to_bytes())
        };
        let wire: WireCommand = serde_json::from_value(serde_json::json!({
            "envelope": env, "signature": sig
        }))
        .unwrap();
        assert!(matches!(wire, WireCommand::V1(_)));
        assert!(matches!(v.verify_wire(&wire), Verdict::Ok(_)));
        cleanup(paths);
    }

    #[test]
    fn scope_and_envelope_must_name_the_same_agent() {
        let s = signer(false);
        let (v, paths) = verifier(&s, VerifierPolicy::production_default());
        // Scope addresses us, inner envelope another agent.
        let wire = wire_v2(&s, AGENT, &envelope("agent-other"));
        assert!(matches!(v.verify_wire(&wire), Verdict::Rejected(_)));
        // Scope addresses another agent.
        let wire = wire_v2(&s, "agent-other", &envelope(AGENT));
        assert!(matches!(v.verify_wire(&wire), Verdict::Rejected(_)));
        cleanup(paths);
    }

    #[test]
    fn v2_without_v2_verifier_is_refused() {
        let s = signer(false);
        let pub_path = temp("pub");
        let nonce_path = temp("nonces.json");
        let key = s.trusted_key([Context::Command], None).unwrap();
        std::fs::write(&pub_path, key.public_key(SigAlg::Ed25519).unwrap()).unwrap();
        let v = Verifier::new(&pub_path, AGENT.into(), &nonce_path).unwrap();
        assert!(matches!(
            v.verify_wire(&wire_v2(&s, AGENT, &envelope(AGENT))),
            Verdict::Rejected(_)
        ));
        cleanup(vec![pub_path, nonce_path]);
    }

    #[test]
    fn v2_command_cannot_be_replayed_as_config() {
        // Domain separation end to end: a v2 command envelope verified for the
        // config context fails even though the key is trusted for both.
        let s = signer(false);
        let mut trust = TrustStore::new();
        trust.insert(
            s.trusted_key([Context::Command, Context::Config], None)
                .unwrap(),
        );
        let identity = Identity {
            agent_id: AGENT.into(),
            project_id: Some(PROJECT.into()),
            ..Identity::default()
        };
        let v2 = trapd_sig::Verifier::new(trust, VerifierPolicy::production_default(), identity);
        let WireCommand::V2(env) = wire_v2(&s, AGENT, &envelope(AGENT)) else {
            unreachable!()
        };
        assert_eq!(
            v2.verify(&env, Context::Config, Utc::now().timestamp())
                .unwrap_err()
                .code(),
            "bad_signature"
        );
    }
}

#[cfg(test)]
mod nonce_retention_tests {
    use super::*;

    fn rec(expires_at: DateTime<Utc>) -> NonceRecord {
        NonceRecord {
            command_id: Some(Uuid::new_v4()),
            nonce: Uuid::new_v4(),
            expires_at,
        }
    }

    #[test]
    fn a_clock_jump_forward_does_not_forget_recent_nonces() {
        let now = Utc::now();
        let records: Vec<_> = (0..10)
            .map(|_| rec(now + chrono::Duration::hours(1)))
            .collect();
        // The attacker steps the clock a year ahead before the next command.
        let later = now + chrono::Duration::days(365);
        assert_eq!(retained(&records, later).len(), 10);
    }

    #[test]
    fn only_the_oldest_expired_records_beyond_the_floor_are_dropped() {
        let now = Utc::now();
        let past = now - chrono::Duration::hours(1);
        let mut records: Vec<_> = (0..MIN_RETAINED_NONCES + 5).map(|_| rec(past)).collect();
        records.push(rec(now + chrono::Duration::hours(1)));
        let kept = retained(&records, now);
        assert_eq!(kept.len(), MIN_RETAINED_NONCES);
        // The live record and the newest expired ones survive.
        assert_eq!(kept.last().unwrap().nonce, records.last().unwrap().nonce);
        assert_eq!(kept[0].nonce, records[6].nonce);
    }
}
