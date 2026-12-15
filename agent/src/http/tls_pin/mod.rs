//! SPKI pinning of the backend TLS chain.
//!
//! [`PinningVerifier`] wraps rustls' default webpki verifier: the chain must
//! first verify normally against the configured trust anchors (pinned
//! `ca.crt`, or the system roots when explicitly opted in), and only then are
//! the SPKI hashes of the presented certificates compared with the pin set.
//! A pin never replaces normal validation.
//!
//! Modes (see [`decide`]):
//! * no pins configured: the observed SPKI hashes are recorded so an operator
//!   can copy them into the pin list. Nothing is ever refused.
//! * pins configured: at least one presented certificate (leaf or an
//!   intermediate the server sends) must match a pin. On a mismatch the agent
//!   logs a warning and queues `selfprotect.tls_pin_mismatch`; whether it also
//!   refuses the handshake depends on the [`PinEnforcement`] mode:
//!   - [`PinEnforcement::ReportOnly`] (**current default**): log and report,
//!     but keep the connection.
//!   - [`PinEnforcement::Enforce`]: refuse the handshake.
//!
//!   Set with `pin_mode` in `network_guard.json` or `TRAPD_TLS_PIN_MODE`
//!   (`report_only` | `enforce`). The effective mode is [`effective_mode`]:
//!   - pins from the signed config: `enforce` unless `report_only` is set
//!     explicitly;
//!   - signed anti-tamper paths (`pins_removed`: the last signed set is kept
//!     after the signed config dropped it; unreadable high-water file):
//!     **always** `enforce`, whatever is configured;
//!   - local pins (env / `network_guard.json`): the explicit mode, else
//!     `enforce` when the pins were already configured the first time this
//!     version ran (they blocked before the upgrade, see [`mode_baseline`]),
//!     else [`DEFAULT_ENFORCEMENT`] (`report_only`): only pins first
//!     configured with this version start report-only.
//!
//!   A settings file that cannot be read always enforces (fail closed).
//!   Upgrading never turns a blocking host into a report-only one unless the
//!   operator asks for it.
//!
//!   Rollout plan (owner decision dec1): newly configured pins run report-only
//!   for one release cycle; watch `selfprotect.tls_pin_mismatch` with
//!   `enforced: false`. In the following release flip [`DEFAULT_ENFORCEMENT`]
//!   to `Enforce`; `report_only` then stays only as an explicit opt-out.
//! * a tenant inspection CA pin is accepted like a backend pin, so a corporate
//!   TLS-inspection proxy keeps working once the tenant approved its CA.
//!
//! Only certificates the server *sends* can match. The trust anchor itself is
//! normally not sent, so pin the leaf or the issuing intermediate.
//!
//! A refused handshake means the backend is unreachable, so the mismatch event
//! goes through the normal pipeline into the persistent spool and is delivered
//! once a connection with a matching chain succeeds.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

pub mod settings;
pub mod signed_pins;

pub type Pin = [u8; 32];

/// What a pin mismatch does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PinEnforcement {
    /// Log and report the mismatch; keep the connection.
    #[default]
    ReportOnly,
    /// Refuse the handshake.
    Enforce,
}

/// Mode for local pins first configured with this version when no mode is
/// set. Report-only for one release cycle, then `Enforce` (module docs).
pub const DEFAULT_ENFORCEMENT: PinEnforcement = PinEnforcement::ReportOnly;

/// Where the effective pin set comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PinSource {
    /// Env / `network_guard.json` (or nothing).
    #[default]
    Local,
    /// A non-empty signed `backend_spki_pins`.
    Signed,
    /// Kept against tampering: signed pins removed without an explicit
    /// disable, or an unreadable high-water file.
    AntiTamper,
}

/// Mode inputs that do not change while the process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModeConfig {
    /// Explicit `pin_mode` / `TRAPD_TLS_PIN_MODE`.
    pub explicit: Option<PinEnforcement>,
    /// Default for local pins (see [`mode_baseline`]).
    pub local_default: PinEnforcement,
}

/// The mismatch mode that applies.
pub fn effective_mode(cfg: ModeConfig, source: PinSource) -> PinEnforcement {
    match source {
        PinSource::AntiTamper => PinEnforcement::Enforce,
        PinSource::Signed => cfg.explicit.unwrap_or(PinEnforcement::Enforce),
        PinSource::Local => cfg.explicit.unwrap_or(cfg.local_default),
    }
}

/// Upgrade baseline: `<state>/tls_pin_mode_baseline.json`, written the first
/// time this version runs, records whether local pins were configured then.
/// Those pins enforced under the previous version, so they keep enforcing.
pub mod mode_baseline {
    use super::{PinEnforcement, DEFAULT_ENFORCEMENT};
    use serde::{Deserialize, Serialize};
    use std::path::{Path, PathBuf};

    const FILE: &str = "tls_pin_mode_baseline.json";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Baseline {
        /// Local pins were configured the first time this version ran.
        pub local_pins_before: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        Absent,
        Known(Baseline),
        Unreadable,
    }

    pub fn path() -> PathBuf {
        crate::paths::state_dir().join(FILE)
    }

    pub fn load(path: &Path) -> State {
        match crate::paths::bounded_regular_bytes(path, 4096) {
            Ok(b) => serde_json::from_slice(&b)
                .map(State::Known)
                .unwrap_or(State::Unreadable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Absent,
            Err(_) => State::Unreadable,
        }
    }

    /// Default mode for local pins, plus the baseline to write when none
    /// exists yet. Unreadable fails closed.
    pub fn decide(state: State, local_pins_now: bool) -> (PinEnforcement, Option<Baseline>) {
        let legacy = |b: bool| {
            if b {
                PinEnforcement::Enforce
            } else {
                DEFAULT_ENFORCEMENT
            }
        };
        match state {
            State::Absent => (
                legacy(local_pins_now),
                Some(Baseline {
                    local_pins_before: local_pins_now,
                }),
            ),
            State::Known(b) => (legacy(b.local_pins_before), None),
            State::Unreadable => (PinEnforcement::Enforce, None),
        }
    }

    /// Load, decide and persist. A failed write keeps the decision for this
    /// run; the next start decides again from the pins present then.
    pub fn resolve(local_pins_now: bool) -> PinEnforcement {
        let p = path();
        let (mode, write) = decide(load(&p), local_pins_now);
        if let Some(b) = write {
            let res = serde_json::to_vec(&b)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| crate::paths::write_atomic(&p, &bytes, 0o600));
            if let Err(e) = res {
                tracing::warn!(error = %e, "cannot persist the TLS pin mode baseline");
            }
        }
        mode
    }
}

impl PinEnforcement {
    /// `report_only` / `report-only` / `enforce`, case-insensitive.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "report_only" => Ok(Self::ReportOnly),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "TLS pin mode {other:?} is not one of report_only, enforce"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReportOnly => "report_only",
            Self::Enforce => "enforce",
        }
    }
}

const MAX_OBSERVED: usize = 64;
const MAX_MISMATCHES: usize = 16;
/// A mismatch already handed out is handed out again after this long.
const REREPORT_AFTER: Duration = Duration::from_secs(3600);

// --- SPKI extraction ------------------------------------------------------

/// `(tag, value, rest)` of the DER element at the start of `b`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(hdr..end)?, b.get(end..)?))
}

/// The complete DER `SubjectPublicKeyInfo` of an X.509 certificate.
pub fn spki_der(cert: &[u8]) -> Option<&[u8]> {
    let (t, cert_body, _) = tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = tlv(cert_body)?;
    if t != 0x30 {
        return None;
    }
    let mut cur = tbs;
    // Optional explicit version [0].
    if cur.first() == Some(&0xa0) {
        cur = tlv(cur)?.2;
    }
    // serial, signature algorithm, issuer, validity, subject
    for _ in 0..5 {
        cur = tlv(cur)?.2;
    }
    let (t, _, rest) = tlv(cur)?;
    if t != 0x30 {
        return None;
    }
    Some(&cur[..cur.len() - rest.len()])
}

/// SHA-256 of the certificate's SPKI (the HPKP / `pin-sha256` value).
pub fn spki_pin(cert: &[u8]) -> Option<Pin> {
    Some(Sha256::digest(spki_der(cert)?).into())
}

pub fn encode_pin(p: &Pin) -> String {
    B64.encode(p)
}

/// One pin: standard base64 of 32 bytes, optionally prefixed `sha256/`.
pub fn parse_pin(s: &str) -> Result<Pin, String> {
    let raw = s.trim().strip_prefix("sha256/").unwrap_or(s.trim());
    let bytes = B64
        .decode(raw)
        .map_err(|_| format!("pin {raw:?} is not base64"))?;
    bytes
        .try_into()
        .map_err(|_| format!("pin {raw:?} is not a 32-byte SHA-256"))
}

/// Strict form used for pins from the signed config: exactly the canonical
/// standard-base64 encoding of 32 bytes (no prefix, whitespace or alternate
/// padding), so the backend and agent agree on what is a valid pin.
pub fn parse_canonical_pin(s: &str) -> Result<Pin, String> {
    let bytes = B64
        .decode(s)
        .map_err(|_| "pin is not standard base64".to_string())?;
    let pin: Pin = bytes
        .try_into()
        .map_err(|_| "pin is not a 32-byte SHA-256".to_string())?;
    if encode_pin(&pin) != s {
        return Err("pin is not canonical base64".into());
    }
    Ok(pin)
}

// --- policy ---------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinPolicy {
    pub pins: HashSet<Pin>,
    pub inspection: HashSet<Pin>,
    /// Pins were configured but could not be parsed: enforce with what is
    /// valid (possibly nothing) instead of falling back to report-only.
    pub enforce: bool,
}

impl PinPolicy {
    pub fn from_lists(pins: &[String], inspection: &[String]) -> (Self, Option<String>) {
        let mut err = None;
        let mut parse = |l: &[String]| {
            let mut ok = HashSet::new();
            for s in l {
                match parse_pin(s) {
                    Ok(p) => {
                        ok.insert(p);
                    }
                    Err(e) => err = Some(e),
                }
            }
            ok
        };
        let pins_ok = parse(pins);
        let insp_ok = parse(inspection);
        let configured = !pins.is_empty() || !inspection.is_empty();
        (
            Self {
                pins: pins_ok,
                inspection: insp_ok,
                enforce: configured,
            },
            err,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinDecision {
    /// No pins configured: record, never refuse.
    ReportOnly,
    Match,
    /// Matched the tenant inspection CA pin.
    InspectionMatch,
    Mismatch,
}

pub fn decide(policy: &PinPolicy, chain: &[Pin]) -> PinDecision {
    if !policy.enforce {
        return PinDecision::ReportOnly;
    }
    if chain.iter().any(|p| policy.pins.contains(p)) {
        PinDecision::Match
    } else if chain.iter().any(|p| policy.inspection.contains(p)) {
        PinDecision::InspectionMatch
    } else {
        PinDecision::Mismatch
    }
}

// --- shared state ----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinMismatch {
    pub host: String,
    /// SPKI pins of the chain the server presented (leaf first).
    pub observed: Vec<String>,
    pub count: u64,
    /// The handshake was refused (enforce mode). `false`: report-only, the
    /// connection went ahead.
    pub enforced: bool,
}

/// `(host, observed chain pins, enforced)`.
type MismatchKey = (String, Vec<String>, bool);

struct MismatchSlot {
    rec: PinMismatch,
    last_taken: Option<Instant>,
}

/// Pin policy plus what the verifier saw. Shared between the verifier (TLS
/// threads) and the network guard collector.
#[derive(Default)]
pub struct PinState {
    policy: RwLock<PinPolicy>,
    /// Pins from the local sources (env / `network_guard.json`) as loaded at
    /// start. They can only add to what the signed config delivers.
    local: PinPolicy,
    /// Set when the signed pins were cleared without an explicit disable.
    pins_removed: Mutex<Option<signed_pins::RemovalNotice>>,
    /// Last signed pin set adopted in this process, kept independently of the
    /// high-water file so a failed write cannot enable a later implicit downgrade.
    signed_memory: Mutex<Option<signed_pins::HighWater>>,
    observed: Mutex<BTreeSet<String>>,
    mismatches: Mutex<HashMap<MismatchKey, MismatchSlot>>,
    /// `true`: a pin mismatch refuses the handshake ([`PinEnforcement::Enforce`]).
    /// `false` (the `Default`): report-only.
    enforce_mismatch: AtomicBool,
    mode_config: RwLock<ModeConfig>,
    source: RwLock<PinSource>,
    /// Signed `require_pq_kex`: offer and accept only the hybrid post-quantum
    /// key exchange (TLS 1.3 only). Applied like the signed pins.
    require_pq_kex: AtomicBool,
    /// Bumped whenever the pin policy or `require_pq_kex` actually changes.
    /// [`crate::http::BackendClient`] drops its connection pool when it moves,
    /// so no request after a policy change rides a connection whose handshake
    /// was checked under the old policy.
    generation: AtomicU64,
}

impl PinState {
    pub fn with_policy(policy: PinPolicy) -> Arc<Self> {
        Arc::new(Self {
            policy: RwLock::new(policy.clone()),
            local: policy,
            ..Default::default()
        })
    }

    /// Same as [`Self::with_policy`], with a fixed mismatch mode (tests).
    #[cfg(test)]
    pub fn with_policy_and_mode(policy: PinPolicy, mode: PinEnforcement) -> Arc<Self> {
        let s = Self::with_policy(policy);
        s.set_enforcement(mode);
        s
    }

    pub fn enforcement(&self) -> PinEnforcement {
        if self.enforce_mismatch.load(Ordering::SeqCst) {
            PinEnforcement::Enforce
        } else {
            PinEnforcement::ReportOnly
        }
    }

    /// Set the mode inputs and apply the resulting mode.
    pub fn set_mode_config(&self, cfg: ModeConfig) {
        if let Ok(mut c) = self.mode_config.write() {
            *c = cfg;
        }
        self.refresh_enforcement();
    }

    /// Record where the effective pins come from and apply the mode.
    pub fn set_source(&self, source: PinSource) {
        if let Ok(mut s) = self.source.write() {
            *s = source;
        }
        self.refresh_enforcement();
    }

    fn refresh_enforcement(&self) {
        let cfg = self.mode_config.read().map(|c| *c).unwrap_or_default();
        // A poisoned lock must not weaken anything.
        let source = self
            .source
            .read()
            .map(|s| *s)
            .unwrap_or(PinSource::AntiTamper);
        self.set_enforcement(effective_mode(cfg, source));
    }

    /// Change the mismatch mode; a change moves the generation so pooled
    /// connections accepted under report-only are not reused after enforce.
    pub fn set_enforcement(&self, mode: PinEnforcement) {
        let on = mode == PinEnforcement::Enforce;
        if self.enforce_mismatch.swap(on, Ordering::SeqCst) != on {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn local_policy(&self) -> &PinPolicy {
        &self.local
    }

    /// Replace the effective policy (used by the signed-config resolution).
    pub fn set_policy(&self, policy: PinPolicy) {
        if let Ok(mut p) = self.policy.write() {
            if *p != policy {
                *p = policy;
                // Bumped while the write lock is held: a client that reads the new
                // generation can only open handshakes that see the new policy.
                self.generation.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Whether only the hybrid post-quantum key exchange may be used.
    pub fn require_pq_kex(&self) -> bool {
        self.require_pq_kex.load(Ordering::SeqCst)
    }

    /// Set the signed `require_pq_kex` switch; a change moves the generation.
    pub fn set_require_pq_kex(&self, on: bool) {
        if self.require_pq_kex.swap(on, Ordering::SeqCst) != on {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Changes whenever a connection established earlier may no longer be reused.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn policy(&self) -> PinPolicy {
        self.policy.read().map(|p| p.clone()).unwrap_or_default()
    }

    fn record_observed(&self, chain: &[Pin]) {
        if let Ok(mut o) = self.observed.lock() {
            for p in chain {
                if o.len() < MAX_OBSERVED {
                    o.insert(encode_pin(p));
                }
            }
        }
    }

    /// Returns `true` the first time this `(host, chain, mode)` is seen.
    fn record_mismatch(&self, host: &str, chain: &[Pin], enforced: bool) -> bool {
        let observed: Vec<String> = chain.iter().map(encode_pin).collect();
        let mut new = false;
        if let Ok(mut m) = self.mismatches.lock() {
            let key = (host.to_string(), observed.clone(), enforced);
            if let Some(slot) = m.get_mut(&key) {
                slot.rec.count += 1;
            } else if m.len() < MAX_MISMATCHES {
                new = true;
                m.insert(
                    key,
                    MismatchSlot {
                        rec: PinMismatch {
                            host: host.to_string(),
                            observed,
                            count: 1,
                            enforced,
                        },
                        last_taken: None,
                    },
                );
            }
        }
        new
    }

    /// Observed pins (report-only mode) not yet returned before.
    pub fn observed_pins(&self) -> Vec<String> {
        self.observed
            .lock()
            .map(|o| o.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Mismatches that are new or due for a repeat report.
    pub fn take_mismatches(&self) -> Vec<PinMismatch> {
        let now = Instant::now();
        let Ok(mut m) = self.mismatches.lock() else {
            return vec![];
        };
        let mut out = Vec::new();
        for slot in m.values_mut() {
            if slot
                .last_taken
                .is_none_or(|t| now.duration_since(t) >= REREPORT_AFTER)
            {
                slot.last_taken = Some(now);
                out.push(slot.rec.clone());
            }
        }
        out
    }
}

/// The pin policy a settings load result stands for. A load failure is not "no pins": a malformed
/// document (or one with an unknown field) may well have contained pins, and silently running
/// report-only would switch the protection off for the life of the process. Reject every backend
/// certificate instead; the error is loud and the events stay queued until the file is fixed.
///
/// The mismatch mode comes from the same settings; an unreadable document
/// enforces, because the mode it asked for is unknown.
fn policy_from_settings(
    loaded: Result<settings::Settings, String>,
) -> (PinPolicy, Option<PinEnforcement>) {
    match loaded {
        Ok(settings) => {
            let (policy, err) =
                PinPolicy::from_lists(&settings.spki_pins, &settings.inspection_ca_pins);
            if let Some(e) = err {
                tracing::error!(error = %e, "invalid TLS pin in configuration; checking the valid pins only");
            }
            (policy, settings.pin_mode)
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "network guard settings unreadable; rejecting all backend certificates until fixed"
            );
            (
                PinPolicy {
                    enforce: true,
                    ..PinPolicy::default()
                },
                Some(PinEnforcement::Enforce),
            )
        }
    }
}

/// Process-wide state, initialised from [`settings::Settings`] on first
/// use. An unparseable pin configuration is logged and enforced (fail closed).
pub fn global() -> &'static Arc<PinState> {
    static STATE: OnceLock<Arc<PinState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let (policy, explicit) = policy_from_settings(settings::Settings::load());
        let local_default = mode_baseline::resolve(policy.enforce);
        let state = PinState::with_policy(policy.clone());
        state.set_mode_config(ModeConfig {
            explicit,
            local_default,
        });
        // Pins delivered through the signed config apply from the first connection of the process,
        // whichever code path makes it: binary-integrity failure reports and standalone CLI
        // commands open backend connections long before (or without) the normal start-up path
        // that applies the config.
        signed_pins::apply_persisted(&state);
        if policy.enforce || state.policy().enforce {
            tracing::info!(
                pins = state.policy().pins.len(),
                mode = state.enforcement().as_str(),
                "TLS: backend SPKI pins configured"
            );
        } else {
            tracing::info!("TLS: no SPKI pins configured, recording observed pins only");
        }
        state
    })
}

// --- verifier -------------------------------------------------------------

#[derive(Debug)]
pub struct PinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    state: Arc<PinState>,
    anchors: Vec<TrustAnchor<'static>>,
    algs: &'static [&'static dyn SignatureVerificationAlgorithm],
}

/// DER `SEQUENCE` around `content` (a trust anchor stores the SPKI without its outer header).
fn der_sequence(content: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

impl PinningVerifier {
    pub fn new(roots: RootCertStore, state: Arc<PinState>) -> anyhow::Result<Arc<Self>> {
        let provider = Arc::new(crate::http::crypto_provider(false));
        let algs = provider.signature_verification_algorithms.all;
        let anchors = roots.roots.clone();
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| anyhow::anyhow!("TLS: cannot build certificate verifier: {e}"))?;
        Ok(Arc::new(Self {
            inner,
            state,
            anchors,
            algs,
        }))
    }

    /// SPKI pins of the certificates the server sent that took part in the validated path (leaf
    /// first). The path is rebuilt with the same algorithms and trust anchors as the normal
    /// validation: its end-entity certificate, the intermediates it used and its trust anchor. A
    /// certificate a server merely appends to its chain is not part of the path and cannot satisfy a
    /// pin. A root counts when the server sent it and it is the path's anchor.
    fn validated_path_pins(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Option<Vec<Pin>> {
        let cert = webpki::EndEntityCert::try_from(end_entity).ok()?;
        let path = cert
            .verify_for_usage(
                self.algs,
                &self.anchors,
                intermediates,
                now,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .ok()?;
        let mut in_path: HashSet<Pin> = HashSet::new();
        in_path.insert(spki_pin(end_entity.as_ref())?);
        for c in path.intermediate_certificates() {
            in_path.insert(Sha256::digest(c.subject_public_key_info().as_ref()).into());
        }
        in_path.insert(
            Sha256::digest(der_sequence(path.anchor().subject_public_key_info.as_ref())).into(),
        );
        Some(
            std::iter::once(end_entity)
                .chain(intermediates)
                .filter_map(|c| spki_pin(c.as_ref()))
                .filter(|p| in_path.contains(p))
                .collect(),
        )
    }
}

impl std::fmt::Debug for PinState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinState")
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, TlsError> {
        // Normal path validation first; a pin never substitutes for it.
        let ok = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let Some(chain) = self.validated_path_pins(end_entity, intermediates, now) else {
            return Err(TlsError::General(
                "backend certificate path could not be rebuilt for SPKI pinning".into(),
            ));
        };
        let policy = self.state.policy();
        match decide(&policy, &chain) {
            PinDecision::ReportOnly => {
                self.state.record_observed(&chain);
                Ok(ok)
            }
            PinDecision::Match => Ok(ok),
            PinDecision::InspectionMatch => {
                tracing::debug!("TLS: chain accepted through the tenant inspection CA pin");
                Ok(ok)
            }
            PinDecision::Mismatch => {
                let host = server_name.to_str();
                let enforce = self.state.enforcement() == PinEnforcement::Enforce;
                if self.state.record_mismatch(&host, &chain, enforce) {
                    let observed: Vec<String> = chain.iter().map(encode_pin).collect();
                    tracing::warn!(
                        host = %host,
                        observed = ?observed,
                        mode = self.state.enforcement().as_str(),
                        "TLS: backend certificate chain does not match any configured SPKI pin"
                    );
                }
                if enforce {
                    Err(TlsError::General(
                        "backend certificate chain does not match any configured SPKI pin".into(),
                    ))
                } else {
                    // Report-only: the chain already passed normal validation.
                    self.state.record_observed(&chain);
                    Ok(ok)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    const CA: &str = include_str!("../../../tests/fixtures/tls/ca.pem");
    const LEAF: &str = include_str!("../../../tests/fixtures/tls/leaf.pem");
    const OTHER: &str = include_str!("../../../tests/fixtures/tls/other.pem");
    // `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`
    const LEAF_PIN: &str = "80DnfYEFSfic/R4K/U8B7OAJ9dZwj/hvQu4YmIIF0/c=";
    const CA_PIN: &str = "tIQn31OoLmnaS0vIiY6tNIGq8Da+KtFNbK1NGmLN5D8=";
    const OTHER_PIN: &str = "RgIEHp8ygo95bEkxO3IrSBWdm8cGy1/QoyyqFCtJ6wo=";

    fn der(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    fn verifier(state: Arc<PinState>) -> Arc<PinningVerifier> {
        let mut roots = RootCertStore::empty();
        roots.add(der(CA)).unwrap();
        PinningVerifier::new(roots, state).unwrap()
    }

    fn verify(v: &PinningVerifier, leaf: &str, host: &str) -> Result<(), TlsError> {
        v.verify_server_cert(
            &der(leaf),
            &[],
            &ServerName::try_from(host.to_string()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
    }

    #[test]
    fn spki_hash_matches_openssl() {
        assert_eq!(encode_pin(&spki_pin(der(LEAF).as_ref()).unwrap()), LEAF_PIN);
        assert_eq!(encode_pin(&spki_pin(der(CA).as_ref()).unwrap()), CA_PIN);
        assert_eq!(
            encode_pin(&spki_pin(der(OTHER).as_ref()).unwrap()),
            OTHER_PIN
        );
    }

    #[test]
    fn spki_extraction_rejects_garbage_without_panicking() {
        assert!(spki_der(&[]).is_none());
        assert!(spki_der(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        let good = der(LEAF);
        for n in [1, 5, 40, good.len() - 1] {
            assert!(spki_der(&good[..n]).is_none(), "truncated at {n}");
        }
    }

    #[test]
    fn pin_parsing() {
        assert!(parse_pin(LEAF_PIN).is_ok());
        assert_eq!(
            parse_pin(&format!("sha256/{LEAF_PIN}")),
            parse_pin(LEAF_PIN)
        );
        assert!(parse_pin("not base64 !!").is_err());
        assert!(parse_pin("AAAA").is_err(), "wrong length");
    }

    #[test]
    fn decision_table() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let report = PinPolicy::default();
        assert_eq!(decide(&report, &[a]), PinDecision::ReportOnly);
        let enforcing = PinPolicy {
            pins: [a].into(),
            inspection: [b].into(),
            enforce: true,
        };
        assert_eq!(decide(&enforcing, &[[9; 32], a]), PinDecision::Match);
        assert_eq!(decide(&enforcing, &[b]), PinDecision::InspectionMatch);
        assert_eq!(decide(&enforcing, &[[9; 32]]), PinDecision::Mismatch);
        assert_eq!(decide(&enforcing, &[]), PinDecision::Mismatch);
    }

    #[test]
    fn invalid_pin_config_still_enforces() {
        let (p, err) = PinPolicy::from_lists(&["garbage".into()], &[]);
        assert!(err.is_some());
        assert!(p.enforce && p.pins.is_empty());
        assert_eq!(decide(&p, &[[1; 32]]), PinDecision::Mismatch);
    }

    #[test]
    fn unreadable_settings_reject_instead_of_falling_back_to_report_only() {
        let (p, mode) = policy_from_settings(Err("unknown field `spki_pinz`".into()));
        assert_eq!(
            mode,
            Some(PinEnforcement::Enforce),
            "unknown mode fails closed"
        );
        assert!(p.enforce && p.pins.is_empty() && p.inspection.is_empty());
        assert_eq!(decide(&p, &[[1; 32]]), PinDecision::Mismatch);
    }

    #[test]
    fn an_unrelated_pinned_certificate_appended_to_the_chain_does_not_satisfy_a_pin() {
        // The server's real chain validates (leaf under the fixture CA) but does not contain the
        // pinned key; it then appends a certificate that does. WebPKI ignores the extra
        // certificate, so a pin must not match it either.
        let (policy, _) = PinPolicy::from_lists(&[OTHER_PIN.into()], &[]);
        let state = PinState::with_policy_and_mode(policy, PinEnforcement::Enforce);
        let v = verifier(Arc::clone(&state));
        let r = v.verify_server_cert(
            &der(LEAF),
            &[der(OTHER)],
            &ServerName::try_from("backend.test".to_string()).unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(
            r.is_err(),
            "pin satisfied by a certificate outside the path"
        );
        assert_eq!(state.take_mismatches().len(), 1);
    }

    #[test]
    fn a_root_the_server_sends_and_that_anchors_the_path_can_still_be_pinned() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[]);
        let v = verifier(PinState::with_policy(policy));
        let r = v.verify_server_cert(
            &der(LEAF),
            &[der(CA)],
            &ServerName::try_from("backend.test".to_string()).unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn report_only_accepts_and_records_observed_pins() {
        let state = PinState::with_policy(PinPolicy::default());
        let v = verifier(Arc::clone(&state));
        verify(&v, LEAF, "backend.test").unwrap();
        assert_eq!(state.observed_pins(), [LEAF_PIN]);
        assert!(state.take_mismatches().is_empty());
    }

    #[test]
    fn matching_leaf_or_intermediate_pin_is_accepted() {
        let (policy, _) = PinPolicy::from_lists(&[LEAF_PIN.into()], &[]);
        let v = verifier(PinState::with_policy(policy));
        verify(&v, LEAF, "backend.test").unwrap();
    }

    #[test]
    fn pin_mismatch_refuses_and_is_reported_once() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[]);
        let state = PinState::with_policy_and_mode(policy, PinEnforcement::Enforce);
        let v = verifier(Arc::clone(&state));
        // Chain is valid but carries no pinned key (the CA is not sent).
        assert!(verify(&v, LEAF, "backend.test").is_err());
        assert!(verify(&v, LEAF, "backend.test").is_err());
        let m = state.take_mismatches();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].host, "backend.test");
        assert_eq!(m[0].observed, [LEAF_PIN]);
        assert_eq!(m[0].count, 2);
        assert!(m[0].enforced);
        assert!(state.take_mismatches().is_empty(), "not repeated at once");
    }

    #[test]
    fn default_mode_is_report_only() {
        assert_eq!(DEFAULT_ENFORCEMENT, PinEnforcement::ReportOnly);
        assert_eq!(PinEnforcement::default(), DEFAULT_ENFORCEMENT);
        let (_, mode) = policy_from_settings(Ok(settings::Settings::default()));
        assert_eq!(mode, None, "no explicit mode");
    }

    #[test]
    fn effective_mode_never_downgrades_existing_or_signed_enforcement() {
        use PinEnforcement::{Enforce, ReportOnly};
        let cfg = |explicit, local_default| ModeConfig {
            explicit,
            local_default,
        };
        // Signed pins: enforce unless report_only is explicit.
        assert_eq!(
            effective_mode(cfg(None, ReportOnly), PinSource::Signed),
            Enforce
        );
        assert_eq!(
            effective_mode(cfg(Some(ReportOnly), Enforce), PinSource::Signed),
            ReportOnly
        );
        // Anti-tamper paths: always enforce.
        for explicit in [None, Some(ReportOnly), Some(Enforce)] {
            for d in [ReportOnly, Enforce] {
                assert_eq!(
                    effective_mode(cfg(explicit, d), PinSource::AntiTamper),
                    Enforce
                );
            }
        }
        // Local pins: explicit, else the upgrade baseline.
        assert_eq!(
            effective_mode(cfg(None, Enforce), PinSource::Local),
            Enforce
        );
        assert_eq!(
            effective_mode(cfg(None, ReportOnly), PinSource::Local),
            ReportOnly
        );
        assert_eq!(
            effective_mode(cfg(Some(ReportOnly), Enforce), PinSource::Local),
            ReportOnly
        );
    }

    #[test]
    fn upgrade_baseline_keeps_pre_existing_local_pins_enforcing() {
        use mode_baseline::{decide, Baseline, State};
        use PinEnforcement::{Enforce, ReportOnly};
        // First run of this version with pins already configured: they
        // blocked before, keep blocking, and remember that.
        assert_eq!(
            decide(State::Absent, true),
            (
                Enforce,
                Some(Baseline {
                    local_pins_before: true
                })
            )
        );
        // First run without pins: pins added later start report-only.
        assert_eq!(
            decide(State::Absent, false),
            (
                ReportOnly,
                Some(Baseline {
                    local_pins_before: false
                })
            )
        );
        let known = |b| {
            State::Known(Baseline {
                local_pins_before: b,
            })
        };
        assert_eq!(decide(known(true), false), (Enforce, None));
        assert_eq!(decide(known(false), true), (ReportOnly, None));
        assert_eq!(decide(State::Unreadable, true), (Enforce, None));
        assert_eq!(decide(State::Unreadable, false), (Enforce, None));
    }

    #[test]
    fn baseline_file_round_trip_and_garbage_is_unreadable() {
        use mode_baseline::{load, Baseline, State};
        let dir = std::env::temp_dir().join(format!("trapd-pin-baseline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("b.json");
        let _ = std::fs::remove_file(&p);
        assert_eq!(load(&p), State::Absent);
        std::fs::write(&p, br#"{"local_pins_before":true}"#).unwrap();
        assert_eq!(
            load(&p),
            State::Known(Baseline {
                local_pins_before: true
            })
        );
        std::fs::write(&p, b"{nope").unwrap();
        assert_eq!(load(&p), State::Unreadable);
        std::fs::write(&p, br#"{"local_pins_before":true,"x":1}"#).unwrap();
        assert_eq!(load(&p), State::Unreadable);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_only_mismatch_connects_but_is_logged_and_reported() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[]);
        let state = PinState::with_policy_and_mode(policy, PinEnforcement::ReportOnly);
        let v = verifier(Arc::clone(&state));
        verify(&v, LEAF, "backend.test").unwrap();
        verify(&v, LEAF, "backend.test").unwrap();
        let m = state.take_mismatches();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].observed, [LEAF_PIN]);
        assert_eq!(m[0].count, 2);
        assert!(!m[0].enforced);
        assert_eq!(state.observed_pins(), [LEAF_PIN]);
    }

    #[test]
    fn report_only_never_relaxes_normal_validation() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[]);
        let state = PinState::with_policy_and_mode(policy, PinEnforcement::ReportOnly);
        let v = verifier(Arc::clone(&state));
        assert!(verify(&v, OTHER, "backend.test").is_err(), "rogue CA");
        assert!(verify(&v, LEAF, "evil.test").is_err(), "wrong host");
        assert!(state.take_mismatches().is_empty());
    }

    #[test]
    fn switching_to_enforce_refuses_and_moves_the_generation() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[]);
        let state = PinState::with_policy(policy);
        let v = verifier(Arc::clone(&state));
        verify(&v, LEAF, "backend.test").unwrap();
        let g = state.generation();
        state.set_enforcement(PinEnforcement::Enforce);
        assert_ne!(state.generation(), g, "pooled connections are dropped");
        assert!(verify(&v, LEAF, "backend.test").is_err());
        let g = state.generation();
        state.set_enforcement(PinEnforcement::Enforce);
        assert_eq!(state.generation(), g, "no-op does not move it");
    }

    #[test]
    fn pin_mode_parsing() {
        assert_eq!(
            PinEnforcement::parse("enforce"),
            Ok(PinEnforcement::Enforce)
        );
        assert_eq!(
            PinEnforcement::parse(" Report-Only "),
            Ok(PinEnforcement::ReportOnly)
        );
        assert!(PinEnforcement::parse("off").is_err());
        assert!(PinEnforcement::parse("").is_err());
    }

    #[test]
    fn inspection_ca_pin_is_accepted() {
        let (policy, _) = PinPolicy::from_lists(&[CA_PIN.into()], &[LEAF_PIN.into()]);
        let v = verifier(PinState::with_policy(policy));
        verify(&v, LEAF, "backend.test").unwrap();
    }

    #[test]
    fn rogue_chain_fails_normal_validation_and_is_not_a_pin_event() {
        // A rogue CA is rejected by the default verifier before pins matter,
        // even when its key is in the pin list.
        let (policy, _) = PinPolicy::from_lists(&[OTHER_PIN.into()], &[]);
        let state = PinState::with_policy(policy);
        let v = verifier(Arc::clone(&state));
        assert!(verify(&v, OTHER, "backend.test").is_err());
        assert!(state.take_mismatches().is_empty());
    }

    #[test]
    fn wrong_host_fails_normal_validation() {
        let v = verifier(PinState::with_policy(PinPolicy::default()));
        assert!(verify(&v, LEAF, "evil.test").is_err());
    }

    #[test]
    fn set_policy_takes_effect_for_new_handshakes() {
        let state = PinState::with_policy_and_mode(PinPolicy::default(), PinEnforcement::Enforce);
        let v = verifier(Arc::clone(&state));
        verify(&v, LEAF, "backend.test").unwrap();
        state.set_policy(PinPolicy::from_lists(&[CA_PIN.into()], &[]).0);
        assert!(verify(&v, LEAF, "backend.test").is_err());
    }
}
