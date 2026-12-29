//! Verification of signed agent updates. Pure logic, no I/O.
//!
//! An update offer carries two independently signed statements:
//!
//! 1. **Release statement** — "this artifact is an authentic TRAPD release"
//!    (version, platform, URL, SHA-256, size). Signed in CI with the *release*
//!    key. A compromised backend cannot forge it.
//! 2. **Update directive** — "agent X should install this release now". Signed
//!    by the backend with the *command* key. It carries the recipient and a
//!    monotonically increasing `issued_at` (replay / rollback protection) and
//!    gives the backend rollout control and a kill switch. A compromised
//!    GitHub account cannot forge it.
//!
//! Both are [`SignedBlob`]s: the signature covers the exact bytes of the
//! `payload` string, which is parsed only *after* verification. Unlike the
//! config channel there is no canonical re-serialisation to keep byte-exact
//! across languages.

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Upper bound for an update artifact (the Windows MSI is the largest asset).
pub const MAX_ARTIFACT_BYTES: u64 = 200 * 1024 * 1024;

/// Artifacts may only be fetched from this repository's GitHub release
/// downloads or from the TRAPD release CDN. Part of the trust decision, so a
/// compile-time constant rather than config. Each prefix ends in '/', so the
/// host cannot be extended (`updates.trapd.de.evil.example`).
///
/// The CDN entry lets a later release statement name the CDN instead of GitHub
/// (`xtask/src/release.rs` still signs GitHub URLs until every supported agent
/// accepts this prefix).
pub const ALLOWED_URL_PREFIXES: &[&str] = &[
    "https://github.com/trapd-cloud/trapd-agent/releases/download/",
    "https://updates.trapd.de/agent/releases/",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBlob {
    pub payload: String,
    pub signature: String,
}

/// Signed by the release key (CI).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseStatement {
    version: String,
    os: String,
    arch: String,
    url: String,
    sha256: String,
    size: u64,
    /// Base64 Ed25519 signature over the raw binary SHA-256 digest, verified
    /// against the host's pinned release key (`release_signing.pub`) by the apply helper.
    #[serde(default)]
    binary_signature: Option<String>,
    /// Linux only: the kernel-side eBPF object shipped with this version. Its
    /// map layout is coupled to the userspace binary, so both are covered by the
    /// one release signature and installed (and rolled back) together.
    #[serde(default)]
    ebpf: Option<ArtifactSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactSpec {
    url: String,
    sha256: String,
    size: u64,
}

/// Signed by the backend with the command key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDirective {
    agent_id: String,
    /// Unix seconds. Must be strictly greater than the last accepted value.
    issued_at: i64,
    /// The release statement exactly as signed in CI.
    release: ReleaseRef,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedBlobOwned {
    payload: String,
    signature: String,
}

/// Envelope-v2 update directive payload (context `trapd/update/v1`). The
/// recipient is the signed scope and `issued_at` comes from the envelope, so
/// neither is repeated here.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDirectiveV2 {
    release: ReleaseRef,
}

/// The release statement inside a directive: a legacy v1 blob (Ed25519
/// under `release_signing.pub`) or, from phase 4, a v2 [`trapd_sig::ReleaseBundle`]
/// (root -> delegation -> hybrid Ed25519 + ML-DSA-65 release key). The shapes
/// are disjoint (`payload`/`signature` vs `delegation`/`statement`, both with
/// `deny_unknown_fields`), so untagged dispatch is unambiguous.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ReleaseRef {
    V2(trapd_sig::ReleaseBundle),
    V1(SignedBlobOwned),
}

/// Wire format of `GET /api/v1/agents/{id}/update` when an update is offered:
/// a v1 directive blob or an envelope-v2 directive. Either carries a
/// [`ReleaseRef`]: a legacy v1 release blob or a v2 release bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UpdateOffer {
    V2(trapd_sig::SignedEnvelope),
    V1(SignedBlob),
}

impl UpdateOffer {
    /// Bytes that identify the signed directive (hashed into the recovery
    /// journal): the v1 payload, or the v2 envelope's `protected` field.
    pub fn directive_bytes(&self) -> &[u8] {
        match self {
            UpdateOffer::V1(b) => b.payload.as_bytes(),
            UpdateOffer::V2(e) => e.protected.as_bytes(),
        }
    }

    /// The `issued_at` a v2 directive *claims*, read without verification.
    ///
    /// Only for recovering an update that was already accepted: the recovery
    /// helper re-verifies the staged directive (signature, recipient, binding
    /// to the recovery journal) at this time instead of "now", so a directive
    /// that expired while the helper was down can still drive the rollback of
    /// its own transaction. A forged value cannot help an attacker, because the
    /// signature still covers it and the journal binds the exact bytes.
    pub fn claimed_issued_at(&self) -> Option<i64> {
        let UpdateOffer::V2(e) = self else {
            return None;
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&e.protected)
            .ok()?;
        serde_json::from_slice::<trapd_sig::Protected>(&bytes)
            .ok()
            .map(|p| p.issued_at)
    }
}

/// A downloadable artifact whose URL, size and digest passed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    pub url: String,
    pub sha256: [u8; 32],
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    pub version: String,
    pub url: String,
    pub sha256: [u8; 32],
    pub size: u64,
    pub binary_signature: Option<[u8; 64]>,
    /// Companion eBPF object (Linux), installed together with the binary.
    pub ebpf: Option<VerifiedArtifact>,
    pub issued_at: i64,
    /// Set when the release came as a v2 bundle: the verified delegation,
    /// which the privileged helper persists (floors + cache).
    pub delegation: Option<AcceptedDelegation>,
}

/// The delegation a v2 release was verified under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedDelegation {
    pub envelope: trapd_sig::SignedEnvelope,
    pub epoch: u64,
    pub release_policy_epoch: u64,
    /// Ed25519 halves of the delegated release keys: the binary signature
    /// (`binary_signature`, Ed25519 over the SHA-256) is checked against these.
    pub release_ed25519: Vec<VerifyingKey>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    BadSignature(&'static str),
    Malformed(&'static str),
    WrongRecipient,
    Replay,
    PlatformMismatch,
    NotNewer,
    UrlNotAllowed,
    TooLarge,
    /// Legacy v1 directive refused by the signature policy.
    LegacyRefused,
    /// Envelope-v2 verification failed (stable `trapd-sig` error code).
    Envelope(&'static str),
    /// Legacy v1 release statement refused by the release policy epoch.
    LegacyReleaseRefused,
    /// Root -> delegation -> release chain failed (stable `trapd-sig` code).
    Chain(&'static str),
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reject::BadSignature(w) => write!(f, "invalid signature ({w})"),
            Reject::Malformed(w) => write!(f, "malformed update ({w})"),
            Reject::WrongRecipient => f.write_str("update addressed to a different agent"),
            Reject::Replay => f.write_str("issued_at not newer than last accepted update"),
            Reject::PlatformMismatch => f.write_str("release is for a different os/arch"),
            Reject::NotNewer => f.write_str("release is not newer than the running version"),
            Reject::UrlNotAllowed => f.write_str("artifact url is not an allowed release url"),
            Reject::TooLarge => f.write_str("artifact exceeds the size limit"),
            Reject::LegacyRefused => f.write_str("legacy v1 directive refused by signature policy"),
            Reject::Envelope(code) => write!(f, "v2 directive rejected ({code})"),
            Reject::LegacyReleaseRefused => {
                f.write_str("legacy v1 release statement refused by release policy epoch")
            }
            Reject::Chain(code) => write!(f, "release chain rejected ({code})"),
        }
    }
}

pub struct VerifyContext<'a> {
    pub release_key: &'a VerifyingKey,
    pub command_key: &'a VerifyingKey,
    pub agent_id: &'a str,
    pub current_version: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    /// Highest `issued_at` accepted so far (persisted by the caller).
    pub last_issued_at: i64,
    /// Envelope-v2 verifier; `None` refuses v2 directives.
    pub v2: Option<&'a trapd_sig::Verifier>,
    /// Unix seconds, for v2 time checks (keeps this module free of clocks).
    pub now: i64,
    /// Root set and floors for v2 release bundles; `None` refuses bundles.
    pub chain: Option<&'a super::trust_state::ReleaseChain>,
}

fn verify_blob(
    key: &VerifyingKey,
    payload: &str,
    signature_b64: &str,
    which: &'static str,
) -> Result<(), Reject> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|_| Reject::BadSignature(which))?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| Reject::BadSignature(which))?;
    key.verify_strict(payload.as_bytes(), &Signature::from_bytes(&arr))
        .map_err(|_| Reject::BadSignature(which))
}

/// The `binary_signature` values in a `release-statements.ndjson`, unverified.
/// Lines that are not a release statement are skipped. The caller must check
/// each signature against a trusted key and the digest of the actual file; that
/// is what makes the surrounding statement irrelevant for trust.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn binary_signatures(statements: &[u8]) -> Vec<[u8; 64]> {
    statements
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let blob: SignedBlob = serde_json::from_slice(line).ok()?;
            let release: ReleaseStatement = serde_json::from_str(&blob.payload).ok()?;
            base64::engine::general_purpose::STANDARD
                .decode(release.binary_signature?)
                .ok()?
                .try_into()
                .ok()
        })
        .collect()
}

/// Strict `MAJOR.MINOR.PATCH`. Pre-release / build suffixes are rejected so a
/// pre-release can never compare as "newer" by accident.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Verify an offer end to end. Order matters: both signatures are checked
/// before any payload field is trusted.
pub fn verify_offer(
    offer: &UpdateOffer,
    ctx: &VerifyContext<'_>,
) -> Result<VerifiedUpdate, Reject> {
    let (issued_at, release_blob) = match offer {
        UpdateOffer::V1(blob) => {
            if ctx.v2.is_some_and(|v| !v.policy().accept_legacy_v1) {
                return Err(Reject::LegacyRefused);
            }
            verify_blob(ctx.command_key, &blob.payload, &blob.signature, "directive")?;
            let directive: UpdateDirective =
                serde_json::from_str(&blob.payload).map_err(|_| Reject::Malformed("directive"))?;
            if directive.agent_id != ctx.agent_id {
                return Err(Reject::WrongRecipient);
            }
            (directive.issued_at, directive.release)
        }
        UpdateOffer::V2(env) => {
            let v2 = ctx.v2.ok_or(Reject::Envelope("no_v2_verifier"))?;
            let verified = v2
                .verify(env, trapd_sig::Context::UpdateDirective, ctx.now)
                .map_err(|e| match e {
                    trapd_sig::Error::ScopeMismatch(_) => Reject::WrongRecipient,
                    other => Reject::Envelope(other.code()),
                })?;
            // Only per-agent directives until the agent knows its cohorts.
            if verified.scope.target != trapd_sig::Target::Agent(ctx.agent_id.to_string()) {
                return Err(Reject::WrongRecipient);
            }
            let directive: UpdateDirectiveV2 = verified
                .payload_as()
                .map_err(|_| Reject::Malformed("directive"))?;
            (verified.issued_at, directive.release)
        }
    };
    if issued_at <= ctx.last_issued_at {
        return Err(Reject::Replay);
    }

    let (release, delegation) = verify_release(&release_blob, ctx)?;

    if release.os != ctx.os || release.arch != ctx.arch {
        return Err(Reject::PlatformMismatch);
    }

    let new = parse_version(&release.version).ok_or(Reject::Malformed("version"))?;
    let current = parse_version(ctx.current_version).ok_or(Reject::Malformed("current version"))?;
    if new <= current {
        return Err(Reject::NotNewer);
    }

    let main = validate_artifact(&release.url, &release.sha256, release.size)?;
    let binary_signature = release
        .binary_signature
        .map(|s| {
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(Reject::Malformed("binary_signature"))
        })
        .transpose()?;
    let ebpf = match release.ebpf {
        None => None,
        Some(_) if release.os != "linux" => return Err(Reject::Malformed("ebpf")),
        Some(e) => Some(validate_artifact(&e.url, &e.sha256, e.size)?),
    };

    Ok(VerifiedUpdate {
        version: release.version,
        url: main.url,
        sha256: main.sha256,
        size: main.size,
        binary_signature,
        ebpf,
        issued_at,
        delegation,
    })
}

fn verify_release(
    release: &ReleaseRef,
    ctx: &VerifyContext<'_>,
) -> Result<(ReleaseStatement, Option<AcceptedDelegation>), Reject> {
    match release {
        ReleaseRef::V1(blob) => {
            if ctx
                .chain
                .is_some_and(|c| c.release_epoch_floor >= trapd_sig::RELEASE_EPOCH_V2_ONLY)
            {
                return Err(Reject::LegacyReleaseRefused);
            }
            verify_blob(ctx.release_key, &blob.payload, &blob.signature, "release")?;
            let statement =
                serde_json::from_str(&blob.payload).map_err(|_| Reject::Malformed("release"))?;
            Ok((statement, None))
        }
        ReleaseRef::V2(bundle) => {
            let chain = ctx.chain.ok_or(Reject::Chain("no_root_set"))?;
            let (verified, d) = trapd_sig::verify_release_bundle(
                bundle,
                &chain.root,
                ctx.now,
                chain.min_delegation_epoch,
            )
            .map_err(|e| Reject::Chain(e.code()))?;
            let statement = verified
                .payload_as()
                .map_err(|_| Reject::Malformed("release"))?;
            let accepted = AcceptedDelegation {
                envelope: bundle.delegation.clone(),
                epoch: d.delegation.epoch,
                release_policy_epoch: d.delegation.release_policy_epoch,
                release_ed25519: super::trust_state::ed25519_release_keys(&d),
            };
            Ok((statement, Some(accepted)))
        }
    }
}

fn validate_artifact(url: &str, sha256: &str, size: u64) -> Result<VerifiedArtifact, Reject> {
    // Each prefix ends in '/', so "…/download/../x" style tricks are the only
    // way to leave it; reject any dot-segment or userinfo/query smuggling, and
    // percent-escapes, which URL parsers decode into dot-segments ("%2e%2e").
    if !ALLOWED_URL_PREFIXES
        .iter()
        .any(|prefix| url.starts_with(prefix))
        || url.contains("..")
        || url.contains(['?', '#', '@', '\\', '%'])
    {
        return Err(Reject::UrlNotAllowed);
    }
    if size == 0 || size > MAX_ARTIFACT_BYTES {
        return Err(Reject::TooLarge);
    }
    let sha256: [u8; 32] = hex::decode(sha256)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(Reject::Malformed("sha256"))?;
    Ok(VerifiedArtifact {
        url: url.to_string(),
        sha256,
        size,
    })
}

/// Constant-shape helper for the downloader: SHA-256 of the received bytes
/// must equal the signed digest.
pub fn sha256_matches(actual: Sha256, expected: &[u8; 32]) -> bool {
    actual.finalize().as_slice() == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sign(k: &SigningKey, payload: &str) -> String {
        STANDARD.encode(k.sign(payload.as_bytes()).to_bytes())
    }

    struct Fixture {
        release: SigningKey,
        command: SigningKey,
    }

    fn fx() -> Fixture {
        Fixture {
            release: key(1),
            command: key(2),
        }
    }

    fn release_payload(version: &str, url: &str, size: u64) -> String {
        serde_json::json!({
            "version": version, "os": "linux", "arch": "x86_64",
            "url": url, "sha256": "00".repeat(32), "size": size,
        })
        .to_string()
    }

    const GOOD_URL: &str =
        "https://github.com/trapd-cloud/trapd-agent/releases/download/v0.5.0/trapd-agent-linux-x86_64";

    fn offer_with(
        f: &Fixture,
        agent: &str,
        issued_at: i64,
        rel_payload: &str,
        rel_signer: &SigningKey,
    ) -> UpdateOffer {
        let rel_sig = sign(rel_signer, rel_payload);
        let payload = serde_json::json!({
            "agent_id": agent, "issued_at": issued_at,
            "release": { "payload": rel_payload, "signature": rel_sig },
        })
        .to_string();
        let signature = sign(&f.command, &payload);
        UpdateOffer::V1(SignedBlob { payload, signature })
    }

    fn ctx<'a>(f: &'a Fixture, rk: &'a VerifyingKey, ck: &'a VerifyingKey) -> VerifyContext<'a> {
        let _ = f;
        VerifyContext {
            release_key: rk,
            command_key: ck,
            agent_id: "agent-1",
            current_version: "0.4.4",
            os: "linux",
            arch: "x86_64",
            last_issued_at: 100,
            v2: None,
            now: 0,
            chain: None,
        }
    }

    fn v1(o: &mut UpdateOffer) -> &mut SignedBlob {
        match o {
            UpdateOffer::V1(b) => b,
            UpdateOffer::V2(_) => panic!("expected a v1 offer"),
        }
    }

    fn run(f: &Fixture, offer: &UpdateOffer) -> Result<VerifiedUpdate, Reject> {
        let (rk, ck) = (f.release.verifying_key(), f.command.verifying_key());
        verify_offer(offer, &ctx(f, &rk, &ck))
    }

    mod chain_v2 {
        use super::*;
        use crate::update::trust_state::ReleaseChain;
        use trapd_sig::{
            CompositeSigner, Context, DelegatedKey, Delegation, Ed25519Signer, MlDsaSigner,
            PublicKeyPart, ReleaseBundle, Role, RootSet, Scope, SigAlg, SlhDsaSigner,
        };

        const T: i64 = 1_765_000_000;

        fn root() -> CompositeSigner {
            CompositeSigner::new(vec![
                Box::new(SlhDsaSigner::from_seeds(&[1; 24], &[2; 24], &[3; 24])),
                Box::new(Ed25519Signer::from_seed(&[4; 32])),
            ])
            .unwrap()
        }

        fn release_signer() -> CompositeSigner {
            CompositeSigner::new(vec![
                Box::new(Ed25519Signer::from_seed(&[1; 32])),
                Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[9; 32]).unwrap()),
            ])
            .unwrap()
        }

        /// Root public key; SLH-DSA key generation is slow, so derive it once.
        fn root_parts() -> Vec<(SigAlg, Vec<u8>)> {
            static PARTS: std::sync::OnceLock<Vec<(SigAlg, Vec<u8>)>> = std::sync::OnceLock::new();
            PARTS
                .get_or_init(|| parts(&root(), Context::Delegation))
                .clone()
        }

        fn parts(s: &CompositeSigner, ctx: Context) -> Vec<(SigAlg, Vec<u8>)> {
            let k = s.trusted_key([ctx], None).unwrap();
            k.algorithms()
                .map(|a| (a, k.public_key(a).unwrap().to_vec()))
                .collect()
        }

        fn chain(floor: u64) -> ReleaseChain {
            ReleaseChain {
                root: RootSet::from_keys(vec![root_parts()]).unwrap(),
                min_delegation_epoch: 0,
                release_epoch_floor: floor,
            }
        }

        /// SLH-DSA-SHAKE-192s signing takes seconds; every test signs the
        /// same deterministic inputs, so sign each `expires_at` once per run.
        fn bundle(expires_at: i64) -> serde_json::Value {
            use std::collections::HashMap;
            use std::sync::{Arc, Mutex, OnceLock};
            type Memo = Mutex<HashMap<i64, Arc<OnceLock<serde_json::Value>>>>;
            static MEMO: OnceLock<Memo> = OnceLock::new();
            let cell = Arc::clone(
                MEMO.get_or_init(Default::default)
                    .lock()
                    .unwrap()
                    .entry(expires_at)
                    .or_default(),
            );
            cell.get_or_init(|| sign_bundle(expires_at)).clone()
        }

        fn sign_bundle(expires_at: i64) -> serde_json::Value {
            let rel = release_signer();
            let d = Delegation {
                cell: None,
                epoch: 1,
                release_policy_epoch: 0,
                keys: vec![DelegatedKey {
                    role: Role::Release,
                    parts: parts(&rel, Context::Release)
                        .into_iter()
                        .map(|(a, pk)| PublicKeyPart::new(a, &pk))
                        .collect(),
                    not_after: expires_at,
                }],
            };
            let delegation = root()
                .sign(
                    Context::Delegation,
                    Scope::global(),
                    T,
                    Some(expires_at),
                    &d,
                )
                .unwrap();
            let statement: serde_json::Value =
                serde_json::from_str(&release_payload("0.5.0", GOOD_URL, 1024)).unwrap();
            let statement = rel
                .sign(Context::Release, Scope::global(), T, None, &statement)
                .unwrap();
            serde_json::to_value(ReleaseBundle {
                delegation,
                statement,
            })
            .unwrap()
        }

        fn offer(f: &Fixture, release: serde_json::Value) -> UpdateOffer {
            let payload = serde_json::json!({
                "agent_id": "agent-1", "issued_at": 101, "release": release,
            })
            .to_string();
            let signature = sign(&f.command, &payload);
            UpdateOffer::V1(SignedBlob { payload, signature })
        }

        fn run_chain(
            f: &Fixture,
            o: &UpdateOffer,
            c: Option<&ReleaseChain>,
            now: i64,
        ) -> Result<VerifiedUpdate, Reject> {
            let (rk, ck) = (f.release.verifying_key(), f.command.verifying_key());
            let mut cx = ctx(f, &rk, &ck);
            cx.chain = c;
            cx.now = now;
            verify_offer(o, &cx)
        }

        fn v1_release(f: &Fixture) -> serde_json::Value {
            let rel = release_payload("0.5.0", GOOD_URL, 1024);
            serde_json::json!({ "payload": rel, "signature": sign(&f.release, &rel) })
        }

        /// Old package -> transition release -> new release: the transition
        /// build (floor 0) takes both a v1 blob and a v2 bundle; after a v2
        /// update raised the floor, the next build refuses v1.
        #[test]
        fn transition_accepts_v1_and_v2_then_v1_is_refused() {
            let f = fx();
            let c0 = chain(0);
            let v = run_chain(&f, &offer(&f, v1_release(&f)), Some(&c0), T).unwrap();
            assert!(v.delegation.is_none());
            let v = run_chain(&f, &offer(&f, bundle(T + 86_400)), Some(&c0), T).unwrap();
            assert_eq!(v.version, "0.5.0");
            let d = v.delegation.expect("v2 carries its delegation");
            assert_eq!(d.epoch, 1);
            assert_eq!(d.release_ed25519, vec![f.release.verifying_key()]);
            // Downgrade to v1 after the release epoch moved to v2-only.
            let c1 = chain(trapd_sig::RELEASE_EPOCH_V2_ONLY);
            assert_eq!(
                run_chain(&f, &offer(&f, v1_release(&f)), Some(&c1), T),
                Err(Reject::LegacyReleaseRefused)
            );
            run_chain(&f, &offer(&f, bundle(T + 86_400)), Some(&c1), T).unwrap();
        }

        #[test]
        fn expired_delegation_is_refused() {
            let f = fx();
            let o = offer(&f, bundle(T + 86_400));
            assert!(matches!(
                run_chain(&f, &o, Some(&chain(0)), T + 2 * 86_400),
                Err(Reject::Chain(_))
            ));
        }

        #[test]
        fn v2_without_root_set_is_refused() {
            let f = fx();
            let o = offer(&f, bundle(T + 86_400));
            assert_eq!(
                run_chain(&f, &o, None, T),
                Err(Reject::Chain("no_root_set"))
            );
        }
    }

    #[test]
    fn accepts_valid_offer() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let v = run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).unwrap();
        assert_eq!(v.version, "0.5.0");
        assert_eq!(v.issued_at, 101);
        assert_eq!(v.size, 1024);
    }

    #[test]
    fn rejects_release_signed_by_command_key() {
        // A compromised backend must not be able to mint releases.
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let o = offer_with(&f, "agent-1", 101, &rel, &f.command);
        assert_eq!(run(&f, &o), Err(Reject::BadSignature("release")));
    }

    #[test]
    fn rejects_directive_signed_by_release_key() {
        // A compromised release pipeline must not be able to push to agents.
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let mut o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        let b = v1(&mut o);
        b.signature = sign(&f.release, &b.payload);
        assert_eq!(run(&f, &o), Err(Reject::BadSignature("directive")));
    }

    #[test]
    fn rejects_tampered_payload() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let mut o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        let b = v1(&mut o);
        b.payload = b.payload.replace("0.5.0", "9.9.9");
        assert_eq!(run(&f, &o), Err(Reject::BadSignature("directive")));
    }

    #[test]
    fn rejects_other_recipient() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let o = offer_with(&f, "agent-2", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::WrongRecipient));
    }

    #[test]
    fn rejects_replay_and_equal_issued_at() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        for t in [100, 99] {
            let o = offer_with(&f, "agent-1", t, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::Replay));
        }
    }

    #[test]
    fn rejects_downgrade_and_same_version() {
        let f = fx();
        for v in ["0.4.4", "0.4.3", "0.3.9"] {
            let rel = release_payload(v, GOOD_URL, 1024);
            let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::NotNewer), "{v}");
        }
    }

    #[test]
    fn version_compare_is_numeric_not_lexicographic() {
        let f = fx();
        let rel = release_payload("0.10.0", GOOD_URL, 1024);
        assert!(run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).is_ok());
    }

    #[test]
    fn rejects_prerelease_versions() {
        let f = fx();
        let rel = release_payload("0.5.0-beta.1", GOOD_URL, 1024);
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::Malformed("version")));
    }

    #[test]
    fn rejects_other_platform() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024).replace("linux", "windows");
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::PlatformMismatch));
    }

    #[test]
    fn rejects_urls_outside_the_release_repo() {
        let f = fx();
        for url in [
            "http://github.com/trapd-cloud/trapd-agent/releases/download/v0.5.0/a",
            "https://evil.example/trapd-cloud/trapd-agent/releases/download/v0.5.0/a",
            "https://github.com/other/repo/releases/download/v0.5.0/a",
            "https://github.com/trapd-cloud/trapd-agent/releases/download/../../../x/a",
            "https://github.com/trapd-cloud/trapd-agent/releases/download/v0.5.0/a?x=1",
            "https://github.com/trapd-cloud/trapd-agent/releases/download/@evil.example/a",
            "https://github.com/trapd-cloud/trapd-agent/releases/download/%2e%2e/%2e%2e/x/a",
        ] {
            let rel = release_payload("0.5.0", url, 1024);
            let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::UrlNotAllowed), "{url}");
        }
    }

    const CDN_URL: &str = "https://updates.trapd.de/agent/releases/v0.5.0/trapd-agent-linux-x86_64";

    #[test]
    fn accepts_release_cdn_urls() {
        let f = fx();
        let rel = release_payload("0.5.0", CDN_URL, 1024);
        let v = run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).unwrap();
        assert_eq!(v.url, CDN_URL);

        let rel = release_with_ebpf("linux", CDN_EBPF_URL);
        let v = run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).unwrap();
        assert_eq!(v.ebpf.expect("companion present").url, CDN_EBPF_URL);
    }

    #[test]
    fn rejects_cdn_urls_outside_the_release_path() {
        let f = fx();
        for url in [
            "http://updates.trapd.de/agent/releases/v0.5.0/a",
            "https://updates.trapd.de.evil.example/agent/releases/v0.5.0/a",
            "https://evil@updates.trapd.de/agent/releases/v0.5.0/a",
            "https://updates.trapd.de:8443/agent/releases/v0.5.0/a",
            "https://UPDATES.trapd.de/agent/releases/v0.5.0/a",
            "https://updates.trapd.de/agent/channels/stable.json",
            "https://updates.trapd.de/agent/releases",
            "https://updates.trapd.de/agent/releasesX/v0.5.0/a",
            "https://updates.trapd.de/agent/releases/../channels/stable.json",
            "https://updates.trapd.de/agent/releases/v0.5.0/../../channels/a",
            "https://updates.trapd.de/agent/releases/%2e%2e/channels/stable.json",
            "https://updates.trapd.de/agent/releases/v0.5.0/%2E%2E/a",
            "https://updates.trapd.de/agent/releases/v0.5.0\\..\\a",
            "https://updates.trapd.de/agent/releases/v0.5.0/a?x=1",
            "https://updates.trapd.de/agent/releases/v0.5.0/a#frag",
            "https://updates.trapd.de/agent/releases/@evil.example/a",
        ] {
            let rel = release_payload("0.5.0", url, 1024);
            let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::UrlNotAllowed), "{url}");

            let rel = release_with_ebpf("linux", url);
            let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::UrlNotAllowed), "ebpf {url}");
        }
    }

    #[test]
    fn rejects_zero_and_oversized_artifacts() {
        let f = fx();
        for size in [0, MAX_ARTIFACT_BYTES + 1] {
            let rel = release_payload("0.5.0", GOOD_URL, size);
            let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
            assert_eq!(run(&f, &o), Err(Reject::TooLarge));
        }
    }

    #[test]
    fn rejects_unknown_fields_in_signed_payloads() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024).replace('}', ",\"extra\":1}");
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::Malformed("release")));
    }

    fn release_with_ebpf(os: &str, ebpf_url: &str) -> String {
        serde_json::json!({
            "version": "0.5.0", "os": os, "arch": "x86_64",
            "url": GOOD_URL, "sha256": "00".repeat(32), "size": 1024,
            "ebpf": { "url": ebpf_url, "sha256": "11".repeat(32), "size": 2048 },
        })
        .to_string()
    }

    const EBPF_URL: &str =
        "https://github.com/trapd-cloud/trapd-agent/releases/download/v0.5.0/trapd-agent-exec";
    const CDN_EBPF_URL: &str = "https://updates.trapd.de/agent/releases/v0.5.0/trapd-agent-exec";

    #[test]
    fn accepts_a_signed_ebpf_companion() {
        let f = fx();
        let rel = release_with_ebpf("linux", EBPF_URL);
        let v = run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).unwrap();
        let e = v.ebpf.expect("companion present");
        assert_eq!(e.size, 2048);
        assert_eq!(e.url, EBPF_URL);
    }

    #[test]
    fn ebpf_companion_gets_the_same_url_and_size_rules() {
        let f = fx();
        let rel = release_with_ebpf("linux", "https://evil.example/trapd-agent-exec");
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::UrlNotAllowed));
    }

    #[test]
    fn ebpf_companion_is_linux_only() {
        let f = fx();
        let rel = release_with_ebpf("windows", EBPF_URL);
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        // Platform check precedes it for a mismatching host; use a windows ctx.
        let (rk, ck) = (f.release.verifying_key(), f.command.verifying_key());
        let mut c = ctx(&f, &rk, &ck);
        c.os = "windows";
        assert_eq!(verify_offer(&o, &c), Err(Reject::Malformed("ebpf")));
    }

    #[test]
    fn a_release_without_ebpf_has_none() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let v = run(&f, &offer_with(&f, "agent-1", 101, &rel, &f.release)).unwrap();
        assert!(v.ebpf.is_none());
    }

    #[test]
    fn rejects_bad_sha256() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024).replace(&"00".repeat(32), "zz");
        let o = offer_with(&f, "agent-1", 101, &rel, &f.release);
        assert_eq!(run(&f, &o), Err(Reject::Malformed("sha256")));
    }

    /// Offer produced by the *backend's* TypeScript signer
    /// (`frontend/scripts/test-agent-update.ts`, seeds 0x01 release / 0x02
    /// command). Proves the two implementations agree on the wire format.
    #[test]
    fn verifies_offer_signed_by_the_backend_implementation() {
        let offer: UpdateOffer = serde_json::from_str(include_str!(
            "../../tests/fixtures/update-offer-vector.json"
        ))
        .unwrap();
        let f = fx();
        let (rk, ck) = (f.release.verifying_key(), f.command.verifying_key());
        let v = verify_offer(&offer, &ctx(&f, &rk, &ck)).expect("backend offer must verify");
        assert_eq!(v.version, "0.5.0");
        assert_eq!(v.issued_at, 1_700_000_000);
    }

    // ── Domain separation (plan item 0.6) ────────────────────────────────────
    // Commands, signed configs and update directives share the command key and
    // carry no explicit domain prefix. They stay separated only structurally:
    // commands/configs are verified over the agent's canonical re-serialisation
    // (first key `command_id` / `issued_at`), directives over the raw payload,
    // parsed with `deny_unknown_fields` (first key `agent_id`). These tests pin
    // that property so a future field change cannot silently merge the formats.

    fn command_bytes() -> Vec<u8> {
        use crate::prevention::commands::{CommandEnvelope, CommandPayload};
        let env = CommandEnvelope {
            command_id: uuid::Uuid::nil(),
            issued_at: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            expires_at: chrono::DateTime::from_timestamp(1_700_000_300, 0).unwrap(),
            agent_id: "agent-1".into(),
            nonce: uuid::Uuid::nil(),
            payload: CommandPayload::DeisolateNetwork,
        };
        serde_json::to_vec(&env).unwrap()
    }

    fn config_bytes() -> Vec<u8> {
        let env = crate::config::ConfigEnvelope {
            issued_at: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            agent_id: "agent-1".into(),
            config: crate::config::AgentConfig::default(),
            sig_control_epoch: None,
        };
        serde_json::to_vec(&env).unwrap()
    }

    #[test]
    fn command_key_signatures_over_other_formats_are_not_directives() {
        let f = fx();
        let rk = f.release.verifying_key();
        let ck = f.command.verifying_key();
        for (what, bytes) in [("command", command_bytes()), ("config", config_bytes())] {
            let payload = String::from_utf8(bytes).unwrap();
            let offer = UpdateOffer::V1(SignedBlob {
                signature: sign(&f.command, &payload),
                payload,
            });
            assert_eq!(
                verify_offer(&offer, &ctx(&f, &rk, &ck)).map(|_| ()),
                Err(Reject::Malformed("directive")),
                "a command-key signature over a {what} must not pass as an update directive"
            );
        }
    }

    #[test]
    fn directive_payloads_do_not_parse_as_command_or_config_envelopes() {
        let f = fx();
        let rel = release_payload("0.5.0", GOOD_URL, 1024);
        let UpdateOffer::V1(offer) = offer_with(&f, "agent-1", 101, &rel, &f.release) else {
            panic!("offer_with builds a v1 directive");
        };
        let directive = offer.payload;
        assert!(
            serde_json::from_str::<crate::prevention::commands::CommandEnvelope>(&directive)
                .is_err()
        );
        assert!(serde_json::from_str::<crate::config::ConfigEnvelope>(&directive).is_err());
        // Commands and configs are verified over their canonical form; the two
        // canonical forms can never coincide because their first keys differ.
        assert!(command_bytes().starts_with(b"{\"command_id\":"));
        assert!(config_bytes().starts_with(b"{\"issued_at\":"));
    }
}

#[cfg(test)]
mod v2_tests {
    //! Envelope-v2 update directives: the release statement stays v1, the
    //! directive's recipient and issued_at come from the signed envelope.
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use trapd_sig::{
        CompositeSigner, Context, Ed25519Signer, Identity, Scope, SigAlg, TrustStore,
        VerifierPolicy,
    };

    const URL: &str =
        "https://github.com/trapd-cloud/trapd-agent/releases/download/v0.5.0/trapd-agent-linux-x86_64";

    fn release_blob(k: &SigningKey) -> serde_json::Value {
        let payload = serde_json::json!({
            "version": "0.5.0", "os": "linux", "arch": "x86_64",
            "url": URL, "sha256": "00".repeat(32), "size": 1024,
        })
        .to_string();
        let signature = STANDARD.encode(k.sign(payload.as_bytes()).to_bytes());
        serde_json::json!({"payload": payload, "signature": signature})
    }

    struct Fx {
        release: SigningKey,
        command: CompositeSigner,
        v2: trapd_sig::Verifier,
    }

    fn fx(policy: VerifierPolicy) -> Fx {
        let command =
            CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[31; 32]))]).unwrap();
        let mut trust = TrustStore::new();
        trust.insert(
            command
                .trusted_key([Context::UpdateDirective], None)
                .unwrap(),
        );
        let identity = Identity {
            agent_id: "agent-1".into(),
            project_id: Some("proj-1".into()),
            ..Identity::default()
        };
        Fx {
            release: SigningKey::from_bytes(&[32; 32]),
            command,
            v2: trapd_sig::Verifier::new(trust, policy, identity),
        }
    }

    fn offer(f: &Fx, agent: &str, issued_at: i64) -> UpdateOffer {
        let env = f
            .command
            .sign(
                Context::UpdateDirective,
                Scope::agent("proj-1", agent),
                issued_at,
                None,
                &serde_json::json!({"release": release_blob(&f.release)}),
            )
            .unwrap();
        serde_json::from_value(serde_json::to_value(env).unwrap()).unwrap()
    }

    fn run(f: &Fx, o: &UpdateOffer, last: i64, now: i64) -> Result<VerifiedUpdate, Reject> {
        let rk = f.release.verifying_key();
        let ck_bytes: [u8; 32] = f
            .command
            .trusted_key([Context::UpdateDirective], None)
            .unwrap()
            .public_key(SigAlg::Ed25519)
            .unwrap()
            .try_into()
            .unwrap();
        let ck = VerifyingKey::from_bytes(&ck_bytes).unwrap();
        verify_offer(
            o,
            &VerifyContext {
                release_key: &rk,
                command_key: &ck,
                agent_id: "agent-1",
                current_version: "0.4.4",
                os: "linux",
                arch: "x86_64",
                last_issued_at: last,
                v2: Some(&f.v2),
                now,
                chain: None,
            },
        )
    }

    const NOW: i64 = 1_765_000_000;

    #[test]
    fn v2_directive_with_v1_release_is_accepted() {
        let f = fx(VerifierPolicy::production_default());
        let o = offer(&f, "agent-1", NOW);
        assert!(matches!(o, UpdateOffer::V2(_)));
        let v = run(&f, &o, NOW - 1, NOW).unwrap();
        assert_eq!(v.version, "0.5.0");
        assert_eq!(v.issued_at, NOW);
        // The staged form round-trips to the same variant.
        let staged: UpdateOffer =
            serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
        assert!(matches!(staged, UpdateOffer::V2(_)));
    }

    #[test]
    fn v2_directive_replay_and_other_agent_are_refused() {
        let f = fx(VerifierPolicy::production_default());
        assert_eq!(
            run(&f, &offer(&f, "agent-1", NOW), NOW, NOW),
            Err(Reject::Replay)
        );
        assert_eq!(
            run(&f, &offer(&f, "agent-2", NOW), NOW - 1, NOW),
            Err(Reject::WrongRecipient)
        );
    }

    #[test]
    fn expired_v2_directive_verifies_at_its_claimed_issue_time_for_recovery() {
        let f = fx(VerifierPolicy::production_default());
        let env = f
            .command
            .sign(
                Context::UpdateDirective,
                Scope::agent("proj-1", "agent-1"),
                NOW,
                Some(NOW + 600),
                &serde_json::json!({"release": release_blob(&f.release)}),
            )
            .unwrap();
        let o: UpdateOffer = serde_json::from_value(serde_json::to_value(env).unwrap()).unwrap();
        let later = NOW + 3600;
        // A fresh acceptance after expiry is refused ...
        assert_eq!(
            run(&f, &o, NOW - 1, later),
            Err(Reject::Envelope("expired"))
        );
        // ... recovery re-verifies at the claimed issue time instead.
        assert_eq!(o.claimed_issued_at(), Some(NOW));
        assert!(run(&f, &o, NOW - 1, o.claimed_issued_at().unwrap()).is_ok());
        // A v1 directive has no claimed time (it never expires).
        let v1 = UpdateOffer::V1(SignedBlob {
            payload: "{}".into(),
            signature: String::new(),
        });
        assert_eq!(v1.claimed_issued_at(), None);
    }

    #[test]
    fn v2_directive_without_verifier_is_refused() {
        let f = fx(VerifierPolicy::production_default());
        let o = offer(&f, "agent-1", NOW);
        let rk = f.release.verifying_key();
        let ck = SigningKey::from_bytes(&[31; 32]).verifying_key();
        let r = verify_offer(
            &o,
            &VerifyContext {
                release_key: &rk,
                command_key: &ck,
                agent_id: "agent-1",
                current_version: "0.4.4",
                os: "linux",
                arch: "x86_64",
                last_issued_at: 0,
                v2: None,
                now: NOW,
                chain: None,
            },
        );
        assert_eq!(r, Err(Reject::Envelope("no_v2_verifier")));
    }

    #[test]
    fn legacy_v1_directive_refused_when_policy_says_so() {
        let mut policy = VerifierPolicy::production_default();
        policy.accept_legacy_v1 = false;
        let f = fx(policy);
        let payload = serde_json::json!({
            "agent_id": "agent-1", "issued_at": NOW, "release": release_blob(&f.release),
        })
        .to_string();
        let k = SigningKey::from_bytes(&[31; 32]);
        let o = UpdateOffer::V1(SignedBlob {
            signature: STANDARD.encode(k.sign(payload.as_bytes()).to_bytes()),
            payload,
        });
        assert_eq!(run(&f, &o, 0, NOW), Err(Reject::LegacyRefused));
    }
}
