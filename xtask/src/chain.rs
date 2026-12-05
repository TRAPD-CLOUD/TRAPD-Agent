//! Phase-4 release chain tooling: v2 release bundles, the offline delegation
//! ceremony (`delegation-request` / `delegation-assemble`), dev roots for test
//! environments, and `verify-release`, the customer-side verifier.
//!
//! Production root private keys never touch this code: the ceremony signs the
//! bytes `delegation-request` writes with OpenSSL >= 3.5 on an air-gapped
//! machine (deploy/ROOT-CEREMONY.md), and `delegation-assemble` only joins the
//! detached signatures and verifies the result.

use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trapd_sig::{
    CompositeSigner, Context, DelegatedKey, Delegation, Ed25519Signer, MlDsaSigner, Protected,
    PublicKeyPart, ReleaseBundle, Role, RootSet, Scope, SigAlg, SignedEnvelope, SlhDsaSigner,
    ENVELOPE_VERSION,
};

/// Secret of a v2 release key (`RELEASE_SIGNING_KEY_V2`): JSON with base64
/// 32-byte seeds. The Ed25519 half also signs `binary.sig`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseKeySecret {
    pub ed25519: String,
    pub ml_dsa_65: String,
}

fn seed32(b64: &str, what: &str) -> Result<[u8; 32], String> {
    STANDARD
        .decode(b64.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{what} must be base64 of exactly 32 bytes"))
}

pub struct ReleaseKeyV2 {
    pub ed25519: ed25519_dalek::SigningKey,
    pub signer: CompositeSigner,
}

pub fn release_key_v2(secret_json: &str) -> Result<ReleaseKeyV2, String> {
    let s: ReleaseKeySecret = serde_json::from_str(secret_json).map_err(|_| {
        "RELEASE_SIGNING_KEY_V2 must be {\"ed25519\":…,\"ml_dsa_65\":…}".to_string()
    })?;
    let ed = seed32(&s.ed25519, "ed25519")?;
    let ml = seed32(&s.ml_dsa_65, "ml_dsa_65")?;
    let signer = CompositeSigner::new(vec![
        Box::new(Ed25519Signer::from_seed(&ed)),
        Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &ml).map_err(|e| e.to_string())?),
    ])
    .map_err(|e| e.to_string())?;
    Ok(ReleaseKeyV2 {
        ed25519: ed25519_dalek::SigningKey::from_bytes(&ed),
        signer,
    })
}

/// Public parts of a composite signer as wire `PublicKeyPart`s.
pub fn public_parts(signer: &CompositeSigner, ctx: Context) -> Vec<PublicKeyPart> {
    let k = signer.trusted_key([ctx], None).expect("own key");
    k.algorithms()
        .map(|a| PublicKeyPart::new(a, k.public_key(a).expect("listed")))
        .collect()
}

/// Generate a fresh v2 release key. Returns (secret JSON, public parts JSON).
pub fn keygen_v2() -> Result<(String, String), String> {
    let mut ed = [0u8; 32];
    let mut ml = [0u8; 32];
    getrandom::fill(&mut ed).map_err(|e| e.to_string())?;
    getrandom::fill(&mut ml).map_err(|e| e.to_string())?;
    let secret = serde_json::to_string(&ReleaseKeySecret {
        ed25519: STANDARD.encode(ed),
        ml_dsa_65: STANDARD.encode(ml),
    })
    .map_err(|e| e.to_string())?;
    let key = release_key_v2(&secret)?;
    let public = serde_json::to_string(&public_parts(&key.signer, Context::Release))
        .map_err(|e| e.to_string())?;
    Ok((secret, public))
}

/// Sign a release statement (JSON string from `release::statement`) as a v2
/// bundle under `delegation`.
pub fn sign_bundle(
    key: &ReleaseKeyV2,
    statement: &str,
    delegation: SignedEnvelope,
    issued_at: i64,
) -> Result<ReleaseBundle, String> {
    let payload: serde_json::Value = serde_json::from_str(statement).map_err(|e| e.to_string())?;
    let statement = key
        .signer
        .sign(Context::Release, Scope::global(), issued_at, None, &payload)
        .map_err(|e| e.to_string())?;
    Ok(ReleaseBundle {
        delegation,
        statement,
    })
}

/// Inputs of one delegation.
pub struct DelegationSpec {
    pub cell: Option<String>,
    pub epoch: u64,
    pub release_policy_epoch: u64,
    pub keys: Vec<(Role, Vec<PublicKeyPart>)>,
    pub issued_at: i64,
    pub days: i64,
}

/// Build the exact protected bytes of a delegation for the root key `root_key_id`.
pub fn delegation_protected(spec: &DelegationSpec, root_key_id: &str) -> Result<Vec<u8>, String> {
    if spec.days <= 0 || spec.days * 86_400 > trapd_sig::MAX_DELEGATION_LIFETIME_SECS {
        return Err(format!(
            "delegation lifetime must be 1..={} days",
            trapd_sig::MAX_DELEGATION_LIFETIME_SECS / 86_400
        ));
    }
    let expires_at = spec.issued_at + spec.days * 86_400;
    let d = Delegation {
        cell: spec.cell.clone(),
        epoch: spec.epoch,
        release_policy_epoch: spec.release_policy_epoch,
        keys: spec
            .keys
            .iter()
            .map(|(role, parts)| DelegatedKey {
                role: *role,
                parts: parts.clone(),
                not_after: expires_at,
            })
            .collect(),
    };
    let mut scope = Scope::global();
    scope.cell = spec.cell.clone();
    let protected = Protected {
        v: ENVELOPE_VERSION,
        context: Context::Delegation,
        key_id: root_key_id.to_string(),
        scope,
        issued_at: spec.issued_at,
        expires_at: Some(expires_at),
        payload: serde_json::to_value(&d).map_err(|e| e.to_string())?,
    };
    serde_json::to_vec(&protected).map_err(|e| e.to_string())
}

/// Join detached root signatures and verify the result against the root set.
pub fn assemble_delegation(
    root: &RootSet,
    root_key_id: &str,
    protected: &[u8],
    slh_sig: Vec<u8>,
    ed_sig: Vec<u8>,
) -> Result<SignedEnvelope, String> {
    let env = SignedEnvelope::from_detached(
        root_key_id.to_string(),
        protected,
        vec![
            (SigAlg::SlhDsaShake192s, slh_sig),
            (SigAlg::Ed25519, ed_sig),
        ],
    );
    let p: Protected = serde_json::from_slice(protected).map_err(|e| e.to_string())?;
    let cell = p.scope.cell.clone();
    trapd_sig::verify_delegation(&env, root, cell.as_deref(), p.issued_at, 0)
        .map_err(|e| format!("assembled delegation does not verify: {e}"))?;
    Ok(env)
}

/// Dev root: random SLH-DSA + Ed25519 seeds. **Test environments only.**
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevRootSecret {
    pub warning: String,
    pub slh_sk_seed: String,
    pub slh_sk_prf: String,
    pub slh_pk_seed: String,
    pub ed25519: String,
}

pub fn dev_root_signer(s: &DevRootSecret) -> Result<CompositeSigner, String> {
    let d24 = |b: &str| -> Result<[u8; 24], String> {
        STANDARD
            .decode(b)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| "dev root seed must be 24 bytes".to_string())
    };
    CompositeSigner::new(vec![
        Box::new(SlhDsaSigner::from_seeds(
            &d24(&s.slh_sk_seed)?,
            &d24(&s.slh_sk_prf)?,
            &d24(&s.slh_pk_seed)?,
        )),
        Box::new(Ed25519Signer::from_seed(&seed32(&s.ed25519, "ed25519")?)),
    ])
    .map_err(|e| e.to_string())
}

pub fn root_set_of(signer: &CompositeSigner) -> Result<RootSet, String> {
    let k = signer
        .trusted_key([Context::Delegation], None)
        .map_err(|e| e.to_string())?;
    RootSet::from_keys(vec![k
        .algorithms()
        .map(|a| (a, k.public_key(a).expect("listed").to_vec()))
        .collect()])
    .map_err(|e| e.to_string())
}

pub fn dev_root() -> Result<(DevRootSecret, RootSet), String> {
    let mut r = [0u8; 24 * 3 + 32];
    getrandom::fill(&mut r).map_err(|e| e.to_string())?;
    let s = DevRootSecret {
        warning: "DEV/TEST ROOT ONLY - never pin in a production build".into(),
        slh_sk_seed: STANDARD.encode(&r[..24]),
        slh_sk_prf: STANDARD.encode(&r[24..48]),
        slh_pk_seed: STANDARD.encode(&r[48..72]),
        ed25519: STANDARD.encode(&r[72..]),
    };
    let set = root_set_of(&dev_root_signer(&s)?)?;
    Ok((s, set))
}

/// Sign a delegation with a dev root (test environments).
pub fn dev_delegation(s: &DevRootSecret, spec: &DelegationSpec) -> Result<SignedEnvelope, String> {
    let signer = dev_root_signer(s)?;
    let root = root_set_of(&signer)?;
    let key_id = root.key_ids()[0].clone();
    let protected = delegation_protected(spec, &key_id)?;
    let env = signer
        .sign_protected_bytes(Context::Delegation, &protected)
        .map_err(|e| e.to_string())?;
    Ok(env)
}

/// Report of `verify-release`.
#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub root_key_id: String,
    pub delegation_epoch: u64,
    pub delegation_expires_at: i64,
    pub release_policy_epoch: u64,
    pub release_key_id: String,
    pub statement: serde_json::Value,
    pub artifact_sha256_ok: Option<bool>,
}

/// Customer-side verification: root set -> delegation -> release statement,
/// and optionally the artifact's SHA-256 and size against the statement.
pub fn verify_release(
    root: &RootSet,
    bundle: &ReleaseBundle,
    now: i64,
    artifact: Option<&Path>,
) -> Result<VerifyReport, String> {
    let (v, d) = trapd_sig::verify_release_bundle(bundle, root, now, 0)
        .map_err(|e| format!("release chain does not verify: {e} ({})", e.code()))?;
    let artifact_sha256_ok = match artifact {
        None => None,
        Some(p) => {
            let bytes = std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
            Some(
                v.payload["sha256"].as_str() == Some(&hex::encode(Sha256::digest(&bytes)))
                    && v.payload["size"].as_u64() == Some(bytes.len() as u64),
            )
        }
    };
    Ok(VerifyReport {
        root_key_id: d.root_key_id.clone(),
        delegation_epoch: d.delegation.epoch,
        delegation_expires_at: d.expires_at,
        release_policy_epoch: d.delegation.release_policy_epoch,
        release_key_id: v.key_id.clone(),
        statement: v.payload.clone(),
        artifact_sha256_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_sig::PartSigner;

    const NOW: i64 = 1_765_000_000;

    fn release_key() -> ReleaseKeyV2 {
        release_key_v2(
            &serde_json::json!({
                "ed25519": STANDARD.encode([7u8; 32]),
                "ml_dsa_65": STANDARD.encode([8u8; 32]),
            })
            .to_string(),
        )
        .unwrap()
    }

    fn fixed_dev_root() -> DevRootSecret {
        DevRootSecret {
            warning: String::new(),
            slh_sk_seed: STANDARD.encode([1u8; 24]),
            slh_sk_prf: STANDARD.encode([2u8; 24]),
            slh_pk_seed: STANDARD.encode([3u8; 24]),
            ed25519: STANDARD.encode([4u8; 32]),
        }
    }

    fn spec(key: &ReleaseKeyV2) -> DelegationSpec {
        DelegationSpec {
            cell: None,
            epoch: 1,
            release_policy_epoch: 0,
            keys: vec![(Role::Release, public_parts(&key.signer, Context::Release))],
            issued_at: NOW,
            days: 365,
        }
    }

    #[test]
    fn dev_root_bundle_verifies_end_to_end() {
        let key = release_key();
        let root_secret = fixed_dev_root();
        let root = root_set_of(&dev_root_signer(&root_secret).unwrap()).unwrap();
        let deleg = dev_delegation(&root_secret, &spec(&key)).unwrap();
        let bundle = sign_bundle(
            &key,
            r#"{"version":"0.9.0","sha256":"aa","size":1}"#,
            deleg,
            NOW,
        )
        .unwrap();
        let r = verify_release(&root, &bundle, NOW + 10, None).unwrap();
        assert_eq!(r.statement["version"], "0.9.0");
        assert_eq!(r.delegation_epoch, 1);
        // After the delegation expired the customer verifier refuses it.
        assert!(verify_release(&root, &bundle, NOW + 400 * 86_400, None).is_err());
    }

    #[test]
    fn detached_assembly_matches_offline_signing() {
        let key = release_key();
        let root_secret = fixed_dev_root();
        let signer = dev_root_signer(&root_secret).unwrap();
        let root = root_set_of(&signer).unwrap();
        let key_id = root.key_ids()[0].clone();
        let protected = delegation_protected(&spec(&key), &key_id).unwrap();
        let msg = trapd_sig::signing_input(Context::Delegation, &key_id, &protected);
        let slh = SlhDsaSigner::from_seeds(&[1; 24], &[2; 24], &[3; 24]);
        let ed = Ed25519Signer::from_seed(&[4; 32]);
        let env = assemble_delegation(
            &root,
            &key_id,
            &protected,
            slh.sign(&msg).unwrap(),
            ed.sign(&msg).unwrap(),
        )
        .unwrap();
        trapd_sig::verify_delegation(&env, &root, None, NOW, 0).unwrap();
        // A wrong part is refused at assembly time.
        assert!(assemble_delegation(
            &root,
            &key_id,
            &protected,
            slh.sign(&msg).unwrap(),
            ed.sign(b"other").unwrap()
        )
        .is_err());
    }

    #[test]
    fn delegation_lifetime_is_bounded() {
        let key = release_key();
        let mut s = spec(&key);
        s.days = 401;
        assert!(delegation_protected(&s, "k1-00").is_err());
        s.days = 0;
        assert!(delegation_protected(&s, "k1-00").is_err());
    }

    #[test]
    fn artifact_digest_is_checked() {
        let key = release_key();
        let root_secret = fixed_dev_root();
        let root = root_set_of(&dev_root_signer(&root_secret).unwrap()).unwrap();
        let deleg = dev_delegation(&root_secret, &spec(&key)).unwrap();
        let art = std::env::temp_dir().join(format!("xtask-art-{}", std::process::id()));
        std::fs::write(&art, b"binary").unwrap();
        let st = serde_json::json!({
            "sha256": hex::encode(Sha256::digest(b"binary")), "size": 6, "version": "1.0.0"
        })
        .to_string();
        let bundle = sign_bundle(&key, &st, deleg, NOW).unwrap();
        let ok = verify_release(&root, &bundle, NOW, Some(&art)).unwrap();
        assert_eq!(ok.artifact_sha256_ok, Some(true));
        std::fs::write(&art, b"tampered").unwrap();
        let bad = verify_release(&root, &bundle, NOW, Some(&art)).unwrap();
        assert_eq!(bad.artifact_sha256_ok, Some(false));
        let _ = std::fs::remove_file(&art);
    }
}
