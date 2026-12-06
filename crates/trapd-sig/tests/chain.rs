//! Root -> delegation -> release chain (plan phase 4).
#![cfg(feature = "slh-dsa-sign")]

use serde_json::json;
use trapd_sig::*;

const NOW: i64 = 1_765_000_000;
const DAY: i64 = 86_400;

fn root_signer(seed: u8, ed_seed: u8) -> CompositeSigner {
    let s = [seed; 24];
    CompositeSigner::new(vec![
        Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
        Box::new(Ed25519Signer::from_seed(&[ed_seed; 32])),
    ])
    .unwrap()
}

fn release_signer(seed: u8) -> CompositeSigner {
    CompositeSigner::new(vec![
        Box::new(Ed25519Signer::from_seed(&[seed; 32])),
        Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[seed; 32]).unwrap()),
    ])
    .unwrap()
}

fn root_set(signer: &CompositeSigner) -> RootSet {
    let k = signer.trusted_key([Context::Delegation], None).unwrap();
    RootSet::from_keys(vec![k
        .algorithms()
        .map(|a| (a, k.public_key(a).unwrap().to_vec()))
        .collect()])
    .unwrap()
}

fn parts(signer: &CompositeSigner) -> Vec<PublicKeyPart> {
    let k = signer.trusted_key([Context::Release], None).unwrap();
    k.algorithms()
        .map(|a| PublicKeyPart::new(a, k.public_key(a).unwrap()))
        .collect()
}

fn delegation(rel: &CompositeSigner, epoch: u64, rpe: u64) -> Delegation {
    Delegation {
        cell: None,
        epoch,
        release_policy_epoch: rpe,
        keys: vec![DelegatedKey {
            role: Role::Release,
            parts: parts(rel),
            not_after: NOW + 365 * DAY,
        }],
    }
}

fn sign_delegation(root: &CompositeSigner, d: &Delegation, iat: i64, exp: i64) -> SignedEnvelope {
    root.sign(Context::Delegation, Scope::global(), iat, Some(exp), d)
        .unwrap()
}

fn statement(rel: &CompositeSigner) -> SignedEnvelope {
    rel.sign(
        Context::Release,
        Scope::global(),
        NOW,
        None,
        &json!({"version": "0.9.0"}),
    )
    .unwrap()
}

#[test]
fn full_chain_verifies() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let bundle = ReleaseBundle {
        delegation: sign_delegation(&root, &delegation(&rel, 1, 1), NOW, NOW + 300 * DAY),
        statement: statement(&rel),
    };
    let set = root_set(&root);
    let (v, d) = verify_release_bundle(&bundle, &set, NOW, 0).unwrap();
    assert_eq!(v.payload["version"], "0.9.0");
    assert_eq!(d.delegation.release_policy_epoch, 1);
    // Root set JSON round trip.
    assert_eq!(RootSet::from_json(set.to_json().as_bytes()).unwrap(), set);
}

#[test]
fn expired_delegation_is_refused() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let bundle = ReleaseBundle {
        delegation: sign_delegation(&root, &delegation(&rel, 1, 0), NOW - 40 * DAY, NOW - DAY),
        statement: statement(&rel),
    };
    assert_eq!(
        verify_release_bundle(&bundle, &root_set(&root), NOW, 0).unwrap_err(),
        Error::Expired
    );
}

#[test]
fn delegation_without_expiry_or_too_long_is_refused() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let set = root_set(&root);
    let d = delegation(&rel, 1, 0);
    let none = root
        .sign(Context::Delegation, Scope::global(), NOW, None, &d)
        .unwrap();
    assert_eq!(
        verify_delegation(&none, &set, None, NOW, 0).unwrap_err(),
        Error::LifetimeTooLong
    );
    let long = sign_delegation(&root, &d, NOW, NOW + 500 * DAY);
    assert_eq!(
        verify_delegation(&long, &set, None, NOW, 0).unwrap_err(),
        Error::LifetimeTooLong
    );
}

#[test]
fn root_signature_with_only_one_valid_part_is_refused() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let set = root_set(&root);
    let good = sign_delegation(&root, &delegation(&rel, 1, 0), NOW, NOW + DAY);
    for alg in [SigAlg::SlhDsaShake192s, SigAlg::Ed25519] {
        // Corrupt one part.
        let mut bad = good.clone();
        let part = bad
            .sigs
            .iter_mut()
            .find(|p| p.alg == u64::from(alg.id()))
            .unwrap();
        let mut raw =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &part.sig).unwrap();
        raw[10] ^= 1;
        part.sig = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
        assert_eq!(
            verify_delegation(&bad, &set, None, NOW, 0).unwrap_err(),
            Error::BadSignature(alg)
        );
        // Drop one part.
        let mut missing = good.clone();
        missing.sigs.retain(|p| p.alg != u64::from(alg.id()));
        assert_eq!(
            verify_delegation(&missing, &set, None, NOW, 0).unwrap_err(),
            Error::MissingSignature(alg)
        );
    }
}

#[test]
fn delegation_epoch_downgrade_is_refused() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let env = sign_delegation(&root, &delegation(&rel, 2, 0), NOW, NOW + DAY);
    assert!(matches!(
        verify_delegation(&env, &root_set(&root), None, NOW, 3),
        Err(Error::EpochDowngrade {
            offered: 2,
            current: 3
        })
    ));
}

#[test]
fn wrong_root_and_wrong_cell_are_refused() {
    let root = root_signer(1, 2);
    let other = root_signer(5, 6);
    let rel = release_signer(3);
    let env = sign_delegation(&root, &delegation(&rel, 1, 0), NOW, NOW + DAY);
    assert_eq!(
        verify_delegation(&env, &root_set(&other), None, NOW, 0).unwrap_err(),
        Error::UnknownKey
    );
    assert!(matches!(
        verify_delegation(&env, &root_set(&root), Some("eu-1"), NOW, 0),
        Err(Error::ScopeMismatch(_))
    ));
    assert_eq!(
        verify_delegation(&env, &RootSet::default(), None, NOW, 0).unwrap_err(),
        Error::UnknownKey
    );
}

#[test]
fn global_delegation_cannot_delegate_control_keys() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let mut d = delegation(&rel, 1, 0);
    d.keys[0].role = Role::Control;
    let env = sign_delegation(&root, &d, NOW, NOW + DAY);
    assert!(matches!(
        verify_delegation(&env, &root_set(&root), None, NOW, 0),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn release_statement_must_be_hybrid_and_under_delegated_key() {
    let root = root_signer(1, 2);
    let rel = release_signer(3);
    let rogue = release_signer(9);
    let set = root_set(&root);
    let deleg = sign_delegation(&root, &delegation(&rel, 1, 0), NOW, NOW + DAY);
    let bundle = ReleaseBundle {
        delegation: deleg.clone(),
        statement: statement(&rogue),
    };
    assert_eq!(
        verify_release_bundle(&bundle, &set, NOW, 0).unwrap_err(),
        Error::UnknownKey
    );
    // Ed25519-only key listed in the delegation: policy needs ML-DSA-65 too.
    let ed_only = CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[4; 32]))]).unwrap();
    let d = sign_delegation(&root, &delegation(&ed_only, 1, 0), NOW, NOW + DAY);
    let bundle = ReleaseBundle {
        delegation: d,
        statement: statement(&ed_only),
    };
    assert!(verify_release_bundle(&bundle, &set, NOW, 0).is_err());
    // The root key itself cannot sign a release.
    let bundle = ReleaseBundle {
        delegation: deleg,
        statement: root
            .sign(Context::Release, Scope::global(), NOW, None, &json!({}))
            .unwrap(),
    };
    assert!(verify_release_bundle(&bundle, &set, NOW, 0).is_err());
}

#[test]
fn root_set_rejects_non_d1_keys() {
    let ed = Ed25519Signer::from_seed(&[1; 32]);
    assert!(RootSet::from_keys(vec![vec![(SigAlg::Ed25519, ed.public_key())]]).is_err());
    assert!(
        RootSet::from_json(br#"{"format":"trapd/root-set/v1","keys":[]}"#)
            .unwrap()
            .is_empty()
    );
    assert!(RootSet::from_json(br#"{"format":"x","keys":[]}"#).is_err());
}

#[test]
fn detached_signing_matches_composite_signer() {
    let root = root_signer(1, 2);
    let env = sign_delegation(&root, &delegation(&release_signer(3), 1, 0), NOW, NOW + DAY);
    let protected =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.protected).unwrap();
    let msg = signing_input(Context::Delegation, &env.key_id, &protected);
    let s = [1u8; 24];
    let slh = SlhDsaSigner::from_seeds(&s, &s, &s);
    let ed = Ed25519Signer::from_seed(&[2; 32]);
    let rebuilt = SignedEnvelope::from_detached(
        env.key_id.clone(),
        &protected,
        vec![
            (SigAlg::SlhDsaShake192s, slh.sign(&msg).unwrap()),
            (SigAlg::Ed25519, ed.sign(&msg).unwrap()),
        ],
    );
    verify_delegation(&rebuilt, &root_set(&root), None, NOW, 0).unwrap();
}
