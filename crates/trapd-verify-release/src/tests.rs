//! Dev keys only, derived from fixed seeds inside the tests.

use super::*;
use std::path::PathBuf;
use std::sync::OnceLock;

use trapd_sig::{
    CompositeSigner, Context, DelegatedKey, Delegation, Ed25519Signer, MlDsaSigner, PublicKeyPart,
    Role, Scope, SigAlg, SlhDsaSigner,
};

const NOW: i64 = 1_765_000_000;
const DAY: i64 = 86_400;
const BINARY: &[u8] = b"agent binary bytes";
const EBPF: &[u8] = b"ebpf object bytes";

fn root_signer() -> CompositeSigner {
    CompositeSigner::new(vec![
        Box::new(SlhDsaSigner::from_seeds(&[1; 24], &[2; 24], &[3; 24])),
        Box::new(Ed25519Signer::from_seed(&[4; 32])),
    ])
    .unwrap()
}

fn release_signer() -> CompositeSigner {
    CompositeSigner::new(vec![
        Box::new(Ed25519Signer::from_seed(&[7; 32])),
        Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[8; 32]).unwrap()),
    ])
    .unwrap()
}

fn parts(s: &CompositeSigner, ctx: Context) -> Vec<PublicKeyPart> {
    let k = s.trusted_key([ctx], None).unwrap();
    k.algorithms()
        .map(|a| PublicKeyPart::new(a, k.public_key(a).unwrap()))
        .collect()
}

fn root_set() -> RootSet {
    let k = root_signer()
        .trusted_key([Context::Delegation], None)
        .unwrap();
    RootSet::from_keys(vec![k
        .algorithms()
        .map(|a| (a, k.public_key(a).unwrap().to_vec()))
        .collect()])
    .unwrap()
}

fn delegation(epoch: u64, days: i64) -> SignedEnvelope {
    let expires = NOW + days * DAY;
    let d = Delegation {
        cell: None,
        epoch,
        release_policy_epoch: 0,
        keys: vec![DelegatedKey {
            role: Role::Release,
            parts: parts(&release_signer(), Context::Release),
            not_after: expires,
        }],
    };
    root_signer()
        .sign(Context::Delegation, Scope::global(), NOW, Some(expires), &d)
        .unwrap()
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn statement() -> serde_json::Value {
    let base = "https://updates.trapd.de/agent/releases/v1.2.3/";
    serde_json::json!({
        "arch": "x86_64", "os": "linux", "version": "1.2.3",
        "url": format!("{base}trapd-agent-linux-x86_64"),
        "sha256": sha(BINARY), "size": BINARY.len(),
        "ebpf": {"url": format!("{base}trapd-agent-exec"), "sha256": sha(EBPF), "size": EBPF.len()},
    })
}

fn bundle_with(delegation: SignedEnvelope, statement: &serde_json::Value) -> ReleaseBundle {
    ReleaseBundle {
        delegation,
        statement: release_signer()
            .sign(Context::Release, Scope::global(), NOW, None, statement)
            .unwrap(),
    }
}

/// SLH-DSA signing is slow; the good bundle is shared.
fn good_bundle() -> &'static ReleaseBundle {
    static B: OnceLock<ReleaseBundle> = OnceLock::new();
    B.get_or_init(|| bundle_with(delegation(3, 365), &statement()))
}

struct Files {
    dir: PathBuf,
    bin: PathBuf,
    ebpf: PathBuf,
}

impl Files {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("trapd-verify-release-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bin"), BINARY).unwrap();
        std::fs::write(dir.join("ebpf"), EBPF).unwrap();
        Files {
            bin: dir.join("bin"),
            ebpf: dir.join("ebpf"),
            dir,
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn installer_expect() -> Expect {
    Expect {
        version: Some("1.2.3".into()),
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        asset_name: Some("trapd-agent-linux-x86_64".into()),
        ebpf_asset_name: Some("trapd-agent-exec".into()),
    }
}

fn request<'a>(root: &'a RootSet, bundle: &'a ReleaseBundle, f: &'a Files) -> Request<'a> {
    Request {
        root,
        bundle,
        delegation: None,
        now: NOW + 60,
        min_delegation_epoch: 0,
        artifact: Some(&f.bin),
        ebpf_artifact: Some(&f.ebpf),
        expect: installer_expect(),
    }
}

#[test]
fn valid_bundle_and_artifacts_verify() {
    let root = root_set();
    let f = Files::new("valid");
    let r = verify(&request(&root, good_bundle(), &f)).unwrap();
    assert_eq!(r.version, "1.2.3");
    assert_eq!(r.delegation_epoch, 3);
    assert_eq!(r.root_key_id, root.key_ids()[0]);
    assert!(r.artifact_verified && r.ebpf_verified);
    assert_eq!(r.sha256, sha(BINARY));
}

#[test]
fn expired_delegation_is_refused() {
    let root = root_set();
    let f = Files::new("expired");
    let mut req = request(&root, good_bundle(), &f);
    req.now = NOW + 366 * DAY;
    let e = verify(&req).unwrap_err();
    assert_eq!(e.exit_code(), 10, "{e}");
}

#[test]
fn root_signature_with_one_part_is_refused() {
    let root = root_set();
    let f = Files::new("onepart");
    for drop in [SigAlg::SlhDsaShake192s, SigAlg::Ed25519] {
        let mut b = good_bundle().clone();
        b.delegation.sigs.retain(|s| s.alg != u64::from(drop.id()));
        assert_eq!(b.delegation.sigs.len(), 1);
        let e = verify(&request(&root, &b, &f)).unwrap_err();
        assert_eq!(e.exit_code(), 10, "{drop}: {e}");
    }
}

#[test]
fn release_statement_with_one_part_is_refused() {
    let root = root_set();
    let f = Files::new("relpart");
    let mut b = good_bundle().clone();
    b.statement
        .sigs
        .retain(|s| s.alg != u64::from(SigAlg::MlDsa65.id()));
    let e = verify(&request(&root, &b, &f)).unwrap_err();
    assert_eq!(e.exit_code(), 10, "{e}");
}

#[test]
fn wrong_artifact_hash_or_size_is_refused() {
    let root = root_set();
    let f = Files::new("hash");
    // Same size, different bytes.
    let mut tampered = BINARY.to_vec();
    tampered[0] ^= 1;
    std::fs::write(&f.bin, &tampered).unwrap();
    let e = verify(&request(&root, good_bundle(), &f)).unwrap_err();
    assert_eq!((e.exit_code(), e.code()), (12, "artifact_mismatch"));
    // Appended bytes.
    std::fs::write(&f.bin, [BINARY, b"x"].concat()).unwrap();
    assert_eq!(
        verify(&request(&root, good_bundle(), &f))
            .unwrap_err()
            .exit_code(),
        12
    );
    // eBPF companion is checked too.
    std::fs::write(&f.bin, BINARY).unwrap();
    std::fs::write(&f.ebpf, b"other ebpf object").unwrap();
    assert_eq!(
        verify(&request(&root, good_bundle(), &f))
            .unwrap_err()
            .exit_code(),
        12
    );
}

#[test]
fn delegation_epoch_downgrade_is_refused() {
    let root = root_set();
    let f = Files::new("epoch");
    let mut req = request(&root, good_bundle(), &f);
    req.min_delegation_epoch = 3;
    verify(&req).unwrap();
    req.min_delegation_epoch = 4;
    let e = verify(&req).unwrap_err();
    assert_eq!((e.exit_code(), e.code()), (10, "epoch_downgrade"));
}

#[test]
fn statement_expectations_are_enforced() {
    let root = root_set();
    let f = Files::new("expect");
    for change in [
        |e: &mut Expect| e.version = Some("1.2.4".into()),
        |e: &mut Expect| e.os = Some("windows".into()),
        |e: &mut Expect| e.arch = Some("aarch64".into()),
        |e: &mut Expect| e.asset_name = Some("trapd-update.sh".into()),
        |e: &mut Expect| e.ebpf_asset_name = Some("other".into()),
    ] {
        let mut req = request(&root, good_bundle(), &f);
        change(&mut req.expect);
        assert_eq!(verify(&req).unwrap_err().exit_code(), 11);
    }
}

#[test]
fn artifact_url_must_belong_to_the_signed_version() {
    let root = root_set();
    let f = Files::new("url");
    let mut st = statement();
    st["url"] = "https://updates.trapd.de/agent/releases/v1.2.2/trapd-agent-linux-x86_64".into();
    let b = bundle_with(good_bundle().delegation.clone(), &st);
    let mut req = request(&root, &b, &f);
    req.expect = Expect::default();
    assert_eq!(verify(&req).unwrap_err().exit_code(), 11);
}

#[test]
fn foreign_root_or_delegation_override_is_refused() {
    let f = Files::new("foreign");
    // A root set that does not contain the signing root.
    let other = CompositeSigner::new(vec![
        Box::new(SlhDsaSigner::from_seeds(&[9; 24], &[9; 24], &[9; 24])),
        Box::new(Ed25519Signer::from_seed(&[9; 32])),
    ])
    .unwrap();
    let k = other.trusted_key([Context::Delegation], None).unwrap();
    let other_root = RootSet::from_keys(vec![k
        .algorithms()
        .map(|a| (a, k.public_key(a).unwrap().to_vec()))
        .collect()])
    .unwrap();
    assert_eq!(
        verify(&request(&other_root, good_bundle(), &f))
            .unwrap_err()
            .exit_code(),
        10
    );
    // An override delegation is held to the same root and epoch rules.
    let root = root_set();
    let older = delegation(1, 30);
    let mut req = request(&root, good_bundle(), &f);
    req.delegation = Some(&older);
    verify(&req).unwrap();
    req.min_delegation_epoch = 2;
    assert_eq!(verify(&req).unwrap_err().code(), "epoch_downgrade");
}

#[test]
fn root_set_selection() {
    let dev = root_set().to_json();
    // The compiled set is empty until the ceremony: nothing to verify against.
    if parse_root_set(COMPILED_ROOT_SET.as_bytes())
        .unwrap()
        .is_empty()
    {
        assert!(matches!(
            select_root_set(None, None),
            Err(Failure::NoRootSet)
        ));
        let s = select_root_set(None, Some(dev.as_bytes())).unwrap();
        assert_eq!(s.key_ids(), root_set().key_ids());
    } else {
        // A compiled root wins over the fallback file.
        let s = select_root_set(None, Some(dev.as_bytes())).unwrap();
        assert_ne!(s.key_ids(), root_set().key_ids());
    }
    let s = select_root_set(Some(dev.as_bytes()), None).unwrap();
    assert_eq!(s.key_ids(), root_set().key_ids());
    let empty = r#"{"format":"trapd/root-set/v1","keys":[]}"#;
    assert!(matches!(
        select_root_set(Some(empty.as_bytes()), None),
        Err(Failure::NoRootSet)
    ));
    assert_eq!(
        select_root_set(Some(b"{}"), None).unwrap_err().exit_code(),
        3
    );
}
