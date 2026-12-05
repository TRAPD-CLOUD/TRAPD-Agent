//! Differential and known-answer tests for the primitive verifiers (plan
//! phase 5.4).
//!
//! * **Wycheproof** (C2SP, `tests/vectors/wycheproof/`): every Ed25519 case and
//!   every ML-DSA-65 verify case with an empty context string (the only
//!   context the envelope uses) must match the expected verdict exactly.
//! * **OpenSSL >= 3.5** (independent ML-DSA and Ed25519 implementation): when
//!   `TRAPD_OPENSSL` names an `openssl` binary, signatures made by OpenSSL must
//!   verify here, signatures made here must verify in OpenSSL, and OpenSSL must
//!   reach the same verdict as aws-lc-rs / ed25519-dalek on the Wycheproof
//!   cases. CI sets `TRAPD_OPENSSL` and `TRAPD_REQUIRE_OPENSSL=1`; locally the
//!   test is skipped without it.
//!
//! The library has no RustCrypto ML-DSA path (aws-lc-rs is the only ML-DSA
//! implementation); RustCrypto is used for Ed25519 (`ed25519-dalek`) and
//! SLH-DSA (`slh-dsa`, covered by the golden vectors).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::{Ed25519Signer, MlDsaSigner, PartSigner, SigAlg};

#[derive(Deserialize)]
struct File {
    #[serde(rename = "testGroups")]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "publicKey")]
    public_key: serde_json::Value,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    #[serde(rename = "tcId")]
    id: u64,
    msg: String,
    sig: String,
    result: String,
    #[serde(default)]
    ctx: Option<String>,
}

/// (public key, message, signature, expected verdict, tcId). `None` =
/// Wycheproof "acceptable": implementation-defined, compared only against
/// OpenSSL, never against a fixed answer.
type Vector = (Vec<u8>, Vec<u8>, Vec<u8>, Option<bool>, u64);

fn vectors(file: &str, alg: SigAlg) -> Vec<Vector> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/wycheproof")
        .join(file);
    let f: File = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut out = Vec::new();
    for g in f.groups {
        // Ed25519 groups carry {"pk": hex}; ML-DSA groups a hex string.
        let pk = match &g.public_key {
            serde_json::Value::String(s) => s.clone(),
            v => v["pk"].as_str().unwrap().to_string(),
        };
        let pk = hex::decode(pk).unwrap();
        for t in g.tests {
            if t.ctx.as_deref().is_some_and(|c| !c.is_empty()) {
                continue;
            }
            let expect = match t.result.as_str() {
                "valid" => Some(true),
                "invalid" => Some(false),
                "acceptable" => None,
                r => panic!("{alg:?} tc {}: result {r}", t.id),
            };
            out.push((
                pk.clone(),
                hex::decode(&t.msg).unwrap(),
                hex::decode(&t.sig).unwrap(),
                expect,
                t.id,
            ));
        }
    }
    out
}

fn wycheproof(alg: SigAlg) -> Vec<Vector> {
    match alg {
        SigAlg::Ed25519 => vectors("ed25519_test.json", alg),
        SigAlg::MlDsa65 => vectors("mldsa_65_verify_test.json", alg),
        _ => unreachable!(),
    }
}

#[test]
fn wycheproof_ed25519_and_ml_dsa_65() {
    for (alg, min_cases) in [(SigAlg::Ed25519, 140), (SigAlg::MlDsa65, 150)] {
        let cases = wycheproof(alg);
        assert!(cases.len() >= min_cases, "{alg:?}: {} cases", cases.len());
        let (mut valid, mut invalid) = (0, 0);
        for (pk, msg, sig, expect, id) in &cases {
            let Some(expect) = expect else { continue };
            let got = alg.verify(pk, msg, sig).is_ok();
            assert_eq!(got, *expect, "{alg:?} Wycheproof tc {id}");
            if *expect {
                valid += 1
            } else {
                invalid += 1
            }
        }
        assert!(valid > 0 && invalid > 0, "{alg:?}: {valid}/{invalid}");
    }
}

// ── OpenSSL >= 3.5 ──────────────────────────────────────────────────────────

const ED25519_SPKI: &str = "302a300506032b6570032100";
const ML_DSA_65_SPKI: &str = "308207b2300b0609608648016503040312038207a100";

fn spki(alg: SigAlg, pk: &[u8]) -> Vec<u8> {
    let prefix = match alg {
        SigAlg::Ed25519 => ED25519_SPKI,
        SigAlg::MlDsa65 => ML_DSA_65_SPKI,
        _ => unreachable!(),
    };
    let mut der = hex::decode(prefix).unwrap();
    der.extend_from_slice(pk);
    der
}

fn openssl_name(alg: SigAlg) -> &'static str {
    match alg {
        SigAlg::Ed25519 => "ED25519",
        SigAlg::MlDsa65 => "ML-DSA-65",
        _ => unreachable!(),
    }
}

struct Ossl {
    bin: PathBuf,
    dir: PathBuf,
}

impl Ossl {
    fn find() -> Option<Self> {
        let bin = std::env::var_os("TRAPD_OPENSSL").map(PathBuf::from);
        let required = std::env::var("TRAPD_REQUIRE_OPENSSL").is_ok_and(|v| v == "1");
        let Some(bin) = bin else {
            assert!(
                !required,
                "TRAPD_REQUIRE_OPENSSL=1 but TRAPD_OPENSSL is unset"
            );
            eprintln!("skipping OpenSSL differential test: TRAPD_OPENSSL unset");
            return None;
        };
        let out = Command::new(&bin).arg("version").output().unwrap();
        let version = String::from_utf8_lossy(&out.stdout).to_string();
        let ok = version
            .split_whitespace()
            .nth(1)
            .and_then(|v| {
                let mut p = v.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
                Some((p.next()?, p.next()?))
            })
            .is_some_and(|mv| mv >= (3, 5));
        assert!(ok, "OpenSSL >= 3.5 required, got {version}");
        let dir = std::env::temp_dir().join(format!("trapd-sig-ossl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Ossl { bin, dir })
    }

    fn run(&self, args: &[&str]) -> bool {
        Command::new(&self.bin)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
            .status
            .success()
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        let p = self.dir.join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn verify(&self, alg: SigAlg, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let pk = self.write("pub.der", &spki(alg, pk));
        let msg = self.write("msg.bin", msg);
        let sig = self.write("sig.bin", sig);
        self.run(&[
            "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", &pk, "-rawin", "-in",
            &msg, "-sigfile", &sig,
        ])
    }

    /// New OpenSSL key pair: (raw public key, private key PEM path).
    fn keygen(&self, alg: SigAlg) -> (Vec<u8>, String) {
        let key = self.dir.join("key.pem").to_string_lossy().into_owned();
        assert!(self.run(&["genpkey", "-algorithm", openssl_name(alg), "-out", &key]));
        let der = self.dir.join("pub.der").to_string_lossy().into_owned();
        assert!(self.run(&["pkey", "-in", &key, "-pubout", "-outform", "DER", "-out", &der]));
        let der = std::fs::read(&der).unwrap();
        let pk = der[der.len() - alg.public_key_len()..].to_vec();
        assert_eq!(spki(alg, &pk), der, "{alg:?} SPKI layout");
        (pk, key)
    }

    fn sign(&self, key: &str, msg: &[u8]) -> Vec<u8> {
        let msg = self.write("msg.bin", msg);
        let sig = self.dir.join("sig.bin").to_string_lossy().into_owned();
        assert!(self.run(&["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", &msg, "-out", &sig]));
        std::fs::read(sig).unwrap()
    }
}

impl Drop for Ossl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn openssl_3_5_differential() {
    let Some(ossl) = Ossl::find() else {
        return;
    };
    // No empty message: the `openssl pkeyutl -rawin` CLI cannot read an
    // empty input file ("Could not allocate 0 bytes"). Empty messages are
    // covered by the Wycheproof known-answer test above.
    let messages: Vec<Vec<u8>> = vec![
        b"trapd-sig/v2\0trapd/cmd/v1\0".to_vec(),
        (0..=255u8).collect(),
        vec![0xa5; 70_000],
    ];
    for alg in [SigAlg::Ed25519, SigAlg::MlDsa65] {
        // OpenSSL signs, we verify (and reject a flipped bit).
        let (pk, key) = ossl.keygen(alg);
        for msg in &messages {
            let mut sig = ossl.sign(&key, msg);
            assert!(alg.verify(&pk, msg, &sig).is_ok(), "{alg:?}: OpenSSL sig");
            sig[7] ^= 1;
            assert!(alg.verify(&pk, msg, &sig).is_err(), "{alg:?}: tampered");
        }
        // We sign, OpenSSL verifies.
        let ours: Box<dyn PartSigner> = match alg {
            SigAlg::Ed25519 => Box::new(Ed25519Signer::from_seed(&[42; 32])),
            _ => Box::new(MlDsaSigner::from_seed(alg, &[42; 32]).unwrap()),
        };
        for msg in &messages {
            let sig = ours.sign(msg).unwrap();
            assert!(
                ossl.verify(alg, &ours.public_key(), msg, &sig),
                "{alg:?}: OpenSSL rejected our signature"
            );
        }
        // Same verdict as OpenSSL on every Wycheproof case with a well-formed
        // key (OpenSSL cannot even load a malformed SPKI; we reject those too).
        for (pk, msg, sig, expect, id) in wycheproof(alg) {
            if pk.len() != alg.public_key_len() || msg.is_empty() {
                continue;
            }
            let ours = alg.verify(&pk, &msg, &sig).is_ok();
            let theirs = ossl.verify(alg, &pk, &msg, &sig);
            if expect.is_some() {
                assert_eq!(ours, theirs, "{alg:?} Wycheproof tc {id}: verdicts differ");
            } else {
                // "acceptable" cases (e.g. small-order Ed25519 keys): we may be
                // stricter than OpenSSL (`verify_strict`), never more lenient.
                assert!(!ours || theirs, "{alg:?} Wycheproof tc {id}: more lenient");
            }
        }
    }
}
