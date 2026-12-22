//! Policy and trust wire contract: shared vectors and negative tests.
//!
//! `policy-trust-vectors.json` is language-neutral and shared with the backend
//! repository, which keeps a byte-identical copy. ML-DSA signatures are
//! randomised, so regenerating changes the file in both repositories:
//! `cargo test -p trapd-sig --features slh-dsa-sign --test policy_trust -- --ignored regenerate`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use trapd_sig::policy_trust::*;
use trapd_sig::*;

const INST: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";
const TENANT: &str = "5c1d2e3f-1111-4222-8333-944455556666";
const AGENT: &str = "agent_vector";
const PROJECT: &str = "7d0c3c5e-2222-4333-8444-955566667777";
const NOW: i64 = 1_767_225_600;
const TIME_NONCE: &str = "00112233445566778899aabbccddeeff";
const RECOVERY_NONCE: &str = "ffeeddccbbaa99887766554433221100";
const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
const COUNTER: u64 = 42;

#[derive(Serialize, Deserialize)]
struct Canonical {
    name: String,
    /// JSON text, not a JSON value: a parser would lose `1.0` or key order.
    json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    canonical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct TimeVector {
    key: Vec<PublicKeyPart>,
    outstanding_nonce: String,
    envelope: SignedEnvelope,
    server_time: i64,
}

#[derive(Serialize, Deserialize)]
struct RecoveryVector {
    root: Vec<PublicKeyPart>,
    accepted: PolicyStatement,
    counter: u64,
    challenge: StoredChallenge,
    message: RecoveryMessage,
    recovery_key_id: String,
}

#[derive(Serialize, Deserialize)]
struct Vectors {
    v: u64,
    note: String,
    installation_id: String,
    tenant_id: String,
    agent_id: String,
    project_id: String,
    canonical: Vec<Canonical>,
    /// Values without a canonical form; both sides must refuse them.
    refused: Vec<Canonical>,
    time: TimeVector,
    recovery: RecoveryVector,
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/policy-trust-vectors.json")
}

fn load() -> Vectors {
    serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap()
}

fn identity() -> Identity {
    Identity {
        agent_id: AGENT.into(),
        project_id: Some(PROJECT.into()),
        ..Default::default()
    }
}

fn b64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

fn key(parts: &[PublicKeyPart], contexts: &[Context]) -> TrustedKey {
    let parts = parts
        .iter()
        .map(|p| (SigAlg::from_id(p.alg).unwrap(), b64(&p.pk)))
        .collect();
    TrustedKey::new(parts, contexts.iter().copied(), None).unwrap()
}

fn root_set(parts: &[PublicKeyPart]) -> RootSet {
    RootSet::from_keys(vec![parts
        .iter()
        .map(|p| (SigAlg::from_id(p.alg).unwrap(), b64(&p.pk)))
        .collect()])
    .unwrap()
}

fn accepted() -> PolicyStatement {
    PolicyStatement {
        v: 1,
        installation_id: INST.into(),
        tenant_id: TENANT.into(),
        agent_id: AGENT.into(),
        control_epoch: 1,
        revision: 7,
        membership_epoch: 1,
        trust_generation: 1,
        content_sha256: content_sha256(&json!({})).unwrap(),
    }
}

fn challenge() -> StoredChallenge {
    StoredChallenge {
        counter: COUNTER,
        value: CHALLENGE.into(),
        action: RecoveryAction::RaiseTrustGeneration {
            new_trust_generation: 2,
        },
    }
}

// ── The committed vectors ───────────────────────────────────────────────────

#[test]
fn vectors_canonical_hashes() {
    let v = load();
    assert!(v.canonical.len() >= 6 && v.refused.len() >= 6);
    for c in &v.canonical {
        let value: Value = serde_json::from_str(&c.json).unwrap();
        assert_eq!(
            Some(canonical_text(&value).unwrap()),
            c.canonical,
            "{}",
            c.name
        );
        assert_eq!(
            Some(content_sha256(&value).unwrap()),
            c.sha256,
            "{}",
            c.name
        );
    }
    for c in &v.refused {
        let value: Value = serde_json::from_str(&c.json).unwrap();
        assert!(content_sha256(&value).is_err(), "{}", c.name);
    }
}

#[test]
fn vectors_signed_time() {
    let v = load();
    for policy in [
        VerifierPolicy::production_default(),
        VerifierPolicy::hybrid_control(2),
    ] {
        let mut trust = TrustStore::new();
        trust.insert(key(&v.time.key, &[Context::Time]));
        let verifier = Verifier::new(trust, policy, identity());
        let t = verify_time(
            &v.time.envelope,
            &verifier,
            &v.installation_id,
            &v.time.outstanding_nonce,
        )
        .unwrap();
        assert_eq!(t.server_time, v.time.server_time);
    }
}

#[test]
fn vectors_recovery() {
    let v = load();
    let r = &v.recovery;
    let id = identity();
    let state = RecoveryState {
        identity: &id,
        accepted: &r.accepted,
        counter: r.counter,
        open_challenge: Some(&r.challenge),
        delegation: None,
        time: RecoveryTime::default(),
    };
    let ok = verify_recovery(
        &r.message,
        &root_set(&r.root),
        &VerifierPolicy::hybrid_control(2),
        &state,
    )
    .unwrap();
    assert!(ok.offline);
    assert_eq!(ok.action, r.challenge.action);
    assert_eq!(ok.delegation.key_id, r.recovery_key_id);
}

// ── Signing side: regeneration and negative tests ───────────────────────────

#[cfg(feature = "slh-dsa-sign")]
mod signed {
    use super::*;

    fn root(seed: u8) -> CompositeSigner {
        let s = [seed; 24];
        CompositeSigner::new(vec![
            Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
            Box::new(Ed25519Signer::from_seed(&[seed; 32])),
        ])
        .unwrap()
    }

    fn online(seed: u8, hybrid: bool) -> CompositeSigner {
        let mut parts: Vec<Box<dyn PartSigner>> =
            vec![Box::new(Ed25519Signer::from_seed(&[seed; 32]))];
        if hybrid {
            parts.push(Box::new(
                MlDsaSigner::from_seed(SigAlg::MlDsa65, &[seed; 32]).unwrap(),
            ));
        }
        CompositeSigner::new(parts).unwrap()
    }

    fn parts(s: &CompositeSigner) -> Vec<PublicKeyPart> {
        let k = s.trusted_key([Context::Audit], None).unwrap();
        k.algorithms()
            .map(|a| PublicKeyPart::new(a, k.public_key(a).unwrap()))
            .collect()
    }

    fn scope() -> Scope {
        Scope::agent(PROJECT, AGENT)
    }

    /// Agent target without a project, as an offline operator signs it.
    fn unscoped(agent: &str) -> Scope {
        Scope {
            project_id: None,
            ..Scope::agent(PROJECT, agent)
        }
    }

    fn time_payload() -> Value {
        json!({"v":1,"installation_id":INST,"agent_id":AGENT,"nonce":TIME_NONCE,"server_time":NOW})
    }

    fn sign_time(s: &CompositeSigner, scope: Scope, p: &Value) -> SignedEnvelope {
        s.sign(Context::Time, scope, NOW, None, p).unwrap()
    }

    fn delegation_payload(key: &CompositeSigner) -> Value {
        json!({"v":1,"role":"agent_recovery","installation_id":INST,"tenant_id":TENANT,
               "epoch":3,"not_before":NOW,"not_after":NOW + 90 * 86_400,
               "purposes":["deisolate","raise_trust_generation"],"key":parts(key)})
    }

    fn sign_delegation(root: &CompositeSigner, p: &Value) -> SignedEnvelope {
        root.sign(
            Context::RecoveryDelegation,
            Scope::global(),
            p["not_before"].as_i64().unwrap(),
            p["not_after"].as_i64(),
            p,
        )
        .unwrap()
    }

    fn authorization_payload() -> Value {
        json!({"v":1,"installation_id":INST,"tenant_id":TENANT,"agent_id":AGENT,
               "control_epoch":1,"membership_epoch":1,"trust_generation":1,
               "nonce":RECOVERY_NONCE,"action":"raise_trust_generation","target":AGENT,
               "parameters":{"new_trust_generation":2},
               "issued_at":NOW + 10,"expires_at":NOW + 910,
               "challenge":{"counter":COUNTER,"value":CHALLENGE}})
    }

    fn sign_authorization(s: &CompositeSigner, p: &Value) -> SignedEnvelope {
        s.sign(
            Context::Recovery,
            unscoped(AGENT),
            p["issued_at"].as_i64().unwrap(),
            p["expires_at"].as_i64(),
            p,
        )
        .unwrap()
    }

    #[test]
    #[ignore = "rewrites the committed vectors shared with the backend repository"]
    fn regenerate() {
        let case = |name: &str, text: &str| {
            let value: Value = serde_json::from_str(text).unwrap();
            Canonical {
                name: name.into(),
                json: text.into(),
                canonical: canonical_text(&value).ok(),
                sha256: content_sha256(&value).ok(),
            }
        };
        let control = online(3, true);
        let recovery = online(4, true);
        let root = root(1);
        let v = Vectors {
            v: 1,
            note: "Generated by crates/trapd-sig/tests/policy_trust.rs in TRAPD-Agent; the backend keeps a byte-identical copy. Fixed test seeds, never real keys. `json` is JSON text and must be parsed by the implementation under test.".into(),
            installation_id: INST.into(),
            tenant_id: TENANT.into(),
            agent_id: AGENT.into(),
            project_id: PROJECT.into(),
            canonical: vec![
                case("empty object", "{}"),
                case("key order is byte order", r#"{"b":1,"a":2,"B":3,"_":4,"a1":5,"10":6,"9":7,"":8}"#),
                case("whitespace is dropped", "{ \"a\" : [ 1 , 2 ] ,\n\t\"b\" : { } }"),
                case("nesting", r#"{"z":{"y":[{"b":[],"a":{}},[null,true,false]]},"a":[[["x"]]]}"#),
                case("short escapes", r#"{"s":"\" \\ \/ \b \f \n \r \t"}"#),
                case("control characters", r#"{"s":"\u0000\u0001\u001F\u007f"}"#),
                case("non-ASCII strings stay raw", "{\"s\":\"Zürich \\u00e9 日本 \\ud83d\\ude00 \\u2028\\u2029\"}"),
                case("html is not escaped", r#"{"s":"<script>&'</script>"}"#),
                case("integer limits", r#"{"max":9007199254740991,"min":-9007199254740991,"neg":-1,"zero":0}"#),
            ],
            refused: vec![
                case("fraction", r#"{"n":0.5}"#),
                case("integral fraction", r#"{"n":1.0}"#),
                case("exponent", r#"{"n":1e2}"#),
                case("negative zero", r#"{"n":-0}"#),
                case("above 2^53-1", r#"{"n":9007199254740992}"#),
                case("below -(2^53-1)", r#"{"n":[-9007199254740992]}"#),
                case("beyond 64 bit", r#"{"n":18446744073709551616}"#),
                case("non-ASCII key", r#"{"a":{"\u00fc":1}}"#),
            ],
            time: TimeVector {
                key: parts(&control),
                outstanding_nonce: TIME_NONCE.into(),
                envelope: sign_time(&control, scope(), &time_payload()),
                server_time: NOW,
            },
            recovery: RecoveryVector {
                root: parts(&root),
                accepted: accepted(),
                counter: COUNTER,
                challenge: challenge(),
                recovery_key_id: recovery
                    .trusted_key([Context::Recovery], None)
                    .unwrap()
                    .key_id()
                    .to_string(),
                message: RecoveryMessage {
                    delegation: sign_delegation(&root, &delegation_payload(&recovery)),
                    authorization: sign_authorization(&recovery, &authorization_payload()),
                },
            },
        };
        let mut text = serde_json::to_string_pretty(&v).unwrap();
        text.push('\n');
        std::fs::write(path(), text).unwrap();
    }

    fn time_verifier(s: &CompositeSigner, policy: VerifierPolicy) -> Verifier {
        let mut trust = TrustStore::new();
        trust.insert(
            s.trusted_key([Context::Time, Context::Command], None)
                .unwrap(),
        );
        Verifier::new(trust, policy, identity())
    }

    #[test]
    fn time_works_with_ed25519_only_and_follows_the_hybrid_floor() {
        let classic = online(3, false);
        let env = sign_time(&classic, scope(), &time_payload());
        let v = time_verifier(&classic, VerifierPolicy::production_default());
        assert_eq!(
            verify_time(&env, &v, INST, TIME_NONCE).unwrap().server_time,
            NOW
        );

        let hybrid = online(3, true);
        let v2 = time_verifier(&hybrid, VerifierPolicy::hybrid_control(2));
        let full = sign_time(&hybrid, scope(), &time_payload());
        assert!(verify_time(&full, &v2, INST, TIME_NONCE).is_ok());
        let mut stripped = full.clone();
        stripped
            .sigs
            .retain(|s| s.alg == u64::from(SigAlg::Ed25519.id()));
        assert_eq!(
            verify_time(&stripped, &v2, INST, TIME_NONCE),
            Err(Error::MissingSignature(SigAlg::MlDsa65))
        );
    }

    #[test]
    fn foreign_forged_and_replayed_time_is_refused() {
        let s = online(3, false);
        let v = time_verifier(&s, VerifierPolicy::production_default());
        let good = sign_time(&s, scope(), &time_payload());
        // Another request's nonce, i.e. a replay or an unsolicited response.
        assert!(verify_time(&good, &v, INST, RECOVERY_NONCE).is_err());
        assert!(verify_time(&good, &v, TENANT, TIME_NONCE).is_err());
        assert!(verify_time(
            &sign_time(&online(9, false), scope(), &time_payload()),
            &v,
            INST,
            TIME_NONCE
        )
        .is_err());
        for sc in [
            Scope::agent(PROJECT, "agent_other"),
            Scope::agent("other", AGENT),
            unscoped(AGENT),
            Scope::global(),
        ] {
            assert!(
                verify_time(&sign_time(&s, sc, &time_payload()), &v, INST, TIME_NONCE).is_err()
            );
        }
        for (k, val) in [
            ("agent_id", json!("agent_other")),
            ("installation_id", json!(TENANT)),
            ("server_time", json!(-1)),
            ("server_time", json!(1.5)),
            ("nonce", json!("AABB")),
            ("v", json!(2)),
            ("extra", json!(true)),
        ] {
            let mut p = time_payload();
            p[k] = val;
            assert!(
                verify_time(&sign_time(&s, scope(), &p), &v, INST, TIME_NONCE).is_err(),
                "{k}"
            );
        }
        // The same payload signed for another purpose.
        let cmd = s
            .sign(
                Context::Command,
                scope(),
                NOW,
                Some(NOW + 60),
                &time_payload(),
            )
            .unwrap();
        assert!(verify_time(&cmd, &v, INST, TIME_NONCE).is_err());
        let mut tampered = good;
        tampered.protected.replace_range(8..9, "A");
        assert!(verify_time(&tampered, &v, INST, TIME_NONCE).is_err());
    }

    struct Fixture {
        root: CompositeSigner,
        key: CompositeSigner,
        set: RootSet,
    }

    impl Fixture {
        fn new() -> Self {
            let root = root(1);
            Fixture {
                set: root_set(&parts(&root)),
                key: online(4, true),
                root,
            }
        }
        fn message(&self, d: &Value, a: &Value) -> RecoveryMessage {
            RecoveryMessage {
                delegation: sign_delegation(&self.root, d),
                authorization: sign_authorization(&self.key, a),
            }
        }
        fn check(
            &self,
            msg: &RecoveryMessage,
            f: impl FnOnce(&mut RecoveryState<'_>),
        ) -> Result<VerifiedRecovery, RecoveryRefusal> {
            self.check_known(msg, None, f)
        }
        fn check_known(
            &self,
            msg: &RecoveryMessage,
            delegation: Option<&AcceptedDelegation>,
            f: impl FnOnce(&mut RecoveryState<'_>),
        ) -> Result<VerifiedRecovery, RecoveryRefusal> {
            let (id, acc, ch) = (identity(), accepted(), challenge());
            let mut state = RecoveryState {
                identity: &id,
                accepted: &acc,
                counter: COUNTER,
                open_challenge: Some(&ch),
                delegation,
                time: RecoveryTime::default(),
            };
            f(&mut state);
            verify_recovery(
                msg,
                &self.set,
                &VerifierPolicy::production_default(),
                &state,
            )
        }
    }

    fn online_payload() -> Value {
        let mut a = authorization_payload();
        a.as_object_mut().unwrap().remove("challenge");
        a
    }

    fn fresh(at: i64) -> RecoveryTime {
        RecoveryTime {
            effective: at,
            lower_bound: Some(at),
            fresh_signed: Some(at),
        }
    }

    #[test]
    fn offline_recovery_is_bound_to_the_stored_challenge() {
        let f = Fixture::new();
        let msg = f.message(&delegation_payload(&f.key), &authorization_payload());
        let ok = f.check(&msg, |_| {}).unwrap();
        assert!(ok.offline);
        assert_eq!(ok.delegation.epoch, 3);
        // Its expiry is not evaluated: the bound may be far past it.
        assert!(f.check(&msg, |s| s.time = fresh(NOW + 86_400)).is_ok());
        // No challenge, or a later consumption moved the counter.
        assert_eq!(
            f.check(&msg, |s| s.open_challenge = None),
            Err(RecoveryRefusal::Challenge)
        );
        assert_eq!(
            f.check(&msg, |s| s.counter += 1),
            Err(RecoveryRefusal::Challenge)
        );
        let other = StoredChallenge {
            action: RecoveryAction::Deisolate {},
            ..challenge()
        };
        let (id, acc) = (identity(), accepted());
        let state = RecoveryState {
            identity: &id,
            accepted: &acc,
            counter: COUNTER,
            open_challenge: Some(&other),
            delegation: None,
            time: RecoveryTime::default(),
        };
        assert_eq!(
            verify_recovery(&msg, &f.set, &VerifierPolicy::production_default(), &state),
            Err(RecoveryRefusal::Challenge)
        );
        // A delegation the lower bound proves to be over stays over.
        assert_eq!(
            f.check(&msg, |s| s.time = fresh(NOW + 91 * 86_400)),
            Err(RecoveryRefusal::DelegationValidity)
        );
    }

    #[test]
    fn online_recovery_needs_a_newer_signed_time() {
        let f = Fixture::new();
        let msg = f.message(&delegation_payload(&f.key), &online_payload());
        assert!(!f.check(&msg, |s| s.time = fresh(NOW + 11)).unwrap().offline);
        for (time, want) in [
            // A wall clock alone never suffices.
            (
                RecoveryTime {
                    effective: NOW + 20,
                    lower_bound: None,
                    fresh_signed: None,
                },
                RecoveryRefusal::TimeUncertain,
            ),
            (fresh(NOW + 10), RecoveryRefusal::TimeUncertain),
            (fresh(NOW + 910), RecoveryRefusal::Expired),
            (
                fresh(NOW + 90 * 86_400),
                RecoveryRefusal::DelegationValidity,
            ),
        ] {
            assert_eq!(f.check(&msg, |s| s.time = time), Err(want));
        }
    }

    #[test]
    fn delegation_epochs_only_go_up_and_bind_their_key() {
        let f = Fixture::new();
        let msg = f.message(&delegation_payload(&f.key), &authorization_payload());
        let own = f.check(&msg, |_| {}).unwrap().delegation;
        assert!(f.check_known(&msg, Some(&own), |_| {}).is_ok());
        let higher = AcceptedDelegation {
            epoch: 4,
            key_id: own.key_id.clone(),
        };
        assert_eq!(
            f.check_known(&msg, Some(&higher), |_| {}),
            Err(RecoveryRefusal::DelegationEpoch)
        );
        let another = AcceptedDelegation {
            epoch: 3,
            key_id: "00".repeat(32),
        };
        let err = f.check_known(&msg, Some(&another), |_| {}).unwrap_err();
        assert_eq!(err.code(), "trust_conflict");
    }

    #[test]
    fn altered_delegations_are_refused() {
        let f = Fixture::new();
        let a = authorization_payload();
        for (k, val) in [
            ("role", json!("control")),
            ("v", json!(2)),
            ("extra", json!(1)),
            ("installation_id", json!(TENANT)),
            ("tenant_id", json!(INST)),
            ("epoch", json!(0)),
            ("purposes", json!([])),
            ("purposes", json!(["deisolate"])),
            ("purposes", json!(["deisolate", "deisolate"])),
            ("purposes", json!(["run_script"])),
            ("not_after", json!(NOW + 90 * 86_400 + 1)),
            ("not_before", json!(NOW + 11)),
            ("key", json!([])),
        ] {
            let mut d = delegation_payload(&f.key);
            d[k] = val;
            assert!(f.check(&f.message(&d, &a), |_| {}).is_err(), "{k}");
        }
        let d = delegation_payload(&f.key);
        // Another root, and a key the delegation does not name.
        let good = f.message(&d, &a);
        let mut msg = good.clone();
        msg.delegation = sign_delegation(&root(2), &d);
        assert!(f.check(&msg, |_| {}).is_err());
        let mut msg = good.clone();
        msg.authorization = sign_authorization(&online(9, true), &a);
        assert!(f.check(&msg, |_| {}).is_err());
        // Stripping a root or a recovery signature, under the default policy.
        for alg in [SigAlg::SlhDsaShake192s, SigAlg::Ed25519] {
            let mut msg = good.clone();
            msg.delegation.sigs.retain(|s| s.alg != u64::from(alg.id()));
            assert!(f.check(&msg, |_| {}).is_err());
        }
        let mut msg = good.clone();
        msg.authorization
            .sigs
            .retain(|s| s.alg == u64::from(SigAlg::Ed25519.id()));
        assert_eq!(
            f.check(&msg, |_| {}),
            Err(RecoveryRefusal::Envelope(Error::MissingSignature(
                SigAlg::MlDsa65
            )))
        );
        // Envelope and payload must state the same window.
        let mut msg = good.clone();
        msg.delegation = f
            .root
            .sign(
                Context::RecoveryDelegation,
                Scope::global(),
                NOW,
                Some(NOW + 60),
                &d,
            )
            .unwrap();
        assert!(f.check(&msg, |_| {}).is_err());
    }

    #[test]
    fn an_ed25519_recovery_key_is_refused_once_the_control_floor_is_hybrid() {
        let f = Fixture {
            key: online(4, false),
            ..Fixture::new()
        };
        let msg = f.message(&delegation_payload(&f.key), &authorization_payload());
        assert!(f.check(&msg, |_| {}).is_ok());
        let (id, acc, ch) = (identity(), accepted(), challenge());
        let state = RecoveryState {
            identity: &id,
            accepted: &acc,
            counter: COUNTER,
            open_challenge: Some(&ch),
            delegation: None,
            time: RecoveryTime::default(),
        };
        assert_eq!(
            verify_recovery(&msg, &f.set, &VerifierPolicy::hybrid_control(2), &state),
            Err(RecoveryRefusal::Envelope(Error::PolicyUnsatisfiable(
                SigAlg::MlDsa65
            )))
        );
    }

    #[test]
    fn altered_authorizations_are_refused() {
        let f = Fixture::new();
        let d = sign_delegation(&f.root, &delegation_payload(&f.key));
        for (k, val, want) in [
            ("installation_id", json!(TENANT), "recovery_scope_mismatch"),
            ("tenant_id", json!(INST), "recovery_scope_mismatch"),
            ("agent_id", json!("agent_other"), "recovery_scope_mismatch"),
            ("target", json!("agent_other"), "recovery_scope_mismatch"),
            ("control_epoch", json!(2), "rejected_epoch_mismatch"),
            ("membership_epoch", json!(2), "rejected_epoch_mismatch"),
            ("trust_generation", json!(2), "rejected_trust_generation"),
            (
                "parameters",
                json!({"new_trust_generation": 3}),
                "recovery_parameters_invalid",
            ),
            (
                "parameters",
                json!({"new_trust_generation": 1}),
                "recovery_parameters_invalid",
            ),
            (
                "parameters",
                json!({"new_trust_generation": 2, "x": 1}),
                "recovery_parameters_invalid",
            ),
            ("parameters", json!([2]), "recovery_parameters_invalid"),
            ("action", json!("deisolate"), "recovery_parameters_invalid"),
            ("action", json!("run_script"), "malformed"),
            ("nonce", json!("short"), "malformed"),
            ("extra", json!(1), "malformed"),
            (
                "challenge",
                json!({"counter": 41, "value": CHALLENGE}),
                "recovery_challenge_mismatch",
            ),
            (
                "challenge",
                json!({"counter": 42, "value": TIME_NONCE}),
                "recovery_challenge_mismatch",
            ),
        ] {
            let mut a = authorization_payload();
            a[k] = val;
            let msg = RecoveryMessage {
                delegation: d.clone(),
                authorization: sign_authorization(&f.key, &a),
            };
            assert_eq!(f.check(&msg, |_| {}).unwrap_err().code(), want, "{k}");
        }
        // Longer than 15 minutes, and a scope naming another agent.
        let mut a = authorization_payload();
        a["expires_at"] = json!(NOW + 911);
        let msg = RecoveryMessage {
            delegation: d.clone(),
            authorization: sign_authorization(&f.key, &a),
        };
        assert!(f.check(&msg, |_| {}).is_err());
        let a = authorization_payload();
        let msg = RecoveryMessage {
            delegation: d,
            authorization: f
                .key
                .sign(
                    Context::Recovery,
                    unscoped("agent_other"),
                    NOW + 10,
                    Some(NOW + 910),
                    &a,
                )
                .unwrap(),
        };
        assert!(f.check(&msg, |_| {}).is_err());
    }
}
