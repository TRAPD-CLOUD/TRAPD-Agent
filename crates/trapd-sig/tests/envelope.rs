//! Behaviour and golden-vector tests for the v2 envelope.
//!
//! `tests/vectors/golden.json` is language-neutral: every case lists the
//! trusted keys, the verifier identity, the policy name, `now`, the envelope
//! and the expected outcome (`"ok"` or an [`Error::code`]). A TypeScript or
//! OpenSSL-based verifier can replay the same file. Regenerate with
//! `cargo test -p trapd-sig --test envelope -- --ignored regenerate`.

use std::path::PathBuf;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use trapd_sig::*;

// ── deterministic test keys ─────────────────────────────────────────────────

fn ed(seed: u8) -> Box<dyn PartSigner> {
    Box::new(Ed25519Signer::from_seed(&[seed; 32]))
}

fn ml65(seed: u8) -> Box<dyn PartSigner> {
    Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[seed; 32]).unwrap())
}

fn ml87(seed: u8) -> Box<dyn PartSigner> {
    Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa87, &[seed; 32]).unwrap())
}

/// Test-only SLH-DSA signer: the library verifies SLH-DSA but never signs it
/// (the root is signed offline with OpenSSL >= 3.5).
struct SlhTestSigner(slh_dsa::SigningKey<slh_dsa::Shake192s>);

impl SlhTestSigner {
    fn new(seed: u8) -> Self {
        let s = [seed; 24];
        SlhTestSigner(slh_dsa::SigningKey::slh_keygen_internal(&s, &s, &s))
    }
}

impl PartSigner for SlhTestSigner {
    fn alg(&self) -> SigAlg {
        SigAlg::SlhDsaShake192s
    }
    fn public_key(&self) -> Vec<u8> {
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Shake192s> = self.0.as_ref();
        vk.to_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self
            .0
            .try_sign_with_context(msg, b"", None)
            .map_err(|_| Error::Key("slh sign"))?;
        Ok(sig.to_bytes().to_vec())
    }
}

const NOW: i64 = 1_765_000_000;
const AGENT: &str = "agent_golden";
const PROJECT: &str = "proj-1";

fn identity() -> Identity {
    Identity {
        agent_id: AGENT.into(),
        project_id: Some(PROJECT.into()),
        tenant_id: None,
        cell: None,
        cohorts: vec!["wave-1".into()],
        policy_groups: vec!["pg-default".into()],
    }
}

fn verifier(signer: &CompositeSigner, contexts: &[Context], policy: VerifierPolicy) -> Verifier {
    let mut trust = TrustStore::new();
    trust.insert(signer.trusted_key(contexts.iter().copied(), None).unwrap());
    Verifier::new(trust, policy, identity())
}

fn cmd_payload() -> serde_json::Value {
    json!({"kind": "kill_pid", "pid": 1234})
}

fn sign_cmd(signer: &CompositeSigner) -> SignedEnvelope {
    signer
        .sign(
            Context::Command,
            Scope::agent(PROJECT, AGENT),
            NOW,
            Some(NOW + 600),
            &cmd_payload(),
        )
        .unwrap()
}

fn code(r: Result<Verified, Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

// ── behaviour ───────────────────────────────────────────────────────────────

#[test]
fn ed25519_only_production_round_trip() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command],
        VerifierPolicy::production_default(),
    );
    let ok = v.verify(&sign_cmd(&s), Context::Command, NOW).unwrap();
    assert_eq!(ok.payload, cmd_payload());
    assert_eq!(ok.algorithms, vec![SigAlg::Ed25519]);
}

#[test]
fn hybrid_round_trip_and_every_part_is_required() {
    let s = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let v = verifier(&s, &[Context::Command], VerifierPolicy::hybrid(1));
    let env = sign_cmd(&s);
    assert_eq!(code(v.verify(&env, Context::Command, NOW)), "ok");

    // Strip either part: rejected.
    for keep in [SigAlg::Ed25519, SigAlg::MlDsa65] {
        let mut e = env.clone();
        e.sigs.retain(|p| p.alg == u64::from(keep.id()));
        assert_eq!(
            code(v.verify(&e, Context::Command, NOW)),
            "missing_signature"
        );
    }
}

#[test]
fn production_policy_accepts_hybrid_envelope_but_checks_every_present_part() {
    let s = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command],
        VerifierPolicy::production_default(),
    );
    let mut env = sign_cmd(&s);
    assert_eq!(code(v.verify(&env, Context::Command, NOW)), "ok");
    // A broken optional part is still a rejection.
    let ml = env.sigs.iter_mut().find(|p| p.alg == 2).unwrap();
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(&ml.sig)
        .unwrap();
    raw[10] ^= 1;
    ml.sig = base64::engine::general_purpose::STANDARD.encode(raw);
    assert_eq!(code(v.verify(&env, Context::Command, NOW)), "bad_signature");
}

#[test]
fn ml_dsa_signing_is_randomized() {
    let s = MlDsaSigner::from_seed(SigAlg::MlDsa65, &[7; 32]).unwrap();
    assert_ne!(s.sign(b"m").unwrap(), s.sign(b"m").unwrap());
}

#[test]
fn ml_dsa_87_round_trip() {
    let s = CompositeSigner::new(vec![ed(1), ml87(3)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command],
        VerifierPolicy::production_default(),
    );
    assert_eq!(code(v.verify(&sign_cmd(&s), Context::Command, NOW)), "ok");
}

#[test]
fn signature_for_one_context_never_verifies_for_another() {
    let s = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    // Key trusted for both, so only domain separation stands in the way.
    let v = verifier(
        &s,
        &[Context::Command, Context::Config],
        VerifierPolicy::hybrid(1),
    );
    assert_eq!(
        code(v.verify(&sign_cmd(&s), Context::Config, NOW)),
        "bad_signature"
    );
}

#[test]
fn key_restricted_to_other_context_is_refused() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Release],
        VerifierPolicy::production_default(),
    );
    assert_eq!(
        code(v.verify(&sign_cmd(&s), Context::Command, NOW)),
        "key_not_allowed_for_context"
    );
}

#[test]
fn malformed_and_hostile_parts_are_rejected() {
    let s = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let v = verifier(&s, &[Context::Command], VerifierPolicy::hybrid(1));
    let env = sign_cmd(&s);

    let mut unknown = env.clone();
    unknown.sigs.push(SigPart {
        alg: 99,
        sig: "AA==".into(),
    });
    assert_eq!(
        code(v.verify(&unknown, Context::Command, NOW)),
        "unknown_algorithm"
    );

    let mut dup = env.clone();
    dup.sigs.push(dup.sigs[0].clone());
    assert_eq!(
        code(v.verify(&dup, Context::Command, NOW)),
        "duplicate_signature"
    );

    let mut trunc = env.clone();
    let ml = trunc.sigs.iter_mut().find(|p| p.alg == 2).unwrap();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&ml.sig)
        .unwrap();
    ml.sig = base64::engine::general_purpose::STANDARD.encode(&raw[..raw.len() - 1]);
    assert_eq!(
        code(v.verify(&trunc, Context::Command, NOW)),
        "bad_signature"
    );

    let mut extended = env.clone();
    let ml = extended.sigs.iter_mut().find(|p| p.alg == 2).unwrap();
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(&ml.sig)
        .unwrap();
    raw.push(0);
    ml.sig = base64::engine::general_purpose::STANDARD.encode(raw);
    assert_eq!(
        code(v.verify(&extended, Context::Command, NOW)),
        "bad_signature"
    );

    let mut many = env.clone();
    for _ in 0..4 {
        many.sigs.push(SigPart {
            alg: 1,
            sig: "AA==".into(),
        });
    }
    assert_eq!(
        code(v.verify(&many, Context::Command, NOW)),
        "too_many_signatures"
    );

    let mut tampered = env.clone();
    let mut p = base64::engine::general_purpose::STANDARD
        .decode(&tampered.protected)
        .unwrap();
    let i = p.len() - 3;
    p[i] ^= 1;
    tampered.protected = base64::engine::general_purpose::STANDARD.encode(p);
    assert_eq!(
        code(v.verify(&tampered, Context::Command, NOW)),
        "bad_signature"
    );

    let mut v3 = env.clone();
    v3.v = 3;
    assert_eq!(
        code(v.verify(&v3, Context::Command, NOW)),
        "unsupported_version"
    );

    let mut other_key = env.clone();
    other_key.key_id = "k1-00000000000000000000000000000000".into();
    assert_eq!(
        code(v.verify(&other_key, Context::Command, NOW)),
        "unknown_key"
    );

    let mut bad_id = env;
    bad_id.key_id = "a\0b".into();
    assert_eq!(code(v.verify(&bad_id, Context::Command, NOW)), "malformed");
}

#[test]
fn unknown_field_in_wire_envelope_fails_to_parse() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let mut j = serde_json::to_value(sign_cmd(&s)).unwrap();
    j["extra"] = json!(1);
    assert!(serde_json::from_value::<SignedEnvelope>(j).is_err());
}

#[test]
fn oversize_payload_is_rejected_before_verification() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let mut policy = VerifierPolicy::production_default();
    policy
        .contexts
        .get_mut(&Context::Command)
        .unwrap()
        .max_protected_bytes = 512;
    let v = verifier(&s, &[Context::Command], policy);
    let env = s
        .sign(
            Context::Command,
            Scope::agent(PROJECT, AGENT),
            NOW,
            Some(NOW + 60),
            &json!({"blob": "x".repeat(2048)}),
        )
        .unwrap();
    assert_eq!(code(v.verify(&env, Context::Command, NOW)), "too_large");
}

#[test]
fn large_configs_keep_their_v1_allowance_other_contexts_do_not() {
    // Commands allow a 1 MB honeytoken file (MAX_COMMAND_PROTECTED_BYTES).
    const { assert!(trapd_sig::MAX_COMMAND_PROTECTED_BYTES > 1_000_000 + 64 * 1024) };
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command, Context::Config],
        VerifierPolicy::production_default(),
    );
    // Just over 2 MiB: valid as a config, too large for a command.
    let big = json!({"rules": "x".repeat(2 * 1024 * 1024 + 1)});
    let config = s
        .sign(
            Context::Config,
            Scope::agent(PROJECT, AGENT),
            NOW,
            None,
            &big,
        )
        .unwrap();
    assert!(v.verify(&config, Context::Config, NOW).is_ok());
    let command = s
        .sign(
            Context::Command,
            Scope::agent(PROJECT, AGENT),
            NOW,
            Some(NOW + 60),
            &big,
        )
        .unwrap();
    assert_eq!(code(v.verify(&command, Context::Command, NOW)), "too_large");
    // A maximal v2 config still fits the agent's 4 MiB config read limit.
    let max = trapd_sig::MAX_CONFIG_PROTECTED_BYTES;
    assert!(max.div_ceil(3) * 4 + 16 * 1024 <= 4 * 1024 * 1024);
    let over = json!({"rules": "x".repeat(max)});
    let config = s
        .sign(
            Context::Config,
            Scope::agent(PROJECT, AGENT),
            NOW,
            None,
            &over,
        )
        .unwrap();
    assert_eq!(code(v.verify(&config, Context::Config, NOW)), "too_large");
}

#[test]
fn scope_is_enforced() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command, Context::Config, Context::Release],
        VerifierPolicy::production_default(),
    );
    let sign = |ctx, scope: Scope| s.sign(ctx, scope, NOW, Some(NOW + 60), &json!({})).unwrap();

    let other_agent = sign(Context::Command, Scope::agent(PROJECT, "agent_other"));
    assert_eq!(
        code(v.verify(&other_agent, Context::Command, NOW)),
        "scope_mismatch"
    );

    let other_project = sign(Context::Command, Scope::agent("proj-2", AGENT));
    assert_eq!(
        code(v.verify(&other_project, Context::Command, NOW)),
        "scope_mismatch"
    );

    let mut no_project = Scope::agent(PROJECT, AGENT);
    no_project.project_id = None;
    assert_eq!(
        code(v.verify(&sign(Context::Command, no_project), Context::Command, NOW)),
        "scope_mismatch"
    );

    // Commands may not address a group; configs may, if we are a member.
    let group = |g: &str| Scope {
        target: Target::PolicyGroup(g.into()),
        ..Scope::agent(PROJECT, AGENT)
    };
    assert_eq!(
        code(v.verify(
            &sign(Context::Command, group("pg-default")),
            Context::Command,
            NOW
        )),
        "scope_mismatch"
    );
    assert_eq!(
        code(v.verify(
            &sign(Context::Config, group("pg-default")),
            Context::Config,
            NOW
        )),
        "ok"
    );
    assert_eq!(
        code(v.verify(
            &sign(Context::Config, group("pg-other")),
            Context::Config,
            NOW
        )),
        "scope_mismatch"
    );

    // Release must be global and name no tenant.
    assert_eq!(
        code(v.verify(
            &sign(Context::Release, Scope::global()),
            Context::Release,
            NOW
        )),
        "ok"
    );
    let mut tenant_release = Scope::global();
    tenant_release.tenant_id = Some("t".into());
    assert_eq!(
        code(v.verify(
            &sign(Context::Release, tenant_release),
            Context::Release,
            NOW
        )),
        "scope_mismatch"
    );
}

#[test]
fn tenant_and_cell_are_compared_when_known_and_required_when_strict() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let mut trust = TrustStore::new();
    trust.insert(s.trusted_key([Context::Command], None).unwrap());
    let mut id = identity();
    id.tenant_id = Some("tenant-a".into());
    id.cell = Some("eu-1".into());
    let mut policy = VerifierPolicy::production_default();
    let scope = |tenant: Option<&str>, cell: Option<&str>| Scope {
        cell: cell.map(Into::into),
        tenant_id: tenant.map(Into::into),
        ..Scope::agent(PROJECT, AGENT)
    };
    let sign = |sc| {
        s.sign(Context::Command, sc, NOW, Some(NOW + 60), &json!({}))
            .unwrap()
    };

    let lax = Verifier::new(trust.clone(), policy.clone(), id.clone());
    assert_eq!(
        code(lax.verify(&sign(scope(Some("tenant-b"), None)), Context::Command, NOW)),
        "scope_mismatch"
    );
    assert_eq!(
        code(lax.verify(&sign(scope(None, Some("eu-2"))), Context::Command, NOW)),
        "scope_mismatch"
    );
    assert_eq!(
        code(lax.verify(&sign(scope(None, None)), Context::Command, NOW)),
        "ok"
    );

    policy.require_tenant_and_cell = true;
    let strict = Verifier::new(trust, policy, id);
    assert_eq!(
        code(strict.verify(&sign(scope(None, None)), Context::Command, NOW)),
        "scope_mismatch"
    );
    assert_eq!(
        code(strict.verify(
            &sign(scope(Some("tenant-a"), Some("eu-1"))),
            Context::Command,
            NOW
        )),
        "ok"
    );
}

#[test]
fn time_rules() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command, Context::Config],
        VerifierPolicy::production_default(),
    );
    let sign = |ctx, iat, exp| {
        s.sign(ctx, Scope::agent(PROJECT, AGENT), iat, exp, &json!({}))
            .unwrap()
    };
    assert_eq!(
        code(v.verify(
            &sign(Context::Command, NOW, Some(NOW + 10)),
            Context::Command,
            NOW + 10
        )),
        "expired"
    );
    assert_eq!(
        code(v.verify(
            &sign(Context::Command, NOW + 3600, Some(NOW + 3700)),
            Context::Command,
            NOW
        )),
        "not_yet_valid"
    );
    // Commands need an expiry within 24 h.
    assert_eq!(
        code(v.verify(&sign(Context::Command, NOW, None), Context::Command, NOW)),
        "lifetime_too_long"
    );
    assert_eq!(
        code(v.verify(
            &sign(Context::Command, NOW, Some(NOW + 2 * 86400)),
            Context::Command,
            NOW
        )),
        "lifetime_too_long"
    );
    // Configs carry no TTL rule.
    assert_eq!(
        code(v.verify(&sign(Context::Config, NOW, None), Context::Config, NOW)),
        "ok"
    );
}

#[test]
fn expired_key_is_refused() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let mut trust = TrustStore::new();
    trust.insert(s.trusted_key([Context::Command], Some(NOW - 1)).unwrap());
    let v = Verifier::new(trust, VerifierPolicy::production_default(), identity());
    assert_eq!(
        code(v.verify(&sign_cmd(&s), Context::Command, NOW)),
        "key_expired"
    );
}

#[test]
fn policy_requiring_alg_the_key_lacks_is_unsatisfiable() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(&s, &[Context::Command], VerifierPolicy::hybrid(1));
    assert_eq!(
        code(v.verify(&sign_cmd(&s), Context::Command, NOW)),
        "policy_unsatisfiable"
    );
}

#[test]
fn protected_key_id_must_match_outer() {
    let s = CompositeSigner::new(vec![ed(1)]).unwrap();
    let v = verifier(
        &s,
        &[Context::Command],
        VerifierPolicy::production_default(),
    );
    let body = json!({
        "v": 2, "context": "trapd/cmd/v1", "key_id": "k1-ffffffffffffffffffffffffffffffff",
        "scope": {"project_id": PROJECT, "target": {"agent": AGENT}},
        "issued_at": NOW, "expires_at": NOW + 60, "payload": {}
    });
    let env = s
        .sign_protected_bytes(Context::Command, &serde_json::to_vec(&body).unwrap())
        .unwrap();
    assert_eq!(
        code(v.verify(&env, Context::Command, NOW)),
        "key_id_mismatch"
    );
}

#[test]
fn key_id_is_order_independent_and_algorithm_bound() {
    let a = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let b = CompositeSigner::new(vec![ml65(2), ed(1)]).unwrap();
    let c = CompositeSigner::new(vec![ed(1)]).unwrap();
    assert_eq!(a.key_id(), b.key_id());
    assert_ne!(a.key_id(), c.key_id());
    assert!(CompositeSigner::new(vec![ed(1), ed(2)]).is_err());
}

#[test]
fn epoch_is_monotone_and_persisted() {
    let store = MemoryEpochStore::new(0);
    admit_policy(&store, &VerifierPolicy::hybrid(3)).unwrap();
    assert_eq!(store.load().unwrap(), 3);
    admit_policy(&store, &VerifierPolicy::hybrid(3)).unwrap();
    let err = admit_policy(&store, &VerifierPolicy::production_default()).unwrap_err();
    assert_eq!(err.code(), "epoch_downgrade");

    let dir = std::env::temp_dir().join(format!("trapd-sig-epoch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("epoch");
    let file = FileEpochStore::new(&path);
    assert_eq!(file.load().unwrap(), 0);
    admit_policy(&file, &VerifierPolicy::hybrid(5)).unwrap();
    assert_eq!(FileEpochStore::new(&path).load().unwrap(), 5);
    assert_eq!(
        admit_policy(&file, &VerifierPolicy::hybrid(4))
            .unwrap_err()
            .code(),
        "epoch_downgrade"
    );
    // A corrupt file fails closed instead of reading as 0.
    std::fs::write(&path, "garbage").unwrap();
    assert_eq!(
        admit_policy(&file, &VerifierPolicy::hybrid(9))
            .unwrap_err()
            .code(),
        "epoch_store"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

// ── golden vectors ──────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct KeyFixture {
    parts: Vec<PartFixture>,
    contexts: Vec<Context>,
    not_after: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct PartFixture {
    alg: u16,
    pk: String,
}

#[derive(Serialize, Deserialize)]
struct IdentityFixture {
    agent_id: String,
    project_id: Option<String>,
    tenant_id: Option<String>,
    cell: Option<String>,
    cohorts: Vec<String>,
    policy_groups: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Case {
    name: String,
    context: Context,
    now: i64,
    /// "production" (epoch 0, Ed25519 required) or "hybrid" (epoch 1).
    policy: String,
    identity: IdentityFixture,
    trusted_keys: Vec<KeyFixture>,
    envelope: serde_json::Value,
    expect: String,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/golden.json")
}

fn policy_named(n: &str) -> VerifierPolicy {
    match n {
        "production" => VerifierPolicy::production_default(),
        "hybrid" => VerifierPolicy::hybrid(1),
        other => panic!("unknown policy {other}"),
    }
}

fn as_refs(v: &[Box<dyn PartSigner>]) -> Vec<&dyn PartSigner> {
    v.iter().map(|b| &**b).collect()
}

fn run_case(c: &Case) -> String {
    let mut trust = TrustStore::new();
    for k in &c.trusted_keys {
        let parts = k
            .parts
            .iter()
            .map(|p| {
                (
                    SigAlg::from_id(u64::from(p.alg)).unwrap(),
                    base64::engine::general_purpose::STANDARD
                        .decode(&p.pk)
                        .unwrap(),
                )
            })
            .collect();
        trust.insert(TrustedKey::new(parts, k.contexts.iter().copied(), k.not_after).unwrap());
    }
    let id = Identity {
        agent_id: c.identity.agent_id.clone(),
        project_id: c.identity.project_id.clone(),
        tenant_id: c.identity.tenant_id.clone(),
        cell: c.identity.cell.clone(),
        cohorts: c.identity.cohorts.clone(),
        policy_groups: c.identity.policy_groups.clone(),
    };
    let v = Verifier::new(trust, policy_named(&c.policy), id);
    match serde_json::from_value::<SignedEnvelope>(c.envelope.clone()) {
        Ok(env) => code(v.verify(&env, c.context, c.now)).to_string(),
        Err(_) => "malformed".to_string(),
    }
}

#[test]
fn golden_vectors() {
    let cases: Vec<Case> =
        serde_json::from_slice(&std::fs::read(vectors_path()).expect("golden.json")).unwrap();
    assert!(cases.len() >= 15, "golden set unexpectedly small");
    for c in &cases {
        assert_eq!(run_case(c), c.expect, "golden case {}", c.name);
    }
}

#[test]
#[ignore = "rewrites tests/vectors/golden.json"]
fn regenerate_golden_vectors() {
    let key_fixture = |signers: &[&dyn PartSigner], ctx: &[Context]| KeyFixture {
        parts: signers
            .iter()
            .map(|p| PartFixture {
                alg: p.alg().id(),
                pk: base64::engine::general_purpose::STANDARD.encode(p.public_key()),
            })
            .collect(),
        contexts: ctx.to_vec(),
        not_after: None,
    };
    let id = |tenant: Option<&str>| IdentityFixture {
        agent_id: AGENT.into(),
        project_id: Some(PROJECT.into()),
        tenant_id: tenant.map(Into::into),
        cell: None,
        cohorts: vec!["wave-1".into()],
        policy_groups: vec!["pg-default".into()],
    };

    let ed_only = CompositeSigner::new(vec![ed(11)]).unwrap();
    let ed_only_parts: Vec<Box<dyn PartSigner>> = vec![ed(11)];
    let hybrid = CompositeSigner::new(vec![ed(12), ml65(13)]).unwrap();
    let hybrid_parts: Vec<Box<dyn PartSigner>> = vec![ed(12), ml65(13)];
    let root = CompositeSigner::new(vec![Box::new(SlhTestSigner::new(14)), ed(15)]).unwrap();
    let root_parts: Vec<Box<dyn PartSigner>> = vec![Box::new(SlhTestSigner::new(14)), ed(15)];

    let agent_scope = || Scope::agent(PROJECT, AGENT);
    let cmd = |s: &CompositeSigner, scope: Scope| {
        serde_json::to_value(
            s.sign(
                Context::Command,
                scope,
                NOW,
                Some(NOW + 600),
                &cmd_payload(),
            )
            .unwrap(),
        )
        .unwrap()
    };
    let mutate = |mut env: serde_json::Value, f: &dyn Fn(&mut serde_json::Value)| {
        f(&mut env);
        env
    };

    let mut cases = Vec::new();
    let mut case = |name: &str,
                    context: Context,
                    now: i64,
                    policy: &str,
                    identity: IdentityFixture,
                    keys: Vec<KeyFixture>,
                    envelope: serde_json::Value,
                    expect: &str| {
        cases.push(Case {
            name: name.into(),
            context,
            now,
            policy: policy.into(),
            identity,
            trusted_keys: keys,
            envelope,
            expect: expect.into(),
        })
    };
    let ed_key = |ctx: &[Context]| key_fixture(&as_refs(&ed_only_parts), ctx);
    let hy_key = |ctx: &[Context]| key_fixture(&as_refs(&hybrid_parts), ctx);
    let root_key = |ctx: &[Context]| key_fixture(&as_refs(&root_parts), ctx);

    case(
        "cmd_ed25519_production_ok",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, agent_scope()),
        "ok",
    );
    case(
        "cmd_hybrid_ok",
        Context::Command,
        NOW,
        "hybrid",
        id(None),
        vec![hy_key(&[Context::Command])],
        cmd(&hybrid, agent_scope()),
        "ok",
    );
    case(
        "cmd_ed25519_only_under_hybrid_policy",
        Context::Command,
        NOW,
        "hybrid",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, agent_scope()),
        "policy_unsatisfiable",
    );
    case(
        "cmd_hybrid_stripped_ml_dsa",
        Context::Command,
        NOW,
        "hybrid",
        id(None),
        vec![hy_key(&[Context::Command])],
        mutate(cmd(&hybrid, agent_scope()), &|e| {
            e["sigs"].as_array_mut().unwrap().retain(|p| p["alg"] == 1);
        }),
        "missing_signature",
    );
    case(
        "cmd_verified_as_config",
        Context::Config,
        NOW,
        "hybrid",
        id(None),
        vec![hy_key(&[Context::Command, Context::Config])],
        cmd(&hybrid, agent_scope()),
        "bad_signature",
    );
    case(
        "cmd_key_not_trusted_for_config",
        Context::Config,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, agent_scope()),
        "key_not_allowed_for_context",
    );
    case(
        "cmd_unknown_algorithm_part",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        mutate(cmd(&ed_only, agent_scope()), &|e| {
            e["sigs"]
                .as_array_mut()
                .unwrap()
                .push(json!({"alg": 99, "sig": "AA=="}));
        }),
        "unknown_algorithm",
    );
    case(
        "cmd_duplicated_part",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        mutate(cmd(&ed_only, agent_scope()), &|e| {
            let p = e["sigs"][0].clone();
            e["sigs"].as_array_mut().unwrap().push(p);
        }),
        "duplicate_signature",
    );
    case(
        "cmd_truncated_ml_dsa",
        Context::Command,
        NOW,
        "hybrid",
        id(None),
        vec![hy_key(&[Context::Command])],
        mutate(cmd(&hybrid, agent_scope()), &|e| {
            for p in e["sigs"].as_array_mut().unwrap() {
                if p["alg"] == 2 {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(p["sig"].as_str().unwrap())
                        .unwrap();
                    p["sig"] =
                        json!(base64::engine::general_purpose::STANDARD
                            .encode(&raw[..raw.len() - 16]));
                }
            }
        }),
        "bad_signature",
    );
    case(
        "cmd_tampered_protected",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        mutate(cmd(&ed_only, agent_scope()), &|e| {
            let mut p = base64::engine::general_purpose::STANDARD
                .decode(e["protected"].as_str().unwrap())
                .unwrap();
            let i = p.len() - 5;
            p[i] ^= 0x01;
            e["protected"] = json!(base64::engine::general_purpose::STANDARD.encode(p));
        }),
        "bad_signature",
    );
    case(
        "cmd_other_agent",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, Scope::agent(PROJECT, "agent_other")),
        "scope_mismatch",
    );
    case(
        "cmd_other_project",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, Scope::agent("proj-2", AGENT)),
        "scope_mismatch",
    );
    case(
        "cmd_other_tenant",
        Context::Command,
        NOW,
        "production",
        id(Some("tenant-a")),
        vec![ed_key(&[Context::Command])],
        cmd(
            &ed_only,
            Scope {
                tenant_id: Some("tenant-b".into()),
                ..agent_scope()
            },
        ),
        "scope_mismatch",
    );
    case(
        "cmd_expired",
        Context::Command,
        NOW + 601,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        cmd(&ed_only, agent_scope()),
        "expired",
    );
    case(
        "cmd_unknown_key",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![hy_key(&[Context::Command])],
        cmd(&ed_only, agent_scope()),
        "unknown_key",
    );
    case(
        "cmd_unknown_wire_field",
        Context::Command,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Command])],
        mutate(cmd(&ed_only, agent_scope()), &|e| {
            e["note"] = json!("x");
        }),
        "malformed",
    );
    case(
        "config_policy_group_hybrid_ok",
        Context::Config,
        NOW,
        "hybrid",
        id(None),
        vec![hy_key(&[Context::Config])],
        serde_json::to_value(
            hybrid
                .sign(
                    Context::Config,
                    Scope {
                        target: Target::PolicyGroup("pg-default".into()),
                        ..agent_scope()
                    },
                    NOW,
                    None,
                    &json!({"heartbeat_interval_secs": 30}),
                )
                .unwrap(),
        )
        .unwrap(),
        "ok",
    );
    case(
        "release_global_ok",
        Context::Release,
        NOW,
        "production",
        id(None),
        vec![ed_key(&[Context::Release])],
        serde_json::to_value(
            ed_only
                .sign(
                    Context::Release,
                    Scope::global(),
                    NOW,
                    None,
                    &json!({"version": "0.8.0", "os": "linux", "arch": "x86_64"}),
                )
                .unwrap(),
        )
        .unwrap(),
        "ok",
    );
    case(
        "delegation_slh_dsa_ed25519_ok",
        Context::Delegation,
        NOW,
        "hybrid",
        id(None),
        vec![root_key(&[Context::Delegation])],
        serde_json::to_value(
            root.sign(
                Context::Delegation,
                Scope::global(),
                NOW,
                Some(NOW + 365 * 86400),
                &json!({"epoch": 1, "keys": []}),
            )
            .unwrap(),
        )
        .unwrap(),
        "ok",
    );

    let out = serde_json::to_vec_pretty(&cases).unwrap();
    std::fs::write(vectors_path(), out).unwrap();
}

// ── phase 5.2: hybrid sizes at the channel limits ───────────────────────────

/// Decoded `protected` length of `env`.
fn protected_len(env: &SignedEnvelope) -> usize {
    base64::engine::general_purpose::STANDARD
        .decode(&env.protected)
        .unwrap()
        .len()
}

/// Sign a control message whose decoded `protected` is exactly `target` bytes.
fn sign_sized(s: &CompositeSigner, ctx: Context, target: usize) -> SignedEnvelope {
    let sign = |pad: usize| {
        s.sign(
            ctx,
            Scope::agent(PROJECT, AGENT),
            NOW,
            Some(NOW + 60),
            &json!({ "pad": "x".repeat(pad) }),
        )
        .unwrap()
    };
    let overhead = protected_len(&sign(0));
    let env = sign(target - overhead);
    assert_eq!(protected_len(&env), target);
    env
}

#[test]
fn hybrid_control_messages_at_their_limits() {
    let s = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let v = verifier(
        &s,
        &CONTROL_CONTEXTS,
        VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH),
    );
    for ctx in CONTROL_CONTEXTS {
        let limit = v.policy().context(ctx).unwrap().max_protected_bytes;
        let at = sign_sized(&s, ctx, limit);
        assert!(v.verify(&at, ctx, NOW).is_ok(), "{ctx:?} at limit");
        let wire = serde_json::to_vec(&at).unwrap();
        // Both signatures together stay a small, bounded overhead: they live
        // in the body, never in a header.
        let sig_overhead = wire.len() - at.protected.len();
        assert!(sig_overhead < 8 * 1024, "{ctx:?}: {sig_overhead}");
        if ctx == Context::Config {
            // The agent reads at most 4 MiB of config response.
            assert!(wire.len() <= 4 * 1024 * 1024, "config wire {}", wire.len());
        }
        let over = sign_sized(&s, ctx, limit + 1);
        assert_eq!(code(v.verify(&over, ctx, NOW)), "too_large", "{ctx:?}");
    }
}

#[test]
fn hybrid_control_policy_refuses_ed25519_only_control_but_not_releases() {
    let classic = CompositeSigner::new(vec![ed(1)]).unwrap();
    let hybrid = CompositeSigner::new(vec![ed(1), ml65(2)]).unwrap();
    let mut trust = TrustStore::new();
    trust.insert(classic.trusted_key(Context::ALL, None).unwrap());
    trust.insert(hybrid.trusted_key(CONTROL_CONTEXTS, None).unwrap());
    let v = Verifier::new(
        trust,
        VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH),
        identity(),
    );
    assert_eq!(
        code(v.verify(&sign_cmd(&classic), Context::Command, NOW)),
        "policy_unsatisfiable"
    );
    assert!(v.verify(&sign_cmd(&hybrid), Context::Command, NOW).is_ok());
    let release = classic
        .sign(
            Context::Release,
            Scope::global(),
            NOW,
            None,
            &json!({"v": 1}),
        )
        .unwrap();
    assert!(v.verify(&release, Context::Release, NOW).is_ok());
}
