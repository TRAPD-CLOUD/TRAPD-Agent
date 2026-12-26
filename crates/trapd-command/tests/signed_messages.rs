//! Golden vectors of signed commands and of a control key rotation, shared with
//! the backend (`signed-messages/vectors.json`, a byte copy of
//! `backend/fixtures/signed-messages/vectors.json` in TRAPD). They were signed
//! by `trapd-signer`; the console checks the same file. The config vectors are
//! checked in `agent/src/config/mod.rs`.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::DateTime;
use serde_json::{json, Value};
use trapd_command::commands::{Verifier, WireCommand};
use trapd_command::trust::control_keys;
use trapd_sig::{Context, Identity, RootSet, SigAlg, TrustStore, TrustedKey, VerifierPolicy};

fn vectors() -> Value {
    serde_json::from_str(include_str!("signed-messages/vectors.json")).unwrap()
}

/// An agent that trusts only the current control key.
fn agent(v: &Value, agent_id: &str) -> Verifier {
    let key = B64
        .decode(v["keys"]["current"]["ed25519"].as_str().unwrap())
        .unwrap();
    let path = std::env::temp_dir().join(format!("trapd-vectors-{}.pub", uuid::Uuid::new_v4()));
    std::fs::write(&path, &key).unwrap();
    let mut trust = TrustStore::new();
    let contexts = [Context::Command, Context::Config];
    trust.insert(TrustedKey::new(vec![(SigAlg::Ed25519, key)], contexts, None).unwrap());
    let v2 = trapd_sig::Verifier::new(
        trust,
        VerifierPolicy::production_default(),
        Identity {
            agent_id: agent_id.into(),
            project_id: v["project_id"].as_str().map(Into::into),
            tenant_id: v["tenant_id"].as_str().map(Into::into),
            ..Default::default()
        },
    );
    let verifier = Verifier::without_replay_store(&path, agent_id.into())
        .unwrap()
        .with_v2(Arc::new(v2));
    let _ = std::fs::remove_file(path);
    verifier
}

#[test]
fn every_command_verifies_in_both_formats_and_only_here() {
    let v = vectors();
    let now = DateTime::from_timestamp(v["now"].as_i64().unwrap(), 0).unwrap();
    let here = agent(&v, v["agent_id"].as_str().unwrap());
    let elsewhere = agent(&v, "agent_other");
    let commands = v["commands"].as_array().unwrap();
    assert!(!commands.is_empty());
    for c in commands {
        let name = &c["name"];
        let v1: WireCommand = serde_json::from_value(
            json!({"envelope": c["envelope"], "signature": c["v1_signature"]}),
        )
        .unwrap();
        let v2: WireCommand = serde_json::from_value(c["v2"].clone()).unwrap();
        for wire in [&v1, &v2] {
            let envelope = here
                .authenticate_at(wire, now)
                .unwrap_or_else(|r| panic!("{name}: {}", r.reason));
            assert_eq!(
                serde_json::to_string(&envelope).unwrap(),
                c["canonical"].as_str().unwrap(),
                "{name}"
            );
            assert!(elsewhere.authenticate_at(wire, now).is_err(), "{name}");
        }
    }
}

#[test]
fn the_rotation_is_accepted_with_both_keys() {
    let v = vectors();
    let r = &v["rotation"];
    let root = RootSet::from_json(r["root_set"].to_string().as_bytes()).unwrap();
    let envelope = serde_json::from_value(r["delegation"].clone()).unwrap();
    let installation = v["installation_id"].as_str().unwrap();
    let now = v["now"].as_i64().unwrap();
    let keys = control_keys::verify(&envelope, &root, installation, now).unwrap();
    assert_eq!(json!(keys.floor().epoch), r["epoch"]);
    assert_eq!(json!(keys.floor().key_ids), r["key_ids"]);
    assert!(control_keys::verify(&envelope, &root, "another", now).is_err());
}
