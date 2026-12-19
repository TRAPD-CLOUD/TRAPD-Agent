//! Compatibility attestation (TRAPD ADR B-0027, amendment on D4.1).
//!
//! The compatibility proof the backend gate writes (`trapd/compat-proof/v1`) is
//! signed as a separate file next to `release-statements.ndjson`, never inside
//! a release statement: deployed agents parse statements with
//! `deny_unknown_fields`, so an extra field would stop every fleet update.
//!
//! The attestation binds the proof to this release: tag, version, the SHA-256
//! of the exact `release-statements.ndjson` bytes, and the (platform, digest)
//! of every artifact those statements name. It is signed with the release key
//! (no new key, no new trust anchor), but over `CONTEXT || "\n" || payload`:
//! a statement signature covers bare JSON starting with `{`, so neither
//! signature can be replayed as the other (domain separation).

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const CONTEXT: &str = "trapd/compat/v1";
pub const FORMAT: &str = "trapd/compat-attestation/v1";
const PROOF_FORMAT: &str = "trapd/compat-proof/v1";

/// Bytes the release key signs for an attestation payload.
pub fn signed_message(payload: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CONTEXT.len() + 1 + payload.len());
    msg.extend_from_slice(CONTEXT.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(payload.as_bytes());
    msg
}

/// Artifacts named by the release statements: sorted `{os, arch, sha256}`.
fn artifacts(statements: &str, version: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (i, line) in statements.lines().enumerate() {
        let line: Value =
            serde_json::from_str(line).map_err(|e| format!("statement {}: {e}", i + 1))?;
        let payload: Value = serde_json::from_str(line["payload"].as_str().unwrap_or_default())
            .map_err(|e| format!("statement {} payload: {e}", i + 1))?;
        if payload["version"] != version {
            return Err(format!("statement {} is not version {version}", i + 1));
        }
        let (Some(os), Some(arch), Some(sha256)) = (
            payload["os"].as_str(),
            payload["arch"].as_str(),
            payload["sha256"].as_str(),
        ) else {
            return Err(format!("statement {} lacks os/arch/sha256", i + 1));
        };
        out.push(json!({"arch": arch, "os": os, "sha256": sha256}));
    }
    if out.is_empty() {
        return Err("no release statements".into());
    }
    out.sort_by_key(|a| a.to_string());
    if out
        .windows(2)
        .any(|w| w[0]["os"] == w[1]["os"] && w[0]["arch"] == w[1]["arch"])
    {
        return Err("two statements for one platform".into());
    }
    Ok(out)
}

/// Builds and signs the attestation; prints-ready `{context, payload, signature}`.
pub fn attest(
    key: &SigningKey,
    tag: &str,
    version: &str,
    statements: &[u8],
    proof: &[u8],
    issued_at: u64,
) -> Result<String, String> {
    if tag != format!("v{version}") {
        return Err(format!("tag {tag:?} does not name version {version}"));
    }
    let text = std::str::from_utf8(statements).map_err(|_| "statements are not UTF-8")?;
    let artifacts = artifacts(text, version)?;
    let proof: Value = serde_json::from_slice(proof).map_err(|e| format!("proof: {e}"))?;
    if proof["format"] != PROOF_FORMAT {
        return Err(format!("proof format is not {PROOF_FORMAT}"));
    }
    // Only a passing proof for exactly this candidate is attested; the gate's
    // exit code already says so, this keeps a mixed-up file from being signed.
    if proof["status"] != "compatible" || proof["candidate"] != version {
        return Err(format!(
            "proof is not a compatible proof for candidate {version}"
        ));
    }
    let payload = json!({
        "artifacts": artifacts,
        "format": FORMAT,
        "issued_at": issued_at,
        "manifest_sha256": hex::encode(Sha256::digest(statements)),
        "proof": proof,
        "release_id": tag,
        "version": version,
    })
    .to_string();
    let signature = STANDARD.encode(key.sign(&signed_message(&payload)).to_bytes());
    Ok(json!({"context": CONTEXT, "payload": payload, "signature": signature}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release;
    use ed25519_dalek::{Signature, Verifier};

    fn key() -> SigningKey {
        // Throwaway test key.
        SigningKey::from_bytes(&[7; 32])
    }

    fn statements(key: &SigningKey, version: &str) -> String {
        let mut out = String::new();
        for (os, name) in [
            ("linux", "trapd-agent-linux-x86_64"),
            ("windows", "trapd-agent-windows-x86_64.exe"),
        ] {
            let tag = format!("v{version}");
            let payload = release::statement(&release::Artifact {
                version,
                os,
                arch: "x86_64",
                tag: &tag,
                asset_name: name,
                bytes: os.as_bytes(),
                ebpf: None,
            })
            .unwrap();
            let payload = release::add_binary_signature(&payload, os.as_bytes(), key).unwrap();
            out.push_str(
                &json!({"payload": payload, "signature": release::sign(key, &payload)}).to_string(),
            );
            out.push('\n');
        }
        out
    }

    fn proof(candidate: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "format": PROOF_FORMAT, "status": "compatible", "min_supported_agent": "0.8.0",
            "candidate": candidate, "results": [],
        }))
        .unwrap()
    }

    fn parse(line: &str) -> (Value, Value, Signature) {
        let v: Value = serde_json::from_str(line).unwrap();
        let payload: Value = serde_json::from_str(v["payload"].as_str().unwrap()).unwrap();
        let sig =
            Signature::from_slice(&STANDARD.decode(v["signature"].as_str().unwrap()).unwrap())
                .unwrap();
        (v, payload, sig)
    }

    #[test]
    fn attestation_binds_release_manifest_and_artifacts() {
        let s = statements(&key(), "0.9.0");
        let line = attest(
            &key(),
            "v0.9.0",
            "0.9.0",
            s.as_bytes(),
            &proof("0.9.0"),
            1_800_000_000,
        )
        .unwrap();
        let (v, p, sig) = parse(&line);
        assert_eq!(v["context"], CONTEXT);
        assert_eq!(p["release_id"], "v0.9.0");
        assert_eq!(p["version"], "0.9.0");
        assert_eq!(
            p["manifest_sha256"],
            hex::encode(Sha256::digest(s.as_bytes()))
        );
        assert_eq!(
            p["artifacts"][0],
            json!({"arch": "x86_64", "os": "linux", "sha256": hex::encode(Sha256::digest(b"linux"))})
        );
        assert_eq!(p["artifacts"].as_array().unwrap().len(), 2);
        let payload = v["payload"].as_str().unwrap();
        assert!(key()
            .verifying_key()
            .verify(&signed_message(payload), &sig)
            .is_ok());
    }

    #[test]
    fn attestation_and_statement_signatures_are_not_interchangeable() {
        let s = statements(&key(), "0.9.0");
        let line = attest(&key(), "v0.9.0", "0.9.0", s.as_bytes(), &proof("0.9.0"), 1).unwrap();
        let (v, _, sig) = parse(&line);
        // The attestation signature does not verify as a bare statement...
        assert!(key()
            .verifying_key()
            .verify(v["payload"].as_str().unwrap().as_bytes(), &sig)
            .is_err());
        // ...and a statement signature does not verify as an attestation.
        let stmt: Value = serde_json::from_str(s.lines().next().unwrap()).unwrap();
        let ssig = Signature::from_slice(
            &STANDARD
                .decode(stmt["signature"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(key()
            .verifying_key()
            .verify(&signed_message(stmt["payload"].as_str().unwrap()), &ssig)
            .is_err());
    }

    #[test]
    fn release_statements_stay_unchanged() {
        // Deployed agents parse statements with deny_unknown_fields: attesting
        // must not touch them, the manifest hash proves the exact bytes.
        let s = statements(&key(), "0.9.0");
        let before = s.clone();
        attest(&key(), "v0.9.0", "0.9.0", s.as_bytes(), &proof("0.9.0"), 1).unwrap();
        assert_eq!(s, before);
        for line in s.lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            let p: Value = serde_json::from_str(v["payload"].as_str().unwrap()).unwrap();
            let keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
            assert_eq!(
                keys,
                [
                    "arch",
                    "binary_signature",
                    "os",
                    "sha256",
                    "size",
                    "url",
                    "version"
                ]
            );
        }
    }

    #[test]
    fn refuses_mismatched_or_failing_inputs() {
        let s = statements(&key(), "0.9.0");
        let ok =
            |tag, version, st: &str, pr: &[u8]| attest(&key(), tag, version, st.as_bytes(), pr, 1);
        assert!(
            ok("v0.9.1", "0.9.0", &s, &proof("0.9.0")).is_err(),
            "tag/version"
        );
        assert!(
            ok("v0.9.0", "0.9.0", &s, &proof("0.8.9")).is_err(),
            "proof for another candidate"
        );
        assert!(ok(
            "v0.9.1",
            "0.9.1",
            &statements(&key(), "0.9.1"),
            &proof("0.9.0")
        )
        .is_err());
        assert!(
            ok("v0.9.1", "0.9.1", &s, &proof("0.9.1")).is_err(),
            "statements of another version"
        );
        let mut failing: Value = serde_json::from_slice(&proof("0.9.0")).unwrap();
        failing["status"] = json!("untested");
        assert!(ok(
            "v0.9.0",
            "0.9.0",
            &s,
            &serde_json::to_vec(&failing).unwrap()
        )
        .is_err());
        assert!(
            ok("v0.9.0", "0.9.0", "", &proof("0.9.0")).is_err(),
            "no statements"
        );
        let dup = format!("{s}{}", s.lines().next().unwrap());
        assert!(
            ok("v0.9.0", "0.9.0", &dup, &proof("0.9.0")).is_err(),
            "duplicate platform"
        );
    }
}
