//! Is the installed eBPF object the one this agent was released with?
//!
//! The release build puts the digest of the object into the agent program, which
//! the release key signs. Without it a neutered tracer could take the place of
//! the real one and the agent would load it (#337). The object is refused then
//! and collection falls back to polling. A local build has no digest and loads
//! whatever is there.

use sha2::{Digest, Sha256};

const RELEASED: Option<&str> = option_env!("TRAPD_EBPF_SHA256");

fn mismatch(bytes: &[u8], released: Option<&str>) -> Option<(String, String)> {
    let released = released.filter(|r| !r.is_empty())?;
    let current = hex::encode(Sha256::digest(bytes));
    (current != released).then(|| (released.to_owned(), current))
}

/// Refuse foreign bytes. Called with exactly what is about to be loaded.
pub fn verify(bytes: &[u8]) -> anyhow::Result<()> {
    match mismatch(bytes, RELEASED) {
        None => Ok(()),
        Some((released, current)) => anyhow::bail!(
            "the eBPF object is not the one of this release (expected {released}, found {current})"
        ),
    }
}

/// The finding for a foreign object at startup.
pub fn startup_finding() -> Option<trapd_schema::DetectionData> {
    let path = super::ebpf_exec::EbpfExecCollector::locate_binary()?;
    let bytes = std::fs::read(&path).ok()?;
    mismatch(&bytes, RELEASED).map(|m| finding(&path, m))
}

fn finding(path: &str, (released, current): (String, String)) -> trapd_schema::DetectionData {
    trapd_schema::DetectionData {
        rule_id: "selfprotect.binary_modified".into(),
        title: "TRAPD kernel sensor was replaced".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1562.001".into()),
        confidence: 95,
        subject: "trapd-agent-exec".into(),
        detail: "The eBPF object of the agent is not the one it was released with. The agent does \
                 not load it and collects by polling, which misses short-lived processes. \
                 Reinstall the agent and investigate the host."
            .into(),
        evidence: serde_json::json!({
            "path": path,
            "expected_hash": format!("sha256:{released}"),
            "current_hash": format!("sha256:{current}"),
        }),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_released_agent_refuses_and_only_foreign_bytes() {
        let released = hex::encode(Sha256::digest(b"object"));
        assert_eq!(mismatch(b"object", Some(&released)), None);
        assert_eq!(mismatch(b"anything", None), None);
        assert_eq!(mismatch(b"anything", Some("")), None);
        let (expected, current) = mismatch(b"object+", Some(&released)).unwrap();
        assert_eq!(expected, released);
        let finding = finding("/x", (expected, current.clone()));
        assert_eq!(finding.rule_id, "selfprotect.binary_modified");
        assert_eq!(
            finding.evidence["current_hash"],
            format!("sha256:{current}")
        );
    }
}
