//! Clean-shutdown seal of the spool journal.
//!
//! A torn tail (crash mid-append) is expected and costs at most the last
//! partial record. It is indistinguishable, from the journal alone, from
//! somebody truncating, rewriting or deleting the journal while the agent was
//! not running — the agent's own file watch is down then.
//!
//! On a clean checkpoint the agent therefore records the exact journal it left
//! behind (length, record count, SHA-256) in `queue.journal.seal`, written
//! only after the journal itself is durable. The next start consumes the seal:
//! any difference between it and the journal found on disk cannot come from a
//! crash (the previous run ended cleanly, nothing appended after the seal) and
//! is reported as a self-protection finding. Any append after the seal was
//! written removes it first, so a later crash falls back to the ordinary
//! torn-tail handling and never produces a false positive.
//!
//! Limits, stated so nobody relies on more: a run that ended uncleanly leaves
//! no seal, so nothing is checked then; whoever can write the journal can also
//! delete or forge the seal (root on the host). The seal raises the bar from
//! "silent" to "must know about and forge the seal", it is not a cryptographic
//! guarantee.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use trapd_schema::DetectionData;

pub const SPOOL_TAMPERED_RULE_ID: &str = "selfprotect.spool_tampered";

const SEAL_VERSION: u32 = 1;
/// A seal is a few hundred bytes; anything larger is not ours.
const MAX_SEAL_BYTES: u64 = 4096;
/// Same ceiling the replay uses for the journal itself.
const MAX_JOURNAL_BYTES: u64 = 3 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Seal {
    pub v: u32,
    pub bytes: u64,
    pub records: u64,
    pub sha256: String,
}

/// What was found on disk at start-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observed {
    pub bytes: u64,
    pub sha256: String,
}

pub(crate) fn seal_path(journal: &Path) -> PathBuf {
    journal.with_extension("journal.seal")
}

/// Length and SHA-256 of the journal segments (`queue.d/seg-*.journal` and
/// their `.acks` sidecars, in name order, each hashed with its name and
/// length), `None` when no segment exists.
pub(crate) fn measure(journal: &Path) -> std::io::Result<Option<Observed>> {
    let dir = super::segments::segment_dir(journal);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("seg-") && (name.ends_with(".journal") || name.ends_with(".acks")) {
            names.push(name);
        }
    }
    if !names.iter().any(|n| n.ends_with(".journal")) {
        return Ok(None);
    }
    names.sort();
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    for name in names {
        let file = crate::paths::open_bounded_regular(&dir.join(&name), MAX_JOURNAL_BYTES)?;
        let (bytes, sha) = hash_reader(file)?;
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(bytes.to_le_bytes());
        hasher.update(sha.as_bytes());
        total += bytes;
    }
    Ok(Some(Observed {
        bytes: total,
        sha256: hex::encode(hasher.finalize()),
    }))
}

/// Length and SHA-256 of a single-file legacy `queue.journal`, as agents
/// before segmented storage sealed it; `None` when it does not exist.
pub(crate) fn measure_legacy(journal: &Path) -> std::io::Result<Option<Observed>> {
    let file = match crate::paths::open_bounded_regular(journal, MAX_JOURNAL_BYTES) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let (bytes, sha256) = hash_reader(file)?;
    Ok(Some(Observed { bytes, sha256 }))
}

/// What a seal found at start-up covers: the segments when any exist,
/// otherwise a legacy journal awaiting migration (sealed by an older agent).
pub(crate) fn measure_any(journal: &Path) -> std::io::Result<Option<Observed>> {
    match measure(journal)? {
        Some(o) => Ok(Some(o)),
        None => measure_legacy(journal),
    }
}

fn hash_reader(mut r: impl std::io::Read) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Read and remove the seal. Removing it before the journal is touched again
/// is what keeps a later crash from being compared against a stale seal.
/// A malformed seal is treated as absent (logged): it carries no claim.
pub(crate) fn take(journal: &Path) -> Option<Seal> {
    let path = seal_path(journal);
    let raw = match crate::paths::open_bounded_regular(&path, MAX_SEAL_BYTES) {
        Ok(mut f) => {
            let mut s = String::new();
            let read = f.read_to_string(&mut s);
            read.ok().map(|_| s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(error = %e, "spool: cannot read journal seal");
            None
        }
    };
    match std::fs::remove_file(&path) {
        // Make the unlink durable before the journal grows: otherwise a power
        // loss can bring the stale seal back and the next start reports a
        // tampered spool that was only appended to.
        Ok(()) => sync_dir(journal),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "spool: cannot remove journal seal"),
    }
    let seal = serde_json::from_str::<Seal>(raw?.trim()).ok();
    match seal {
        Some(s) if s.v == SEAL_VERSION => Some(s),
        _ => {
            tracing::warn!("spool: journal seal unreadable — integrity not checked this start");
            None
        }
    }
}

/// Drop a seal that no longer describes the journal. Idempotent.
pub(crate) fn discard(journal: &Path) {
    if std::fs::remove_file(seal_path(journal)).is_ok() {
        sync_dir(journal);
    }
}

/// Record the journal as it now is. Called only after the journal was
/// fsync'd; the seal is written to a temp file, fsync'd and renamed so it is
/// never half-written, and the directory is synced so the journal rename and
/// the seal reach the disk in that order.
pub(crate) fn write(journal: &Path, records: u64) -> std::io::Result<()> {
    super::segments::sync_dir(&super::segments::segment_dir(journal));
    sync_dir(journal);
    let observed = measure(journal)?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "journal missing"))?;
    let seal = Seal {
        v: SEAL_VERSION,
        bytes: observed.bytes,
        records,
        sha256: observed.sha256,
    };
    let path = seal_path(journal);
    let tmp = path.with_extension(format!("seal.tmp.{}", std::process::id()));
    let result = (|| {
        let mut f = super::spool::open_private_write(&tmp)?;
        f.write_all(serde_json::to_string(&seal)?.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    sync_dir(journal);
    result
}

fn sync_dir(journal: &Path) {
    #[cfg(unix)]
    if let Some(dir) = journal.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = journal;
}

/// The finding when the journal no longer matches its seal; `None` if intact.
/// `recovered` is the number of records the replay actually got back.
pub(crate) fn verify(
    seal: &Seal,
    observed: Option<&Observed>,
    recovered: u64,
) -> Option<DetectionData> {
    let (state, found_bytes, found_sha) = match observed {
        None => ("deleted", None, None),
        Some(o) if o.bytes == seal.bytes && o.sha256 == seal.sha256 => return None,
        Some(o) if o.bytes < seal.bytes => ("truncated", Some(o.bytes), Some(o.sha256.as_str())),
        Some(o) => ("modified", Some(o.bytes), Some(o.sha256.as_str())),
    };
    let lost = seal.records.saturating_sub(recovered);
    Some(DetectionData {
        rule_id: SPOOL_TAMPERED_RULE_ID.into(),
        title: "Agent event spool was altered while the agent was stopped".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1070".into()),
        confidence: 80,
        subject: "trapd-agent".into(),
        detail: format!(
            "The previous run ended cleanly and sealed its pending-event journal, but the \
             journal found on start was {state}. A crash cannot cause this. Up to {lost} \
             pending event(s) that never reached the backend may be lost or altered."
        ),
        evidence: serde_json::json!({
            "state": state,
            "expected_bytes": seal.bytes,
            "found_bytes": found_bytes,
            "expected_records": seal.records,
            "recovered_records": recovered,
            "expected_sha256": seal.sha256,
            "found_sha256": found_sha,
        }),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(bytes: u64, records: u64, sha: &str) -> Seal {
        Seal {
            v: SEAL_VERSION,
            bytes,
            records,
            sha256: sha.into(),
        }
    }

    #[test]
    fn matching_journal_is_not_a_finding() {
        let o = Observed {
            bytes: 10,
            sha256: "aa".into(),
        };
        assert!(verify(&seal(10, 2, "aa"), Some(&o), 2).is_none());
    }

    #[test]
    fn classifies_deleted_truncated_and_modified() {
        let s = seal(100, 3, "aa");
        let state = |o: Option<&Observed>| {
            verify(&s, o, 1).unwrap().evidence["state"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(state(None), "deleted");
        let short = Observed {
            bytes: 50,
            sha256: "bb".into(),
        };
        assert_eq!(state(Some(&short)), "truncated");
        let same_len = Observed {
            bytes: 100,
            sha256: "bb".into(),
        };
        assert_eq!(state(Some(&same_len)), "modified");
        let f = verify(&s, Some(&short), 1).unwrap();
        assert_eq!(f.rule_id, SPOOL_TAMPERED_RULE_ID);
        assert_eq!(f.evidence["expected_records"], 3);
        assert_eq!(f.evidence["recovered_records"], 1);
        assert_eq!(f.evidence["found_bytes"], 50);
    }

    #[test]
    fn take_consumes_the_seal_and_ignores_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "trapd_seal_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let journal = dir.join("queue.journal");
        let segs = super::super::segments::segment_dir(&journal);
        std::fs::create_dir_all(&segs).unwrap();
        std::fs::write(super::super::segments::segment_path(&segs, 1), b"hello\n").unwrap();
        write(&journal, 1).unwrap();
        let s = take(&journal).expect("seal");
        assert_eq!(s.bytes, 6);
        assert_eq!(s.records, 1);
        assert!(!seal_path(&journal).exists(), "seal is consumed on read");
        assert!(take(&journal).is_none());

        std::fs::write(seal_path(&journal), b"{not json").unwrap();
        assert!(take(&journal).is_none());
        assert!(!seal_path(&journal).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
