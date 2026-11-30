//! Detects a changed backend target between two starts.
//!
//! The backend URL comes from `agent.env` and the pinned CA from `ca.crt`; an
//! administrator (or an attacker with root) can change both and restart the
//! agent. Before this module the only trace was the generic service-stop
//! signal, so telemetry could be redirected to a sink without an alert.
//!
//! On every online start the agent compares the normalised backend origin and
//! the SHA-256 of `ca.crt` with the binding recorded in its private state dir
//! (`backend_binding.json`). On a difference it
//!
//! 1. records a High `selfprotect.backend_changed` finding in the local
//!    security log,
//! 2. makes one bounded attempt to deliver it to the **previous** backend with
//!    the persisted credentials (the backend that should notice), and
//! 3. queues it in the spool for the **current** backend,
//!
//! and only then records the new binding, so a crash before the hand-off
//! raises the finding again on the next start.
//!
//! Why alert-and-continue rather than refuse: refusing gains nothing against
//! root (who can also delete this file, the credentials or the service), the
//! result is the same heartbeat gap a stopped service already shows, and it
//! would brick a fleet on a legitimate hostname migration. A legitimate
//! migration therefore raises exactly one expected finding per host (see
//! "Changing the backend" in
//! `deploy/README-linux-install.md`).
//!
//! Limits: a missing binding is recorded silently (first start, upgrade from an
//! agent without this module), so deleting the file before the change evades
//! the check; the platform's offline detection remains the backstop. When
//! `ca.crt` was replaced as well, the previous backend's certificate will no
//! longer verify and step 2 fails; the finding then reaches only the new
//! backend and the local log.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trapd_schema::{AgentEvent, DetectionData, EventAction, EventClass, EventData, Severity};

use crate::enrollment::Credentials;
use crate::pipeline::Spool;

pub const RULE_ID: &str = "selfprotect.backend_changed";
const STATE_FILE: &str = "backend_binding.json";
const MAX_STATE_BYTES: u64 = 4096;
const MAX_CA_BYTES: u64 = 1024 * 1024;
/// Wall-clock bound for the delivery attempt to the previous backend.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// Normalised backend base URL (lower-case scheme and host, no trailing `/`).
    pub backend: String,
    /// `sha256:<hex>` of `ca.crt`, `None` when no CA is pinned.
    pub ca_sha256: Option<String>,
}

/// A detected change that still has to be handed to the spool.
#[derive(Debug)]
pub struct Pending {
    current: Binding,
    event: AgentEvent,
}

/// Canonical form of a backend URL, so that `HTTPS://Host/` and
/// `https://host` compare equal. Unparseable input is kept trimmed.
pub fn normalise(raw: &str) -> String {
    let trimmed = crate::http::normalize_base_url(raw);
    match reqwest::Url::parse(&trimmed) {
        Ok(url) => url.as_str().trim_end_matches('/').to_string(),
        Err(_) => trimmed,
    }
}

fn ca_fingerprint(config_dir: &Path) -> Option<String> {
    let bytes =
        crate::paths::bounded_regular_bytes(&config_dir.join("ca.crt"), MAX_CA_BYTES).ok()?;
    Some(format!("sha256:{}", hex::encode(Sha256::digest(&bytes))))
}

pub fn current(backend_url: &str, config_dir: &Path) -> Binding {
    Binding {
        backend: normalise(backend_url),
        ca_sha256: ca_fingerprint(config_dir),
    }
}

fn valid_fingerprint(v: &Option<String>) -> bool {
    v.as_deref().is_none_or(|f| {
        f.strip_prefix("sha256:")
            .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

pub fn read(dir: &Path) -> Option<Binding> {
    let raw = crate::paths::bounded_regular_bytes(&dir.join(STATE_FILE), MAX_STATE_BYTES).ok()?;
    let b: Binding = serde_json::from_slice(&raw).ok()?;
    let backend_ok = b.backend.starts_with("https://") || b.backend.starts_with("http://");
    (backend_ok && valid_fingerprint(&b.ca_sha256)).then_some(b)
}

pub fn write(dir: &Path, binding: &Binding) {
    let Ok(raw) = serde_json::to_vec(binding) else {
        return;
    };
    if let Err(e) = crate::paths::write_atomic(&dir.join(STATE_FILE), &raw, 0o600) {
        tracing::warn!(error = %e, "could not persist the backend binding");
    }
}

pub fn event(previous: &Binding, current: &Binding, agent_id: &str, hostname: &str) -> AgentEvent {
    let backend_changed = previous.backend != current.backend;
    let ca_changed = previous.ca_sha256 != current.ca_sha256;
    let detection = DetectionData {
        rule_id: RULE_ID.into(),
        title: "Agent backend target changed".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1562.006".into()),
        confidence: 80,
        subject: "trapd-agent".into(),
        detail: "The backend URL or pinned CA certificate differs from the one this agent \
                 last ran with. Telemetry now goes to the new target. Expected only after a \
                 planned backend migration."
            .into(),
        evidence: serde_json::json!({
            "previous_backend": previous.backend,
            "current_backend": current.backend,
            "backend_changed": backend_changed,
            "previous_ca_sha256": previous.ca_sha256,
            "current_ca_sha256": current.ca_sha256,
            "ca_changed": ca_changed,
        }),
        dedup_key: Some(format!(
            "{RULE_ID}:{}:{}",
            current.backend,
            current.ca_sha256.as_deref().unwrap_or("none")
        )),
        ..Default::default()
    };
    AgentEvent::new(
        agent_id.into(),
        hostname.into(),
        EventClass::Detection,
        EventAction::Detected,
        Severity::High,
        EventData::Detection(Box::new(detection)),
    )
}

/// Pure decision: `Ok(None)` when nothing changed, `Err(binding)` when there is
/// no valid previous record and `binding` should be recorded silently.
pub fn compare(
    previous: Option<Binding>,
    current: Binding,
) -> Result<Option<(Binding, Binding)>, Binding> {
    match previous {
        None => Err(current),
        Some(prev) if prev == current => Ok(None),
        Some(prev) => Ok(Some((prev, current))),
    }
}

/// Run on an online start once credentials exist. Never fails; the delivery
/// attempt to the previous backend is bounded by [`SEND_TIMEOUT`].
pub async fn check(
    state_dir: &Path,
    config_dir: &Path,
    backend_url: &str,
    creds: &Credentials,
    hostname: &str,
) -> Option<Pending> {
    let (previous, current) = match compare(read(state_dir), current(backend_url, config_dir)) {
        Err(first) => {
            write(state_dir, &first);
            return None;
        }
        Ok(None) => return None,
        Ok(Some(pair)) => pair,
    };
    let event = event(&previous, &current, &creds.agent_id, hostname);
    tracing::warn!(
        previous = %previous.backend,
        current = %current.backend,
        ca_changed = previous.ca_sha256 != current.ca_sha256,
        "backend target changed since the last start"
    );
    crate::selfprotect::local_log::record(&event);
    let old = previous.backend.clone();
    let sent = tokio::time::timeout(SEND_TIMEOUT, async {
        let bearer = crate::identity::SessionTokens::for_cli(&old, creds)
            .current()
            .await;
        crate::transport::send_once(&old, &bearer, std::slice::from_ref(&event), SEND_TIMEOUT).await
    })
    .await;
    match sent {
        Ok(Ok(())) => tracing::warn!("reported the backend change to the previous backend"),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "could not report the backend change to the previous backend")
        }
        Err(_) => tracing::warn!("reporting the backend change to the previous backend timed out"),
    }
    Some(Pending { current, event })
}

/// Queue the finding for the current backend and only then record the new
/// binding. A non-durable spool keeps the old binding, so the next start
/// raises the finding again rather than losing it.
pub fn commit(state_dir: &Path, pending: Pending, spool: &mut Spool) {
    if spool.push(pending.event).is_err() {
        return;
    }
    spool.checkpoint();
    if spool.is_durable() {
        write(state_dir, &pending.current);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("trapd_binding_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn b(url: &str, ca: Option<&str>) -> Binding {
        Binding {
            backend: url.into(),
            ca_sha256: ca.map(str::to_string),
        }
    }

    #[test]
    fn normalise_ignores_case_and_trailing_slash() {
        assert_eq!(normalise(" HTTPS://Dev.TRAPD.de/ "), "https://dev.trapd.de");
        assert_eq!(normalise("https://dev.trapd.de"), "https://dev.trapd.de");
        assert_ne!(
            normalise("https://dev.trapd.de:8443"),
            normalise("https://dev.trapd.de")
        );
    }

    #[test]
    fn first_start_records_silently_and_same_binding_is_quiet() {
        let cur = b("https://a.example", None);
        assert_eq!(compare(None, cur.clone()), Err(cur.clone()));
        assert_eq!(compare(Some(cur.clone()), cur), Ok(None));
    }

    #[test]
    fn changed_url_or_ca_is_reported() {
        let ca1 = format!("sha256:{}", "a".repeat(64));
        let ca2 = format!("sha256:{}", "b".repeat(64));
        let prev = b("https://a.example", Some(&ca1));
        let url = compare(Some(prev.clone()), b("https://evil.example", Some(&ca1)));
        assert!(matches!(url, Ok(Some(_))));
        let ca = compare(Some(prev.clone()), b("https://a.example", Some(&ca2)));
        assert!(matches!(ca, Ok(Some(_))));
        let removed = compare(Some(prev), b("https://a.example", None));
        assert!(matches!(removed, Ok(Some(_))));
    }

    #[test]
    fn event_is_high_and_names_both_targets() {
        let prev = b("https://a.example", None);
        let cur = b("https://evil.example", None);
        let ev = event(&prev, &cur, "agent-1", "host");
        assert_eq!(ev.severity, Severity::High);
        let EventData::Detection(d) = &ev.data else {
            panic!("not a detection")
        };
        assert_eq!(d.rule_id, RULE_ID);
        assert_eq!(d.evidence["previous_backend"], "https://a.example");
        assert_eq!(d.evidence["current_backend"], "https://evil.example");
        assert_eq!(d.evidence["backend_changed"], true);
        assert_eq!(d.evidence["ca_changed"], false);
    }

    #[test]
    fn state_round_trips_and_rejects_garbage() {
        let dir = tmp("rt");
        let ca = format!("sha256:{}", "0".repeat(64));
        let binding = b("https://a.example", Some(&ca));
        write(&dir, &binding);
        assert_eq!(read(&dir), Some(binding));
        std::fs::write(
            dir.join(STATE_FILE),
            br#"{"backend":"file:///x","ca_sha256":null}"#,
        )
        .unwrap();
        assert_eq!(read(&dir), None);
        std::fs::write(
            dir.join(STATE_FILE),
            br#"{"backend":"https://a","ca_sha256":"md5:x"}"#,
        )
        .unwrap();
        assert_eq!(read(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_fingerprint_tracks_ca_file() {
        let dir = tmp("ca");
        assert_eq!(current("https://a.example", &dir).ca_sha256, None);
        std::fs::write(dir.join("ca.crt"), b"one").unwrap();
        let one = current("https://a.example", &dir).ca_sha256;
        std::fs::write(dir.join("ca.crt"), b"two").unwrap();
        let two = current("https://a.example", &dir).ca_sha256;
        assert!(one.is_some() && two.is_some() && one != two);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_records_binding_only_after_a_durable_push() {
        let dir = tmp("commit");
        let prev = b("https://a.example", None);
        let cur = b("https://b.example", None);
        write(&dir, &prev);
        let pending = Pending {
            current: cur,
            event: event(&prev, &b("https://b.example", None), "a", "h"),
        };
        let mut spool = Spool::in_memory(16);
        commit(&dir, pending, &mut spool);
        assert_eq!(spool.len(), 1);
        // In-memory spool is not durable: keep the old binding so it re-fires.
        assert_eq!(read(&dir), Some(prev));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
