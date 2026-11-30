//! Persistent network-guard state: the hosts-file baseline for the backend host
//! and the fingerprints already reported.
//!
//! Self-hosted and sovereign deployments commonly pin the backend name to a
//! private address in the hosts file. Such an entry is not redirection when it
//! was already in place the first time the guard ran **and** the backend
//! answered over the pinned TLS channel at that moment. That set of entries
//! becomes the baseline; any later entry that is not in it (a new or changed
//! address) is still reported. The baseline never grows on its own: a
//! deliberate change of the backend address is confirmed through the `allow`
//! setting, not learned silently.
//!
//! The reported set persists so an unchanged finding is not raised again on
//! every agent restart; a finding that clears and comes back is new.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::findings::Finding;

const MAX_STATE_BYTES: u64 = 256 * 1024;
const MAX_REPORTED: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardState {
    /// Hosts-file subjects (`ip host`) accepted at first run. `None`: no
    /// baseline taken yet.
    #[serde(default)]
    pub hosts_baseline: Option<BTreeSet<String>>,
    /// Fingerprints of findings already reported and still present.
    #[serde(default)]
    pub reported: BTreeSet<String>,
}

impl GuardState {
    /// Load the state. A missing file is a fresh start; an unreadable or
    /// malformed file must not let a hosts entry be re-learned, so it yields an
    /// empty (but present) baseline that reports every entry.
    pub fn load(path: &Path) -> Self {
        match crate::paths::bounded_regular_bytes(path, MAX_STATE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|_| Self::tampered()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(_) => Self::tampered(),
        }
    }

    fn tampered() -> Self {
        Self {
            hosts_baseline: Some(BTreeSet::new()),
            reported: BTreeSet::new(),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        crate::paths::write_atomic(path, &serde_json::to_vec_pretty(self)?, 0o600)
    }

    /// Drop hosts-file findings covered by the baseline. Without a baseline,
    /// the current entries become it only when `backend_tls_ok` (the backend
    /// answered through the pinned TLS client); otherwise they are reported
    /// and the baseline is attempted again on the next scan.
    pub fn apply_hosts_baseline(
        &mut self,
        found: Vec<Finding>,
        backend_tls_ok: bool,
    ) -> Vec<Finding> {
        if self.hosts_baseline.is_none() {
            if !backend_tls_ok {
                return found;
            }
            self.hosts_baseline = Some(found.iter().filter_map(hosts_subject).collect());
        }
        let base = self.hosts_baseline.as_ref().expect("set above");
        found
            .into_iter()
            .filter(|f| hosts_subject(f).is_none_or(|s| !base.contains(&s)))
            .collect()
    }

    /// Findings not reported before; forgets fingerprints that cleared.
    pub fn fresh(&mut self, current: Vec<Finding>) -> Vec<Finding> {
        let now: BTreeSet<String> = current.iter().map(Finding::fingerprint).collect();
        self.reported.retain(|k| now.contains(k));
        current
            .into_iter()
            .filter(|f| self.reported.len() < MAX_REPORTED && self.reported.insert(f.fingerprint()))
            .collect()
    }
}

fn hosts_subject(f: &Finding) -> Option<String> {
    match f {
        Finding::Redirected {
            vector: "hosts",
            subject,
            ..
        } => Some(subject.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_schema::Severity;

    fn hosts(ip: &str) -> Finding {
        Finding::Redirected {
            vector: "hosts",
            subject: format!("{ip} dev.trapd.de"),
            detail: String::new(),
            allow_keys: vec![],
            severity: Severity::High,
        }
    }

    fn proxy() -> Finding {
        Finding::Redirected {
            vector: "proxy_env",
            subject: "http://proxy:3128".into(),
            detail: String::new(),
            allow_keys: vec![],
            severity: Severity::Medium,
        }
    }

    fn temp_state(tag: u32) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("trapd-ng-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("network_guard_state.json")
    }

    #[test]
    fn self_hosted_entry_with_working_tls_is_baselined_not_reported() {
        let mut s = GuardState::default();
        assert!(s
            .apply_hosts_baseline(vec![hosts("10.0.1.150")], true)
            .is_empty());
        assert!(s
            .apply_hosts_baseline(vec![hosts("10.0.1.150")], true)
            .is_empty());
    }

    #[test]
    fn changed_address_after_baseline_is_reported() {
        let mut s = GuardState::default();
        s.apply_hosts_baseline(vec![hosts("10.0.1.150")], true);
        let out = s.apply_hosts_baseline(vec![hosts("203.0.113.66")], true);
        assert_eq!(out, vec![hosts("203.0.113.66")]);
    }

    #[test]
    fn entry_added_after_a_clean_baseline_is_reported() {
        let mut s = GuardState::default();
        assert!(s.apply_hosts_baseline(vec![], true).is_empty());
        assert_eq!(s.hosts_baseline, Some(BTreeSet::new()));
        assert_eq!(
            s.apply_hosts_baseline(vec![hosts("10.0.1.150")], true)
                .len(),
            1
        );
    }

    #[test]
    fn no_baseline_while_tls_fails() {
        let mut s = GuardState::default();
        assert_eq!(
            s.apply_hosts_baseline(vec![hosts("10.0.1.150")], false)
                .len(),
            1
        );
        assert!(s.hosts_baseline.is_none());
    }

    #[test]
    fn proxies_are_never_baselined() {
        let mut s = GuardState::default();
        assert_eq!(s.apply_hosts_baseline(vec![proxy()], true), vec![proxy()]);
    }

    #[test]
    fn persisted_state_dedups_across_restart_and_rearms_after_clear() {
        let path = temp_state(line!());
        let mut s = GuardState::load(&path);
        assert_eq!(s.fresh(vec![proxy()]).len(), 1);
        s.save(&path).unwrap();

        let mut s = GuardState::load(&path);
        assert!(
            s.fresh(vec![proxy()]).is_empty(),
            "restart must not re-raise"
        );
        assert!(s.fresh(vec![]).is_empty());
        assert_eq!(s.fresh(vec![proxy()]).len(), 1, "cleared then back is new");
    }

    #[test]
    fn malformed_state_never_relearns_hosts_entries() {
        let path = temp_state(line!());
        std::fs::write(&path, b"{not json").unwrap();
        let mut s = GuardState::load(&path);
        assert_eq!(
            s.apply_hosts_baseline(vec![hosts("10.0.1.150")], true)
                .len(),
            1
        );
    }
}
