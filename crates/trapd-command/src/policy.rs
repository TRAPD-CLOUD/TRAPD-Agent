//! IoC (Indicator-of-Compromise) policy: data model, matchers and store.
//!
//! Rules can come from two places:
//!
//!   * `/etc/trapd/policy.json` — local boot-time rules (operator-managed)
//!   * Backend `update_policy` commands — pushed at runtime, Ed25519-signed
//!
//! Both sources merge into a single in-memory `PolicyStore` behind an
//! `Arc<RwLock<…>>`.  Matchers are designed to be cheap enough to evaluate on
//! every exec/connect/dns event in the hot path.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use globset::GlobMatcher;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// What to do when a rule matches.  `Block` triggers the active response
/// (kill / drop / quarantine); `Alert` only emits an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    Alert,
}

/// A single IoC rule.  The `type` discriminator is the on-the-wire string.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IocRule {
    /// SHA256 of the executable on disk (lower-case hex, no "sha256:" prefix).
    Sha256 {
        id: String,
        value: String,
        action: RuleAction,
    },
    /// Shell-style glob against the absolute exe path (e.g. `/tmp/**/*.sh`).
    PathGlob {
        id: String,
        value: String,
        action: RuleAction,
    },
    /// Exact match against the kernel `comm` field (max 15 chars + NUL).
    Comm {
        id: String,
        value: String,
        action: RuleAction,
    },
    /// Parent comm + child comm pair (e.g. word/excel → bash).
    ParentChild {
        id: String,
        parent: String,
        child: String,
        action: RuleAction,
    },
    /// Single IP literal (v4 or v6).
    Ip {
        id: String,
        value: IpAddr,
        action: RuleAction,
    },
    /// IP network in CIDR form (e.g. `185.220.101.0/24`).
    Cidr {
        id: String,
        value: IpNet,
        action: RuleAction,
    },
    /// Destination port (TCP/UDP).
    Port {
        id: String,
        value: u16,
        action: RuleAction,
    },
    /// Fully-qualified domain (case-insensitive, exact match on DNS qname).
    Domain {
        id: String,
        value: String,
        action: RuleAction,
    },
}

#[allow(dead_code)]
impl IocRule {
    pub fn id(&self) -> &str {
        match self {
            IocRule::Sha256 { id, .. }
            | IocRule::PathGlob { id, .. }
            | IocRule::Comm { id, .. }
            | IocRule::ParentChild { id, .. }
            | IocRule::Ip { id, .. }
            | IocRule::Cidr { id, .. }
            | IocRule::Port { id, .. }
            | IocRule::Domain { id, .. } => id,
        }
    }

    pub fn action(&self) -> RuleAction {
        match self {
            IocRule::Sha256 { action, .. }
            | IocRule::PathGlob { action, .. }
            | IocRule::Comm { action, .. }
            | IocRule::ParentChild { action, .. }
            | IocRule::Ip { action, .. }
            | IocRule::Cidr { action, .. }
            | IocRule::Port { action, .. }
            | IocRule::Domain { action, .. } => *action,
        }
    }
}

/// A matched rule plus a human-readable explanation.
#[derive(Debug, Clone)]
pub struct Match {
    pub rule_id: String,
    pub action: RuleAction,
    pub reason: String,
}

/// Snapshot of the in-memory rule index.  Designed for read-mostly access:
/// rebuilt wholesale on policy update, read lock-free on every event.
#[derive(Default, Debug, Clone)]
pub struct PolicyStore {
    sha256: HashMap<String, (String, RuleAction)>,
    comm: HashSet<String>,
    comm_rules: HashMap<String, (String, RuleAction)>,
    parent_child: Vec<(String, String, String, RuleAction)>,
    path_globs: Vec<(String, GlobMatcher, RuleAction)>,
    ips: Vec<(String, IpAddr, RuleAction)>,
    cidrs: Vec<(String, IpNet, RuleAction)>,
    ports: Vec<(String, u16, RuleAction)>,
    domains: HashMap<String, (String, RuleAction)>,
    raw: Vec<IocRule>,
    /// Windows semantics: process names and paths compare case-insensitively
    /// and `\` separates path components. Fixed when the store is built, so
    /// rules authored for Linux keep their exact-match behaviour there.
    windows: bool,
}

impl PolicyStore {
    pub fn from_rules(rules: Vec<IocRule>) -> Result<Self> {
        Self::from_rules_for(rules, cfg!(windows))
    }

    /// Build a store with explicit platform matching semantics (tests exercise
    /// the Windows rules on every platform through this).
    pub(crate) fn from_rules_for(rules: Vec<IocRule>, windows: bool) -> Result<Self> {
        let mut store = PolicyStore {
            windows,
            ..PolicyStore::default()
        };
        for r in &rules {
            store.index(r)?;
        }
        store.raw = rules;
        Ok(store)
    }

    fn index(&mut self, r: &IocRule) -> Result<()> {
        match r {
            IocRule::Sha256 { id, value, action } => {
                index_exact(&mut self.sha256, value.to_ascii_lowercase(), id, *action);
            }
            IocRule::Comm { id, value, action } => {
                let name = self.fold(value);
                self.comm.insert(name.clone());
                index_exact(&mut self.comm_rules, name, id, *action);
            }
            IocRule::ParentChild {
                parent,
                child,
                id,
                action,
            } => {
                self.parent_child
                    .push((self.fold(parent), self.fold(child), id.clone(), *action));
            }
            IocRule::PathGlob { id, value, action } => {
                // Windows paths: `\` is a separator, not a glob escape, and names
                // are case-insensitive.
                let pattern = if self.windows {
                    value.replace('\\', "/")
                } else {
                    value.clone()
                };
                let g = globset::GlobBuilder::new(&pattern)
                    .case_insensitive(self.windows)
                    .build()
                    .with_context(|| format!("invalid path glob in rule {id}: {value}"))?
                    .compile_matcher();
                self.path_globs.push((id.clone(), g, *action));
            }
            IocRule::Ip { id, value, action } => {
                self.ips.push((id.clone(), canonical_ip(*value), *action))
            }
            IocRule::Cidr { id, value, action } => {
                self.cidrs
                    .push((id.clone(), canonical_net(*value), *action))
            }
            IocRule::Port { id, value, action } => self.ports.push((id.clone(), *value, *action)),
            IocRule::Domain { id, value, action } => {
                index_exact(&mut self.domains, value.to_ascii_lowercase(), id, *action);
            }
        }
        Ok(())
    }

    /// Case-fold a process name on platforms where names are case-insensitive.
    fn fold(&self, s: &str) -> String {
        if self.windows {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    }

    /// Used by the Linux LSM loader.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn rules(&self) -> &[IocRule] {
        &self.raw
    }
    pub fn has_sha256_rules(&self) -> bool {
        !self.sha256.is_empty()
    }
    /// Whether any rule needs the parent process name. Resolving it costs a
    /// syscall (or a process-handle open on Windows) per process start, so it is
    /// only done when a rule can use it.
    pub fn has_parent_child_rules(&self) -> bool {
        !self.parent_child.is_empty()
    }

    /// Whether any rule can match a process exec event. `false` lets the
    /// per-process enforcement path return before any allocation or lookup.
    pub fn has_exec_rules(&self) -> bool {
        !(self.sha256.is_empty()
            && self.comm_rules.is_empty()
            && self.path_globs.is_empty()
            && self.parent_child.is_empty())
    }

    /// Match a process exec event.  Returns the highest-severity match
    /// (`Block` wins over `Alert`).
    pub fn match_exec(
        &self,
        exe_path: &str,
        comm: &str,
        parent_comm: Option<&str>,
        sha256_hex: Option<&str>,
    ) -> Option<Match> {
        let mut best: Option<Match> = None;

        if let Some(h) = sha256_hex {
            if let Some((id, action)) = self.sha256.get(&h.to_ascii_lowercase()) {
                best = upgrade(
                    best,
                    Match {
                        rule_id: id.clone(),
                        action: *action,
                        reason: format!("SHA256 match: {h}"),
                    },
                );
            }
        }

        let comm_key = self.fold(comm);
        if let Some((id, action)) = self.comm_rules.get(&comm_key) {
            best = upgrade(
                best,
                Match {
                    rule_id: id.clone(),
                    action: *action,
                    reason: format!("comm match: {comm}"),
                },
            );
        }

        let path_key = if self.windows {
            std::borrow::Cow::Owned(exe_path.replace('\\', "/"))
        } else {
            std::borrow::Cow::Borrowed(exe_path)
        };
        for (id, glob, action) in &self.path_globs {
            if glob.is_match(path_key.as_ref()) {
                best = upgrade(
                    best,
                    Match {
                        rule_id: id.clone(),
                        action: *action,
                        reason: format!("path glob {} matched {}", glob.glob().glob(), exe_path),
                    },
                );
            }
        }

        if let Some(parent) = parent_comm {
            let (parent_key, child_key) = (self.fold(parent), comm_key);
            for (p, c, id, action) in &self.parent_child {
                if *p == parent_key && *c == child_key {
                    best = upgrade(
                        best,
                        Match {
                            rule_id: id.clone(),
                            action: *action,
                            reason: format!("parent/child pair {parent}/{comm}"),
                        },
                    );
                }
            }
        }

        best
    }

    /// Match a network destination.
    #[allow(dead_code)]
    pub fn match_network(&self, addr: IpAddr, port: u16) -> Option<Match> {
        self.match_network_inner(addr, Some(port))
    }

    /// Match an address against `Ip`/`Cidr` rules only, ignoring `Port` rules
    /// (for the remote peer of an inbound connection, whose port is its own).
    pub fn match_network_address(&self, addr: IpAddr) -> Option<Match> {
        self.match_network_inner(addr, None)
    }

    fn match_network_inner(&self, addr: IpAddr, port: Option<u16>) -> Option<Match> {
        // A dual-stack socket reports an IPv4 peer as `::ffff:a.b.c.d`; rules
        // are indexed in the same canonical form, so both spellings match.
        let addr = canonical_ip(addr);
        let mut best: Option<Match> = None;
        for (id, ip, action) in &self.ips {
            if *ip == addr {
                best = upgrade(
                    best,
                    Match {
                        rule_id: id.clone(),
                        action: *action,
                        reason: format!("IP match: {addr}"),
                    },
                );
            }
        }
        for (id, cidr, action) in &self.cidrs {
            if cidr.contains(&addr) {
                best = upgrade(
                    best,
                    Match {
                        rule_id: id.clone(),
                        action: *action,
                        reason: format!("CIDR match: {addr} ∈ {cidr}"),
                    },
                );
            }
        }
        for (id, p, action) in &self.ports {
            if Some(*p) == port {
                best = upgrade(
                    best,
                    Match {
                        rule_id: id.clone(),
                        action: *action,
                        reason: format!("port match: {p}"),
                    },
                );
            }
        }
        best
    }

    /// Match a DNS query name (case-insensitive exact match).
    #[allow(dead_code)]
    pub fn match_domain(&self, qname: &str) -> Option<Match> {
        let q = qname.to_ascii_lowercase();
        if let Some((id, action)) = self.domains.get(&q) {
            Some(Match {
                rule_id: id.clone(),
                action: *action,
                reason: format!("domain match: {q}"),
            })
        } else {
            None
        }
    }
}

/// Retain the first rule at a given action, with Block taking precedence.
fn index_exact(
    index: &mut HashMap<String, (String, RuleAction)>,
    value: String,
    id: &str,
    action: RuleAction,
) {
    let existing = index
        .entry(value)
        .or_insert_with(|| (id.to_string(), action));
    if existing.1 == RuleAction::Alert && action == RuleAction::Block {
        *existing = (id.to_string(), action);
    }
}

/// `Block` outranks `Alert`; otherwise keep the first match.
/// Map an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4.
pub fn canonical_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        v4 => v4,
    }
}

/// Map a network inside `::ffff:0:0/96` to the equivalent IPv4 network.
fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.addr().to_ipv4_mapped() {
            Some(v4) => ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
                .map(|n| IpNet::V4(n.trunc()))
                .unwrap_or(net),
            None => net,
        },
        other => other,
    }
}

fn upgrade(current: Option<Match>, new: Match) -> Option<Match> {
    match current {
        None => Some(new),
        Some(c) => {
            if c.action == RuleAction::Block || new.action != RuleAction::Block {
                Some(c)
            } else {
                Some(new)
            }
        }
    }
}

/// Shared, atomically-replaceable policy handle.
#[derive(Clone, Default)]
pub struct PolicyHandle {
    inner: Arc<RwLock<PolicyStore>>,
}

impl PolicyHandle {
    pub fn new(store: PolicyStore) -> Self {
        Self {
            inner: Arc::new(RwLock::new(store)),
        }
    }

    pub fn read(&self) -> std::sync::RwLockReadGuard<'_, PolicyStore> {
        self.inner.read().expect("policy lock poisoned")
    }

    pub fn replace(&self, store: PolicyStore) {
        if let Ok(mut g) = self.inner.write() {
            *g = store;
        } else {
            warn!("policy write lock poisoned — policy not updated");
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyFile {
    #[serde(default)]
    pub rules: Vec<IocRule>,
}

/// Load `/etc/trapd/policy.json` if present.  Missing file is **not** an
/// error: prevention starts with an empty rule set and waits for backend
/// commands.
pub fn load_local_policy(path: &Path) -> Result<PolicyStore> {
    if !path.exists() {
        info!(path = %path.display(), "no local IoC policy file — starting empty");
        return Ok(PolicyStore::default());
    }
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let file: PolicyFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let n = file.rules.len();
    let store = PolicyStore::from_rules(file.rules)?;
    info!(path = %path.display(), rules = n, "Local IoC policy loaded");
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_mapped_destinations_match_ipv4_rules_and_vice_versa() {
        let store = PolicyStore::from_rules(vec![
            IocRule::Ip {
                id: "ip".into(),
                value: "203.0.113.7".parse().unwrap(),
                action: RuleAction::Block,
            },
            IocRule::Cidr {
                id: "cidr".into(),
                value: "198.51.100.0/24".parse().unwrap(),
                action: RuleAction::Block,
            },
            IocRule::Ip {
                id: "mapped-ip".into(),
                value: "::ffff:192.0.2.9".parse().unwrap(),
                action: RuleAction::Block,
            },
            IocRule::Cidr {
                id: "mapped-cidr".into(),
                value: "::ffff:100.64.0.0/112".parse().unwrap(),
                action: RuleAction::Block,
            },
        ])
        .unwrap();
        let hit = |a: &str| {
            store
                .match_network(a.parse().unwrap(), 443)
                .map(|m| m.rule_id)
        };
        assert_eq!(hit("::ffff:203.0.113.7").as_deref(), Some("ip"));
        assert_eq!(hit("::ffff:198.51.100.20").as_deref(), Some("cidr"));
        assert_eq!(hit("192.0.2.9").as_deref(), Some("mapped-ip"));
        assert_eq!(hit("100.64.3.4").as_deref(), Some("mapped-cidr"));
        assert_eq!(hit("100.65.0.1"), None);
        // A native IPv6 address is never folded onto IPv4.
        assert_eq!(hit("::203.0.113.7"), None);
    }

    #[test]
    fn address_only_matching_ignores_port_rules() {
        let store = PolicyStore::from_rules(vec![
            IocRule::Port {
                id: "port".into(),
                value: 4444,
                action: RuleAction::Block,
            },
            IocRule::Ip {
                id: "ip".into(),
                value: "203.0.113.7".parse().unwrap(),
                action: RuleAction::Alert,
            },
        ])
        .unwrap();
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(store.match_network(other, 4444).unwrap().rule_id, "port");
        assert!(store.match_network_address(other).is_none());
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(store.match_network_address(ip).unwrap().rule_id, "ip");
    }

    #[test]
    fn exact_rules_preserve_alert_actions_and_backend_ids() {
        let store = PolicyStore::from_rules(vec![
            IocRule::Sha256 {
                id: "hash-alert".into(),
                value: "ABC123".into(),
                action: RuleAction::Alert,
            },
            IocRule::Comm {
                id: "comm-alert".into(),
                value: "bash".into(),
                action: RuleAction::Alert,
            },
            IocRule::Domain {
                id: "domain-alert".into(),
                value: "EVIL.EXAMPLE".into(),
                action: RuleAction::Alert,
            },
        ])
        .unwrap();
        for (matched, id) in [
            (
                store.match_exec("/bin/other", "other", None, Some("abc123")),
                "hash-alert",
            ),
            (
                store.match_exec("/bin/bash", "bash", None, None),
                "comm-alert",
            ),
            (store.match_domain("evil.example"), "domain-alert"),
        ] {
            let matched = matched.unwrap();
            assert_eq!(matched.action, RuleAction::Alert);
            assert_eq!(matched.rule_id, id);
        }
    }

    #[test]
    fn exec_rules_are_detected_only_for_exec_matchable_kinds() {
        assert!(!PolicyStore::default().has_exec_rules());
        let network_only = PolicyStore::from_rules(vec![IocRule::Domain {
            id: "d".into(),
            value: "evil.example".into(),
            action: RuleAction::Block,
        }])
        .unwrap();
        assert!(!network_only.has_exec_rules());
        let comm = PolicyStore::from_rules(vec![IocRule::Comm {
            id: "c".into(),
            value: "bash".into(),
            action: RuleAction::Block,
        }])
        .unwrap();
        assert!(comm.has_exec_rules());
    }

    #[test]
    fn duplicate_exact_rules_choose_block_and_preserve_its_id() {
        let store = PolicyStore::from_rules(vec![
            IocRule::Comm {
                id: "alert".into(),
                value: "bash".into(),
                action: RuleAction::Alert,
            },
            IocRule::Comm {
                id: "block".into(),
                value: "bash".into(),
                action: RuleAction::Block,
            },
        ])
        .unwrap();
        let matched = store.match_exec("/bin/bash", "bash", None, None).unwrap();
        assert_eq!(matched.action, RuleAction::Block);
        assert_eq!(matched.rule_id, "block");
    }

    #[test]
    fn windows_matching_is_case_insensitive_and_separator_agnostic() {
        let store = PolicyStore::from_rules_for(
            vec![
                IocRule::Comm {
                    id: "comm".into(),
                    value: "PowerShell.exe".into(),
                    action: RuleAction::Block,
                },
                IocRule::PathGlob {
                    id: "path".into(),
                    value: "C:\\Users\\*\\AppData\\Local\\Temp\\**\\*.EXE".into(),
                    action: RuleAction::Block,
                },
                IocRule::ParentChild {
                    parent: "WINWORD.EXE".into(),
                    child: "cmd.exe".into(),
                    id: "pair".into(),
                    action: RuleAction::Alert,
                },
            ],
            true,
        )
        .unwrap();
        let by_comm = store
            .match_exec("C:\\Windows\\x.exe", "POWERSHELL.EXE", None, None)
            .unwrap();
        assert_eq!(by_comm.rule_id, "comm");
        let by_path = store
            .match_exec(
                "c:\\users\\bob\\appdata\\local\\temp\\drop\\payload.exe",
                "payload.exe",
                None,
                None,
            )
            .unwrap();
        assert_eq!(by_path.rule_id, "path");
        let by_pair = store
            .match_exec(
                "C:\\Windows\\System32\\cmd.exe",
                "CMD.EXE",
                Some("winword.exe"),
                None,
            )
            .unwrap();
        assert_eq!(by_pair.rule_id, "pair");
    }

    #[test]
    fn unix_matching_stays_exact() {
        let store = PolicyStore::from_rules_for(
            vec![
                IocRule::Comm {
                    id: "comm".into(),
                    value: "bash".into(),
                    action: RuleAction::Block,
                },
                IocRule::PathGlob {
                    id: "path".into(),
                    value: "/tmp/**/*.sh".into(),
                    action: RuleAction::Block,
                },
            ],
            false,
        )
        .unwrap();
        assert!(store.match_exec("/bin/x", "BASH", None, None).is_none());
        assert!(store.match_exec("/TMP/a/b.sh", "x", None, None).is_none());
        assert!(store.match_exec("/tmp/a/b.sh", "x", None, None).is_some());
    }
}
