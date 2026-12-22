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
//!
//! A `Block` rule blocks only while [`crate::ioc_authorization`] allows it.
//! Every matcher takes the agent's [`TimeTrust`] and reports a rule that may
//! not block as `Alert` with [`Match::withheld`] set, so no caller can act on
//! an indicator without that check.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use globset::GlobMatcher;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::ioc_authorization::{
    authorize_block, IndicatorKind, MonitorReason, Provenance, TimeTrust,
};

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

    /// The indicator type whose blocking authorization can expire. `None` for
    /// policy rules (process name, path, parent/child, port), which do not age.
    pub fn indicator(&self) -> Option<IndicatorKind> {
        match self {
            IocRule::Sha256 { .. } => Some(IndicatorKind::FileHash),
            IocRule::Ip { .. } | IocRule::Cidr { .. } => Some(IndicatorKind::Address),
            IocRule::Domain { .. } => Some(IndicatorKind::Domain),
            IocRule::PathGlob { .. }
            | IocRule::Comm { .. }
            | IocRule::ParentChild { .. }
            | IocRule::Port { .. } => None,
        }
    }
}

/// A matched rule plus a human-readable explanation.
#[derive(Debug, Clone)]
pub struct Match {
    pub rule_id: String,
    /// What to do now, after the blocking authorization was checked.
    pub action: RuleAction,
    pub reason: String,
    /// Set when the rule says `Block` but only monitors.
    pub withheld: Option<MonitorReason>,
    /// The rule is an indicator, whose blocking authorization can expire (see
    /// [`IocRule::indicator`]).
    pub indicator: bool,
}

impl Match {
    fn new(rule_id: &str, action: RuleAction, reason: String) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            action,
            reason,
            withheld: None,
            indicator: false,
        }
    }

    /// Mark the match as one of an indicator and turn a block that is not
    /// authorized into an alert that says so.
    fn authorize(mut self, authorization: Result<(), MonitorReason>) -> Self {
        self.indicator = true;
        if let (RuleAction::Block, Err(why)) = (self.action, authorization) {
            self.action = RuleAction::Alert;
            self.reason = format!("{}; block not enforced: {}", self.reason, why.describe());
            self.withheld = Some(why);
        }
        self
    }

    fn rank(&self) -> u8 {
        match (self.action, self.withheld) {
            (RuleAction::Block, _) => 2,
            (RuleAction::Alert, Some(_)) => 1,
            (RuleAction::Alert, None) => 0,
        }
    }
}

/// How many `Block` rules of a policy block right now and how many only
/// monitor, by reason code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockSummary {
    pub enforced: usize,
    pub monitor_only: std::collections::BTreeMap<&'static str, usize>,
}

impl BlockSummary {
    pub fn monitored(&self) -> usize {
        self.monitor_only.values().sum()
    }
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
    provenance: Provenance,
}

impl PolicyStore {
    /// Build a store of unknown origin: its time-limited indicators and hashes
    /// block only with proven time. See [`PolicyStore::with_provenance`].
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

    pub fn with_provenance(mut self, provenance: Provenance) -> Self {
        self.provenance = provenance;
        self
    }

    fn authorization(&self, kind: IndicatorKind, time: TimeTrust) -> Result<(), MonitorReason> {
        authorize_block(kind, self.provenance, time)
    }

    fn may_block(&self, rule: &IocRule, time: TimeTrust) -> Result<(), MonitorReason> {
        rule.indicator()
            .map_or(Ok(()), |kind| self.authorization(kind, time))
    }

    /// The `Block` rules that may block right now (for block lists that are
    /// applied without a per-event match, such as the kernel maps).
    #[cfg_attr(windows, allow(dead_code))]
    pub fn enforceable_block_rules(&self, time: TimeTrust) -> Vec<IocRule> {
        self.raw
            .iter()
            .filter(|r| r.action() == RuleAction::Block && self.may_block(r, time).is_ok())
            .cloned()
            .collect()
    }

    pub fn block_summary(&self, time: TimeTrust) -> BlockSummary {
        let mut summary = BlockSummary::default();
        for rule in self.raw.iter().filter(|r| r.action() == RuleAction::Block) {
            match self.may_block(rule, time) {
                Ok(()) => summary.enforced += 1,
                Err(why) => *summary.monitor_only.entry(why.code()).or_default() += 1,
            }
        }
        summary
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
    /// (`Block` wins over a withheld block, which wins over `Alert`).
    pub fn match_exec(
        &self,
        exe_path: &str,
        comm: &str,
        parent_comm: Option<&str>,
        sha256_hex: Option<&str>,
        time: TimeTrust,
    ) -> Option<Match> {
        let mut best: Option<Match> = None;

        if let Some(h) = sha256_hex {
            if let Some((id, action)) = self.sha256.get(&h.to_ascii_lowercase()) {
                best = upgrade(
                    best,
                    Match::new(id, *action, format!("SHA256 match: {h}"))
                        .authorize(self.authorization(IndicatorKind::FileHash, time)),
                );
            }
        }

        let comm_key = self.fold(comm);
        if let Some((id, action)) = self.comm_rules.get(&comm_key) {
            best = upgrade(best, Match::new(id, *action, format!("comm match: {comm}")));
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
                    Match::new(
                        id,
                        *action,
                        format!("path glob {} matched {}", glob.glob().glob(), exe_path),
                    ),
                );
            }
        }

        if let Some(parent) = parent_comm {
            let (parent_key, child_key) = (self.fold(parent), comm_key);
            for (p, c, id, action) in &self.parent_child {
                if *p == parent_key && *c == child_key {
                    best = upgrade(
                        best,
                        Match::new(id, *action, format!("parent/child pair {parent}/{comm}")),
                    );
                }
            }
        }

        best
    }

    /// Match a network destination.
    pub fn match_network(&self, addr: IpAddr, port: u16, time: TimeTrust) -> Option<Match> {
        self.match_network_inner(addr, Some(port), time)
    }

    /// Match an address against `Ip`/`Cidr` rules only, ignoring `Port` rules
    /// (for the remote peer of an inbound connection, whose port is its own).
    pub fn match_network_address(&self, addr: IpAddr, time: TimeTrust) -> Option<Match> {
        self.match_network_inner(addr, None, time)
    }

    fn match_network_inner(
        &self,
        addr: IpAddr,
        port: Option<u16>,
        time: TimeTrust,
    ) -> Option<Match> {
        // A dual-stack socket reports an IPv4 peer as `::ffff:a.b.c.d`; rules
        // are indexed in the same canonical form, so both spellings match.
        let addr = canonical_ip(addr);
        let mut best: Option<Match> = None;
        for (id, ip, action) in &self.ips {
            if *ip == addr {
                best = upgrade(
                    best,
                    Match::new(id, *action, format!("IP match: {addr}"))
                        .authorize(self.authorization(IndicatorKind::Address, time)),
                );
            }
        }
        for (id, cidr, action) in &self.cidrs {
            if cidr.contains(&addr) {
                best = upgrade(
                    best,
                    Match::new(id, *action, format!("CIDR match: {addr} ∈ {cidr}"))
                        .authorize(self.authorization(IndicatorKind::Address, time)),
                );
            }
        }
        for (id, p, action) in &self.ports {
            if Some(*p) == port {
                best = upgrade(best, Match::new(id, *action, format!("port match: {p}")));
            }
        }
        best
    }

    /// Match a DNS query name (case-insensitive exact match).
    pub fn match_domain(&self, qname: &str, time: TimeTrust) -> Option<Match> {
        let q = qname.to_ascii_lowercase();
        if let Some((id, action)) = self.domains.get(&q) {
            Some(
                Match::new(id, *action, format!("domain match: {q}"))
                    .authorize(self.authorization(IndicatorKind::Domain, time)),
            )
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

/// Keep the match with the stronger outcome, the first one on a tie.
fn upgrade(current: Option<Match>, new: Match) -> Option<Match> {
    match current {
        Some(c) if c.rank() >= new.rank() => Some(c),
        _ => Some(new),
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
///
/// The file is managed by the operator on the host, so its hashes count as
/// trusted and keep blocking without an expiry (B-0026 D9, B-0029 D9). It
/// carries no signed start time: its addresses and domains monitor only.
pub fn load_local_policy(path: &Path) -> Result<PolicyStore> {
    if !path.exists() {
        info!(path = %path.display(), "no local IoC policy file — starting empty");
        return Ok(PolicyStore::default());
    }
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let file: PolicyFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let n = file.rules.len();
    let store = PolicyStore::from_rules(file.rules)?.with_provenance(Provenance {
        trusted_origin: true,
        authorized_from: None,
    });
    info!(path = %path.display(), rules = n, "Local IoC policy loaded");
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};

    /// Matching itself does not depend on time; the tests that do say so.
    const T: TimeTrust = TimeTrust::Uncertain;

    fn issued() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }
    fn after(age: Duration) -> TimeTrust {
        TimeTrust::Proven {
            effective_now: issued() + age,
        }
    }
    const HASH: &str = "abababababababababababababababababababababababababababababababab";

    /// One block rule of every type, each matched by its own input.
    fn every_block_rule(provenance: Provenance) -> PolicyStore {
        let file: PolicyFile = serde_json::from_value(serde_json::json!({ "rules": [
            { "type": "sha256", "id": "hash", "value": HASH, "action": "block" },
            { "type": "path_glob", "id": "path", "value": "/tmp/evil", "action": "block" },
            { "type": "comm", "id": "comm", "value": "miner", "action": "block" },
            { "type": "parent_child", "id": "pair", "parent": "word", "child": "sh", "action": "block" },
            { "type": "ip", "id": "ip", "value": "203.0.113.7", "action": "block" },
            { "type": "cidr", "id": "cidr", "value": "198.51.100.0/24", "action": "block" },
            { "type": "port", "id": "port", "value": 4444, "action": "block" },
            { "type": "domain", "id": "domain", "value": "evil.example", "action": "block" },
        ]}))
        .unwrap();
        PolicyStore::from_rules(file.rules)
            .unwrap()
            .with_provenance(provenance)
    }

    /// Rule ids that block at `time`, after checking that every rule matches.
    fn blocking(store: &PolicyStore, time: TimeTrust) -> Vec<String> {
        let neutral: IpAddr = "192.0.2.1".parse().unwrap();
        [
            store.match_exec("/x", "x", None, Some(HASH), time),
            store.match_exec("/tmp/evil", "x", None, None, time),
            store.match_exec("/x", "miner", None, None, time),
            store.match_exec("/x", "sh", Some("word"), None, time),
            store.match_network("203.0.113.7".parse().unwrap(), 443, time),
            store.match_network("198.51.100.9".parse().unwrap(), 443, time),
            store.match_network(neutral, 4444, time),
            store.match_domain("evil.example", time),
        ]
        .into_iter()
        .map(|m| m.expect("a rule that may not block still matches"))
        .inspect(|m| assert_eq!(m.withheld.is_some(), m.action == RuleAction::Alert))
        .filter(|m| m.action == RuleAction::Block)
        .map(|m| m.rule_id)
        .collect()
    }

    const POLICY_RULES: [&str; 4] = ["path", "comm", "pair", "port"];

    #[test]
    fn a_time_uncertain_agent_blocks_on_no_time_limited_indicator() {
        let signed = Provenance {
            trusted_origin: false,
            authorized_from: Some(Utc::now()),
        };
        let store = every_block_rule(signed);
        assert_eq!(blocking(&store, TimeTrust::Uncertain), POLICY_RULES);
        assert_eq!(
            store.block_summary(TimeTrust::Uncertain),
            BlockSummary {
                enforced: 4,
                monitor_only: [("time_uncertain", 4)].into(),
            }
        );
        let ids: Vec<_> = store
            .enforceable_block_rules(TimeTrust::Uncertain)
            .iter()
            .map(|r| r.id().to_string())
            .collect();
        assert_eq!(ids, POLICY_RULES);
    }

    #[test]
    fn an_expired_indicator_monitors_and_policy_rules_keep_blocking() {
        let store = every_block_rule(Provenance {
            trusted_origin: false,
            authorized_from: Some(issued()),
        });
        let all = [
            "hash", "path", "comm", "pair", "ip", "cidr", "port", "domain",
        ];
        assert_eq!(blocking(&store, after(Duration::hours(23))), all);
        let hash_and_domain = ["hash", "path", "comm", "pair", "port", "domain"];
        assert_eq!(
            blocking(&store, after(Duration::hours(24))),
            hash_and_domain
        );
        let hash_only = ["hash", "path", "comm", "pair", "port"];
        assert_eq!(blocking(&store, after(Duration::days(7))), hash_only);
        assert_eq!(blocking(&store, after(Duration::days(30))), POLICY_RULES);
        let m = store
            .match_domain("evil.example", after(Duration::days(7)))
            .unwrap();
        assert_eq!(m.withheld, Some(MonitorReason::Expired));
        assert!(m.reason.contains("expired"), "{}", m.reason);
    }

    #[test]
    fn a_withheld_block_never_hides_a_rule_that_still_blocks() {
        let rules = serde_json::from_value::<Vec<IocRule>>(serde_json::json!([
            { "type": "ip", "id": "watch", "value": "203.0.113.7", "action": "alert" },
            { "type": "cidr", "id": "stale", "value": "203.0.113.0/24", "action": "block" },
            { "type": "port", "id": "port", "value": 4444, "action": "block" },
        ]))
        .unwrap();
        let store = PolicyStore::from_rules(rules).unwrap();
        let addr = "203.0.113.7".parse().unwrap();
        let blocked = store.match_network(addr, 4444, T).unwrap();
        assert_eq!(
            (blocked.rule_id.as_str(), blocked.action),
            ("port", RuleAction::Block)
        );
        // Without it, the withheld block is reported rather than the plain alert.
        let withheld = store.match_network(addr, 443, T).unwrap();
        assert_eq!(withheld.rule_id, "stale");
        assert_eq!(withheld.action, RuleAction::Alert);
        assert_eq!(withheld.withheld, Some(MonitorReason::TimeUncertain));
    }

    #[test]
    fn the_local_policy_file_keeps_its_hash_blocks_and_old_or_newer_files_parse() {
        let path = std::env::temp_dir().join(format!("trapd-policy-{}.json", uuid::Uuid::new_v4()));
        // A file from before this change, plus fields this version does not know.
        let file = serde_json::json!({ "schema": 9, "rules": [
            { "type": "sha256", "id": "hash", "value": HASH, "action": "block", "origin": "x" },
            { "type": "ip", "id": "ip", "value": "203.0.113.7", "action": "block" },
        ]});
        std::fs::write(&path, file.to_string()).unwrap();
        let store = load_local_policy(&path);
        std::fs::remove_file(&path).unwrap();
        let store = store.unwrap();
        let hash = store.match_exec("/x", "x", None, Some(HASH), T).unwrap();
        assert_eq!(hash.action, RuleAction::Block);
        let ip = store
            .match_network("203.0.113.7".parse().unwrap(), 443, T)
            .unwrap();
        assert_eq!(ip.action, RuleAction::Alert);
    }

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
                .match_network(a.parse().unwrap(), 443, T)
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
        assert_eq!(store.match_network(other, 4444, T).unwrap().rule_id, "port");
        assert!(store.match_network_address(other, T).is_none());
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(store.match_network_address(ip, T).unwrap().rule_id, "ip");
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
                store.match_exec("/bin/other", "other", None, Some("abc123"), T),
                "hash-alert",
            ),
            (
                store.match_exec("/bin/bash", "bash", None, None, T),
                "comm-alert",
            ),
            (store.match_domain("evil.example", T), "domain-alert"),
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
        let matched = store
            .match_exec("/bin/bash", "bash", None, None, T)
            .unwrap();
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
            .match_exec("C:\\Windows\\x.exe", "POWERSHELL.EXE", None, None, T)
            .unwrap();
        assert_eq!(by_comm.rule_id, "comm");
        let by_path = store
            .match_exec(
                "c:\\users\\bob\\appdata\\local\\temp\\drop\\payload.exe",
                "payload.exe",
                None,
                None,
                T,
            )
            .unwrap();
        assert_eq!(by_path.rule_id, "path");
        let by_pair = store
            .match_exec(
                "C:\\Windows\\System32\\cmd.exe",
                "CMD.EXE",
                Some("winword.exe"),
                None,
                T,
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
        assert!(store.match_exec("/bin/x", "BASH", None, None, T).is_none());
        assert!(store
            .match_exec("/TMP/a/b.sh", "x", None, None, T)
            .is_none());
        assert!(store
            .match_exec("/tmp/a/b.sh", "x", None, None, T)
            .is_some());
    }
}
