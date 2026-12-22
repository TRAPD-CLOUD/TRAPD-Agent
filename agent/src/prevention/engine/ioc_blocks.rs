//! Keeps installed IoC firewall drops in step with the policy and with what an
//! indicator may still block, and reports how much of the policy blocks.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tracing::{info, warn};

use crate::prevention::audit::AuditRecord;
use crate::prevention::ioc_blocks::{IocBlock, IocBlocks};
use crate::prevention::network::{self, Backend};
use crate::prevention::policy::RuleAction;
use crate::schema::{EventAction, Severity};

use super::Engine;

/// How often blocks are checked against policy and time.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

/// Attempts per pass to remove a drop. `iptables` deletes one copy per call,
/// and versions before the record added a copy after every agent restart.
const LIFT_ATTEMPTS: usize = 8;

/// Why a drop is lifted.
struct Lift {
    addr: IpAddr,
    block: Option<IocBlock>,
    cause: &'static str,
    reason: &'static str,
}

impl Engine {
    /// Bring installed drops in line before anything is enforced, then keep
    /// checking. Runs also while prevention is disabled: it only removes drops.
    pub async fn start_ioc_reconciler(self: Arc<Self>) {
        self.reconcile_ioc_policy().await;
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + RECONCILE_INTERVAL;
            let mut ticker = tokio::time::interval_at(start, RECONCILE_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                self.reconcile_ioc_policy().await;
                // A hash whose authorization ended leaves the kernel list too.
                if self.prevention_enabled() {
                    self.kernel_blocker
                        .sync(&self.policy, (self.time_trust)())
                        .await;
                }
            }
        });
    }

    pub(super) async fn reconcile_ioc_policy(&self) {
        self.reconcile_ioc_blocks().await;
        self.report_ioc_protection();
    }

    pub(super) fn ioc_blocks(&self) -> std::sync::MutexGuard<'_, IocBlocks> {
        // Every change is a single update; the record stays consistent even if
        // a holder panicked.
        self.ioc_blocks.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// An operator command now decides about `target`; it is no longer an
    /// automatic drop. Call with the `blocked` lock held.
    pub(super) fn release_ioc_block(&self, target: &str) {
        if let Some(addr) = network::host_address(target) {
            self.ioc_blocks().forget(addr);
        }
    }

    /// Whether `addr` is already dropped by a block no rule match installed,
    /// e.g. a `block_ip` command from before a restart. Call with the `blocked`
    /// lock held and only for addresses it does not list.
    pub(super) fn holds_operator_block(&self, addr: IpAddr) -> bool {
        if self.ioc_blocks().list().iter().any(|b| b.addr == addr) {
            return false;
        }
        network::installed_blocks(self.cfg.net_backend).is_ok_and(|i| i.hosts().contains(&addr))
    }

    /// Why the drop may not stay, or `None` while the evidence it was installed
    /// on still leads to a block under the current policy and time.
    fn lift_cause(&self, block: &IocBlock) -> Option<(&'static str, &'static str)> {
        let time = (self.time_trust)();
        let policy = self.policy.read();
        let current = match (&block.qname, block.port) {
            (Some(qname), _) => policy.match_domain(qname, time),
            (None, Some(port)) => policy.match_network(block.addr, port, time),
            (None, None) => policy.match_network_address(block.addr, time),
        };
        match current {
            Some(m) if m.action == RuleAction::Block => None,
            Some(m) => Some(match m.withheld {
                Some(why) => (why.code(), why.describe()),
                None => ("rule_monitors", "the rule no longer blocks"),
            }),
            None => Some(("rule_revoked", "the rule is no longer in the policy")),
        }
    }

    pub(super) async fn reconcile_ioc_blocks(&self) {
        let backend = self.cfg.net_backend;
        // The lock orders this against new drops and operator commands.
        let mut blocked = self.blocked.lock().await;
        let (recorded, legacy_checked) = {
            let blocks = self.ioc_blocks();
            (blocks.list().to_vec(), blocks.legacy_checked())
        };
        if (recorded.is_empty() && legacy_checked == (true, true))
            || matches!(backend, Backend::None)
        {
            return;
        }
        let installed = match network::installed_blocks(backend) {
            Ok(installed) => installed,
            Err(error) => {
                warn!(%error, "cannot check installed IoC blocks; will retry");
                return;
            }
        };
        let hosts = installed.hosts();

        let mut lifts = Vec::new();
        for block in recorded {
            let addr = block.addr;
            if !hosts.contains(&addr) {
                // Gone (reboot, flushed table): the next match installs it anew.
                if installed.readable(addr) {
                    blocked.remove(&addr.to_string());
                    self.ioc_blocks().forget(addr);
                }
            } else if let Some((cause, reason)) = self.lift_cause(&block) {
                lifts.push(Lift {
                    addr,
                    block: Some(block),
                    cause,
                    reason,
                });
            } else {
                blocked.insert(addr.to_string());
            }
        }
        if legacy_checked != (true, true) {
            // Earlier versions did not record who installed a block. A single
            // address without a deadline is what a rule match installs, and its
            // authorization cannot be established. Networks and blocks with a
            // deadline only come from signed commands and stay.
            let known = |addr: &IpAddr| {
                blocked.contains(&addr.to_string())
                    || self.ioc_blocks().list().iter().any(|b| b.addr == *addr)
            };
            let checked = |addr: &IpAddr| {
                if addr.is_ipv4() {
                    legacy_checked.0
                } else {
                    legacy_checked.1
                }
            };
            for addr in hosts.iter().filter(|addr| !checked(addr) && !known(addr)) {
                lifts.push(Lift {
                    addr: *addr,
                    block: None,
                    cause: "origin_unrecorded",
                    reason: "installed by an earlier agent version without a record of its origin; block it again with a signed block_ip command if it is still needed",
                });
            }
        }

        let left = self.lift(&mut blocked, lifts);
        let now_checked = (
            legacy_checked.0 || (installed.ipv4 && !left.iter().any(IpAddr::is_ipv4)),
            legacy_checked.1 || (installed.ipv6 && !left.iter().any(IpAddr::is_ipv6)),
        );
        if now_checked != legacy_checked {
            if let Err(error) = self.ioc_blocks().set_legacy_checked(now_checked) {
                warn!(%error, "cannot record the check of earlier blocks; will retry");
            }
        }
    }

    /// Remove drops and audit each outcome. Returns the drops still
    /// installed.
    fn lift(
        &self,
        blocked: &mut std::collections::HashSet<String>,
        lifts: Vec<Lift>,
    ) -> Vec<IpAddr> {
        let backend = self.cfg.net_backend;
        let mut remaining: BTreeMap<IpAddr, Option<String>> =
            lifts.iter().map(|l| (l.addr, None)).collect();
        for _ in 0..LIFT_ATTEMPTS {
            if remaining.is_empty() {
                break;
            }
            for (addr, error) in &mut remaining {
                *error = network::unblock_ip(backend, &addr.to_string())
                    .err()
                    .map(|e| format!("{e:#}"));
            }
            // Only the firewall itself proves that a drop is gone.
            match network::installed_blocks(backend) {
                Ok(now) => {
                    let hosts = now.hosts();
                    remaining.retain(|addr, _| hosts.contains(addr) || !now.readable(*addr));
                }
                Err(_) => break,
            }
        }
        for lift in &lifts {
            let failure = remaining.get(&lift.addr);
            let reason = match failure {
                None => {
                    blocked.remove(&lift.addr.to_string());
                    self.ioc_blocks().forget(lift.addr);
                    info!(addr = %lift.addr, cause = lift.cause, "IoC block lifted");
                    format!("IoC block lifted: {}", lift.reason)
                }
                Some(error) => {
                    // Retried on every pass, reported once.
                    if !self.ioc_blocks().first_failure(lift.addr) {
                        continue;
                    }
                    let error = error.as_deref().unwrap_or("the rule is still installed");
                    warn!(addr = %lift.addr, cause = lift.cause, error, "IoC block could not be lifted; will retry");
                    format!("IoC block not lifted ({error}): {}", lift.reason)
                }
            };
            let mut record = AuditRecord::ok(
                EventAction::IpUnblocked,
                Severity::Medium,
                "ip_unblock",
                lift.addr.to_string(),
                reason,
            )
            .success(failure.is_none())
            .details(json!({
                "source": "ioc_policy",
                "cause": lift.cause,
                "block": lift.block,
            }));
            if let Some(block) = &lift.block {
                record = record.rule_id(block.rule_id.clone());
            }
            self.audit.record(record);
        }
        remaining.into_keys().collect()
    }

    /// Publish how many block rules only monitor: in every heartbeat
    /// (`coverage.ioc_block_rules`) and as an event when it changes.
    pub(super) fn report_ioc_protection(&self) {
        let summary = self.policy.read().block_summary((self.time_trust)());
        let monitored = summary.monitored();
        crate::telemetry::coverage::update(|c| {
            c.ioc_block_rules = if summary.enforced + monitored == 0 {
                Default::default()
            } else {
                BTreeMap::from([
                    ("enforced".to_string(), summary.enforced as u64),
                    ("monitor_only".to_string(), monitored as u64),
                ])
            };
        });
        let was_reduced = {
            let mut last = self
                .ioc_protection
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if *last == summary {
                return;
            }
            let was_reduced = last.monitored() > 0;
            last.clone_from(&summary);
            was_reduced
        };
        if monitored == 0 && !was_reduced {
            return;
        }
        let total = summary.enforced + monitored;
        let (severity, reason) = if monitored > 0 {
            warn!(monitored, total, "IoC block rules are monitored only");
            (
                Severity::Medium,
                format!("{monitored} of {total} block rule(s) monitor instead of blocking"),
            )
        } else {
            (
                Severity::Info,
                format!("all {total} block rule(s) block again"),
            )
        };
        self.audit.record(
            AuditRecord::ok(
                EventAction::PolicyUpdated,
                severity,
                "ioc_protection_state",
                "<policy>",
                reason,
            )
            .details(json!({
                "enforced": summary.enforced,
                "monitor_only": monitored,
                "monitor_reasons": summary.monitor_only,
            })),
        );
    }
}
