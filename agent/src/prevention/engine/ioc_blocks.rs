//! Keeps installed IoC firewall drops in step with the policy and with what an
//! indicator may still block, and reports how much of the policy blocks.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tracing::{info, warn};

use crate::prevention::audit::AuditRecord;
use crate::prevention::ioc_blocks::{IocBlock, IocBlocks};
use crate::prevention::network::{self, Backend, InstalledBlocks};
use crate::prevention::policy::RuleAction;
use crate::schema::{EventAction, Severity};

use super::dispatch::blocking;
use super::Engine;

/// How often blocks are checked against policy and time.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

/// Who holds an installed block of an address.
pub(super) enum Holder {
    /// Nobody, or a recorded rule match.
    Free,
    /// Not a recorded rule match, e.g. a `block_ip` command from before a
    /// restart. `settled` when it will not be lifted as a block of an earlier
    /// version.
    Operator { settled: bool },
    /// The firewall could not be read.
    Unknown,
}

/// Why a drop is lifted.
struct Lift {
    addr: IpAddr,
    block: Option<IocBlock>,
    cause: &'static str,
    reason: &'static str,
    severity: Severity,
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
                self.audit.flush_withheld(Instant::now());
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

    /// Who holds a block of `addr`. Call with the `blocked` lock held and only
    /// for addresses it does not list.
    pub(super) fn block_holder(&self, addr: IpAddr) -> Holder {
        let backend = self.cfg.net_backend;
        let (recorded, checked) = {
            let blocks = self.ioc_blocks();
            (
                blocks.list().iter().any(|b| b.addr == addr),
                blocks.legacy_checked(),
            )
        };
        if recorded || matches!(backend, Backend::None) {
            return Holder::Free;
        }
        let holds = || network::installed_blocks(backend).ok()?.holds(addr);
        // Somebody may have removed the whole chain: create it and look again.
        let held = holds().or_else(|| {
            let _ = network::ensure_chains(backend);
            holds()
        });
        match held {
            Some(true) => {
                let checked = if addr.is_ipv4() { checked.0 } else { checked.1 };
                Holder::Operator {
                    settled: checked && !self.ioc_blocks().legacy().contains(&addr),
                }
            }
            Some(false) => Holder::Free,
            None => Holder::Unknown,
        }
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
        if current
            .as_ref()
            .is_some_and(|m| m.action == RuleAction::Block)
        {
            return None;
        }
        // The rules of a signed policy are not stored. Until one arrives after a
        // restart it is unknown whether the rule still exists.
        let policy_pending =
            block.signed_policy && !self.signed_policy_seen.load(Ordering::Acquire);
        if policy_pending && !block.indicator {
            // Uncertainty does not end a policy rule (B-0041 D6).
            return None;
        }
        match current {
            Some(m) => Some(match m.withheld {
                Some(why) => (why.code(), why.describe()),
                None => ("rule_monitors", "the rule no longer blocks"),
            }),
            None if policy_pending => Some((
                "policy_unavailable",
                "no signed policy arrived since the agent started, so the indicator's authorization is not proven",
            )),
            None => Some(("rule_revoked", "the rule is no longer in the policy")),
        }
    }

    pub(super) async fn reconcile_ioc_blocks(&self) {
        // The lock orders this against new drops and operator commands, also
        // while the firewall tools run.
        let mut blocked = self.blocked.lock().await;
        blocking(|| self.reconcile_locked(&mut blocked));
    }

    fn reconcile_locked(&self, blocked: &mut HashSet<String>) {
        let backend = self.cfg.net_backend;
        let damage = self.ioc_blocks().take_damage();
        if let Some(damage) = damage {
            self.report_damaged_record(&damage);
        }
        let (recorded, checked, pending) = {
            let blocks = self.ioc_blocks();
            (
                blocks.list().to_vec(),
                blocks.legacy_checked(),
                !blocks.legacy().is_empty(),
            )
        };
        if (recorded.is_empty() && checked == (true, true) && !pending)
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
        self.find_legacy_blocks(blocked, &installed);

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
                    severity: Severity::Medium,
                });
            } else {
                blocked.insert(addr.to_string());
            }
        }
        let legacy = self.ioc_blocks().legacy().to_vec();
        for addr in legacy {
            if hosts.contains(&addr) {
                lifts.push(Lift {
                    addr,
                    block: None,
                    cause: "origin_unrecorded",
                    reason: "installed by an earlier agent version without a record of its origin; block it again with a signed block_ip command if it is still needed",
                    // Possibly an operator's block, which only they can restore.
                    severity: Severity::High,
                });
            } else if installed.readable(addr) {
                self.ioc_blocks().forget(addr);
            }
        }
        let now = Instant::now();
        lifts.retain(|lift| self.ioc_blocks().lift_due(lift.addr, now));
        self.lift(blocked, lifts, now);
    }

    /// Earlier versions did not record who installed a block. List those blocks
    /// once per address family, at the first readable listing: a single address
    /// without a deadline is what a rule match installs, and its authorization
    /// cannot be established. Networks and blocks with a deadline only come from
    /// signed commands and stay.
    fn find_legacy_blocks(&self, blocked: &HashSet<String>, installed: &InstalledBlocks) {
        let mut blocks = self.ioc_blocks();
        let (ipv4, ipv6) = blocks.legacy_checked();
        let (new_v4, new_v6) = (!ipv4 && installed.ipv4, !ipv6 && installed.ipv6);
        if !new_v4 && !new_v6 {
            return;
        }
        // Blocked by this process: an operator command or a recorded match.
        let known: HashSet<IpAddr> = blocked
            .iter()
            .filter_map(|target| network::host_address(target))
            .chain(blocks.list().iter().map(|b| b.addr))
            .collect();
        let found = installed
            .hosts()
            .into_iter()
            .filter(|addr| if addr.is_ipv4() { new_v4 } else { new_v6 })
            .filter(|addr| !known.contains(addr))
            .collect();
        if let Err(error) = blocks.set_legacy((ipv4 || new_v4, ipv6 || new_v6), found) {
            warn!(%error, "cannot record the check of earlier blocks; will retry");
        }
    }

    /// The record was lost, so nothing tells rule matches from operator blocks.
    /// Every block stays; an administrator has to decide about them.
    fn report_damaged_record(&self, damage: &str) {
        const LISTED: usize = 100;
        let kept: Option<Vec<String>> = network::installed_blocks(self.cfg.net_backend)
            .ok()
            .map(|i| i.hosts().iter().map(IpAddr::to_string).collect());
        warn!(
            damage,
            "IoC block record lost; installed blocks stay in place"
        );
        self.audit.record(
            AuditRecord::failed(
                EventAction::Detected,
                Severity::High,
                "ioc_block_record_damaged",
                "<ioc_blocks>",
                format!("record of automatic IP blocks is {damage}; all installed blocks stay and are no longer lifted automatically. Check them and remove outdated ones with unblock_ip"),
            )
            .details(json!({
                "kept_count": kept.as_ref().map(Vec::len),
                "kept": kept.map(|k| k.into_iter().take(LISTED).collect::<Vec<_>>()),
            })),
        );
    }

    /// Remove drops and audit each outcome.
    fn lift(&self, blocked: &mut HashSet<String>, lifts: Vec<Lift>, now: Instant) {
        if lifts.is_empty() {
            return;
        }
        let backend = self.cfg.net_backend;
        let mut errors: BTreeMap<IpAddr, String> = lifts
            .iter()
            .filter_map(|l| {
                let error = network::unblock_ip(backend, &l.addr.to_string()).err()?;
                Some((l.addr, format!("{error:#}")))
            })
            .collect();
        // Only the firewall itself proves that a drop is gone.
        let left = network::installed_blocks(backend);
        for lift in &lifts {
            let gone = left
                .as_ref()
                .is_ok_and(|l| l.holds(lift.addr) == Some(false));
            let reason = if gone {
                blocked.remove(&lift.addr.to_string());
                self.ioc_blocks().forget(lift.addr);
                info!(addr = %lift.addr, cause = lift.cause, "IoC block lifted");
                format!("IoC block on {} lifted: {}", lift.addr, lift.reason)
            } else {
                // Retried with growing pauses, reported once.
                if !self.ioc_blocks().lift_failed(lift.addr, now) {
                    continue;
                }
                let error = errors
                    .remove(&lift.addr)
                    .unwrap_or_else(|| "the rule is still installed".into());
                warn!(addr = %lift.addr, cause = lift.cause, error, "IoC block could not be lifted; will retry");
                format!(
                    "IoC block on {} not lifted ({error}): {}",
                    lift.addr, lift.reason
                )
            };
            let mut record = AuditRecord::ok(
                EventAction::IpUnblocked,
                lift.severity,
                "ip_unblock",
                lift.addr.to_string(),
                reason,
            )
            .success(gone)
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
