//! IP block / unblock commands, Windows TTL expiry and policy updates.

use std::sync::Arc;

use serde_json::json;
use tracing::{info, warn};

use crate::prevention::audit::AuditRecord;
use crate::prevention::ioc_authorization::Provenance;
use crate::prevention::network;
use crate::prevention::policy::{IocRule, PolicyStore};
use crate::schema::{EventAction, Severity};
#[cfg(windows)]
use {crate::prevention::network::Backend, std::time::Duration};

use super::Engine;

impl Engine {
    /// Recover persistent Windows deadlines before consuming new responses.
    #[cfg(windows)]
    pub async fn start_firewall_expiry(self: Arc<Self>) {
        if !matches!(self.cfg.net_backend, Backend::WindowsFirewall) {
            return;
        }
        // Reconcile before starting command/event consumers, then retry even
        // when prevention has been disabled since installing rules.
        self.reconcile_firewall_expiry().await;
        tokio::spawn(async move {
            let period = Duration::from_secs(5);
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                self.reconcile_firewall_expiry().await;
            }
        });
    }

    #[cfg(windows)]
    pub(super) async fn reconcile_firewall_expiry(&self) {
        let mut blocked = self.blocked.lock().await;
        let expired =
            match tokio::task::spawn_blocking(crate::prevention::winfirewall::expire_due_blocks)
                .await
            {
                Ok(Ok(expired)) => expired,
                Ok(Err(error)) => {
                    warn!(%error, "firewall TTL reconciliation failed; will retry");
                    return;
                }
                Err(error) => {
                    warn!(%error, "firewall TTL reconciliation task failed; will retry");
                    return;
                }
            };
        for expiry in expired {
            blocked.retain(|key| {
                network::canonical_windows_target(key).ok().as_deref()
                    != Some(expiry.target.as_str())
            });
            self.audit.record(
                AuditRecord::ok(
                    EventAction::IpUnblocked,
                    Severity::Info,
                    "ip_unblock",
                    expiry.target,
                    "TTL expired",
                )
                .command_id(expiry.command_id),
            );
        }
    }

    pub(super) async fn cmd_block_ip(&self, ip: &str, ttl_secs: Option<u64>, cmd_id: &str) {
        let mut blocked = self.blocked.lock().await;
        let res = network::block_ip_with_ttl(self.cfg.net_backend, ip, ttl_secs, cmd_id);
        let (success, reason) = match &res {
            Ok(handle) => (true, format!("block rule installed ({handle})")),
            Err(e) => (false, format!("block_ip failed: {e:#}")),
        };
        if success {
            blocked.insert(ip.to_string());
            self.release_ioc_block(ip);
        }
        drop(blocked);
        self.audit.record(
            AuditRecord::ok(
                EventAction::IpBlocked,
                Severity::High,
                "ip_block",
                ip,
                reason,
            )
            .success(success)
            .command_id(cmd_id)
            .details(json!({ "ttl_secs": ttl_secs })),
        );

        // Windows expiry is driven by persistent rule metadata, including
        // replacement commands, rather than a stale per-command sleep.
        #[cfg(windows)]
        if matches!(self.cfg.net_backend, Backend::WindowsFirewall) {
            return;
        }

        if let (true, Some(ttl)) = (success, ttl_secs) {
            let backend = self.cfg.net_backend;
            let blocked = Arc::clone(&self.blocked);
            let ip_owned = ip.to_string();
            let audit = self.audit.clone();
            let cmd_id = cmd_id.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(ttl)).await;
                if let Err(e) = network::unblock_ip(backend, &ip_owned) {
                    warn!(ip = %ip_owned, error = %e, "TTL unblock failed");
                } else {
                    blocked.lock().await.remove(&ip_owned);
                    audit.record(
                        AuditRecord::ok(
                            EventAction::IpUnblocked,
                            Severity::Info,
                            "ip_unblock",
                            ip_owned.clone(),
                            "TTL expired",
                        )
                        .command_id(cmd_id),
                    );
                }
            });
        }
    }

    pub(super) async fn cmd_unblock_ip(&self, ip: &str, cmd_id: &str) {
        let mut blocked = self.blocked.lock().await;
        let res = network::unblock_ip(self.cfg.net_backend, ip);
        let (success, reason) = match res {
            Ok(_) => (true, format!("unblocked {ip}")),
            Err(e) => (false, format!("unblock failed: {e:#}")),
        };
        if success {
            blocked.remove(ip);
            self.release_ioc_block(ip);
            #[cfg(windows)]
            if let Ok(target) = network::canonical_windows_target(ip) {
                blocked.retain(|key| {
                    network::canonical_windows_target(key).ok().as_deref() != Some(target.as_str())
                });
            }
        }
        drop(blocked);
        self.audit.record(
            AuditRecord::ok(
                EventAction::IpUnblocked,
                Severity::Info,
                "ip_unblock",
                ip,
                reason,
            )
            .success(success)
            .command_id(cmd_id),
        );
    }

    /// Replace the rule set. The signed `issued_at` starts the blocking
    /// authorization; the command names no origin for its hashes, so they count
    /// as untrusted. Drops the new policy no longer supports are lifted.
    pub(super) async fn cmd_update_policy(
        &self,
        rules: Vec<IocRule>,
        issued_at: chrono::DateTime<chrono::Utc>,
        cmd_id: &str,
    ) {
        let count = rules.len();
        let provenance = Provenance {
            trusted_origin: false,
            authorized_from: Some(issued_at),
        };
        match PolicyStore::from_rules(rules) {
            Ok(store) => {
                self.policy.replace(store.with_provenance(provenance));
                self.sync_kernel_prevention().await;
                info!(rules = count, "IoC policy reloaded from backend");
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::PolicyUpdated,
                        Severity::Info,
                        "policy_update",
                        "<policy>",
                        format!("{count} rule(s) loaded"),
                    )
                    .command_id(cmd_id)
                    .details(json!({ "rule_count": count })),
                );
                self.reconcile_ioc_policy().await;
            }
            Err(e) => {
                self.audit.record(
                    AuditRecord::failed(
                        EventAction::PolicyUpdated,
                        Severity::Medium,
                        "policy_update",
                        "<policy>",
                        format!("policy reload failed: {e:#}"),
                    )
                    .command_id(cmd_id),
                );
            }
        }
    }
}
