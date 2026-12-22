//! Host network isolation.

use serde_json::json;
#[cfg(not(windows))]
use tracing::warn;

use crate::prevention::audit::AuditRecord;
use crate::prevention::{firewall, isolation_state, network, runtime};
use crate::schema::{EventAction, Severity};

use super::Engine;

impl Engine {
    /// Resolve the backend and read signed-config allowances at the action
    /// boundary so DNS rotation and config changes apply without restart.
    pub(super) async fn isolation_allowlist(
        &self,
        additional: &[std::net::IpAddr],
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        let mut allow = match &self.cfg.management_host {
            Some(host) => runtime::resolve_management_ips(host).await?,
            None => Vec::new(),
        };
        // Query native DNS before reading the signed config. Reject an
        // unsafe hostname isolation before any command/automatic path mutates
        // firewall state; cached backend IPs alone cannot preserve recovery.
        let dns = match &self.cfg.management_host {
            Some(host) => runtime::management_dns_servers(host, self.cfg.net_backend).await?,
            None => None,
        };
        // One snapshot: the prevention re-check below and the allowlist come
        // from the same read, right before the caller isolates.
        let settings = self.settings();
        anyhow::ensure!(!settings.poisoned, "isolation config lock poisoned");
        anyhow::ensure!(
            settings.prevention_enabled,
            "prevention was disabled before isolation"
        );
        let mut explicit: Vec<std::net::IpAddr> = settings
            .isolation_allowlist_ips
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        explicit.extend_from_slice(additional);
        if let (Some(host), Some(dns)) = (&self.cfg.management_host, dns) {
            firewall::require_management_dns(host, &dns, &explicit)?;
        }
        allow.extend(explicit);
        allow.sort();
        allow.dedup();
        Ok(allow)
    }

    /// Isolate the host for an automatic response (honeytoken response, auto
    /// response). Resolves the allowlist and applies isolation; returns whether
    /// the host is now isolated. `isolation_allowlist` re-checks that
    /// prevention is still enabled, so a disable that races the response wins.
    pub(super) async fn isolate_host_automatic(&self) -> bool {
        self.isolation_allowlist(&[])
            .await
            .and_then(|allow| self.apply_isolation(Vec::new(), allow).map(|_| ()))
            .is_ok()
    }

    pub(super) async fn cmd_isolate(&self, mut allow: Vec<std::net::IpAddr>, cmd_id: &str) {
        let requested = allow.clone();
        let res = self.isolation_allowlist(&allow).await.and_then(|current| {
            allow = current;
            self.apply_isolation(requested, allow.clone())
        });
        let (success, reason) = match res {
            Ok(persisted) => (
                true,
                format!(
                    "host isolated; allowlist size = {}{}",
                    allow.len(),
                    if persisted {
                        ""
                    } else {
                        "; WARNING: isolation will not survive a reboot"
                    }
                ),
            ),
            Err(e) => (false, format!("isolate failed: {e:#}")),
        };
        self.audit.record(
            AuditRecord::ok(
                EventAction::NetworkIsolated,
                Severity::Critical,
                "network_isolate",
                "host",
                reason,
            )
            .success(success)
            .command_id(cmd_id)
            .details(json!({ "allowlist": allow })),
        );
    }

    /// The only way host isolation is applied, so it is always recorded.
    pub(super) fn apply_isolation(
        &self,
        requested: Vec<std::net::IpAddr>,
        resolved: Vec<std::net::IpAddr>,
    ) -> anyhow::Result<bool> {
        let backend = self.cfg.net_backend;
        isolation_state::isolate(
            &isolation_state::path(),
            &isolation_state::IsolationState {
                requested,
                resolved,
            },
            || network::holds_isolation(backend),
            |ips| network::isolate(backend, ips),
            || network::deisolate(backend),
        )
    }

    /// Re-apply recorded isolation after a restart. Linux rules do not survive a
    /// reboot; Windows firewall rules do, so there is nothing to do there.
    #[cfg(not(windows))]
    pub async fn restore_isolation(&self) {
        let path = isolation_state::path();
        let mut recorded = match isolation_state::load(&path) {
            Ok(Some(recorded)) => recorded,
            Ok(None) => return,
            Err(error) => {
                self.audit_isolation_restore(
                    false,
                    format!("isolation state unreadable: {error:#}"),
                );
                return;
            }
        };
        // The last known list first: containment must not wait for DNS.
        const ATTEMPTS: u32 = 6;
        let mut failure = None;
        for attempt in 1..=ATTEMPTS {
            let backend = self.cfg.net_backend;
            let applied = network::ensure_chains(backend).and_then(|()| {
                isolation_state::reapply(&path, |ips| network::isolate(backend, ips))
            });
            match applied {
                Ok(Some(current)) => {
                    recorded = current;
                    failure = None;
                    break;
                }
                // Released by an administrator in the meantime.
                Ok(None) => return,
                Err(error) => failure = Some(format!("{error:#}")),
            }
            if attempt < ATTEMPTS {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        }
        if let Some(error) = failure {
            self.audit_isolation_restore(false, format!("isolation not restored: {error}"));
            return;
        }
        if let Ok(current) = self.isolation_allowlist(&recorded.requested).await {
            let refreshed = isolation_state::refresh(&path, &recorded, current, |ips| {
                network::isolate(self.cfg.net_backend, ips)
            });
            if let Err(error) = refreshed {
                warn!(error = %format!("{error:#}"), "could not refresh the isolation allowlist");
            }
        }
        self.audit_isolation_restore(true, "host isolation restored after restart".into());
    }

    #[cfg(not(windows))]
    pub(super) fn audit_isolation_restore(&self, success: bool, reason: String) {
        self.audit.record(
            AuditRecord::ok(
                EventAction::NetworkIsolated,
                Severity::Critical,
                "network_isolate",
                "host",
                reason,
            )
            .success(success),
        );
    }

    pub(super) fn cmd_deisolate(&self, cmd_id: &str) {
        let backend = self.cfg.net_backend;
        let res =
            isolation_state::release(&isolation_state::path(), || network::deisolate(backend));
        let (success, reason) = match res {
            Ok(_) => (true, "host isolation lifted".to_string()),
            Err(e) => (false, format!("deisolate failed: {e:#}")),
        };
        self.audit.record(
            AuditRecord::ok(
                EventAction::NetworkDeisolated,
                Severity::High,
                "network_deisolate",
                "host",
                reason,
            )
            .success(success)
            .command_id(cmd_id),
        );
    }
}
