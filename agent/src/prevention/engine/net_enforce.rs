//! Network IoC enforcement: flow / DNS matches, exemptions, listener cache.

use serde_json::json;
use tracing::{info, warn};

use crate::prevention::audit::AuditRecord;
use crate::prevention::ioc_blocks::IocBlock;
use crate::prevention::network;
use crate::prevention::policy::{canonical_ip, Match, RuleAction};
use crate::prevention::process;
use crate::prevention::runtime;
use crate::schema::{DnsResolutionData, EventAction, NetworkConnectionData, Severity};

use super::dispatch::blocking;
use super::ioc_blocks::Holder;
use super::{is_valid_target_pid, Engine};

/// Ceiling on automatic IoC firewall drops. Every flow a local process opens
/// can reach `enforce_net_match`; past the cap a match is only audited, so
/// policy matches cannot grow the ruleset without bound (F3).
pub(super) const MAX_AUTO_IOC_BLOCKS: usize = 256;

/// Whether a DNS answer may drive a firewall drop. On Linux the only producer
/// is the passive AF_PACKET capture, which accepts any datagram from port 53
/// without tying it to a query this host sent, so a spoofed or attacker-served
/// answer could pick the dropped addresses (F1). Those matches are audited as
/// alerts until resolutions come from an authenticated source. Windows takes
/// resolutions from the host's own DNS client (ETW).
pub(super) const DNS_ANSWERS_DRIVE_BLOCKS: bool = cfg!(windows);

/// Addresses no automatic IoC drop may ever target, whatever the rule says:
/// dropping them breaks the host itself rather than an attacker's reach.
pub(super) fn never_auto_block(addr: std::net::IpAddr) -> Option<&'static str> {
    use std::net::IpAddr;
    let addr = canonical_ip(addr);
    if addr.is_loopback() {
        return Some("loopback");
    }
    if addr.is_unspecified() {
        return Some("unspecified");
    }
    if addr.is_multicast() {
        return Some("multicast");
    }
    match addr {
        IpAddr::V4(v4) if v4.is_link_local() => Some("link-local"),
        IpAddr::V4(v4) if v4.is_broadcast() => Some("broadcast"),
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => Some("link-local"),
        _ => None,
    }
}

/// Nameservers from `/etc/resolv.conf`.
#[cfg(not(windows))]
pub(super) fn system_resolvers() -> Vec<std::net::IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

#[cfg(not(windows))]
pub(super) fn parse_resolv_conf(text: &str) -> Vec<std::net::IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then_some(())?;
            // Drop an IPv6 zone suffix (`fe80::1%eth0`).
            let addr = words.next()?.split('%').next()?;
            addr.parse().ok()
        })
        .collect()
}

/// How often automatic-block exemptions re-resolve the management host.
pub(super) const MANAGEMENT_IPS_REFRESH: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) fn management_refresh_due(
    last: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    last.is_none_or(|at| now.saturating_duration_since(at) >= MANAGEMENT_IPS_REFRESH)
}

/// Whether the local endpoint of a reported TCP flow is a listening port, i.e.
/// the connection was accepted (inbound) rather than initiated by the local
/// process. The flow sensors report both as `established` with the peer as
/// `dst` and the local server as `pid` (F4).
#[cfg(target_os = "linux")]
pub(super) fn is_inbound_flow(data: &NetworkConnectionData) -> bool {
    if !data.protocol.eq_ignore_ascii_case("tcp") {
        return false;
    }
    let Ok(local) = data.src_addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    let local = canonical_ip(local);
    // A cached snapshot may predate a listener opened a moment ago; a miss is
    // re-checked against a fresh read, so an inbound flow is never mistaken
    // for an outbound one (which would kill the local server). Reads only
    // happen once a policy rule already matched, never per flow.
    listening_port_matches(listeners(false).iter().copied(), local, data.src_port)
        || listening_port_matches(listeners(true).iter().copied(), local, data.src_port)
}

#[cfg(target_os = "linux")]
pub(super) type ListenerSnapshot = Option<(
    std::time::Instant,
    std::sync::Arc<Vec<std::net::SocketAddr>>,
)>;

/// How long one read of the listening sockets is reused. Listeners change
/// rarely; re-parsing `/proc/net/tcp{,6}` per flow would make a connection
/// burst quadratic in the prevention loop.
#[cfg(target_os = "linux")]
pub(super) const LISTENER_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(target_os = "linux")]
pub(super) fn listeners(fresh: bool) -> std::sync::Arc<Vec<std::net::SocketAddr>> {
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Instant;
    static CACHE: OnceLock<Mutex<ListenerSnapshot>> = OnceLock::new();
    let mut slot = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some((at, list)) = slot.as_ref().filter(|_| !fresh) {
        if at.elapsed() < LISTENER_CACHE_TTL {
            return Arc::clone(list);
        }
    }
    let list: Arc<Vec<_>> = Arc::new(
        procfs::net::tcp()
            .into_iter()
            .flatten()
            .chain(procfs::net::tcp6().into_iter().flatten())
            .filter(|e| e.state == procfs::net::TcpState::Listen)
            .map(|e| e.local_address)
            .collect(),
    );
    *slot = Some((Instant::now(), Arc::clone(&list)));
    list
}

#[cfg(target_os = "linux")]
pub(super) fn listening_port_matches(
    listeners: impl Iterator<Item = std::net::SocketAddr>,
    local: std::net::IpAddr,
    port: u16,
) -> bool {
    listeners.into_iter().any(|l| {
        let ip = canonical_ip(l.ip());
        l.port() == port && (ip.is_unspecified() || ip == local)
    })
}

/// Windows flow rows carry no direction; inbound detection there is not
/// implemented yet (see the F4 note in the security report).
#[cfg(not(target_os = "linux"))]
pub(super) fn is_inbound_flow(_data: &NetworkConnectionData) -> bool {
    false
}

impl Engine {
    /// Inline IoC enforcement on an observed network flow. A backend-pushed
    /// `Ip`/`Cidr`/`Port` rule with action `Block` installs a firewall drop for
    /// the destination and (best-effort) SIGKILLs the connecting process;
    /// `Alert` audits only, and so does a `Block` rule on an indicator whose
    /// blocking authorization is not proven. The network analogue of
    /// [`process::enforce_exec`].
    ///
    /// An accepted (inbound) connection is not the local process's doing: its
    /// owner is never killed, and only `Ip`/`Cidr` rules on the remote peer
    /// apply (the peer chooses its own source port) (F4).
    pub(super) async fn enforce_network(&self, data: &NetworkConnectionData) {
        if !self.prevention_enabled() {
            return;
        }
        // Only act on flow *start* records, never the synthetic close event.
        if data.state.eq_ignore_ascii_case("closed") {
            return;
        }
        // Canonical form, so the drop is installed for the family the kernel
        // actually routes (a dual-stack socket's IPv4 peer is `::ffff:a.b.c.d`).
        let addr = match data.dst_addr.parse::<std::net::IpAddr>() {
            Ok(a) => canonical_ip(a),
            Err(_) => return,
        };
        // Listening and unconnected sockets report `0.0.0.0:0` / `[::]:0`:
        // there is no peer, so nothing to match (a bogon CIDR covering 0.0.0.0
        // must not kill every listener).
        if addr.is_unspecified() || data.dst_port == 0 {
            return;
        }
        let time = (self.time_trust)();
        // Port rules make `match_network` a superset of the address-only
        // match, so no match here means no match either way: skip the
        // direction lookup for the common no-policy case.
        let Some(outbound_match) = self.policy.read().match_network(addr, data.dst_port, time)
        else {
            return;
        };
        let inbound = is_inbound_flow(data);
        let m = if inbound {
            self.policy.read().match_network_address(addr, time)
        } else {
            Some(outbound_match)
        };
        let Some(m) = m else { return };
        self.enforce_net_match(
            addr,
            data.dst_port,
            (!inbound).then_some(data.pid).flatten(),
            data.process_start_time,
            m,
            if inbound { "inbound_flow" } else { "flow" },
            None,
        )
        .await;
    }

    /// Inline IoC enforcement on a resolved DNS answer. A backend-pushed
    /// `Domain` block rule drops every resolved A/AAAA address so the
    /// follow-up connection cannot complete, even though the resolution itself
    /// carries no originating PID. Where answers are not authenticated
    /// ([`DNS_ANSWERS_DRIVE_BLOCKS`]), a `Block` match is audited as an alert.
    pub(super) async fn enforce_dns_resolution(&self, data: &DnsResolutionData) {
        if !self.prevention_enabled() {
            return;
        }
        let m = match self
            .policy
            .read()
            .match_domain(&data.qname, (self.time_trust)())
        {
            Some(m) => m,
            None => return,
        };
        let m = if DNS_ANSWERS_DRIVE_BLOCKS || !matches!(m.action, RuleAction::Block) {
            m
        } else {
            Match {
                action: RuleAction::Alert,
                reason: format!(
                    "{}; block not enforced: DNS answer is passively captured and unauthenticated",
                    m.reason
                ),
                ..m
            }
        };
        for ip in &data.resolved_ips {
            if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
                self.enforce_net_match(addr, 0, None, None, m.clone(), "dns", Some(&data.qname))
                    .await;
            }
        }
    }

    /// The management backend's addresses, resolved at most once per
    /// [`MANAGEMENT_IPS_REFRESH`] (successful or not), so a slow or failing
    /// resolver cannot stall the serial prevention loop once per flow. A
    /// failed refresh keeps the last known addresses.
    pub(super) async fn management_ips_cached(&self, host: &str) -> Vec<std::net::IpAddr> {
        let now = std::time::Instant::now();
        let (cached, last) = self
            .management_ips
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        if !management_refresh_due(last, now) {
            return cached;
        }
        if let Ok(mut c) = self.management_ips.lock() {
            c.1 = Some(now);
        }
        match runtime::resolve_management_ips(host).await {
            Ok(ips) => {
                if let Ok(mut c) = self.management_ips.lock() {
                    c.0.clone_from(&ips);
                }
                ips
            }
            Err(_) => cached,
        }
    }

    /// Why an automatic drop of `addr` is refused, if it is: never the host's
    /// own plumbing, the management backend, the configured resolvers or the
    /// operator's isolation allowlist (F1/F3).
    pub(super) async fn auto_block_exemption(
        &self,
        addr: std::net::IpAddr,
    ) -> Option<&'static str> {
        if let Some(reason) = never_auto_block(addr) {
            return Some(reason);
        }
        // A poisoned config lock reads as allowlisted: refuse the drop.
        let settings = self.settings();
        let allowlisted = settings.poisoned
            || settings
                .isolation_allowlist_ips
                .iter()
                .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
                .any(|ip| canonical_ip(ip) == addr);
        if allowlisted {
            return Some("isolation allowlist");
        }
        if let Some(host) = &self.cfg.management_host {
            let mut known = self.management_ips_cached(host).await;
            if known.is_empty() {
                // The backend cannot be told apart from the target: fail closed.
                return Some("management backend unresolved");
            }
            known.iter_mut().for_each(|ip| *ip = canonical_ip(*ip));
            if known.contains(&addr) {
                return Some("management backend");
            }
            #[cfg(windows)]
            if let Ok(Some(dns)) = runtime::management_dns_servers(host, self.cfg.net_backend).await
            {
                if dns.iter().any(|ip| canonical_ip(*ip) == addr) {
                    return Some("configured resolver");
                }
            }
        }
        #[cfg(not(windows))]
        if system_resolvers()
            .into_iter()
            .any(|ip| canonical_ip(ip) == addr)
        {
            return Some("configured resolver");
        }
        None
    }

    /// Shared network-enforcement core: install a deduplicated firewall drop for
    /// `addr` on `Block`, optionally SIGKILL the connecting `pid`, and audit the
    /// outcome. Best-effort — a missing firewall backend or a vanished process
    /// is recorded, never fatal.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enforce_net_match(
        &self,
        addr: std::net::IpAddr,
        port: u16,
        pid: Option<i32>,
        process_start_time: Option<u64>,
        m: Match,
        source: &str,
        qname: Option<&str>,
    ) {
        if !self.prevention_enabled() {
            return;
        }
        let addr = canonical_ip(addr);
        let block = matches!(m.action, RuleAction::Block);

        // Deduplicate firewall installs per destination so a chatty flow does
        // not spam `nft`/`iptables` with identical drop rules.
        let mut blocked_now = false;
        let mut drop_refused: Option<&'static str> = None;
        if block {
            let key = addr.to_string();
            if self.blocked.lock().await.contains(&key) {
                blocked_now = true;
            } else if let Some(reason) = self.auto_block_exemption(addr).await {
                drop_refused = Some(reason);
            } else {
                let mut set = self.blocked.lock().await;
                if set.contains(&key) {
                    blocked_now = true;
                } else {
                    // Subprocesses run under the lock: check, record and install
                    // must not interleave with an operator command.
                    match blocking(|| self.block_holder(addr)) {
                        // Not ours: recording it would lift it with the rule.
                        Holder::Operator { settled } => {
                            blocked_now = true;
                            if settled {
                                set.insert(key.clone());
                            }
                        }
                        // A new drop could replace a block of an operator.
                        Holder::Unknown => drop_refused = Some("existing blocks unreadable"),
                        Holder::Free => {}
                    }
                }
                if blocked_now || drop_refused.is_some() {
                    // Decided above.
                } else if self.ioc_blocks().list().len() >= MAX_AUTO_IOC_BLOCKS {
                    drop_refused = Some("automatic block limit reached");
                } else {
                    let recorded = self.ioc_blocks().record(IocBlock {
                        addr,
                        rule_id: m.rule_id.clone(),
                        port: (source == "flow").then_some(port),
                        qname: qname.map(str::to_string),
                        installed_at: chrono::Utc::now(),
                        indicator: m.indicator,
                        signed_policy: self
                            .signed_policy_seen
                            .load(std::sync::atomic::Ordering::Acquire),
                    });
                    match recorded
                        .and_then(|()| blocking(|| network::block_ip(self.cfg.net_backend, &key)))
                    {
                        Ok(handle) => {
                            info!(%addr, rule = %m.rule_id, %handle, "network IoC blocked");
                            set.insert(key);
                            blocked_now = true;
                        }
                        // An unrecorded drop could never be lifted again, so a
                        // failed record means no drop.
                        Err(e) => {
                            self.ioc_blocks().forget(addr);
                            warn!(%addr, rule = %m.rule_id, error = %e, "network block failed")
                        }
                    }
                }
            }
            if let Some(reason) = drop_refused {
                warn!(%addr, rule = %m.rule_id, reason, "automatic network block refused");
            }
        }

        // Terminate the connecting process (Block only, valid single target).
        let mut killed = false;
        if block {
            if let Some(pid) = pid {
                let own_pid = std::process::id() as i32;
                if is_valid_target_pid(pid, own_pid) {
                    killed = process::kill_observed(pid, process_start_time).is_ok();
                }
            }
        }

        let (event_action, kind, severity) = if block {
            (EventAction::IpBlocked, "network_block", Severity::High)
        } else {
            // A withheld block is as severe as the block it replaces.
            let severity = if m.withheld.is_some() {
                Severity::High
            } else {
                Severity::Medium
            };
            (EventAction::Detected, "network_alert", severity)
        };
        // On Block the action succeeds if either the drop installed or the
        // process was killed; an Alert always "succeeds" (it only records).
        let success = if block { blocked_now || killed } else { true };

        let record = AuditRecord::ok(
            event_action,
            severity,
            kind,
            addr.to_string(),
            format!(
                "network IoC {} on {addr} ({}) — {}",
                if block { "block" } else { "alert" },
                m.rule_id,
                m.reason
            ),
        )
        .success(success)
        .rule_id(m.rule_id.clone())
        .details(json!({
            "addr": addr.to_string(),
            "port": port,
            "source": source,
            "qname": qname,
            "rule_id": m.rule_id,
            "action": if block { "block" } else { "alert" },
            "blocked": blocked_now,
            "block_refused": drop_refused,
            "block_withheld": m.withheld.map(|why| why.code()),
            "killed": killed,
            "target_pid": pid,
            "process_start_time": process_start_time,
        }));
        if m.withheld.is_some() {
            let key = format!(
                "net|{}|{addr}|{pid:?}|{process_start_time:?}|{qname:?}",
                m.rule_id
            );
            self.audit.record_withheld(key, record);
        } else {
            self.audit.record(record);
        }
    }
}
