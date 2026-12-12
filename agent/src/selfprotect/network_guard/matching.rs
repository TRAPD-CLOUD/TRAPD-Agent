//! Pure matching of firewall filters / rules against what the agent must keep
//! reachable: its own executable, its UID and the backend addresses.
//!
//! Everything here is platform independent so the decision logic is unit
//! tested on Linux for the Windows (WFP) and Linux (nftables/iptables) readers.

use std::net::IpAddr;

/// One remote-address condition of a filter or rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrMatch {
    Addr(IpAddr),
    /// Inclusive range (both ends of the same family).
    Range(IpAddr, IpAddr),
    /// Network prefix.
    Net(IpAddr, u8),
}

impl AddrMatch {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match self {
            AddrMatch::Addr(a) => *a == ip,
            AddrMatch::Range(lo, hi) => match (lo, hi, ip) {
                (IpAddr::V4(l), IpAddr::V4(h), IpAddr::V4(i)) => {
                    u32::from(*l) <= u32::from(i) && u32::from(i) <= u32::from(*h)
                }
                (IpAddr::V6(l), IpAddr::V6(h), IpAddr::V6(i)) => {
                    u128::from(*l) <= u128::from(i) && u128::from(i) <= u128::from(*h)
                }
                _ => false,
            },
            AddrMatch::Net(net, len) => prefix_contains(*net, *len, ip),
        }
    }
}

fn prefix_contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let len = u32::from(len.min(32));
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let len = u32::from(len.min(128));
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// What we need to stay reachable.
#[derive(Debug, Clone, Default)]
pub struct Targets {
    /// Normalised application ids (see [`normalize_app_id`]) of our binaries.
    pub app_ids: Vec<String>,
    pub backend_ips: Vec<IpAddr>,
    /// Effective UID of the agent process (Linux).
    pub uid: Option<u32>,
    /// Effective GID and supplementary group ids of the agent process (Linux).
    pub gids: Vec<u32>,
    /// cgroup v2 path of the agent (no leading slash) and its inode id, which
    /// is what nftables compares (Linux).
    pub cgroup_path: Option<String>,
    pub cgroup_id: Option<u64>,
}

/// Lowercase, strip trailing NULs, unify separators. WFP app ids are the NT
/// device path (`\device\harddiskvolume3\...`), stored lowercase.
pub fn normalize_app_id(raw: &str) -> String {
    raw.trim_end_matches('\0')
        .trim()
        .replace('/', "\\")
        .to_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verdict {
    Block,
    Permit,
    #[default]
    Other,
}

/// A firewall rule or WFP filter reduced to the parts that matter here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterInfo {
    /// `wfp`, `nftables`, `iptables`.
    pub source: &'static str,
    pub name: String,
    pub provider: String,
    /// WFP layer name, or `<family> <table>/<chain>` for Linux rules.
    pub layer: String,
    pub verdict: Verdict,
    pub disabled: bool,
    pub app_ids: Vec<String>,
    pub remote: Vec<AddrMatch>,
    /// Inclusive UID ranges the rule selects on.
    pub uid_ranges: Vec<(u32, u32)>,
    /// Inclusive GID ranges the rule selects on (Linux).
    pub gid_ranges: Vec<(u32, u32)>,
    /// cgroup v2 paths / inode ids the rule selects on.
    pub cgroup_paths: Vec<String>,
    pub cgroup_ids: Vec<u64>,
    /// Result of the WFP `ALE_USER_ID` condition for the agent's own token: `Some(false)` when the
    /// filter's security descriptor provably does not select us. `None` when the filter has no
    /// such condition or it could not be evaluated (then it may match).
    pub user_match: Option<bool>,
    /// Result of the WFP `ALE_PACKAGE_ID` condition for the agent, which runs outside any
    /// AppContainer: `Some(false)` when the filter only selects AppContainer packages.
    pub package_match: Option<bool>,
    /// The filter sits on a layer that only authorises inbound connections or listens
    /// (WFP `ALE_AUTH_RECV_ACCEPT` / `ALE_AUTH_LISTEN`), which cannot drop the agent's outbound
    /// connection to the backend.
    pub inbound_only: bool,
    /// Conditions present on the filter that are not evaluated here. They may narrow the filter
    /// further, but are treated as "may match" so they cannot be used to hide a block.
    pub unmodelled: Vec<String>,
}

/// Upper bound on [`FilterInfo::unmodelled`] entries kept per filter.
pub const MAX_UNMODELLED: usize = 16;
/// Upper bound on the length of one entry; names can come from a foreign rule dump.
const MAX_UNMODELLED_LEN: usize = 64;

impl FilterInfo {
    /// Record a condition that is not evaluated (deduplicated, bounded).
    pub fn note_unmodelled(&mut self, what: impl Into<String>) {
        let what: String = what.into().chars().take(MAX_UNMODELLED_LEN).collect();
        if self.unmodelled.len() < MAX_UNMODELLED && !self.unmodelled.contains(&what) {
            self.unmodelled.push(what);
        }
    }
}

/// Why a filter was flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    AppId,
    BackendAddress,
    Uid,
    Gid,
    Cgroup,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::AppId => "app_id",
            Reason::BackendAddress => "backend_address",
            Reason::Uid => "uid",
            Reason::Gid => "gid",
            Reason::Cgroup => "cgroup",
        }
    }
}

/// `Some(reason)` when `f` blocks traffic of ours. A filter that has no
/// condition naming us or the backend (a plain "block all" default policy) is
/// not flagged: it is a platform posture, not targeted silencing.
///
/// The condition families (application, remote address, UID, cgroup) are a conjunction, as in the
/// firewalls themselves: a rule that blocks the backend address only for another user or another
/// executable cannot block us. Every populated family must match; the reported reason is the most
/// specific one.
///
/// The WFP user and package conditions only rule a filter out: a filter whose user or package
/// condition provably excludes the agent cannot block it, but one that includes it still needs a
/// condition naming us or the backend to be flagged. Filters on inbound-only layers never are.
/// Conditions that are not evaluated count as "may match", so adding one cannot hide a block.
pub fn blocks_us(f: &FilterInfo, t: &Targets) -> Option<Reason> {
    if f.verdict != Verdict::Block
        || f.disabled
        || f.inbound_only
        || f.user_match == Some(false)
        || f.package_match == Some(false)
    {
        return None;
    }
    let app = (!f.app_ids.is_empty()).then(|| f.app_ids.iter().any(|a| t.app_ids.contains(a)));
    let uid = (!f.uid_ranges.is_empty()).then(|| {
        t.uid.is_some_and(|uid| {
            f.uid_ranges
                .iter()
                .any(|(lo, hi)| (*lo..=*hi).contains(&uid))
        })
    });
    // Unknown agent groups: the condition is not evaluated (may match), never "not us".
    let gid = (!f.gid_ranges.is_empty() && !t.gids.is_empty()).then(|| {
        t.gids.iter().any(|gid| {
            f.gid_ranges
                .iter()
                .any(|(lo, hi)| (*lo..=*hi).contains(gid))
        })
    });
    let remote = (!f.remote.is_empty()).then(|| {
        f.remote
            .iter()
            .any(|m| t.backend_ips.iter().any(|ip| m.contains(*ip)))
    });
    let cgroup = (!f.cgroup_paths.is_empty() || !f.cgroup_ids.is_empty()).then(|| {
        let path_hit = t
            .cgroup_path
            .as_ref()
            .is_some_and(|p| f.cgroup_paths.iter().any(|c| c == p));
        let id_hit = t.cgroup_id.is_some_and(|id| f.cgroup_ids.contains(&id));
        path_hit || id_hit
    });
    let populated = [
        (app, Reason::AppId),
        (uid, Reason::Uid),
        (gid, Reason::Gid),
        (remote, Reason::BackendAddress),
        (cgroup, Reason::Cgroup),
    ];
    let mut reason = None;
    for (matched, why) in populated {
        match matched {
            Some(false) => return None,
            Some(true) => reason = reason.or(Some(why)),
            None => {}
        }
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn filter(verdict: Verdict) -> FilterInfo {
        FilterInfo {
            source: "wfp",
            name: "rule".into(),
            provider: "p".into(),
            layer: "FWPM_LAYER_ALE_AUTH_CONNECT_V4".into(),
            verdict,
            ..Default::default()
        }
    }

    fn targets() -> Targets {
        Targets {
            app_ids: vec![normalize_app_id(
                "\\DEVICE\\HarddiskVolume3\\Program Files\\TRAPD Agent\\trapd-agent.exe\0",
            )],
            backend_ips: vec![ip("203.0.113.10"), ip("2001:db8::10")],
            uid: Some(0),
            gids: vec![0],
            cgroup_path: Some("system.slice/trapd-agent.service".into()),
            cgroup_id: Some(4242),
        }
    }

    #[test]
    fn edrsilencer_style_app_block_is_flagged() {
        let mut f = filter(Verdict::Block);
        f.app_ids = vec![normalize_app_id(
            "\\device\\harddiskvolume3\\program files\\trapd agent\\TRAPD-AGENT.EXE",
        )];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::AppId));
    }

    #[test]
    fn permit_and_disabled_filters_are_ignored() {
        let mut f = filter(Verdict::Permit);
        f.app_ids = targets().app_ids;
        assert_eq!(blocks_us(&f, &targets()), None);
        let mut f = filter(Verdict::Block);
        f.app_ids = targets().app_ids;
        f.disabled = true;
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn other_applications_are_not_flagged() {
        let mut f = filter(Verdict::Block);
        f.app_ids = vec![normalize_app_id(
            "\\device\\harddiskvolume3\\tools\\other.exe",
        )];
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn default_block_without_conditions_is_not_targeted() {
        assert_eq!(blocks_us(&filter(Verdict::Block), &targets()), None);
    }

    #[test]
    fn backend_address_block_via_addr_net_and_range() {
        let t = targets();
        for m in [
            AddrMatch::Addr(ip("203.0.113.10")),
            AddrMatch::Net(ip("203.0.113.0"), 24),
            AddrMatch::Range(ip("203.0.113.1"), ip("203.0.113.200")),
            AddrMatch::Net(ip("2001:db8::"), 32),
            AddrMatch::Net(ip("0.0.0.0"), 0),
        ] {
            let mut f = filter(Verdict::Block);
            f.remote = vec![m.clone()];
            assert_eq!(blocks_us(&f, &t), Some(Reason::BackendAddress), "{m:?}");
        }
    }

    #[test]
    fn unrelated_address_is_not_flagged() {
        let mut f = filter(Verdict::Block);
        f.remote = vec![
            AddrMatch::Addr(ip("198.51.100.1")),
            AddrMatch::Net(ip("10.0.0.0"), 8),
            AddrMatch::Range(ip("203.0.113.11"), ip("203.0.113.20")),
        ];
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn address_families_do_not_cross_match() {
        assert!(!AddrMatch::Net(ip("::"), 0).contains(ip("203.0.113.10")));
        assert!(!AddrMatch::Addr(ip("::ffff:203.0.113.10")).contains(ip("203.0.113.10")));
    }

    #[test]
    fn linux_uid_and_cgroup_rules() {
        let mut f = filter(Verdict::Block);
        f.source = "iptables";
        f.uid_ranges = vec![(0, 0)];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::Uid));
        f.uid_ranges = vec![(1000, 1000)];
        assert_eq!(blocks_us(&f, &targets()), None);
        // The families are a conjunction: a uid that is not ours rules the rule out even when a
        // cgroup condition matches, so the cgroup cases below stand on their own.
        f.cgroup_ids = vec![4242];
        assert_eq!(blocks_us(&f, &targets()), None);
        f.cgroup_ids = vec![];
        f.uid_ranges = vec![];
        f.cgroup_paths = vec!["system.slice/other.service".into()];
        f.cgroup_ids = vec![7];
        assert_eq!(blocks_us(&f, &targets()), None);
        f.cgroup_ids = vec![4242];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::Cgroup));
        f.cgroup_ids = vec![];
        f.cgroup_paths = vec!["system.slice/trapd-agent.service".into()];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::Cgroup));
    }

    #[test]
    fn conditions_are_a_conjunction_not_alternatives() {
        // Backend address blocked, but only for another uid or another executable: not us.
        let mut f = filter(Verdict::Block);
        f.remote = vec![AddrMatch::Addr(ip("203.0.113.10"))];
        f.uid_ranges = vec![(1000, 1000)];
        assert_eq!(
            blocks_us(&f, &targets()),
            None,
            "uid 0 is outside 1000-1000"
        );

        let mut f = filter(Verdict::Block);
        f.remote = vec![AddrMatch::Addr(ip("203.0.113.10"))];
        f.app_ids = vec![normalize_app_id(
            "\\device\\harddiskvolume3\\tools\\other.exe",
        )];
        assert_eq!(blocks_us(&f, &targets()), None, "another executable");

        let mut f = filter(Verdict::Block);
        f.remote = vec![AddrMatch::Addr(ip("198.51.100.1"))];
        f.uid_ranges = vec![(0, 0)];
        assert_eq!(
            blocks_us(&f, &targets()),
            None,
            "uid matches, address does not"
        );

        // Every populated family matches: flagged, with the most specific reason.
        let mut f = filter(Verdict::Block);
        f.remote = vec![AddrMatch::Addr(ip("203.0.113.10"))];
        f.uid_ranges = vec![(0, 0)];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::Uid));
        let mut f = filter(Verdict::Block);
        f.remote = vec![AddrMatch::Net(ip("203.0.113.0"), 24)];
        f.cgroup_ids = vec![4242];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::BackendAddress));
    }

    fn codex_sandbox_style() -> FilterInfo {
        // Outbound block of every address, scoped by ALE_USER_ID to another local user.
        let mut f = filter(Verdict::Block);
        f.remote = vec![
            AddrMatch::Range(ip("0.0.0.0"), ip("126.255.255.255")),
            AddrMatch::Range(ip("128.0.0.0"), ip("255.255.255.255")),
        ];
        f
    }

    #[test]
    fn user_scoped_filter_that_excludes_us_is_not_flagged() {
        let mut f = codex_sandbox_style();
        f.user_match = Some(false);
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn user_scoped_filter_that_includes_us_is_flagged() {
        let mut f = codex_sandbox_style();
        f.user_match = Some(true);
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::BackendAddress));
    }

    #[test]
    fn unevaluated_user_condition_may_match() {
        // AccessCheck failed: the reader leaves user_match unset and notes the condition.
        let mut f = codex_sandbox_style();
        f.note_unmodelled("ALE_USER_ID (check failed: 1338)");
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::BackendAddress));
    }

    #[test]
    fn user_or_package_match_alone_is_not_targeted() {
        let mut f = filter(Verdict::Block);
        f.user_match = Some(true);
        f.package_match = Some(true);
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn appcontainer_only_filter_is_not_flagged() {
        let mut f = codex_sandbox_style();
        f.package_match = Some(false);
        assert_eq!(blocks_us(&f, &targets()), None);
        f.package_match = Some(true);
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::BackendAddress));
    }

    #[test]
    fn inbound_only_layer_is_not_flagged() {
        let mut f = filter(Verdict::Block);
        f.app_ids = targets().app_ids;
        f.inbound_only = true;
        assert_eq!(blocks_us(&f, &targets()), None);
    }

    #[test]
    fn unmodelled_conditions_do_not_hide_a_block() {
        let mut f = filter(Verdict::Block);
        f.app_ids = targets().app_ids;
        f.note_unmodelled("IP_PROTOCOL");
        f.note_unmodelled("IP_REMOTE_PORT");
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::AppId));
    }

    #[test]
    fn unmodelled_notes_are_deduplicated_and_bounded() {
        let mut f = filter(Verdict::Block);
        f.note_unmodelled("IP_PROTOCOL");
        f.note_unmodelled("IP_PROTOCOL");
        assert_eq!(f.unmodelled, ["IP_PROTOCOL"]);
        for i in 0..100 {
            f.note_unmodelled(format!("c{i}"));
        }
        assert_eq!(f.unmodelled.len(), MAX_UNMODELLED);
        let mut f = filter(Verdict::Block);
        f.note_unmodelled("x".repeat(500));
        assert_eq!(f.unmodelled[0].len(), 64);
    }

    #[test]
    fn gid_rules_match_any_agent_group() {
        let mut f = filter(Verdict::Block);
        f.source = "iptables";
        f.gid_ranges = vec![(1003, 1003)];
        assert_eq!(blocks_us(&f, &targets()), None, "another group");
        f.remote = vec![AddrMatch::Addr(ip("203.0.113.10"))];
        assert_eq!(
            blocks_us(&f, &targets()),
            None,
            "backend, but another group"
        );
        f.gid_ranges = vec![(0, 0)];
        assert_eq!(blocks_us(&f, &targets()), Some(Reason::Gid));
        let mut t = targets();
        t.gids = vec![0, 1003];
        f.gid_ranges = vec![(1000, 1010)];
        assert_eq!(blocks_us(&f, &t), Some(Reason::Gid), "supplementary group");
        t.gids = vec![];
        assert_eq!(
            blocks_us(&f, &t),
            Some(Reason::BackendAddress),
            "unknown groups never rule a backend block out"
        );
    }
}
