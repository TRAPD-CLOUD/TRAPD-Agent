//! Network containment via `nft` (preferred) or `iptables` (fallback) on Linux
//! and Windows Defender Firewall (native COM API) on Windows.
//!
//! The agent owns a dedicated table/chain so its rules can be inspected,
//! audited and torn down without touching operator-managed policy:
//!
//!   - nftables: table `inet trapd`, chain `block` (priority -200, prerouting
//!     equivalents added under `output` chain).
//!   - iptables: chain `TRAPD_BLOCK` jumped from `OUTPUT`.
//!
//! Two distinct response actions live here:
//!
//!   * `block_ip` / `unblock_ip` — surgically deny a single IP or CIDR.
//!   * `isolate` / `deisolate`   — full host isolation: only the management
//!     channel + an explicit allow-list are reachable.
//!
//! All shell-outs are quoted via `std::process::Command::arg()` to avoid
//! injection: input is parsed by `ipnet::IpNet` / `IpAddr` first.
//!
//! The Windows backend builds explicit block rules only (see [`crate::firewall`]):
//! it never rewrites the firewall profile defaults, so a GPO-managed policy is
//! neither overridden nor left in a half-restored state if the agent dies.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use tracing::{debug, info, warn};

const NFT_TABLE: &str = "trapd";
const NFT_FAMILY: &str = "inet";
const NFT_BLOCK: &str = "block";
const NFT_ISOLATE: &str = "isolate_allow";
const IPT_CHAIN: &str = "TRAPD_BLOCK";

#[derive(Debug, Clone, Copy)]
pub enum Backend {
    #[cfg_attr(windows, allow(dead_code))]
    Nft,
    #[cfg_attr(windows, allow(dead_code))]
    Iptables,
    #[cfg(windows)]
    WindowsFirewall,
    None,
}

#[cfg(windows)]
pub fn detect_backend() -> Backend {
    if crate::winfirewall::Firewall::open().is_ok() {
        Backend::WindowsFirewall
    } else {
        Backend::None
    }
}

#[cfg(not(windows))]
pub fn detect_backend() -> Backend {
    if Command::new("nft").arg("--version").output().is_ok() {
        Backend::Nft
    } else if Command::new("iptables").arg("--version").output().is_ok() {
        Backend::Iptables
    } else {
        Backend::None
    }
}

/// Initialise the agent's own table/chain.  Idempotent.
pub fn ensure_chains(backend: Backend) -> Result<()> {
    match backend {
        Backend::Nft => {
            nft(&["add", "table", NFT_FAMILY, NFT_TABLE])?;
            nft(&[
                "add", "chain", NFT_FAMILY, NFT_TABLE, NFT_BLOCK, "{", "type", "filter", "hook",
                "output", "priority", "-200", ";", "}",
            ])?;
            nft(&[
                "add",
                "chain",
                NFT_FAMILY,
                NFT_TABLE,
                NFT_ISOLATE,
                "{",
                "type",
                "filter",
                "hook",
                "output",
                "priority",
                "-150",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ])?;
            Ok(())
        }
        Backend::Iptables => {
            for tool in ["iptables", "ip6tables"] {
                ensure_iptables_chain(tool, IPT_CHAIN)?;
                if !run_output(tool, &["-C", "OUTPUT", "-j", IPT_CHAIN]).ok() {
                    run(tool, &["-I", "OUTPUT", "1", "-j", IPT_CHAIN])
                        .context("cannot insert TRAPD_BLOCK jump into OUTPUT")?;
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => crate::winfirewall::ensure_enforcing(),
        Backend::None => {
            bail!("no firewall backend available (need nft, iptables or Windows Firewall)")
        }
    }
}

/// Add a deny rule for `target`.
pub fn block_ip(backend: Backend, target: &str) -> Result<String> {
    let parsed = parse_ip_or_cidr(target)?;
    match backend {
        Backend::Nft => {
            let (family, addr) = match parsed {
                NetTarget::Ip(IpAddr::V4(a)) => ("ip", a.to_string()),
                NetTarget::Ip(IpAddr::V6(a)) => ("ip6", a.to_string()),
                NetTarget::Cidr(IpNet::V4(n)) => ("ip", n.to_string()),
                NetTarget::Cidr(IpNet::V6(n)) => ("ip6", n.to_string()),
            };
            nft(&[
                "add", "rule", NFT_FAMILY, NFT_TABLE, NFT_BLOCK, family, "daddr", &addr, "counter",
                "drop",
            ])?;
            info!(target, "nft drop rule added");
            Ok(format!("nft:{family}:{addr}"))
        }
        Backend::Iptables => {
            let opt = match parsed {
                NetTarget::Ip(IpAddr::V4(_)) | NetTarget::Cidr(IpNet::V4(_)) => "iptables",
                NetTarget::Ip(IpAddr::V6(_)) | NetTarget::Cidr(IpNet::V6(_)) => "ip6tables",
            };
            ensure_iptables_chain(opt, IPT_CHAIN)?;
            if !run_output(opt, &["-C", "OUTPUT", "-j", IPT_CHAIN]).ok() {
                run(opt, &["-I", "OUTPUT", "1", "-j", IPT_CHAIN])?;
            }
            // `iptables` would add a second copy, which one `-D` leaves behind.
            if iptables_copies(opt, &parsed.as_net()).unwrap_or(0) == 0 {
                run(opt, &["-A", IPT_CHAIN, "-d", target, "-j", "DROP"])?;
                info!(target, tool = opt, "iptables drop rule added");
            }
            Ok(format!("{opt}:{target}"))
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => crate::winfirewall::block(&parsed.as_net()),
        Backend::None => bail!("no firewall backend"),
    }
}

/// Windows rules carry their deadline durably; other backends retain the
/// existing engine timer behavior.
pub fn block_ip_with_ttl(
    backend: Backend,
    target: &str,
    ttl: Option<u64>,
    command_id: &str,
) -> Result<String> {
    #[cfg(windows)]
    if matches!(backend, Backend::WindowsFirewall) {
        return crate::winfirewall::block_with_ttl(
            &parse_ip_or_cidr(target)?.as_net(),
            ttl,
            command_id,
        );
    }
    #[cfg(not(windows))]
    let _ = (ttl, command_id);
    block_ip(backend, target)
}

#[cfg(windows)]
pub fn canonical_windows_target(target: &str) -> Result<String> {
    Ok(crate::firewall::remote_for(
        &parse_ip_or_cidr(target)?.as_net().trunc(),
    ))
}

pub fn unblock_ip(backend: Backend, target: &str) -> Result<()> {
    let parsed = parse_ip_or_cidr(target)?;
    match backend {
        Backend::Nft => {
            // nft doesn't support delete-by-criteria; we look up handles. Targets
            // are compared as networks: nft lists `a.b.c.d/32` as `a.b.c.d` and
            // `10.0.0.5/8` as `10.0.0.0/8`.
            let net = parsed.as_net();
            let handles = nft_block_handles(&net)?;
            for handle in &handles {
                run(
                    "nft",
                    &[
                        "delete", "rule", NFT_FAMILY, NFT_TABLE, NFT_BLOCK, "handle", handle,
                    ],
                )?;
            }
            let removed = handles.len();
            anyhow::ensure!(
                removed == 0 || nft_block_handles(&net)?.is_empty(),
                "{target} is still dropped by {NFT_BLOCK}"
            );
            if removed == 0 {
                warn!(target, "no matching nft rule to unblock");
            } else {
                info!(target, removed, "nft rules removed");
            }
            Ok(())
        }
        Backend::Iptables => {
            let opt = match parsed {
                NetTarget::Ip(IpAddr::V4(_)) | NetTarget::Cidr(IpNet::V4(_)) => "iptables",
                NetTarget::Ip(IpAddr::V6(_)) | NetTarget::Cidr(IpNet::V6(_)) => "ip6tables",
            };
            let delete = ["-D", IPT_CHAIN, "-d", target, "-j", "DROP"];
            run(opt, &delete)?;
            // One call deletes one copy, and earlier versions added several.
            let net = parsed.as_net();
            for _ in 0..iptables_copies(opt, &net)? {
                run(opt, &delete)?;
            }
            anyhow::ensure!(
                iptables_copies(opt, &net)? == 0,
                "{target} is still dropped by {IPT_CHAIN}"
            );
            info!(target, tool = opt, "iptables drop rules removed");
            Ok(())
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => crate::winfirewall::unblock(&parsed.as_net()),
        Backend::None => bail!("no firewall backend"),
    }
}

/// Handles of the nft drop rules for exactly `net`.
fn nft_block_handles(net: &IpNet) -> Result<Vec<String>> {
    let listing = run_output(
        "nft",
        &["-a", "list", "chain", NFT_FAMILY, NFT_TABLE, NFT_BLOCK],
    );
    anyhow::ensure!(listing.ok(), "cannot list nft chain {NFT_BLOCK}");
    let net = net.trunc();
    String::from_utf8_lossy(&listing.stdout)
        .lines()
        .filter(|line| rule_targets(line.as_bytes(), "daddr").contains(&net))
        .map(|line| {
            line.split_once("# handle ")
                .map(|(_, handle)| handle.trim().to_string())
                .filter(|handle| !handle.is_empty())
                .with_context(|| format!("nft rule for {net} has no handle"))
        })
        .collect()
}

/// Copies of the drop rule for `net` in the `tool` block chain.
fn iptables_copies(tool: &str, net: &IpNet) -> Result<usize> {
    let listing = run_output(tool, &["-S", IPT_CHAIN]);
    anyhow::ensure!(listing.ok(), "cannot list firewall chain {IPT_CHAIN}");
    let net = net.trunc();
    Ok(rule_targets(&listing.stdout, "-d")
        .iter()
        .filter(|target| **target == net)
        .count())
}

/// Addresses and networks the agent's block rules drop right now.
#[derive(Debug, Default)]
pub struct InstalledBlocks {
    /// Permanent blocks.
    pub targets: std::collections::BTreeSet<IpNet>,
    /// Blocks with a stored deadline, or whose deadline cannot be read (Windows
    /// only). They belong to a command and expire on their own.
    pub expiring: std::collections::BTreeSet<IpNet>,
    /// Which address families could be read. A target of the other family may
    /// be installed although `targets` lacks it.
    pub ipv4: bool,
    pub ipv6: bool,
}

impl InstalledBlocks {
    /// Whether a block of exactly `addr` is installed, permanent or expiring.
    /// `None` when its address family could not be read.
    pub fn holds(&self, addr: IpAddr) -> Option<bool> {
        let net = IpNet::from(addr);
        let held = self.targets.contains(&net) || self.expiring.contains(&net);
        (held || self.readable(addr)).then_some(held)
    }

    /// The single addresses among the permanent targets.
    pub fn hosts(&self) -> std::collections::BTreeSet<IpAddr> {
        self.targets
            .iter()
            .filter(|net| net.prefix_len() == net.max_prefix_len())
            .map(|net| net.addr())
            .collect()
    }

    /// Whether the family of `addr` could be read.
    pub fn readable(&self, addr: IpAddr) -> bool {
        if addr.is_ipv4() {
            self.ipv4
        } else {
            self.ipv6
        }
    }
}

/// The address `target` names when it is a single one (`a.b.c.d` or `/32`).
pub fn host_address(target: &str) -> Option<IpAddr> {
    match parse_ip_or_cidr(target).ok()? {
        NetTarget::Ip(ip) => Some(ip),
        NetTarget::Cidr(net) => (net.prefix_len() == net.max_prefix_len()).then(|| net.addr()),
    }
}

/// The network a target names, without host bits: the one spelling under which
/// the firewalls list it.
pub fn canonical_target(target: &str) -> Option<IpNet> {
    Some(parse_ip_or_cidr(target).ok()?.as_net().trunc())
}

/// Read the installed block rules.
pub fn installed_blocks(backend: Backend) -> Result<InstalledBlocks> {
    match backend {
        Backend::Nft => {
            let listing = run_output(
                "nft",
                &["-a", "list", "chain", NFT_FAMILY, NFT_TABLE, NFT_BLOCK],
            );
            anyhow::ensure!(listing.ok(), "cannot list nft chain {NFT_BLOCK}");
            Ok(InstalledBlocks {
                targets: rule_targets(&listing.stdout, "daddr").into_iter().collect(),
                expiring: Default::default(),
                ipv4: true,
                ipv6: true,
            })
        }
        Backend::Iptables => {
            let mut found = InstalledBlocks::default();
            for (tool, v4) in [("iptables", true), ("ip6tables", false)] {
                let listing = run_output(tool, &["-S", IPT_CHAIN]);
                if !listing.ok() {
                    continue;
                }
                if v4 {
                    found.ipv4 = true;
                } else {
                    found.ipv6 = true;
                }
                found.targets.extend(
                    rule_targets(&listing.stdout, "-d")
                        .into_iter()
                        .filter(|n| n.addr().is_ipv4() == v4),
                );
            }
            anyhow::ensure!(
                found.ipv4 || found.ipv6,
                "cannot list firewall chain {IPT_CHAIN}"
            );
            Ok(found)
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => {
            let (targets, expiring) = crate::winfirewall::installed_blocks()?;
            Ok(InstalledBlocks {
                targets,
                expiring,
                ipv4: true,
                ipv6: true,
            })
        }
        Backend::None => bail!("no firewall backend"),
    }
}

/// Destinations of the drop rules in an `nft -a list` or `iptables -S` listing:
/// the word after `marker`.
fn rule_targets(listing: &[u8], marker: &str) -> Vec<IpNet> {
    String::from_utf8_lossy(listing)
        .lines()
        .filter(|line| lists_a_drop_rule(line.as_bytes()))
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            words.find(|word| *word == marker)?;
            match parse_ip_or_cidr(words.next()?).ok()? {
                NetTarget::Ip(ip) => Some(IpNet::from(ip)),
                NetTarget::Cidr(net) => Some(net.trunc()),
            }
        })
        .collect()
}

/// Inbound and forwarded isolation (F7): the output hook alone leaves
/// container/VM traffic (prerouting -> forward) and inbound packets unfiltered.
const NFT_ISOLATE_IN: &str = "isolate_in";
const NFT_ISOLATE_FWD: &str = "isolate_fwd";
const IPT_ISOLATE: &str = "TRAPD_ISOLATE";
const IPT_ISOLATE_IN: &str = "TRAPD_ISOLATE_IN";

/// The nft isolation chains with their hooks.
const NFT_ISOLATE_CHAINS: [(&str, &str); 3] = [
    (NFT_ISOLATE, "output"),
    (NFT_ISOLATE_IN, "input"),
    (NFT_ISOLATE_FWD, "forward"),
];

/// One nft script that (re)creates every isolation chain and empties it. Run
/// through `nft -f`, everything in a script is a single atomic transaction.
fn nft_isolation_prelude() -> String {
    let mut script = format!("add table {NFT_FAMILY} {NFT_TABLE}\n");
    for (chain, hook) in NFT_ISOLATE_CHAINS {
        script.push_str(&format!(
            "add chain {NFT_FAMILY} {NFT_TABLE} {chain} {{ type filter hook {hook} priority -150 ; policy accept ; }}\n"
        ));
    }
    for (chain, _) in NFT_ISOLATE_CHAINS {
        script.push_str(&format!("flush chain {NFT_FAMILY} {NFT_TABLE} {chain}\n"));
    }
    script
}

fn nft_isolation_script(allowlist_ips: &[IpAddr]) -> String {
    let mut script = nft_isolation_prelude();
    let mut rule = |chain: &str, body: &str| {
        script.push_str(&format!(
            "add rule {NFT_FAMILY} {NFT_TABLE} {chain} {body}\n"
        ));
    };
    rule(NFT_ISOLATE, "oif \"lo\" accept");
    rule(NFT_ISOLATE_IN, "iif \"lo\" accept");
    for ip in allowlist_ips {
        // `IpAddr` display never contains nft syntax, so it is safe to splice.
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        rule(NFT_ISOLATE, &format!("{family} daddr {ip} accept"));
        rule(NFT_ISOLATE_IN, &format!("{family} saddr {ip} accept"));
        rule(NFT_ISOLATE_FWD, &format!("{family} saddr {ip} accept"));
        rule(NFT_ISOLATE_FWD, &format!("{family} daddr {ip} accept"));
    }
    for (chain, _) in NFT_ISOLATE_CHAINS {
        rule(chain, "counter drop");
    }
    script
}

/// iptables rule bodies per isolation chain (without `-A <chain>`).
fn iptables_isolation_rules(
    tool: &str,
    allowlist_ips: &[IpAddr],
) -> [(&'static str, Vec<Vec<String>>); 2] {
    let ours = |ip: &&IpAddr| (tool == "iptables") == ip.is_ipv4();
    let accept = |flag: &str, ip: &IpAddr| {
        vec![
            flag.to_string(),
            ip.to_string(),
            "-j".into(),
            "ACCEPT".into(),
        ]
    };
    let drop = vec!["-j".to_string(), "DROP".to_string()];
    let mut out = vec![vec!["-o".into(), "lo".into(), "-j".into(), "ACCEPT".into()]];
    let mut inbound = vec![vec!["-i".into(), "lo".into(), "-j".into(), "ACCEPT".into()]];
    for ip in allowlist_ips.iter().filter(ours) {
        out.push(accept("-d", ip));
        inbound.push(accept("-s", ip));
        inbound.push(accept("-d", ip));
    }
    out.push(drop.clone());
    inbound.push(drop);
    [(IPT_ISOLATE, out), (IPT_ISOLATE_IN, inbound)]
}

/// Which built-in chains jump to which isolation chain.
const IPT_ISOLATE_JUMPS: [(&str, &str); 3] = [
    ("OUTPUT", IPT_ISOLATE),
    ("INPUT", IPT_ISOLATE_IN),
    ("FORWARD", IPT_ISOLATE_IN),
];

/// Replace the rules of a (possibly live) iptables chain without an open
/// window (F55): the new rules are appended behind the old ones, which end in
/// a DROP, and only then are the old rules removed from the top. At every
/// moment the chain ends in a DROP.
fn replace_iptables_chain(tool: &str, chain: &str, rules: &[Vec<String>]) -> Result<()> {
    ensure_iptables_chain(tool, chain)?;
    let listing = run_output(tool, &["-S", chain]);
    anyhow::ensure!(listing.ok(), "cannot inspect firewall chain {chain}");
    let old = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .filter(|l| l.starts_with("-A "))
        .count();
    for body in rules {
        let mut args = vec!["-A", chain];
        args.extend(body.iter().map(String::as_str));
        run(tool, &args)?;
    }
    for _ in 0..old {
        run(tool, &["-D", chain, "1"])?;
    }
    Ok(())
}

/// Apply full host isolation: deny everything except the management
/// channel and an explicit allow-list (loopback is always included), for
/// locally generated, inbound and forwarded (container/VM) traffic.
///
/// Re-isolating an isolated host never opens a window: nft replaces all
/// chains in one transaction, iptables appends before it removes.
pub fn isolate(backend: Backend, allowlist_ips: &[IpAddr]) -> Result<()> {
    match backend {
        Backend::Nft => {
            nft_script(&nft_isolation_script(allowlist_ips))?;
            info!(allow = allowlist_ips.len(), "host isolated (nft)");
            Ok(())
        }
        Backend::Iptables => {
            for tool in ["iptables", "ip6tables"] {
                for (chain, rules) in iptables_isolation_rules(tool, allowlist_ips) {
                    replace_iptables_chain(tool, chain, &rules)?;
                }
                for (parent, chain) in IPT_ISOLATE_JUMPS {
                    if !run_output(tool, &["-C", parent, "-j", chain]).ok() {
                        run(tool, &["-I", parent, "1", "-j", chain])?;
                    }
                }
            }
            info!(allow = allowlist_ips.len(), "host isolated (iptables)");
            Ok(())
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => crate::winfirewall::isolate(allowlist_ips),
        Backend::None => bail!("no firewall backend"),
    }
}

fn lists_a_drop_rule(listing: &[u8]) -> bool {
    String::from_utf8_lossy(listing)
        .split_whitespace()
        .any(|word| word.eq_ignore_ascii_case("drop"))
}

/// Whether isolation rules are in place right now, for callers that must not
/// lift containment they did not apply. Windows always answers yes: its rule
/// installation rolls itself back, so nothing may be lifted on top of that.
pub fn holds_isolation(backend: Backend) -> Result<bool> {
    match backend {
        Backend::Nft => {
            let listing = run_output(
                "nft",
                &["list", "chain", NFT_FAMILY, NFT_TABLE, NFT_ISOLATE],
            );
            anyhow::ensure!(listing.ok(), "cannot inspect the isolation chain");
            Ok(lists_a_drop_rule(&listing.stdout))
        }
        Backend::Iptables => {
            const ISOLATE_CHAIN: &str = "TRAPD_ISOLATE";
            for tool in ["iptables", "ip6tables"] {
                ensure_iptables_chain(tool, ISOLATE_CHAIN)?;
                let listing = run_output(tool, &["-S", ISOLATE_CHAIN]);
                anyhow::ensure!(listing.ok(), "cannot inspect the isolation chain");
                if lists_a_drop_rule(&listing.stdout) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => Ok(true),
        Backend::None => Ok(false),
    }
}

pub fn deisolate(backend: Backend) -> Result<()> {
    match backend {
        Backend::Nft => {
            nft_script(&nft_isolation_prelude())?;
            info!("host isolation lifted (nft)");
            Ok(())
        }
        Backend::Iptables => {
            const ISOLATE_CHAIN: &str = "TRAPD_ISOLATE";
            let mut failures = Vec::new();
            for tool in ["iptables", "ip6tables"] {
                if let Err(e) = (|| -> Result<()> {
                    // Create an absent chain so repeated deisolation is safe;
                    // a missing executable/permission failure still fails closed.
                    for (parent, chain) in IPT_ISOLATE_JUMPS {
                        ensure_iptables_chain(tool, chain)?;
                        while run_output(tool, &["-C", parent, "-j", chain]).ok() {
                            run(tool, &["-D", parent, "-j", chain])?;
                        }
                    }
                    run(tool, &["-F", ISOLATE_CHAIN])?;
                    run(tool, &["-F", IPT_ISOLATE_IN])
                })() {
                    failures.push(format!("{tool}: {e:#}"));
                }
            }
            if !failures.is_empty() {
                bail!("deisolation failed: {}", failures.join("; "));
            }
            info!("host isolation lifted (iptables)");
            Ok(())
        }
        #[cfg(windows)]
        Backend::WindowsFirewall => crate::winfirewall::deisolate(),
        Backend::None => bail!("no firewall backend"),
    }
}

enum NetTarget {
    Ip(IpAddr),
    Cidr(IpNet),
}

impl NetTarget {
    fn as_net(&self) -> IpNet {
        match self {
            Self::Ip(ip) => IpNet::from(*ip),
            Self::Cidr(net) => *net,
        }
    }
}

fn parse_ip_or_cidr(s: &str) -> Result<NetTarget> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(NetTarget::Ip(ip));
    }
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(NetTarget::Cidr(net));
    }
    Err(anyhow!("not a valid IP address or CIDR: {s}"))
}

fn nft(args: &[&str]) -> Result<()> {
    run("nft", args)
}

/// Run an nft script atomically (`nft -f -`): all or nothing.
fn nft_script(script: &str) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ok) = test_support::capture("nft", &["-f", "-", script]) {
        return if ok {
            Ok(())
        } else {
            Err(anyhow!("mock firewall failure"))
        };
    }
    use std::io::Write;
    debug!(%script, "nft -f -");
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn nft")?;
    let written = child
        .stdin
        .take()
        .context("nft stdin unavailable")?
        .write_all(script.as_bytes());
    let out = child.wait_with_output().context("nft did not finish")?;
    written.context("cannot write the nft script")?;
    if !out.status.success() {
        bail!(
            "nft -f exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn ensure_iptables_chain(tool: &str, chain: &str) -> Result<()> {
    if run(tool, &["-N", chain]).is_err() {
        run(tool, &["-S", chain]).context("cannot create or inspect firewall chain")?;
    }
    Ok(())
}

fn run(bin: &str, args: &[&str]) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ok) = test_support::capture(bin, args) {
        return if ok {
            Ok(())
        } else {
            Err(anyhow!("mock firewall failure"))
        };
    }
    debug!(?bin, ?args, "exec");
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn {bin}"))?;
    if !out.status.success() {
        bail!(
            "{bin} {} exited {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

struct CapturedOutput {
    status: bool,
    stdout: Vec<u8>,
}

impl CapturedOutput {
    fn ok(&self) -> bool {
        self.status
    }
}

fn run_output(bin: &str, args: &[&str]) -> CapturedOutput {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(status) = test_support::capture(bin, args) {
        return CapturedOutput {
            status,
            stdout: test_support::listing(args),
        };
    }
    match Command::new(bin).args(args).output() {
        Ok(o) => CapturedOutput {
            status: o.status.success(),
            stdout: o.stdout,
        },
        Err(_) => CapturedOutput {
            status: false,
            stdout: Vec::new(),
        },
    }
}

/// Mock firewall binaries for tests: records every `nft`/`iptables` call instead
/// of spawning it. Compiled for this crate's tests and, through the
/// `test-support` feature, for the agent's dev-dependency so its engine tests
/// can assert on the same calls. Never enabled in a release build.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use std::cell::RefCell;

    #[derive(Default)]
    struct Firewall {
        calls: Vec<(String, Vec<String>)>,
        fail_v6: bool,
        jumps: std::collections::HashSet<(String, String)>,
        /// `-S <chain>` and `nft -a list` output the mock returns.
        listing: String,
    }
    pub fn listing(args: &[&str]) -> Vec<u8> {
        if !matches!(args.first(), Some(&"-S" | &"-a")) {
            return Vec::new();
        }
        FIREWALL.with(|f| {
            f.borrow()
                .as_ref()
                .map(|f| f.listing.clone().into_bytes())
                .unwrap_or_default()
        })
    }
    thread_local! { static FIREWALL: RefCell<Option<Firewall>> = const { RefCell::new(None) }; }
    pub fn capture(bin: &str, args: &[&str]) -> Option<bool> {
        FIREWALL.with(|state| {
            state.borrow_mut().as_mut().map(|f| {
                f.calls
                    .push((bin.into(), args.iter().map(|s| s.to_string()).collect()));
                if f.fail_v6 && bin == "ip6tables" {
                    return false;
                }
                // Block rules show up in the listing until they are deleted.
                if let [op @ ("-A" | "-D"), chain @ super::IPT_CHAIN, "-d", target, ..] = args {
                    if target.contains(':') == (bin == "ip6tables") {
                        let bits = if target.contains(':') { 128 } else { 32 };
                        let target = match target.contains('/') {
                            true => target.to_string(),
                            false => format!("{target}/{bits}"),
                        };
                        let rule = format!("-A {chain} -d {target} -j DROP\n");
                        if *op == "-A" {
                            f.listing.push_str(&rule);
                        } else if f.listing.contains(&rule) {
                            f.listing = f.listing.replacen(&rule, "", 1);
                        } else {
                            return false;
                        }
                    }
                }
                if let ["delete", "rule", .., "handle", handle] = args {
                    let end = format!("# handle {handle}");
                    f.listing = f
                        .listing
                        .lines()
                        .filter(|line| !line.ends_with(&end))
                        .map(|line| format!("{line}\n"))
                        .collect();
                }
                if matches!(args.get(1), Some(&"OUTPUT" | &"INPUT" | &"FORWARD")) {
                    let key = (
                        bin.to_string(),
                        format!("{} {}", args[1], args.last().unwrap()),
                    );
                    match args.first().copied() {
                        Some("-C") => return f.jumps.contains(&key),
                        Some("-I") => {
                            f.jumps.insert(key);
                        }
                        Some("-D") => {
                            f.jumps.remove(&key);
                        }
                        _ => {}
                    }
                }
                true
            })
        })
    }
    pub fn setup(fail_v6: bool) {
        FIREWALL.with(|f| {
            *f.borrow_mut() = Some(Firewall {
                fail_v6,
                ..Default::default()
            })
        });
    }
    pub fn called(bin: &str, args: &[&str]) -> bool {
        FIREWALL.with(|f| {
            f.borrow()
                .as_ref()
                .unwrap()
                .calls
                .iter()
                .any(|(b, a)| b == bin && a == args)
        })
    }
    pub fn recorded_calls() -> Vec<(String, Vec<String>)> {
        FIREWALL.with(|f| f.borrow().as_ref().unwrap().calls.clone())
    }
    /// Set the rule listing the mock returns.
    pub fn set_listing(listing: &str) {
        FIREWALL.with(|f| f.borrow_mut().as_mut().unwrap().listing = listing.into());
    }
    pub fn no_calls() -> bool {
        FIREWALL.with(|f| f.borrow().as_ref().unwrap().calls.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{called, recorded_calls, set_listing, setup};
    use super::*;

    #[test]
    fn a_drop_rule_is_recognised_in_both_firewall_listings() {
        assert!(lists_a_drop_rule(
            b"table inet trapd {\n chain isolate {\n oif \"lo\" accept\n counter packets 0 bytes 0 drop\n }\n}"
        ));
        assert!(lists_a_drop_rule(
            b"-N TRAPD_ISOLATE\n-A TRAPD_ISOLATE -j DROP\n"
        ));
        assert!(!lists_a_drop_rule(
            b"table inet trapd {\n chain isolate {\n }\n}"
        ));
        assert!(!lists_a_drop_rule(b"-N TRAPD_ISOLATE\n"));
    }
    #[test]
    fn installed_blocks_are_read_from_both_listings() {
        let nets = |list: &[&str]| -> std::collections::BTreeSet<IpNet> {
            list.iter().map(|n| n.parse().unwrap()).collect()
        };
        setup(false);
        set_listing(
            "table inet trapd {\n\tchain block { # handle 1\n\t\ttype filter hook output priority -200; policy accept;\n\t\tip daddr 203.0.113.7 counter packets 3 bytes 180 drop # handle 4\n\t\tip daddr 198.51.100.0/24 counter packets 0 bytes 0 drop # handle 5\n\t\tip6 daddr 2001:db8::1 counter packets 0 bytes 0 drop # handle 6\n\t}\n}\n",
        );
        let nft = installed_blocks(Backend::Nft).unwrap();
        assert!(nft.ipv4 && nft.ipv6);
        assert_eq!(
            nft.targets,
            nets(&["203.0.113.7/32", "198.51.100.0/24", "2001:db8::1/128"])
        );

        let iptables = "-N TRAPD_BLOCK\n-A TRAPD_BLOCK -d 203.0.113.7/32 -j DROP\n-A TRAPD_BLOCK -d 2001:db8::1/128 -j DROP\n-A TRAPD_BLOCK -d 192.0.2.1/32 -j ACCEPT\n";
        setup(false);
        set_listing(iptables);
        let both = installed_blocks(Backend::Iptables).unwrap();
        assert!(both.ipv4 && both.ipv6);
        assert_eq!(both.targets, nets(&["203.0.113.7/32", "2001:db8::1/128"]));
        assert_eq!(both.hosts().len(), 2);
        assert_eq!(
            nft.hosts(),
            both.hosts(),
            "a network is not a single address"
        );
        assert_eq!(host_address("203.0.113.7/32"), host_address("203.0.113.7"));
        assert_eq!(host_address("203.0.113.0/24"), None);

        // An unreadable IPv6 table is not an empty one.
        setup(true);
        set_listing(iptables);
        let v4_only = installed_blocks(Backend::Iptables).unwrap();
        assert!(v4_only.ipv4 && !v4_only.ipv6);
        assert!(!v4_only.readable("2001:db8::1".parse().unwrap()));
        assert_eq!(v4_only.targets, nets(&["203.0.113.7/32"]));
        assert!(installed_blocks(Backend::None).is_err());
        assert_eq!(v4_only.holds("203.0.113.7".parse().unwrap()), Some(true));
        assert_eq!(v4_only.holds("203.0.113.8".parse().unwrap()), Some(false));
        assert_eq!(v4_only.holds("2001:db8::1".parse().unwrap()), None);
        // A block with a deadline is held, but not a permanent one.
        let expiring = InstalledBlocks {
            expiring: nets(&["203.0.113.9/32"]),
            ipv4: true,
            ipv6: true,
            ..Default::default()
        };
        assert_eq!(expiring.holds("203.0.113.9".parse().unwrap()), Some(true));
        assert!(expiring.hosts().is_empty());
    }

    #[test]
    fn nft_unblock_matches_every_spelling_of_a_target() {
        let listing = "\t\tip daddr 203.0.113.7 counter packets 3 bytes 180 drop # handle 4\n\t\tip daddr 203.0.113.7 counter packets 0 bytes 0 drop # handle 14\n\t\tip daddr 203.0.113.70 counter packets 0 bytes 0 drop # handle 5\n\t\tip daddr 10.0.0.0/8 counter packets 0 bytes 0 drop # handle 6\n\t\tip6 daddr 2001:db8::1 counter packets 0 bytes 0 drop # handle 7\n";
        for (target, handles) in [
            ("203.0.113.7/32", vec!["4", "14"]),
            ("203.0.113.7", vec!["4", "14"]),
            ("10.0.0.5/8", vec!["6"]),
            ("2001:db8::1/128", vec!["7"]),
            ("203.0.113.0/24", vec![]),
        ] {
            setup(false);
            set_listing(listing);
            unblock_ip(Backend::Nft, target).unwrap();
            let deleted: Vec<String> = recorded_calls()
                .into_iter()
                .filter(|(_, args)| args[0] == "delete")
                .map(|(_, args)| args.last().unwrap().clone())
                .collect();
            assert_eq!(deleted, handles, "{target}");
        }
        assert_eq!(
            canonical_target("10.0.0.5/8"),
            canonical_target("10.0.0.0/8")
        );
        assert_eq!(
            canonical_target("203.0.113.7/32"),
            canonical_target("203.0.113.7")
        );
        assert_eq!(canonical_target("nonsense"), None);
    }

    #[test]
    fn iptables_keeps_one_copy_of_a_block_and_removes_every_copy() {
        let copies = |target: &str| {
            iptables_copies("iptables", &parse_ip_or_cidr(target).unwrap().as_net()).unwrap()
        };
        setup(false);
        for target in ["203.0.113.7", "203.0.113.7/32", "198.51.100.0/24"] {
            block_ip(Backend::Iptables, target).unwrap();
        }
        assert_eq!(copies("203.0.113.7"), 1);
        unblock_ip(Backend::Iptables, "203.0.113.7").unwrap();
        assert_eq!(copies("203.0.113.7"), 0);
        assert_eq!(copies("198.51.100.0/24"), 1);

        // Copies an earlier version left behind go too.
        set_listing(&"-A TRAPD_BLOCK -d 203.0.113.7/32 -j DROP\n".repeat(3));
        unblock_ip(Backend::Iptables, "203.0.113.7").unwrap();
        assert_eq!(copies("203.0.113.7"), 0);
        assert!(unblock_ip(Backend::Iptables, "203.0.113.7").is_err());
    }

    #[test]
    fn iptables_isolates_both_families_and_preserves_allowlists() {
        setup(false);
        isolate(
            Backend::Iptables,
            &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
        )
        .unwrap();
        assert!(called("ip6tables", &["-A", "TRAPD_ISOLATE", "-j", "DROP"]));
        assert!(called(
            "ip6tables",
            &["-A", "TRAPD_ISOLATE", "-d", "2001:db8::1", "-j", "ACCEPT"]
        ));
        assert!(called(
            "iptables",
            &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.1", "-j", "ACCEPT"]
        ));
    }
    #[test]
    fn iptables_chain_setup_and_deisolation_cover_ipv6() {
        setup(false);
        ensure_chains(Backend::Iptables).unwrap();
        assert!(called("ip6tables", &["-N", "TRAPD_BLOCK"]));
        isolate(Backend::Iptables, &[]).unwrap();
        deisolate(Backend::Iptables).unwrap();
        assert!(called(
            "ip6tables",
            &["-D", "OUTPUT", "-j", "TRAPD_ISOLATE"]
        ));
        assert!(called("iptables", &["-D", "OUTPUT", "-j", "TRAPD_ISOLATE"]));
        assert!(called("ip6tables", &["-F", "TRAPD_ISOLATE"]));
    }
    #[test]
    fn ipv6_failure_is_not_successful_isolation_or_deisolation() {
        setup(true);
        assert!(isolate(Backend::Iptables, &[]).is_err());
        assert!(deisolate(Backend::Iptables).is_err());
    }
    #[test]
    fn ipv6_block_and_unblock_use_attached_ipv6_chain() {
        setup(false);
        block_ip(Backend::Iptables, "2001:db8::2").unwrap();
        assert!(called(
            "ip6tables",
            &["-I", "OUTPUT", "1", "-j", "TRAPD_BLOCK"]
        ));
        unblock_ip(Backend::Iptables, "2001:db8::2").unwrap();
        assert!(called(
            "ip6tables",
            &["-D", "TRAPD_BLOCK", "-d", "2001:db8::2", "-j", "DROP"]
        ));
    }

    #[test]
    fn nft_isolation_is_one_atomic_script_covering_all_hooks() {
        setup(false);
        isolate(
            Backend::Nft,
            &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
        )
        .unwrap();
        let calls = recorded_calls();
        assert_eq!(calls.len(), 1, "one nft transaction, no per-rule spawns");
        let (bin, args) = &calls[0];
        assert_eq!(bin, "nft");
        assert_eq!(&args[..2], ["-f", "-"]);
        let script = &args[2];
        for hook in ["output", "input", "forward"] {
            assert!(
                script.contains(&format!("hook {hook} priority -150")),
                "{hook}"
            );
        }
        for rule in [
            "isolate_allow oif \"lo\" accept",
            "isolate_allow ip daddr 192.0.2.1 accept",
            "isolate_in ip saddr 192.0.2.1 accept",
            "isolate_fwd ip6 daddr 2001:db8::1 accept",
            "isolate_fwd ip6 saddr 2001:db8::1 accept",
            "isolate_in counter drop",
            "isolate_fwd counter drop",
        ] {
            assert!(script.contains(rule), "{rule}");
        }
        // Flushes precede the rules inside the same transaction.
        let flush = script.rfind("flush chain").unwrap();
        assert!(flush < script.find("add rule").unwrap());
        assert!(script.trim_end().ends_with("counter drop"));

        setup(false);
        deisolate(Backend::Nft).unwrap();
        let calls = recorded_calls();
        assert_eq!(calls.len(), 1);
        let script = &calls[0].1[2];
        for chain in ["isolate_allow", "isolate_in", "isolate_fwd"] {
            assert!(script.contains(&format!("flush chain inet trapd {chain}")));
        }
        assert!(!script.contains("add rule"));
    }

    #[test]
    fn iptables_reisolation_never_leaves_the_chain_without_a_drop() {
        setup(false);
        set_listing(
            "-N TRAPD_ISOLATE\n-A TRAPD_ISOLATE -o lo -j ACCEPT\n-A TRAPD_ISOLATE -j DROP\n",
        );
        isolate(Backend::Iptables, &["192.0.2.1".parse().unwrap()]).unwrap();
        let v4: Vec<Vec<String>> = recorded_calls()
            .into_iter()
            .filter(|(b, a)| {
                b == "iptables" && a.get(1).map(String::as_str) == Some("TRAPD_ISOLATE")
            })
            .map(|(_, a)| a)
            .collect();
        assert!(!v4.iter().any(|a| a[0] == "-F"), "no flush of a live chain");
        let new_drop = v4
            .iter()
            .position(|a| a[0] == "-A" && a[2..] == ["-j", "DROP"])
            .unwrap();
        let first_delete = v4.iter().position(|a| a[0] == "-D").unwrap();
        assert!(
            new_drop < first_delete,
            "append the new DROP before deleting"
        );
        assert_eq!(v4.iter().filter(|a| a[0] == "-D").count(), 2);
    }

    #[test]
    fn iptables_isolation_filters_inbound_and_forwarded_traffic() {
        setup(false);
        isolate(Backend::Iptables, &["192.0.2.1".parse().unwrap()]).unwrap();
        for tool in ["iptables", "ip6tables"] {
            assert!(called(
                tool,
                &["-I", "INPUT", "1", "-j", "TRAPD_ISOLATE_IN"]
            ));
            assert!(called(
                tool,
                &["-I", "FORWARD", "1", "-j", "TRAPD_ISOLATE_IN"]
            ));
            assert!(called(tool, &["-A", "TRAPD_ISOLATE_IN", "-j", "DROP"]));
        }
        assert!(called(
            "iptables",
            &["-A", "TRAPD_ISOLATE_IN", "-s", "192.0.2.1", "-j", "ACCEPT"]
        ));
        deisolate(Backend::Iptables).unwrap();
        for tool in ["iptables", "ip6tables"] {
            for parent in ["INPUT", "FORWARD"] {
                assert!(called(tool, &["-D", parent, "-j", "TRAPD_ISOLATE_IN"]));
            }
            assert!(called(tool, &["-F", "TRAPD_ISOLATE_IN"]));
        }
    }
}
