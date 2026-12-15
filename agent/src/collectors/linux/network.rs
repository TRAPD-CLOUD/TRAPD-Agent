use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::Instant;

use anyhow::Result;
use async_trait::async_trait;
use procfs::net::TcpState;
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration};
use tracing::warn;

use crate::collectors::Collector;
use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, NetworkConnectionData, Severity,
};

pub struct NetworkCollector {
    /// Connection key → flow facts (incl. first-observed time). Doubles as the
    /// "known" set: a key leaving this map between polls is a closed flow.
    known_tcp: HashMap<String, FlowInfo>,
    known_udp: HashMap<String, FlowInfo>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self {
            known_tcp: Default::default(),
            known_udp: Default::default(),
        }
    }
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn build_inode_pid_map(wanted: &HashSet<u64>) -> HashMap<u64, (i32, u64)> {
    let mut map = HashMap::new();

    let proc_dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return map,
    };

    let mut remaining_fds = 65_536;
    for entry in proc_dir.flatten() {
        if map.len() == wanted.len() {
            break;
        }
        if remaining_fds == 0 {
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            break;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let pid: i32 = match name_str.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let Some(start) = crate::telemetry::identity::process_start_time(pid) else {
            continue;
        };
        let mut inodes = HashSet::new();
        let fd_path = format!("/proc/{pid}/fd");
        let fd_dir = match fs::read_dir(&fd_path) {
            Ok(d) => d,
            Err(_) => continue,
        };

        for fd_entry in fd_dir.flatten().take(remaining_fds) {
            remaining_fds -= 1;
            let link = match fs::read_link(fd_entry.path()) {
                Ok(l) => l,
                Err(_) => continue,
            };
            let link_str = link.to_string_lossy();

            if let Some(inode_str) = link_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(inode) = inode_str.parse::<u64>() {
                    if wanted.contains(&inode) {
                        inodes.insert(inode);
                    }
                }
            }
        }
        // Do not assign a reused PID's sockets to the older generation.
        if crate::telemetry::identity::process_start_time(pid) == Some(start) {
            for inode in inodes {
                map.insert(inode, (pid, start));
            }
        }
    }
    map
}

/// Socket inode -> owning process generation, from the flows already known.
fn known_owners(
    tcp: &HashMap<String, FlowInfo>,
    udp: &HashMap<String, FlowInfo>,
) -> HashMap<u64, (i32, u64)> {
    tcp.values()
        .chain(udp.values())
        .filter(|f| f.inode != 0)
        .filter_map(|f| Some((f.inode, (f.pid?, f.process_start_time?))))
        .collect()
}

/// Split `wanted` into inodes whose known owner is still the same live process
/// (attributed without a scan) and the rest, which still need one.
fn reuse_live_owners(
    known: &HashMap<u64, (i32, u64)>,
    wanted: HashSet<u64>,
) -> (HashMap<u64, (i32, u64)>, HashSet<u64>) {
    reuse_owners_if(known, wanted, |pid, start| {
        crate::telemetry::identity::process_start_time(pid) == Some(start)
    })
}

fn reuse_owners_if(
    known: &HashMap<u64, (i32, u64)>,
    wanted: HashSet<u64>,
    mut alive: impl FnMut(i32, u64) -> bool,
) -> (HashMap<u64, (i32, u64)>, HashSet<u64>) {
    let mut reused = HashMap::new();
    let mut alive_cache: HashMap<(i32, u64), bool> = HashMap::new();
    let rest = wanted
        .into_iter()
        .filter(|inode| match known.get(inode) {
            Some(&(pid, start))
                if *alive_cache
                    .entry((pid, start))
                    .or_insert_with(|| alive(pid, start)) =>
            {
                reused.insert(*inode, (pid, start));
                false
            }
            _ => true,
        })
        .collect();
    (reused, rest)
}

fn resolve_pid_name(
    inode: u64,
    inode_map: &HashMap<u64, (i32, u64)>,
) -> (Option<i32>, Option<u64>, Option<String>) {
    let (pid, start) = match inode_map.get(&inode) {
        Some(&(pid, start)) => (pid, start),
        None => return (None, None, None),
    };
    if crate::telemetry::identity::process_start_time(pid) != Some(start) {
        return (None, None, None);
    }

    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .ok();

    (Some(pid), Some(start), comm)
}

/// The per-flow facts needed to emit both the start and the close record. Stored
/// alongside the first-observed timestamp so the close record can carry the
/// flow's lifetime — the duration dimension of "netflow depth".
#[derive(Clone)]
struct FlowInfo {
    inode: u64,
    first_seen: Instant,
    protocol: String,
    src_addr: String,
    src_port: u16,
    dst_addr: String,
    dst_port: u16,
    pid: Option<i32>,
    process_start_time: Option<u64>,
    process: Option<String>,
    /// Historical conflict guard; never enriches current observations.
    owner: (Option<i32>, Option<u64>),
    /// Cumulative byte/packet/rtt counters from the most recent INET_DIAG poll
    /// (joined by socket inode at observation time; empty for UDP).
    stats: super::inet_diag::FlowStats,
}

impl FlowInfo {
    fn owner(&self) -> (Option<i32>, Option<u64>) {
        let pid = self.owner.0.or(self.pid.filter(|pid| *pid > 0));
        (
            pid,
            self.owner
                .1
                .or(self.process_start_time.filter(|start| *start > 0)),
        )
    }

    fn conflicts_with(&self, observed: &Self) -> bool {
        let (pid, start) = self.owner();
        let next_pid = observed.pid.filter(|pid| *pid > 0);
        pid.zip(next_pid).is_some_and(|(old, new)| old != new)
            || (pid.is_some()
                && pid == next_pid
                && start
                    .zip(observed.process_start_time.filter(|start| *start > 0))
                    .is_some_and(|(old, new)| old != new))
    }

    fn connection_event(&self, state: &str, duration_ms: Option<u64>) -> NetworkConnectionData {
        // A close record may retain the last observed owner. Live observations
        // remain unknown when attribution is missing; history cannot authorize.
        let (pid, process_start_time) = if state == "closed" {
            self.owner()
        } else {
            (self.pid, self.process_start_time)
        };
        NetworkConnectionData {
            protocol: self.protocol.clone(),
            src_addr: self.src_addr.clone(),
            src_port: self.src_port,
            dst_addr: self.dst_addr.clone(),
            dst_port: self.dst_port,
            state: state.to_string(),
            pid,
            process_start_time,
            process: self.process.clone(),
            duration_ms,
            bytes_sent: self.stats.bytes_sent,
            bytes_recv: self.stats.bytes_recv,
            packets_sent: self.stats.packets_sent,
            packets_recv: self.stats.packets_recv,
            rtt_us: self.stats.rtt_us,
        }
    }
}

/// Bytes of *retained* table lines per family. ESTABLISHED-only TCP lines are
/// about 150 bytes, so this keeps roughly 27,000 connections per family.
const MAX_KEPT_TABLE_BYTES: usize = 4 * 1024 * 1024;
/// Hard bound on bytes scanned per table file (all states, incl. TIME_WAIT).
const MAX_SCANNED_TABLE_BYTES: u64 = 256 * 1024 * 1024;

/// `/proc/net/tcp*` line filter: keep only ESTABLISHED (`st == 01`).
fn tcp_established_line(line: &str) -> bool {
    line.split_whitespace().nth(3) == Some("01")
}

fn any_line(_: &str) -> bool {
    true
}

/// Stream a `/proc/net/*` table, keeping the header plus the lines `keep`
/// accepts, within [`MAX_KEPT_TABLE_BYTES`]. Returns the filtered bytes and
/// whether the table was truncated.
///
/// The previous implementation refused the whole file above 1 MiB, so a few
/// thousand TIME_WAIT sockets (which a local or remote party can create)
/// blinded all TCP connection telemetry and IP-IoC enforcement (finding F9).
/// Non-matching states are now skipped while streaming, and an oversized
/// table degrades to a partial view instead of none.
fn read_filtered_table(
    reader: impl std::io::Read,
    keep: fn(&str) -> bool,
) -> std::io::Result<(Vec<u8>, bool)> {
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(reader.take(MAX_SCANNED_TABLE_BYTES));
    let mut out = Vec::new();
    let mut line = String::new();
    let mut header = true;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok((out, false));
        }
        if header || keep(&line) {
            if out.len() + line.len() > MAX_KEPT_TABLE_BYTES {
                return Ok((out, true));
            }
            out.extend_from_slice(line.as_bytes());
            header = false;
        }
    }
}

/// A missing IPv6 table is normal on IPv4-only hosts. Other failures leave
/// the previous observation intact so unreadable sockets never appear closed.
/// The flag reports a truncated (partial) table.
fn read_family<T: procfs::FromReadSI>(
    path: &str,
    keep: fn(&str) -> bool,
) -> anyhow::Result<Option<(T, bool)>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.ends_with('6') => {
            return Ok(None)
        }
        Err(e) => return Err(e.into()),
    };
    let (bytes, truncated) = read_filtered_table(file, keep)?;
    if truncated {
        crate::telemetry::metrics::metrics().state_capacity_dropped(1);
    }
    Ok(Some((
        T::from_read(bytes.as_slice(), procfs::current_system_info())?,
        truncated,
    )))
}

/// Read both families. The flag is true if either table was truncated.
fn read_tables<T: procfs::FromReadSI>(
    paths: [&str; 2],
    keep: fn(&str) -> bool,
) -> anyhow::Result<(Vec<T>, bool)> {
    let mut tables = Vec::new();
    let mut truncated = false;
    for path in paths {
        if let Some((table, cut)) = read_family(path, keep)? {
            tables.push(table);
            truncated |= cut;
        }
    }
    Ok((tables, truncated))
}

/// Most flows one family may hold after carrying unseen ones forward. A host
/// whose table stays oversized must not grow `known_*` with every connection
/// ever observed; past this cap unseen flows are reported closed instead.
const MAX_CARRIED_FLOWS: usize = 16_384;

/// On a partial table, flows not seen this poll may simply have been cut off:
/// carry them forward instead of reporting them closed, up to
/// [`MAX_CARRIED_FLOWS`].
fn carry_forward_unseen(prev: &HashMap<String, FlowInfo>, next: &mut HashMap<String, FlowInfo>) {
    for (key, flow) in prev {
        if next.len() >= MAX_CARRIED_FLOWS {
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            break;
        }
        next.entry(key.clone()).or_insert_with(|| flow.clone());
    }
}

#[async_trait]
impl Collector for NetworkCollector {
    fn name(&self) -> &'static str {
        "NetworkCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let mut ticker = interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Self-exclusion: never report the agent's own sockets (e.g. its uplink
        // to the backend) as host network activity.
        let agent_pid = std::process::id() as i32;

        let mut tcp_coverage = table_coverage("tcp");
        let mut udp_coverage = table_coverage("udp");

        loop {
            ticker.tick().await;

            // Sockets already attributed last poll keep their owner while it
            // lives: only new or orphaned inodes need the full /proc/*/fd walk,
            // which is O(all descriptors on the host) and ran every 5 s.
            let known_owners = known_owners(&self.known_tcp, &self.known_udp);
            let (tcp_entries, udp_entries, inode_map, diag) =
                tokio::task::spawn_blocking(move || {
                    let tcp = read_tables::<procfs::net::TcpNetEntries>(
                        ["/proc/net/tcp", "/proc/net/tcp6"],
                        tcp_established_line,
                    )
                    .map(|(tables, truncated)| {
                        let entries = tables
                            .into_iter()
                            .flat_map(|table| table.0)
                            .filter(|entry| entry.state == TcpState::Established)
                            .collect::<Vec<_>>();
                        (entries, truncated)
                    });
                    let udp = read_tables::<procfs::net::UdpNetEntries>(
                        ["/proc/net/udp", "/proc/net/udp6"],
                        any_line,
                    )
                    .map(|(tables, truncated)| {
                        let entries = tables
                            .into_iter()
                            .flat_map(|table| table.0)
                            .collect::<Vec<_>>();
                        (entries, truncated)
                    });
                    let wanted = tcp
                        .iter()
                        .flat_map(|(entries, _)| entries)
                        .map(|entry| entry.inode)
                        .chain(
                            udp.iter()
                                .flat_map(|(entries, _)| entries)
                                .map(|entry| entry.inode),
                        )
                        .collect::<HashSet<u64>>();
                    let (mut inode_map, wanted) = reuse_live_owners(&known_owners, wanted);
                    inode_map.extend(build_inode_pid_map(&wanted));
                    let diag = if tcp.as_ref().is_ok_and(|(t, _)| !t.is_empty()) {
                        super::inet_diag::query_tcp()
                    } else {
                        HashMap::new()
                    };
                    (tcp, udp, inode_map, diag)
                })
                .await?;
            tcp_coverage.set_failed(tcp_entries.is_err());
            udp_coverage.set_failed(udp_entries.is_err());
            if let Ok((tcp_entries, tcp_truncated)) = tcp_entries {
                if tcp_truncated {
                    warn!("TCP table truncated; reporting a partial connection set");
                }
                let mut new_tcp: HashMap<String, FlowInfo> = HashMap::new();
                for entry in &tcp_entries {
                    if entry.state != TcpState::Established {
                        continue;
                    }
                    let (pid, process_start_time, process) =
                        resolve_pid_name(entry.inode, &inode_map);
                    if pid == Some(agent_pid) {
                        continue; // self-exclusion
                    }
                    let flow = FlowInfo {
                        inode: entry.inode,
                        first_seen: Instant::now(),
                        protocol: "tcp".to_string(),
                        src_addr: entry.local_address.ip().to_string(),
                        src_port: entry.local_address.port(),
                        dst_addr: entry.remote_address.ip().to_string(),
                        dst_port: entry.remote_address.port(),
                        pid,
                        process_start_time,
                        process,
                        owner: (None, None),
                        stats: diag.get(&entry.inode).copied().unwrap_or_default(),
                    };
                    let key = flow_key(&flow);
                    new_tcp.insert(key, flow);
                }
                if tcp_truncated {
                    carry_forward_unseen(&self.known_tcp, &mut new_tcp);
                }
                if reconcile(
                    &mut self.known_tcp,
                    new_tcp,
                    "established",
                    &tx,
                    &agent_id,
                    &hostname,
                )
                .await
                .is_err()
                {
                    return Ok(());
                }
            } else {
                warn!("TCP table incomplete; retaining previous observations");
            }
            if let Ok((udp_entries, udp_truncated)) = udp_entries {
                if udp_truncated {
                    warn!("UDP table truncated; reporting a partial socket set");
                }
                let mut new_udp: HashMap<String, FlowInfo> = HashMap::new();
                for entry in &udp_entries {
                    let (pid, process_start_time, process) =
                        resolve_pid_name(entry.inode, &inode_map);
                    if pid == Some(agent_pid) {
                        continue; // self-exclusion
                    }
                    let flow = FlowInfo {
                        inode: entry.inode,
                        first_seen: Instant::now(),
                        protocol: "udp".to_string(),
                        src_addr: entry.local_address.ip().to_string(),
                        src_port: entry.local_address.port(),
                        dst_addr: entry.remote_address.ip().to_string(),
                        dst_port: entry.remote_address.port(),
                        pid,
                        process_start_time,
                        process,
                        owner: (None, None),
                        stats: super::inet_diag::FlowStats::default(),
                    };
                    let key = flow_key(&flow);
                    new_udp.insert(key, flow);
                }
                if udp_truncated {
                    carry_forward_unseen(&self.known_udp, &mut new_udp);
                }
                if reconcile(
                    &mut self.known_udp,
                    new_udp,
                    "open",
                    &tx,
                    &agent_id,
                    &hostname,
                )
                .await
                .is_err()
                {
                    return Ok(());
                }
            } else {
                warn!("UDP table incomplete; retaining previous observations");
            }
        }
    }
}

fn table_coverage(table: &str) -> crate::telemetry::coverage::SourceCoverage {
    crate::telemetry::coverage::SourceCoverage::new(format!("NetworkCollector/{table}"))
}

/// Stable socket key (protocol, 4-tuple and inode). Built from parsed fields, so it
/// is unambiguous for IPv6 (which would break a naive colon-split of a string).
fn flow_key(f: &FlowInfo) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        f.protocol, f.src_addr, f.src_port, f.dst_addr, f.dst_port, f.inode
    )
}

/// Diff the previous flow set against the freshly-observed one:
///   * a flow present only in `next` is **new** → emit a start record;
///   * a flow present only in `prev` has **closed** → emit a close record with
///     its measured lifetime;
///   * a flow in both carries its original `first_seen` forward.
///
/// Returns `Err(())` only when the event channel is closed (agent shutting down).
async fn reconcile(
    prev: &mut HashMap<String, FlowInfo>,
    mut next: HashMap<String, FlowInfo>,
    open_state: &str,
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
) -> Result<(), ()> {
    // New flows + carry-forward of first_seen for surviving flows.
    for (key, flow) in next.iter_mut() {
        // Inode zero provides no socket identity. Preserve separate records
        // rather than guessing continuity from an ambiguous endpoint tuple.
        let compatible =
            flow.inode != 0 && prev.get(key).is_some_and(|old| !old.conflicts_with(flow));
        match compatible.then(|| prev.remove(key)).flatten() {
            Some(existing) => {
                // Surviving flow — preserve its original first-seen timestamp.
                flow.first_seen = existing.first_seen;
                let owner = existing.owner();
                flow.owner = (
                    flow.pid.filter(|pid| *pid > 0).or(owner.0),
                    flow.process_start_time
                        .filter(|start| *start > 0)
                        .or(owner.1),
                );
                flow.stats.bytes_sent = flow.stats.bytes_sent.or(existing.stats.bytes_sent);
                flow.stats.bytes_recv = flow.stats.bytes_recv.or(existing.stats.bytes_recv);
                flow.stats.packets_sent = flow.stats.packets_sent.or(existing.stats.packets_sent);
                flow.stats.packets_recv = flow.stats.packets_recv.or(existing.stats.packets_recv);
                flow.stats.rtt_us = flow.stats.rtt_us.or(existing.stats.rtt_us);
            }
            None => {
                // Newly observed flow — emit the start record.
                let data = flow.connection_event(open_state, None);
                if emit(tx, agent_id, hostname, data).await.is_err() {
                    return Err(());
                }
            }
        }
    }

    // Whatever remains in `prev` was not seen this poll → the flow closed.
    for (_key, flow) in prev.drain() {
        let duration_ms = flow.first_seen.elapsed().as_millis() as u64;
        let data = flow.connection_event("closed", Some(duration_ms));
        if emit(tx, agent_id, hostname, data).await.is_err() {
            return Err(());
        }
    }

    *prev = next;
    Ok(())
}

async fn emit(
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    data: NetworkConnectionData,
) -> Result<(), ()> {
    let event = AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Network,
        EventAction::Connection,
        Severity::Info,
        EventData::NetworkConnection(data),
    );
    tx.send(event).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use procfs::FromReadSI;

    const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn tcp_line(i: usize, st: &str) -> String {
        format!(
            "{i:4}: 0100007F:{:04X} 0100007F:0050 {st} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0000000000000000 20 4 30 10 -1                     \n",
            1024 + (i % 60000),
            10_000 + i
        )
    }

    /// F9: a huge table full of TIME_WAIT sockets must not hide the
    /// ESTABLISHED ones.
    #[test]
    fn tcp_table_skips_other_states_while_streaming() {
        let mut table = String::from(TCP_HEADER);
        for i in 0..50_000 {
            table.push_str(&tcp_line(i, "06")); // TIME_WAIT
        }
        table.push_str(&tcp_line(7, "01"));
        assert!(table.len() > 7 * 1024 * 1024);
        let (bytes, truncated) =
            read_filtered_table(table.as_bytes(), tcp_established_line).unwrap();
        assert!(!truncated);
        let parsed =
            procfs::net::TcpNetEntries::from_read(bytes.as_slice(), procfs::current_system_info())
                .unwrap();
        assert_eq!(parsed.0.len(), 1);
        assert_eq!(parsed.0[0].state, TcpState::Established);
        assert_eq!(parsed.0[0].inode, 10_007);
    }

    #[test]
    fn oversized_table_degrades_to_partial_not_none() {
        let mut table = String::from(TCP_HEADER);
        for i in 0..40_000 {
            table.push_str(&tcp_line(i, "01"));
        }
        let (bytes, truncated) =
            read_filtered_table(table.as_bytes(), tcp_established_line).unwrap();
        assert!(truncated);
        assert!(bytes.len() <= MAX_KEPT_TABLE_BYTES);
        let parsed =
            procfs::net::TcpNetEntries::from_read(bytes.as_slice(), procfs::current_system_info())
                .unwrap();
        assert!(parsed.0.len() > 20_000);
    }

    #[test]
    fn partial_table_does_not_report_unseen_flows_closed() {
        let mut prev = HashMap::new();
        let old = flow("203.0.113.7", 443, Instant::now());
        prev.insert(flow_key(&old), old);
        let mut next = HashMap::new();
        carry_forward_unseen(&prev, &mut next);
        assert_eq!(next.len(), 1);
    }

    #[test]
    fn carried_forward_flows_are_capped() {
        let now = Instant::now();
        let prev: HashMap<_, _> = (1..=20_000u16)
            .map(|port| {
                let f = flow("203.0.113.7", port, now);
                (flow_key(&f), f)
            })
            .collect();
        let mut next = HashMap::new();
        carry_forward_unseen(&prev, &mut next);
        assert_eq!(next.len(), MAX_CARRIED_FLOWS);
    }

    #[test]
    fn flow_start_and_close_keep_the_observed_process_generation() {
        let observed = flow("203.0.113.7", 443, Instant::now());
        assert_eq!(
            observed
                .connection_event("established", None)
                .process_start_time,
            Some(100)
        );
        assert_eq!(
            observed
                .connection_event("closed", Some(20))
                .process_start_time,
            Some(100)
        );
    }

    fn flow(dst: &str, port: u16, first_seen: Instant) -> FlowInfo {
        FlowInfo {
            inode: 1000,
            first_seen,
            protocol: "tcp".into(),
            src_addr: "10.0.0.2".into(),
            src_port: 5000,
            dst_addr: dst.into(),
            dst_port: port,
            pid: Some(42),
            process_start_time: Some(100),
            process: Some("curl".into()),
            owner: (None, None),
            stats: super::super::inet_diag::FlowStats::default(),
        }
    }

    fn conn(ev: &AgentEvent) -> &NetworkConnectionData {
        match &ev.data {
            EventData::NetworkConnection(c) => c,
            _ => panic!("expected NetworkConnection"),
        }
    }

    #[tokio::test]
    async fn attribution_gaps_keep_one_flow_lifetime_and_counters_without_authorizing_unknown() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let started = Instant::now() - std::time::Duration::from_millis(50);
        let mut original = flow("203.0.113.7", 443, started);
        original.pid = None;
        original.process_start_time = None;
        original.process = None;
        original.stats.bytes_sent = Some(100);
        let mut prev = HashMap::from([(flow_key(&original), original)]);
        let mut attributed = flow("203.0.113.7", 443, Instant::now());
        attributed.stats.bytes_sent = Some(200);
        reconcile(
            &mut prev,
            HashMap::from([(flow_key(&attributed), attributed)]),
            "established",
            &tx,
            "a",
            "h",
        )
        .await
        .unwrap();
        assert!(
            rx.try_recv().is_err(),
            "enrichment is not a second connection"
        );
        let mut unknown = flow("203.0.113.7", 443, Instant::now());
        unknown.pid = None;
        unknown.process_start_time = None;
        unknown.process = None;
        reconcile(
            &mut prev,
            HashMap::from([(flow_key(&unknown), unknown)]),
            "established",
            &tx,
            "a",
            "h",
        )
        .await
        .unwrap();
        assert!(rx.try_recv().is_err());
        let tracked = prev.values().next().unwrap();
        assert_eq!(tracked.first_seen, started);
        assert_eq!(tracked.stats.bytes_sent, Some(200));
        assert_eq!(tracked.connection_event("established", None).pid, None);
        assert_eq!(
            tracked
                .connection_event("established", None)
                .process_start_time,
            None
        );
        reconcile(&mut prev, HashMap::new(), "established", &tx, "a", "h")
            .await
            .unwrap();
        let closed = rx.try_recv().unwrap();
        assert_eq!(conn(&closed).state, "closed");
        assert!(conn(&closed).duration_ms.unwrap() >= 50);
        assert_eq!(conn(&closed).bytes_sent, Some(200));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn attribution_gap_does_not_hide_a_changed_known_generation_or_pid() {
        for changed_pid in [false, true] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(16);
            let original = flow("203.0.113.7", 443, Instant::now());
            let mut prev = HashMap::from([(flow_key(&original), original)]);
            let mut unknown = flow("203.0.113.7", 443, Instant::now());
            unknown.pid = None;
            unknown.process_start_time = None;
            reconcile(
                &mut prev,
                HashMap::from([(flow_key(&unknown), unknown)]),
                "established",
                &tx,
                "a",
                "h",
            )
            .await
            .unwrap();
            assert!(rx.try_recv().is_err());
            let mut changed = flow("203.0.113.7", 443, Instant::now());
            if changed_pid {
                changed.pid = Some(43);
                changed.process_start_time = None;
            } else {
                changed.process_start_time = Some(200);
            }
            reconcile(
                &mut prev,
                HashMap::from([(flow_key(&changed), changed)]),
                "established",
                &tx,
                "a",
                "h",
            )
            .await
            .unwrap();
            let events = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
            assert!(events.iter().any(|event| conn(event).state == "closed"));
            assert!(events
                .iter()
                .any(|event| conn(event).state == "established"));
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn separate_socket_inodes_do_not_merge_shared_udp_tuples_or_owners() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut first = flow("0.0.0.0", 0, Instant::now());
        first.protocol = "udp".into();
        first.pid = None;
        first.process_start_time = None;
        let mut second = first.clone();
        second.inode += 1;
        let mut prev = HashMap::from([
            (flow_key(&first), first.clone()),
            (flow_key(&second), second.clone()),
        ]);
        assert_eq!(prev.len(), 2);
        first.pid = Some(42);
        first.process_start_time = Some(100);
        second.pid = Some(43);
        second.process_start_time = Some(200);
        reconcile(
            &mut prev,
            HashMap::from([(flow_key(&first), first), (flow_key(&second), second)]),
            "open",
            &tx,
            "a",
            "h",
        )
        .await
        .unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(prev.len(), 2);
        assert!(prev.values().any(|flow| flow.pid == Some(42)));
        assert!(prev.values().any(|flow| flow.pid == Some(43)));
    }

    #[tokio::test]
    async fn emits_start_for_new_flow_and_carries_first_seen() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut prev: HashMap<String, FlowInfo> = HashMap::new();

        let f = flow("1.1.1.1", 443, Instant::now());
        let mut next = HashMap::new();
        next.insert(flow_key(&f), f);

        reconcile(&mut prev, next, "established", &tx, "a", "h")
            .await
            .unwrap();

        let ev = rx.try_recv().expect("a start event");
        let c = conn(&ev);
        assert_eq!(c.state, "established");
        assert!(c.duration_ms.is_none());
        assert_eq!(prev.len(), 1, "flow is now tracked");
    }

    #[tokio::test]
    async fn emits_close_with_duration_for_vanished_flow() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);

        // A flow first seen ~50ms ago, now gone.
        let started = Instant::now() - std::time::Duration::from_millis(50);
        let f = flow("2.2.2.2", 80, started);
        let mut prev = HashMap::new();
        prev.insert(flow_key(&f), f);

        reconcile(&mut prev, HashMap::new(), "established", &tx, "a", "h")
            .await
            .unwrap();

        let ev = rx.try_recv().expect("a close event");
        let c = conn(&ev);
        assert_eq!(c.state, "closed");
        assert!(
            c.duration_ms.unwrap() >= 50,
            "duration measured from first-seen"
        );
        assert!(prev.is_empty(), "closed flow dropped from tracking");
    }

    #[test]
    fn known_live_owners_skip_the_fd_scan_and_dead_ones_do_not() {
        let known: HashMap<u64, (i32, u64)> = [(10, (100, 1)), (11, (100, 1)), (20, (200, 2))]
            .into_iter()
            .collect();
        let wanted: HashSet<u64> = [10, 11, 20, 30].into_iter().collect();
        let mut probes = 0;
        let (reused, rest) = reuse_owners_if(&known, wanted, |pid, _| {
            probes += 1;
            pid == 100 // pid 200 has exited
        });
        assert_eq!(reused.len(), 2);
        assert_eq!(reused[&10], (100, 1));
        assert_eq!(rest, [20, 30].into_iter().collect());
        assert_eq!(probes, 2, "one liveness probe per owner, not per socket");
    }

    #[test]
    fn flow_key_is_ipv6_safe() {
        let a = flow("fe80::1", 443, Instant::now());
        let b = flow("fe80::2", 443, Instant::now());
        assert_ne!(flow_key(&a), flow_key(&b));
        // Same 4-tuple ⇒ same key (stable across polls).
        assert_eq!(
            flow_key(&a),
            flow_key(&flow("fe80::1", 443, Instant::now()))
        );
    }
}
