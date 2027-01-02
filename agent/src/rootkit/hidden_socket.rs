//! Sockets the kernel knows about but the host's own tools do not show.
//!
//! `/proc/net/tcp` and friends are formatted text files; `sock_diag` netlink is
//! a binary protocol into the same socket tables. They are read by completely
//! different code paths, so a rootkit that filters the text a `netstat` reads
//! usually leaves the netlink answer (what modern `ss` uses) intact, and vice
//! versa. Where the two disagree, something is filtering one of them.
//!
//! The eBPF bind sightings add a third view from below both: a port the kernel
//! was asked to bind, whose binding process is still alive, that neither
//! userspace view accounts for.
//!
//! ## Network namespaces
//!
//! Both userspace views show the agent's own network namespace only, while the
//! bind sightings come from all of them. A bound port the two views do not show
//! is therefore looked up in the namespace of the process as well. It counts as
//! accounted for only when all of this holds:
//!
//! - the process runs in a container (by its cgroup) and in a network namespace
//!   that is provably not the agent's;
//! - the tables of that namespace list the port, for a socket (by inode) that
//!   the process itself holds open.
//!
//! Everything else is reported, and `evidence.network_namespace` says why: a
//! listed socket of a process outside any container is still one the host's
//! tools do not show, and a namespace or descriptor table that cannot be read
//! proves nothing. Only a process that is gone is dropped, with its socket.
//!
//! ## Directionality
//!
//! Only "visible over netlink, absent from procfs" is reported. The opposite
//! direction is a normal race — a netlink dump is a point-in-time snapshot and
//! a socket can close during it — and is not evidence of concealment, so
//! treating it as such would trade a real signal for noise.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use serde_json::json;

use super::{Confirmation, Finding};
use crate::collectors::linux::inet_diag::{self, DiagSocket, TCP_ESTABLISHED, TCP_LISTEN};
use crate::forensics::session::{container_from_cgroup, most_specific_cgroup, parse_ns_inode};
use crate::schema::Severity;

/// One socket, in a form both views can be reduced to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SocketKey {
    pub protocol: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
}

impl SocketKey {
    fn describe(&self) -> String {
        format!(
            "{}/{}:{} -> {}:{}",
            self.protocol, self.local_addr, self.local_port, self.remote_addr, self.remote_port
        )
    }
}

/// A bind the eBPF tracer saw, whose process is still running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBind {
    pub port: u16,
    pub pid: i32,
    pub comm: String,
    pub namespace: BindNamespace,
}

/// What the network namespace of the binding process says about the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindNamespace {
    /// The agent's own namespace, which both userspace views show.
    Host,
    /// Another one, whose tables list the port for a socket the process holds.
    Listed { container: bool },
    /// Another one, and no socket the process holds is listed there on the port.
    NotListed,
    /// The namespace, its tables or the descriptors of the process could not
    /// be read.
    Unreadable,
}

impl BindNamespace {
    fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Listed { container: true } => "listed_in_container",
            Self::Listed { container: false } => "listed_outside_container",
            Self::NotListed => "not_listed",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct SocketViews {
    /// Sockets parsed out of `/proc/net/{tcp,tcp6,udp,udp6}`.
    pub procfs: BTreeSet<SocketKey>,
    /// Sockets returned by a `sock_diag` netlink dump.
    pub netlink: BTreeSet<SocketKey>,
    /// Every local port either userspace view accounts for.
    pub visible_ports: BTreeSet<u16>,
    /// Binds observed below both views, filtered to live processes.
    pub kernel_binds: Vec<KernelBind>,
}

pub fn analyze(views: &SocketViews) -> Vec<Finding> {
    let mut out = Vec::new();

    for key in views.netlink.difference(&views.procfs) {
        out.push(Finding {
            rule_id: "rootkit.socket_hidden_from_procfs",
            title: "Socket visible over netlink but absent from /proc/net",
            confirmation: Confirmation::Corroborate,
            severity: Severity::Critical,
            confidence: 85,
            mitre_tactic: "TA0005 Defense Evasion",
            mitre_technique: "T1014",
            subject: key.describe(),
            detail: format!(
                "The kernel reports {} over sock_diag netlink, but it does not appear in \
                 /proc/net/{}. The text interface that netstat and every /proc-based tool \
                 read is being filtered while the netlink view still shows the socket.",
                key.describe(),
                key.protocol
            ),
            evidence: json!({
                "protocol": key.protocol,
                "local_addr": key.local_addr,
                "local_port": key.local_port,
                "remote_addr": key.remote_addr,
                "remote_port": key.remote_port,
                "views": { "netlink": true, "procfs": false },
            }),
        });
    }

    // One finding per port: several processes can share it, and a second
    // finding with the same subject would count as a second sweep.
    let mut reported = BTreeSet::new();
    for bind in &views.kernel_binds {
        if views.visible_ports.contains(&bind.port)
            || bind.namespace == (BindNamespace::Listed { container: true })
            || !reported.insert(bind.port)
        {
            continue;
        }
        let place = match bind.namespace {
            BindNamespace::Host => "",
            BindNamespace::Listed { .. } => {
                " The socket is listed in a separate network namespace, and the process \
                 belongs to no container."
            }
            BindNamespace::NotListed => {
                " The process runs in a separate network namespace, whose tables do not \
                 list the socket either."
            }
            BindNamespace::Unreadable => {
                " The network namespace of the process could not be checked."
            }
        };
        out.push(Finding {
            rule_id: "rootkit.listener_hidden_from_host_views",
            title: "Bound port missing from both /proc/net and netlink",
            confirmation: Confirmation::Corroborate,
            severity: Severity::High,
            confidence: 70,
            mitre_tactic: "TA0005 Defense Evasion",
            mitre_technique: "T1014",
            subject: format!("port:{}", bind.port),
            detail: format!(
                "Process {} (pid {}) bound port {} and is still running, but neither \
                 /proc/net nor sock_diag netlink reports a socket on that port.{place}",
                bind.comm, bind.pid, bind.port
            ),
            evidence: json!({
                "port": bind.port,
                "pid": bind.pid,
                "comm": bind.comm,
                "network_namespace": bind.namespace.as_str(),
                "views": { "ebpf_bind": true, "procfs": false, "netlink": false },
            }),
        });
    }

    out
}

// ── Host collection ─────────────────────────────────────────────────────────

/// IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) are how a dual-stack socket
/// shows up in the v6 tables. Both views must render them the same way or every
/// dual-stack socket looks like a mismatch.
fn canonical_ip(addr: IpAddr) -> String {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// TCP sockets in transient states (`TIME_WAIT`, `SYN_RECV`, …) churn far too
/// fast for a cross-view comparison to say anything; only a listening or
/// established socket is stable enough for a disagreement to mean something.
fn tcp_state_is_stable(state: u8) -> bool {
    state == TCP_ESTABLISHED || state == TCP_LISTEN
}

fn key_from_diag(sock: &DiagSocket) -> SocketKey {
    SocketKey {
        protocol: sock.protocol,
        local_addr: canonical_ip(sock.local_addr),
        local_port: sock.local_port,
        remote_addr: canonical_ip(sock.remote_addr),
        remote_port: sock.remote_port,
    }
}

/// The network namespace of one process, as far as it could be read.
#[derive(Debug, Default)]
struct ProcessNetwork {
    /// Whether it is the agent's own; `None` when either is unreadable.
    same_as_agent: Option<bool>,
    container: bool,
    /// Inodes of the sockets the process holds open.
    held: Option<HashSet<u64>>,
    /// Local port and socket inode of every row in the namespace's tables.
    rows: Option<Vec<(u16, u64)>>,
}

impl ProcessNetwork {
    fn place(&self, port: u16) -> BindNamespace {
        match (self.same_as_agent, &self.held, &self.rows) {
            (Some(true), _, _) => BindNamespace::Host,
            (Some(false), Some(held), Some(rows)) => {
                // Inode 0 stands for a row without a socket (`TIME_WAIT`).
                let listed = rows
                    .iter()
                    .any(|(p, inode)| *p == port && *inode != 0 && held.contains(inode));
                if listed {
                    BindNamespace::Listed {
                        container: self.container,
                    }
                } else {
                    BindNamespace::NotListed
                }
            }
            _ => BindNamespace::Unreadable,
        }
    }

    fn read(pid: i32, agent_ns: Option<u64>) -> Self {
        let same_as_agent = agent_ns
            .zip(net_ns(&pid.to_string()))
            .map(|(agent, own)| agent == own);
        if same_as_agent != Some(false) {
            return Self {
                same_as_agent,
                ..Self::default()
            };
        }
        let Ok(process) = procfs::process::Process::new(pid) else {
            return Self::default();
        };
        Self {
            same_as_agent,
            container: runs_in_container(pid),
            held: held_sockets(&process),
            rows: table_rows(&process),
        }
    }
}

/// Inode of the network namespace of `/proc/<process>`.
fn net_ns(process: &str) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/{process}/ns/net")).ok()?;
    parse_ns_inode(link.to_str()?)
}

/// Whether the cgroup of `pid` is that of a container. Stricter than the
/// telemetry field: only the full 64-digit id counts, because this decides that
/// a port is not reported.
fn runs_in_container(pid: i32) -> bool {
    crate::collectors::read_text_capped(format!("/proc/{pid}/cgroup"), 64 * 1024)
        .ok()
        .is_some_and(|cgroup| names_container(&cgroup))
}

fn names_container(cgroup: &str) -> bool {
    most_specific_cgroup(cgroup)
        .and_then(|path| container_from_cgroup(&path))
        .is_some_and(|(_, id)| id.len() == 64)
}

fn held_sockets(process: &procfs::process::Process) -> Option<HashSet<u64>> {
    let held = process
        .fd()
        .ok()?
        .filter_map(|fd| match fd.ok()?.target {
            procfs::process::FDTarget::Socket(inode) => Some(inode),
            _ => None,
        })
        .collect();
    Some(held)
}

/// `None` when an IPv4 table could not be read. The IPv6 tables may be missing:
/// a host without IPv6 has none.
fn table_rows(process: &procfs::process::Process) -> Option<Vec<(u16, u64)>> {
    let tcp = process.tcp().ok()?;
    let udp = process.udp().ok()?;
    let tcp6 = process.tcp6().unwrap_or_default();
    let udp6 = process.udp6().unwrap_or_default();
    Some(
        tcp.iter()
            .chain(&tcp6)
            .map(|e| (e.local_address.port(), e.inode))
            .chain(
                udp.iter()
                    .chain(&udp6)
                    .map(|e| (e.local_address.port(), e.inode)),
            )
            .collect(),
    )
}

pub fn gather(kernel_binds: &[(u16, super::kernel_view::BindSighting)]) -> SocketViews {
    let mut procfs = BTreeSet::new();
    let mut visible_ports = BTreeSet::new();

    let mut tcp = Vec::new();
    if let Ok(v) = procfs::net::tcp() {
        tcp.extend(v);
    }
    if let Ok(v) = procfs::net::tcp6() {
        tcp.extend(v);
    }
    for entry in &tcp {
        visible_ports.insert(entry.local_address.port());
        let stable = matches!(
            entry.state,
            procfs::net::TcpState::Established | procfs::net::TcpState::Listen
        );
        if !stable {
            continue;
        }
        procfs.insert(SocketKey {
            protocol: "tcp",
            local_addr: canonical_ip(entry.local_address.ip()),
            local_port: entry.local_address.port(),
            remote_addr: canonical_ip(entry.remote_address.ip()),
            remote_port: entry.remote_address.port(),
        });
    }

    let mut udp = Vec::new();
    if let Ok(v) = procfs::net::udp() {
        udp.extend(v);
    }
    if let Ok(v) = procfs::net::udp6() {
        udp.extend(v);
    }
    for entry in &udp {
        visible_ports.insert(entry.local_address.port());
        procfs.insert(SocketKey {
            protocol: "udp",
            local_addr: canonical_ip(entry.local_address.ip()),
            local_port: entry.local_address.port(),
            remote_addr: canonical_ip(entry.remote_address.ip()),
            remote_port: entry.remote_address.port(),
        });
    }

    let mut netlink = BTreeSet::new();
    for sock in inet_diag::query_sockets() {
        visible_ports.insert(sock.local_port);
        if sock.protocol == "tcp" && !tcp_state_is_stable(sock.state) {
            continue;
        }
        netlink.insert(key_from_diag(&sock));
    }

    // A bind whose process has exited took its socket with it; reporting the
    // port as hidden would just be reporting that the listener stopped. Checked
    // after the namespace was read, so a process that went away meanwhile does
    // not count as one whose namespace is unreadable.
    let agent_ns = net_ns("self");
    let mut networks: HashMap<i32, ProcessNetwork> = HashMap::new();
    let mut kernel_binds: Vec<KernelBind> = kernel_binds
        .iter()
        .filter(|(_, sighting)| super::task_exists(sighting.pid))
        .map(|(port, sighting)| KernelBind {
            port: *port,
            pid: sighting.pid,
            comm: sighting.comm.clone(),
            // Only a port the host's views miss is worth reading another
            // namespace for.
            namespace: if visible_ports.contains(port) {
                BindNamespace::Host
            } else {
                networks
                    .entry(sighting.pid)
                    .or_insert_with(|| ProcessNetwork::read(sighting.pid, agent_ns))
                    .place(*port)
            },
        })
        .collect();
    kernel_binds.retain(|bind| super::task_exists(bind.pid));
    kernel_binds.sort_by_key(|bind| (bind.port, bind.pid));

    SocketViews {
        procfs,
        netlink,
        visible_ports,
        kernel_binds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn key(protocol: &'static str, local_port: u16) -> SocketKey {
        SocketKey {
            protocol,
            local_addr: "0.0.0.0".into(),
            local_port,
            remote_addr: "0.0.0.0".into(),
            remote_port: 0,
        }
    }

    #[test]
    fn a_socket_only_netlink_can_see_is_reported() {
        let views = SocketViews {
            netlink: [key("tcp", 31337)].into_iter().collect(),
            procfs: BTreeSet::new(),
            visible_ports: [31337].into_iter().collect(),
            kernel_binds: Vec::new(),
        };
        let found = analyze(&views);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "rootkit.socket_hidden_from_procfs");
    }

    #[test]
    fn agreeing_views_produce_nothing() {
        let views = SocketViews {
            netlink: [key("tcp", 22)].into_iter().collect(),
            procfs: [key("tcp", 22)].into_iter().collect(),
            visible_ports: [22].into_iter().collect(),
            kernel_binds: Vec::new(),
        };
        assert!(analyze(&views).is_empty());
    }

    #[test]
    fn a_socket_only_procfs_can_see_is_not_reported() {
        // The netlink dump racing a closing socket is not concealment.
        let views = SocketViews {
            netlink: BTreeSet::new(),
            procfs: [key("tcp", 22)].into_iter().collect(),
            visible_ports: [22].into_iter().collect(),
            kernel_binds: Vec::new(),
        };
        assert!(analyze(&views).is_empty());
    }

    #[test]
    fn a_bound_port_no_view_accounts_for_is_reported() {
        let views = SocketViews {
            kernel_binds: vec![KernelBind {
                port: 4444,
                pid: 1234,
                comm: "nc".into(),
                namespace: BindNamespace::Host,
            }],
            ..Default::default()
        };
        let found = analyze(&views);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "rootkit.listener_hidden_from_host_views");
        assert_eq!(found[0].subject, "port:4444");
    }

    #[test]
    fn a_bound_port_either_view_accounts_for_is_not_reported() {
        let views = SocketViews {
            visible_ports: [4444].into_iter().collect(),
            kernel_binds: vec![KernelBind {
                port: 4444,
                pid: 1234,
                comm: "nc".into(),
                namespace: BindNamespace::Host,
            }],
            ..Default::default()
        };
        assert!(analyze(&views).is_empty());
    }

    #[test]
    fn dual_stack_addresses_render_identically_in_both_views() {
        assert_eq!(
            canonical_ip(IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap())),
            canonical_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "a dual-stack socket must not look like a cross-view mismatch"
        );
    }

    #[test]
    fn only_stable_tcp_states_are_compared() {
        assert!(tcp_state_is_stable(TCP_LISTEN));
        assert!(tcp_state_is_stable(TCP_ESTABLISHED));
        assert!(
            !tcp_state_is_stable(6),
            "TIME_WAIT churns too fast to compare"
        );
    }

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn bind(port: u16, pid: i32, namespace: BindNamespace) -> KernelBind {
        KernelBind {
            port,
            pid,
            comm: "nc".into(),
            namespace,
        }
    }

    fn findings(kernel_binds: Vec<KernelBind>) -> Vec<Finding> {
        analyze(&SocketViews {
            kernel_binds,
            ..Default::default()
        })
    }

    /// A process in another namespace that holds socket 7, listed on port 4444.
    fn network(container: bool) -> ProcessNetwork {
        ProcessNetwork {
            same_as_agent: Some(false),
            container,
            held: Some([7].into_iter().collect()),
            rows: Some(vec![(80, 3), (4444, 7)]),
        }
    }

    #[test]
    fn a_container_port_listed_in_its_own_namespace_is_not_hidden() {
        let place = network(true).place(4444);
        assert_eq!(place, BindNamespace::Listed { container: true });
        assert!(findings(vec![bind(4444, 10, place)]).is_empty());
    }

    #[test]
    fn a_private_namespace_outside_a_container_is_still_reported() {
        let place = network(false).place(4444);
        let found = findings(vec![bind(4444, 10, place)]);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].evidence["network_namespace"],
            "listed_outside_container"
        );
        assert!(found[0].detail.contains("no container"));
    }

    #[test]
    fn a_container_socket_missing_from_its_own_namespace_is_reported() {
        let mut hidden = network(true);
        hidden.rows = Some(vec![(80, 3)]);
        assert_eq!(hidden.place(4444), BindNamespace::NotListed);
        assert_eq!(findings(vec![bind(4444, 10, hidden.place(4444))]).len(), 1);
    }

    #[test]
    fn a_listener_of_another_process_on_the_same_port_proves_nothing() {
        // The process entered a namespace where somebody else listens on the
        // port; its own socket is in no table.
        let mut decoy = network(true);
        decoy.rows = Some(vec![(4444, 99)]);
        assert_eq!(decoy.place(4444), BindNamespace::NotListed);
        // Nor does a row without a socket.
        decoy.held = Some([0, 7].into_iter().collect());
        decoy.rows = Some(vec![(4444, 0)]);
        assert_eq!(decoy.place(4444), BindNamespace::NotListed);
    }

    #[test]
    fn a_container_in_the_host_namespace_gets_no_exemption() {
        let mut host = network(true);
        host.same_as_agent = Some(true);
        assert_eq!(host.place(4444), BindNamespace::Host);
        assert_eq!(findings(vec![bind(4444, 10, host.place(4444))]).len(), 1);
    }

    #[test]
    fn what_cannot_be_read_is_reported_as_unreadable() {
        let unreadable = [
            ProcessNetwork {
                same_as_agent: None,
                ..network(true)
            },
            ProcessNetwork {
                held: None,
                ..network(true)
            },
            ProcessNetwork {
                rows: None,
                ..network(true)
            },
        ];
        for network in unreadable {
            let place = network.place(4444);
            assert_eq!(place, BindNamespace::Unreadable);
            let found = findings(vec![bind(4444, 10, place)]);
            assert_eq!(found[0].evidence["network_namespace"], "unreadable");
        }
    }

    #[test]
    fn a_container_bind_does_not_cover_a_host_bind_on_the_same_port() {
        let found = findings(vec![
            bind(4444, 10, BindNamespace::Listed { container: true }),
            bind(4444, 20, BindNamespace::Host),
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence["pid"], 20);
    }

    #[test]
    fn processes_that_share_a_port_give_one_finding() {
        let found = findings(vec![
            bind(4444, 10, BindNamespace::Host),
            bind(4444, 20, BindNamespace::Host),
        ]);
        assert_eq!(found.len(), 1, "two would pass corroboration in one sweep");
    }

    #[test]
    fn only_a_full_container_id_counts() {
        for path in [
            format!("0::/system.slice/docker-{ID}.scope"),
            format!("0::/system.slice/docker-{ID}.scope/init.scope"),
            format!("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-{ID}.scope"),
            format!("4:memory:/docker/{ID}\n1:name=systemd:/"),
        ] {
            assert!(names_container(&path), "{path}");
        }
        for path in [
            "0::/",
            "0::/system.slice/nginx.service",
            "0::/system.slice/deadbeefcafe",
            "0::/system.slice/docker-0123456789ab.scope",
        ] {
            assert!(!names_container(path), "{path}");
        }
    }

    #[test]
    fn gather_keeps_a_live_bind_and_drops_one_whose_process_is_gone() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let gone = child.id() as i32;
        child.wait().unwrap();
        let sighting = |pid| super::super::kernel_view::BindSighting {
            pid,
            comm: "t".into(),
        };
        // Port 1 is bound by nobody here.
        let own = std::process::id() as i32;
        let views = gather(&[(1, sighting(own)), (1, sighting(gone))]);
        assert!(views.kernel_binds.iter().all(|b| b.pid == own));
        if !views.visible_ports.contains(&1) {
            assert_eq!(views.kernel_binds[0].namespace, BindNamespace::Host);
        }
    }

    /// A process with one listener in this namespace and one in a namespace of
    /// its own: each socket is found where it is, not where the process is.
    #[test]
    #[ignore = "needs root: creates a network namespace"]
    fn sockets_are_looked_up_in_a_real_namespace() {
        use std::os::unix::process::CommandExt;

        fn listen(port: u16) -> std::io::Result<()> {
            let listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
            // SAFETY: a descriptor this process owns; it stays open over `execve`.
            unsafe {
                libc::fcntl(
                    std::os::fd::IntoRawFd::into_raw_fd(listener),
                    libc::F_SETFD,
                    0,
                )
            };
            Ok(())
        }
        struct Stop(std::process::Child);
        impl Drop for Stop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let (here, apart) = (45_871, 45_872);
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        // SAFETY: only system calls between `fork` and `execve`.
        unsafe {
            command.pre_exec(move || {
                listen(here)?;
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                listen(apart)
            });
        }
        let child = Stop(command.spawn().expect("root"));
        let pid = child.0.id() as i32;

        let network = ProcessNetwork::read(pid, net_ns("self"));
        let container = runs_in_container(pid);
        assert_eq!(network.place(apart), BindNamespace::Listed { container });
        assert_eq!(network.place(here), BindNamespace::NotListed);

        let sighting = || super::super::kernel_view::BindSighting {
            pid,
            comm: "sleep".into(),
        };
        let views = gather(&[(here, sighting()), (apart, sighting())]);
        assert!(views.visible_ports.contains(&here));
        let ports: Vec<String> = analyze(&views).into_iter().map(|f| f.subject).collect();
        let expected = (!container).then(|| format!("port:{apart}"));
        assert_eq!(ports, Vec::from_iter(expected));
    }
}
