//! Whether a path another process used names the file the agent finds there.
//!
//! An absolute path means what the root directory of the process makes of it.
//! The service has a mount namespace of its own (`ProtectSystem=strict`), so no
//! program of the host shares the agent's root mount; but systemd builds that
//! namespace from the host's mounts, and nearly every path leads to the same
//! file in both. "Nearly" is decided per path, by comparing the mount tables of
//! the agent and of PID 1: a path counts when the mount that serves it shows the
//! same directory of the same file system in both. Without a common `/` nothing
//! counts: an agent in a container that sees the host's processes does not take
//! their paths for its own.
//!
//! Which root a process has comes from the kernel, read during the call
//! ([`RootMount`], `task::current_root_mount_into`): the id of the mount its
//! root directory is the top of. That is exact for a writer that is gone
//! before anybody can look it up, for a thread with a root of its own and for a
//! reused PID. A container and a private mount namespace have other mounts, and
//! a chroot into a plain directory is the top of none. An older eBPF object or a
//! kernel without BTF does not report it; then `/proc/<pid>` is asked, which
//! answers for processes that still run.
//!
//! A relative path starts from a directory instead, which the kernel names
//! together with the mount it was reached through ([`super::watched_dirs`]). Here
//! only that mount counts: it must be one of the agent or of PID 1, and nothing
//! may be mounted over what follows.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::path::PathBuf;

/// Mount tables longer than this are not compared (nobody is named then).
const MAX_MOUNTS: usize = 8192;

/// The root directory of a process, as a record of the kernel carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RootMount {
    /// Not reported.
    Unknown,
    /// Below the top of a mount: a chroot.
    Inside,
    /// The top of the mount with this id.
    Top(u64),
}

/// `ROOT_INSIDE` in trapd-agent-ebpf/src/task.rs.
const INSIDE: u64 = u64::MAX;

/// The root a record carries at byte offset `at`; `Unknown` for the shorter
/// record of an older eBPF object.
pub(super) fn root_at(bytes: &[u8], at: usize) -> RootMount {
    let value = bytes
        .get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_ne_bytes);
    match value {
        0 => RootMount::Unknown,
        INSIDE => RootMount::Inside,
        id => RootMount::Top(id),
    }
}

/// One line of `mountinfo`.
#[derive(Debug, PartialEq, Eq)]
struct Mount {
    id: u64,
    parent: u64,
    /// `major:minor` of the file system.
    dev: String,
    /// Directory of the file system the mount shows.
    root: String,
    at: String,
}

fn parse_mounts(text: &str) -> Option<Vec<Mount>> {
    let mounts: Vec<_> = text
        .lines()
        .map(|line| {
            let mut fields = line.split(' ');
            Some(Mount {
                id: fields.next()?.parse().ok()?,
                parent: fields.next()?.parse().ok()?,
                dev: fields.next()?.to_owned(),
                root: unescape(fields.next()?),
                at: unescape(fields.next()?),
            })
        })
        .collect::<Option<_>>()?;
    (mounts.len() <= MAX_MOUNTS).then_some(mounts)
}

/// The kernel writes white space, `\` and `#` in a path as `\ooo`.
fn unescape(field: &str) -> String {
    if !field.contains('\\') {
        return field.to_owned();
    }
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'\\')
            .then(|| field.get(at + 1..at + 4))
            .flatten()
            .and_then(|octal| u8::from_str_radix(octal, 8).ok());
        out.push(code.unwrap_or(bytes[at]));
        at += if code.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `path` below the directory `dir`, starting with `/`, or empty for `dir`.
fn below<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(dir.trim_end_matches('/'))?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

/// The mounts a process reaches from its root directory.
struct Table {
    /// Id of the mount at its `/`.
    root: u64,
    mounts: Vec<Mount>,
    /// Mount id -> indices of the mounts directly on it.
    on: HashMap<u64, Vec<usize>>,
}

impl Table {
    /// `None` when `root` is not mounted at `/` here: the process itself is
    /// in a chroot, and its paths are not those of the table.
    fn new(root: u64, mounts: Vec<Mount>) -> Option<Self> {
        mounts.iter().find(|m| m.id == root && m.at == "/")?;
        let mut on: HashMap<u64, Vec<usize>> = HashMap::new();
        for (index, mount) in mounts.iter().enumerate() {
            // What lies over `/` is not seen by who already stands in it.
            if mount.id != mount.parent && mount.at != "/" {
                on.entry(mount.parent).or_default().push(index);
            }
        }
        Some(Self { root, mounts, on })
    }

    /// File system and directory in it that `path` leads to.
    fn resolve(&self, path: &str) -> Option<(&str, String)> {
        let mount = self.mount_of(path)?;
        let rest = below(path, &mount.at)?;
        let directory = format!("{}{rest}", mount.root.trim_end_matches('/'));
        Some((&mount.dev, directory))
    }

    /// The mount that serves `path`.
    fn mount_of(&self, path: &str) -> Option<&Mount> {
        let mut mount = self.mounts.iter().find(|m| m.id == self.root)?;
        // Each step goes to a mount on the last one; a table read while it
        // changed must not lead in a circle.
        for _ in 0..=self.mounts.len() {
            let next = self
                .on
                .get(&mount.id)
                .into_iter()
                .flatten()
                .map(|index| &self.mounts[*index])
                .filter(|m| below(path, &m.at).is_some())
                // The first one on the way hides what is mounted further down.
                .min_by_key(|m| m.at.len());
            let Some(next) = next else {
                return Some(mount);
            };
            mount = next;
        }
        None
    }
}

/// What the tables of the agent and of PID 1 say about one mount point.
struct Point {
    /// Both lead to the same directory.
    same: bool,
    /// Ids of the mounts that serve it.
    own: Option<u64>,
    host: Option<u64>,
}

/// Every mount point of either table. Between a path and the next mount point above it there is
/// no mount in either, so that one decides for the path.
fn compare(own: &Table, host: &Table) -> HashMap<String, Point> {
    let points = own.mounts.iter().chain(&host.mounts).map(|m| m.at.as_str());
    let mut compared = HashMap::new();
    for point in points {
        if !compared.contains_key(point) {
            let (left, right) = (own.resolve(point), host.resolve(point));
            let entry = Point {
                same: left.is_some() && left == right,
                own: own.mount_of(point).map(|m| m.id),
                host: host.mount_of(point).map(|m| m.id),
            };
            compared.insert(point.to_owned(), entry);
        }
    }
    compared
}

/// The mount point that decides for `path`, which is absolute and has no empty,
/// `.` or `..` component.
fn point_of<'a>(points: &'a HashMap<String, Point>, path: &str) -> Option<&'a Point> {
    let mut at = path;
    loop {
        if let Some(point) = points.get(if at.is_empty() { "/" } else { at }) {
            return Some(point);
        }
        (at, _) = at.rsplit_once('/')?;
    }
}

/// Whether the tables behind `points` agree on `path`.
fn agree_on(points: &HashMap<String, Point>, path: &str) -> bool {
    points.get("/").is_some_and(|root| root.same)
        && point_of(points, path).is_some_and(|point| point.same)
}

/// One of the two processes compared: the agent or PID 1.
struct Side {
    /// `/proc/<who>`.
    proc: &'static str,
    /// Its `mountinfo`, kept open: `poll` tells when it has changed.
    mounts: File,
    /// Mount namespace and root directory as `/proc` links, for processes
    /// whose root the kernel did not report.
    links: Option<(PathBuf, PathBuf)>,
    root: Option<u64>,
}

impl Side {
    fn open(proc: &'static str) -> Option<Self> {
        Some(Self {
            proc,
            mounts: File::open(format!("{proc}/mountinfo")).ok()?,
            links: None,
            root: None,
        })
    }

    fn read(&mut self) -> Option<Table> {
        self.root = None;
        self.links = view_links(self.proc);
        let mut text = Vec::new();
        self.mounts.rewind().ok()?;
        self.mounts.read_to_end(&mut text).ok()?;
        let table = Table::new(
            mount_id(&format!("{}/root", self.proc))?,
            parse_mounts(&String::from_utf8_lossy(&text))?,
        )?;
        self.root = Some(table.root);
        Some(table)
    }
}

fn view_links(proc: &str) -> Option<(PathBuf, PathBuf)> {
    Some((
        std::fs::read_link(format!("{proc}/ns/mnt")).ok()?,
        std::fs::read_link(format!("{proc}/root")).ok()?,
    ))
}

/// Id of the mount `path` is on.
fn mount_id(path: &str) -> Option<u64> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    let id = info.lines().find_map(|l| l.strip_prefix("mnt_id:"))?;
    id.trim().parse().ok()
}

/// The mount views of the agent and of the host, read again when the kernel
/// says that either has changed.
pub(super) struct MountViews {
    own: Option<Side>,
    host: Option<Side>,
    points: HashMap<String, Point>,
    /// Ids of all mounts of the agent and of PID 1.
    ids: HashSet<u64>,
    /// Last components of their mount points.
    covered: HashSet<String>,
}

impl MountViews {
    pub(super) fn new() -> Self {
        let mut views = Self {
            own: Side::open("/proc/self"),
            host: Side::open("/proc/1"),
            points: HashMap::new(),
            ids: HashSet::new(),
            covered: HashSet::new(),
        };
        views.read();
        views
    }

    fn read(&mut self) {
        let own = self.own.as_mut().and_then(Side::read);
        let host = self.host.as_mut().and_then(Side::read);
        self.take(own.as_ref(), host.as_ref());
    }

    fn take(&mut self, own: Option<&Table>, host: Option<&Table>) {
        let mounts = || own.into_iter().chain(host).flat_map(|table| &table.mounts);
        self.ids = mounts().map(|m| m.id).collect();
        self.covered = mounts()
            .filter_map(|m| Some(m.at.rsplit_once('/')?.1.to_owned()))
            .collect();
        self.points = match (own, host) {
            (Some(own), Some(host)) => compare(own, host),
            _ => HashMap::new(),
        };
    }

    /// Whether the entry `name` of a directory reached through `mount` is what
    /// the directory itself holds under that name. Not known for a mount of
    /// another namespace, and refused for every name that anything is mounted
    /// on anywhere.
    pub(super) fn shows_entry(&mut self, mount: u64, name: &str) -> bool {
        self.refresh();
        self.ids.contains(&mount) && !self.covered.contains(name)
    }

    /// Whether a process that reached the directory the agent calls `from`
    /// through `mount` gets from there to the one the agent finds at `to`,
    /// which is below it.
    pub(super) fn leads_on(&mut self, mount: u64, from: &str, to: &str) -> bool {
        self.refresh();
        let Some(point) = point_of(&self.points, from) else {
            return false;
        };
        point.own == Some(mount)
            || (point.host == Some(mount)
                && agree_on(&self.points, from)
                && agree_on(&self.points, to))
    }

    /// One `poll` that does not wait.
    fn refresh(&mut self) {
        let mut fds: Vec<_> = [&self.own, &self.host]
            .into_iter()
            .flatten()
            .map(|side| libc::pollfd {
                fd: side.mounts.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            })
            .collect();
        // SAFETY: `fds` holds that many valid entries for the whole call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 0) } > 0 {
            self.read();
        }
    }

    /// Whether `path`, as the process `pid` with this `root` used it, names the
    /// file the agent finds there. `started` is the start time the kernel
    /// reported for the process. `path` is absolute, without empty, `.` and `..`
    /// components.
    ///
    /// Costs one `poll` and a few lookups in memory; reads of `/proc/<pid>` (two
    /// links and `stat`) only for a record without a root.
    pub(super) fn leads_to_same_file(
        &mut self,
        root: RootMount,
        pid: u32,
        started: Option<u64>,
        path: &str,
    ) -> bool {
        self.refresh();
        let (own, host) = match root {
            RootMount::Inside => return false,
            RootMount::Top(id) => {
                let is = |side: &Option<Side>| side.as_ref().is_some_and(|s| s.root == Some(id));
                (is(&self.own), is(&self.host))
            }
            RootMount::Unknown => {
                let links = view_links(&format!("/proc/{pid}"));
                // Read after the links: they are then those of the writer.
                if started.is_some()
                    && trapd_platform::procstart::process_start_time(pid as i32) != started
                {
                    return false;
                }
                let is = |side: &Option<Side>| {
                    links.is_some() && side.as_ref().is_some_and(|s| s.links == links)
                };
                (is(&self.own), is(&self.host))
            }
        };
        own || (host && agree_on(&self.points, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host of the lab machine, shortened.
    const HOST: &str = "\
30 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw
26 30 0:24 / /proc rw - proc proc rw
28 30 0:26 / /run rw - tmpfs tmpfs rw
60 28 0:58 / /run/user/1000 rw - tmpfs tmpfs rw
70 30 8:17 / /home rw - ext4 /dev/sdb1 rw
80 30 0:70 / /mnt/my\\040disk rw - ext4 /dev/sdc1 rw";

    /// The service on it: bind mounts of the same file systems.
    const SERVICE: &str = "\
400 300 8:1 / / ro - ext4 /dev/sda1 rw
401 400 0:51 / /proc rw - proc proc rw
402 400 0:26 / /run rw - tmpfs tmpfs rw
403 402 0:58 / /run/user/1000 rw - tmpfs tmpfs rw
404 402 0:26 /systemd/propagate/x /run/systemd/incoming ro - tmpfs tmpfs rw
405 400 8:17 / /home ro - ext4 /dev/sdb1 rw
406 400 8:1 /etc/trapd /etc/trapd rw - ext4 /dev/sda1 rw
407 400 0:70 / /mnt/my\\040disk rw - ext4 /dev/sdc1 rw";

    fn table(root: u64, text: &str) -> Table {
        Table::new(root, parse_mounts(text).unwrap()).unwrap()
    }

    #[test]
    fn the_service_sees_the_files_of_the_host() {
        let same = compare(&table(400, SERVICE), &table(30, HOST));
        for path in [
            "/etc/crontab",
            "/etc/trapd/agent.env",
            "/tmp/x",
            "/home/a/.ssh/authorized_keys",
            "/run/user/1000/x",
            "/run/x",
            "/mnt/my disk/x",
        ] {
            assert!(agree_on(&same, path), "{path}");
        }
        // Mounted differently: another instance, and a directory of its own.
        for path in ["/proc/1/mem", "/run/systemd/incoming/x"] {
            assert!(!agree_on(&same, path), "{path}");
        }
        // Not below the mount point, only spelled like it.
        assert!(agree_on(&same, "/processes"));
        assert!(agree_on(&same, "/run/systemd/incoming2"));
    }

    #[test]
    fn a_private_tmp_of_the_agent_is_not_the_one_of_the_host() {
        let private =
            format!("{SERVICE}\n408 400 8:1 /tmp/systemd-private/tmp /tmp rw - ext4 a rw");
        let same = compare(&table(400, &private), &table(30, HOST));
        assert!(!agree_on(&same, "/tmp/x"));
        assert!(agree_on(&same, "/etc/x"));
    }

    #[test]
    fn an_agent_in_a_container_takes_no_path_of_the_host_for_its_own() {
        let container = "\
900 800 0:99 / / rw - overlay overlay rw
901 900 0:24 / /proc rw - proc proc rw
902 900 8:17 / /home rw - ext4 /dev/sdb1 rw";
        let same = compare(&table(900, container), &table(30, HOST));
        for path in ["/etc/crontab", "/tmp/x", "/home/a/x"] {
            assert!(!agree_on(&same, path), "{path}");
        }
    }

    #[test]
    fn a_mount_hidden_by_a_later_one_does_not_count() {
        // /srv/data was mounted first, then something over /srv.
        let text = "\
1 1 8:1 / / rw - ext4 a rw
2 1 8:2 / /srv/data rw - ext4 b rw
3 1 8:3 / /srv rw - ext4 c rw
4 3 8:4 / /srv rw - ext4 d rw
5 1 8:5 / / rw - ext4 e rw";
        let table = table(1, text);
        assert_eq!(
            table.resolve("/srv/data/x"),
            Some(("8:4", "/data/x".into()))
        );
        assert_eq!(table.resolve("/etc/x"), Some(("8:1", "/etc/x".into())));
    }

    #[test]
    fn a_table_that_leads_in_a_circle_ends() {
        let text = "1 2 8:1 / / rw - a a rw\n2 3 8:1 / /a rw - a a rw\n3 2 8:1 / /a rw - a a rw\n\
                    2 1 8:1 / /a rw - a a rw";
        assert_eq!(table(1, text).resolve("/a/x"), None);
    }

    #[test]
    fn a_chrooted_agent_or_a_damaged_table_compares_nothing() {
        assert!(Table::new(31, parse_mounts(HOST).unwrap()).is_none());
        assert!(Table::new(28, parse_mounts(HOST).unwrap()).is_none());
        assert!(parse_mounts("30 1 8:1 /").is_none());
        assert!(!agree_on(&HashMap::new(), "/etc/x"));
    }

    #[test]
    fn records_carry_a_root_or_none() {
        let mut record = vec![0u8; 4];
        assert_eq!(root_at(&record, 4), RootMount::Unknown, "older object");
        record.extend(0u64.to_ne_bytes());
        record.extend(INSIDE.to_ne_bytes());
        record.extend(30u64.to_ne_bytes());
        assert_eq!(root_at(&record, 4), RootMount::Unknown);
        assert_eq!(root_at(&record, 12), RootMount::Inside);
        assert_eq!(root_at(&record, 20), RootMount::Top(30));
    }

    fn views(own: (u64, &str), host: (u64, &str)) -> MountViews {
        let side = |proc, root| {
            Some(Side {
                proc,
                mounts: File::open("/proc/self/mountinfo").unwrap(),
                links: view_links(proc),
                root: Some(root),
            })
        };
        let mut views = MountViews {
            own: side("/proc/self", own.0),
            host: side("/proc/1", host.0),
            points: HashMap::new(),
            ids: HashSet::new(),
            covered: HashSet::new(),
        };
        // The first poll of a file reports nothing; it is not read again.
        views.refresh();
        views.take(Some(&table(own.0, own.1)), Some(&table(host.0, host.1)));
        views.own.as_mut().unwrap().root = Some(own.0);
        views.host.as_mut().unwrap().root = Some(host.0);
        views
    }

    /// A process id nobody has.
    const GONE: u32 = u32::MAX >> 1;

    #[test]
    fn only_a_process_at_the_root_of_the_agent_or_the_host_counts() {
        let mut views = views((400, SERVICE), (30, HOST));
        let mut same = |root, path| views.leads_to_same_file(root, GONE, Some(5), path);
        // The writer is gone; what the kernel recorded is enough.
        assert!(same(RootMount::Top(30), "/etc/crontab"));
        assert!(same(RootMount::Top(400), "/etc/crontab"));
        assert!(!same(RootMount::Top(30), "/proc/sys/x"));
        assert!(
            same(RootMount::Top(400), "/proc/sys/x"),
            "a child of the agent"
        );
        // Container, private namespace, chroot into a bind mount; chroot into
        // a directory; gone and never recorded.
        assert!(!same(RootMount::Top(77), "/etc/crontab"));
        assert!(!same(RootMount::Inside, "/etc/crontab"));
        assert!(!same(RootMount::Unknown, "/etc/crontab"));
    }

    #[test]
    fn a_relative_path_counts_through_a_mount_of_the_agent_or_the_host() {
        let mut views = views((400, SERVICE), (30, HOST));
        for mount in [30, 70, 400, 405] {
            assert!(views.shows_entry(mount, "x"), "{mount}");
        }
        assert!(!views.shows_entry(77, "x"), "a container");
        // Something is mounted on a `home` and on a `my disk`: not decided.
        assert!(!views.shows_entry(30, "home"));
        assert!(!views.shows_entry(30, "my disk"));
    }

    #[test]
    fn the_way_down_must_be_the_one_the_agent_sees() {
        let mut views = views((400, SERVICE), (30, HOST));
        assert!(views.leads_on(30, "/etc", "/etc/cron.d"));
        assert!(views.leads_on(400, "/etc", "/etc/cron.d"));
        assert!(views.leads_on(70, "/home", "/home/a/b"));
        // Crosses into a mount both have, and into one that differs.
        assert!(views.leads_on(28, "/run", "/run/user/1000/x"));
        assert!(!views.leads_on(28, "/run", "/run/systemd/incoming/x"));
        // Reached through another mount: what lies on that one is not known.
        assert!(!views.leads_on(80, "/etc", "/etc/cron.d"));
        assert!(!views.leads_on(77, "/etc", "/etc/cron.d"));
    }

    #[test]
    fn without_a_recorded_root_proc_answers_for_the_same_generation_only() {
        let mut views = MountViews::new();
        let me = std::process::id();
        let started = trapd_platform::procstart::process_start_time(me as i32);
        assert!(started.is_some());
        let unknown = RootMount::Unknown;
        assert!(views.leads_to_same_file(unknown, me, started, "/etc/x"));
        assert!(views.leads_to_same_file(unknown, me, None, "/etc/x"));
        // The PID belonged to somebody else when the kernel saw the write.
        let earlier = started.map(|t| t - 1);
        assert!(!views.leads_to_same_file(unknown, me, earlier, "/etc/x"));
    }

    #[test]
    fn the_root_of_this_process_is_found() {
        let mut own = Side::open("/proc/self").unwrap();
        let table = own.read().unwrap();
        assert_eq!(own.root, mount_id("/"));
        assert!(table.resolve("/etc").is_some());
    }
}
