//! Names the process that destroys user files by encrypting them.
//!
//! Input are the eBPF records of write opens, unlinks, renames and forks, each
//! with process id and start time from the kernel. A file counts as destroyed
//! when three things hold:
//!
//! 1. a process opened it for writing, or put another file in its place,
//! 2. it existed before,
//! 3. what is there now is unstructured bytes where its name promises a
//!    document ([`content`]), or the original is gone and only such bytes are
//!    left next to it.
//!
//! Backup and packing tools leave the originals alone or keep their content
//! readable, so they do not get past 2 and 3, whatever they are called. Who
//! pays for a destroyed file is decided in [`accounting`].
//!
//! The records come from syscall entry, before the kernel acts. So a record
//! only says where to look; every condition is then read from the file itself,
//! and who did it comes from [`proof`]. A finding carries the start time of its
//! process, without which nothing acts on it, only if that is proven for
//! every file it counts. Everything else is reported as unproven, with the
//! reason. Where no action is released the proof does not run at all
//! ([`is_released`]): every finding is unproven and names who opened the files.
//! All state is bounded; what is evicted while it may matter is counted
//! ([`gap`]), never guessed.

mod accounting;
mod content;
mod proof;

use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant, SystemTime};

use trapd_platform::procstart::{own_monotonic_ns, process_start_time};

use crate::schema::{AgentEvent, DetectionData, EventAction, EventClass, EventData, Severity};
pub use accounting::Key;
use accounting::{Accounting, Harm, Named, Owner};
use content::{Kind, Sample};
use proof::{Doubt, Inode, Loss, Proofs};
pub use proof::{Source, PROOF_MAPS};

pub const RULE_ID: &str = "ransomware.file_encryption";

const AT_FDCWD: i32 = libc::AT_FDCWD;
const O_CREAT: u64 = libc::O_CREAT as u64;
const O_ACCMODE: u64 = libc::O_ACCMODE as u64;

/// Records waiting for the worker.
const QUEUE: usize = 8192;
/// Files under observation.
const MAX_FILES: usize = 4096;
/// Files remembered per directory.
const MAX_PER_DIR: usize = 64;
const MAX_REMOVED: usize = 1024;
/// Folders whose documents are known, and documents known per folder.
const MAX_FOLDERS: usize = 256;
const MAX_DOCUMENTS: usize = 512;
/// How long the list of a folder is used.
const FOLDER_VALID: Duration = Duration::from_secs(600);
const MAX_PARENTS: usize = 16_384;
const MAX_VIEWS: usize = 2048;
const MAX_CWDS: usize = 8;
/// How long after the open a file is looked at. The first looks catch a writer
/// that is done at once, the last ones a slow or a large file.
const LOOKS_MS: [u64; 8] = [0, 2, 10, 40, 150, 500, 2000, 6000];
/// Records of a process or parent not known yet are tried again.
const RETRY: Duration = Duration::from_millis(8);
const RETRIES: u8 = 3;
/// How long the removal of an original and a new file next to it belong
/// together.
const PAIR: Duration = Duration::from_secs(60);
/// A second open within this time belongs to the first one.
const REOPENED: Duration = Duration::from_millis(500);
/// A file younger than this at its open was created by that open.
const EXISTED: Duration = Duration::from_secs(1);
/// File times have the granularity of the kernel tick.
const TIME_SLACK: Duration = Duration::from_millis(50);
/// The worker takes over the records of the kernel at least this often.
const IDLE: Duration = Duration::from_millis(250);
/// A worker silent for longer hangs, e.g. in a file system that does not
/// answer. Reported as a stalled component.
const MAX_SILENCE: Duration = Duration::from_secs(30);
const COMPONENT: &str = "file-encryption";
/// Whoever holds a lease (`F_SETLEASE`) can keep others from opening a file until
/// the kernel ends it. A proper holder gives way at once; one that does not for
/// this long hides something.
const LEASE_HELD: Duration = Duration::from_secs(5);
/// First tries to open a leased file, then one after each time the kernel has
/// ended the lease, that many times.
const LEASE_TRIES: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_secs(1),
    LEASE_HELD,
];
const LEASE_ENDS: u32 = 4;
/// Processes in the evidence beside the one that is named.
const MAX_OTHERS: usize = 16;

/// Whether an action may rest on a finding of this rule here. Only then is it
/// worth its cost to prove who writes files.
pub fn is_released() -> bool {
    use crate::prevention::local_prevention::{class_of, Os, RELEASED};
    let class = class_of(RULE_ID).map(|c| c.id);
    RELEASED
        .iter()
        .any(|r| Some(r.class) == class && r.os == Os::CURRENT)
}

/// Something was given up that may have been needed.
fn gap(what: &'static str) {
    tracing::debug!(what, "file encryption: given up");
    crate::telemetry::metrics::metrics().state_capacity_dropped(1);
}

/// What the kernel saw a process do.
#[derive(Debug)]
pub enum Record {
    Open {
        who: Key,
        path: String,
        dirfd: i32,
        flags: u64,
        at: SystemTime,
    },
    Unlink {
        who: Key,
        path: String,
        dirfd: i32,
    },
    Rename {
        who: Key,
        old: String,
        old_dirfd: i32,
        new: String,
        new_dirfd: i32,
    },
    Fork {
        child: Key,
        parent: Key,
    },
}

/// Wall clock time of a `bpf_ktime_get_ns()` stamp.
pub fn wall_time(kernel_ns: u64) -> Option<SystemTime> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid, writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return None;
    }
    let now = u64::try_from(now.tv_sec).ok()? * 1_000_000_000 + u64::try_from(now.tv_nsec).ok()?;
    let ago = now.saturating_sub(own_monotonic_ns(kernel_ns)?);
    SystemTime::now().checked_sub(Duration::from_nanos(ago))
}

/// Hands records to the worker without ever making the eBPF reader wait.
pub struct Feed(SyncSender<Record>);

impl Feed {
    pub fn send(&self, record: Record) {
        if self.0.try_send(record).is_err() {
            gap("a record");
        }
    }
}

/// Start the worker. It ends when the [`Feed`] is dropped or `tx` is closed.
/// Without `source` every finding is unproven.
pub fn spawn(
    source: Option<Source>,
    tx: tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) -> std::io::Result<Feed> {
    let (feed, records) = std::sync::mpsc::sync_channel(QUEUE);
    std::thread::Builder::new()
        .name("file-encryption".into())
        .spawn(move || run(source, &records, &tx, &agent_id, &hostname))?;
    Ok(Feed(feed))
}

fn run(
    source: Option<Source>,
    records: &Receiver<Record>,
    tx: &tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
) {
    let mut tracker = Tracker {
        proofs: Proofs::new(source),
        ..Tracker::default()
    };
    let _watched = crate::telemetry::liveness::watch(COMPONENT, MAX_SILENCE);
    loop {
        crate::telemetry::liveness::beat(COMPONENT);
        let wait = tracker.next_due().map_or(IDLE, |due| {
            due.saturating_duration_since(Instant::now()).min(IDLE)
        });
        match records.recv_timeout(wait) {
            Ok(record) => tracker.record(record),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        tracker.proofs.drain();
        tracker.look(Instant::now());
        for finding in tracker.findings.drain(..) {
            let event = finding.into_event(agent_id, hostname);
            crate::pipeline::try_emit(tx, event, "file_encryption");
        }
        if tx.is_closed() {
            return;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// Documents were replaced by unreadable data.
    Encrypted {
        /// Whether the kernel saw this process, or its children of the same
        /// user, do it alone.
        proven: bool,
    },
    /// Files were written and then kept from being looked at.
    Locked,
}

#[derive(Debug)]
struct Finding {
    named: Named,
    what: What,
    /// The last destroyed file.
    path: String,
    /// Whether the process still ran, by its start time.
    alive: bool,
}

impl Finding {
    fn into_event(self, agent_id: &str, hostname: &str) -> AgentEvent {
        let Key { pid, start } = self.named.key;
        let proven = self.what == What::Encrypted { proven: true };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .filter(|_| self.alive);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .filter(|_| self.alive);
        let others: Vec<i32> = self.named.others.iter().map(|k| k.pid).collect();
        let mut evidence = serde_json::json!({
            "pid": pid,
            "files": self.named.files,
            "path": self.path,
            "comm": comm.as_deref().map(str::trim_end),
            "exe": exe.as_deref().map(Path::to_string_lossy),
            "process_exited": !self.alive,
            "attribution": if proven { "proven" } else { "unproven" },
            "other_pids": others[..others.len().min(MAX_OTHERS)],
            "other_processes": others.len(),
        });
        if !proven {
            let mut doubts = self.named.doubts;
            if doubts.is_empty() {
                // Each file is proven, but not five for one process.
                doubts.push("not_one_process");
            }
            evidence["unproven_because"] = doubts.into();
        }
        // Without it nothing acts on the process.
        if self.alive && proven {
            evidence["process_start_time"] = start.into();
        }
        let (files, path) = (self.named.files, &self.path);
        let (title, confidence, detail) = match self.what {
            What::Encrypted { proven } => (
                "Files are being encrypted",
                if proven { 95 } else { 70 },
                format!(
                    "{} replaced the content of {files} files with unreadable data, the last one {path}",
                    if proven {
                        format!("A run that process {pid} belongs to")
                    } else {
                        format!("Something, probably process {pid},")
                    },
                ),
            ),
            What::Locked => (
                "Files are locked while they are rewritten",
                50,
                format!(
                    "Process {pid} keeps leases on {files} files that were opened for writing, so that their content cannot be checked, the last one {path}"
                ),
            ),
        };
        AgentEvent::new(
            agent_id.to_string(),
            hostname.to_string(),
            EventClass::Detection,
            EventAction::Detected,
            Severity::Critical,
            EventData::Detection(Box::new(DetectionData {
                rule_id: RULE_ID.into(),
                title: title.into(),
                category: "ransomware".into(),
                mitre_tactic: Some("TA0040 Impact".into()),
                mitre_technique: Some("T1486".into()),
                confidence,
                subject: self.path.clone(),
                detail,
                evidence,
                ..Default::default()
            })),
        )
    }
}

/// Where a process sees the file system.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Root {
    /// As the first process of the host does.
    Host,
    /// In the tree of a container or chroot, reached through a process in it.
    Of(Key, u64),
}

#[derive(Debug, Clone)]
struct View {
    root: Root,
    /// Working directories, the latest first.
    cwds: VecDeque<PathBuf>,
}

/// A path in the tree of its process.
#[derive(Debug, Clone)]
struct Place {
    root: Root,
    path: PathBuf,
}

impl Place {
    fn key(&self) -> (u64, PathBuf) {
        let tree = match self.root {
            Root::Host => 0,
            Root::Of(_, namespace) => namespace,
        };
        (tree, self.path.clone())
    }

    fn real_path(&self) -> PathBuf {
        match self.root {
            // The service has a mount namespace of its own, in which files of
            // users may be hidden.
            Root::Host if host_namespace().is_some_and(|host| !host.1) => {
                Path::new("/proc/1/root").join(self.path.strip_prefix("/").unwrap_or(&self.path))
            }
            Root::Host => self.path.clone(),
            Root::Of(Key { pid, .. }, _) => {
                let below = self.path.strip_prefix("/").unwrap_or(&self.path);
                Path::new(&format!("/proc/{pid}/root")).join(below)
            }
        }
    }

    /// Open a regular file and nothing else: opening a device or a pipe can
    /// have effects. `O_PATH` has none, and what it found is what is opened.
    fn open(&self) -> std::io::Result<std::fs::File> {
        use std::os::fd::AsRawFd;
        let with = |path: &Path, flags: i32| {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(path)
        };
        let found = with(&self.real_path(), libc::O_PATH | libc::O_NOFOLLOW)?;
        if !found.metadata()?.is_file() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let path = PathBuf::from(format!("/proc/self/fd/{}", found.as_raw_fd()));
        with(&path, libc::O_NONBLOCK | libc::O_NOATIME).or_else(|_| with(&path, libc::O_NONBLOCK))
    }

    fn is_absent(&self) -> bool {
        std::fs::symlink_metadata(self.real_path())
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }
}

type FileId = (u64, PathBuf);

/// A file that was opened for writing.
#[derive(Debug)]
struct Watched {
    who: Key,
    /// Who renamed it, if another process did.
    renamed_by: Option<Key>,
    place: Place,
    /// The document this file is, or was before a rename.
    document: Option<(Kind, PathBuf)>,
    /// It had the name of that document itself. `a.sql.gpg` never was `a.sql`.
    was_document: bool,
    /// Its place in [`Tracker::order`].
    generation: u64,
    at: SystemTime,
    opened: Instant,
    write_only: bool,
    creating: bool,
    looks: usize,
    /// When the next look is due. A look scheduled for another time is void.
    due: Option<Instant>,
    /// Created by this open: the program's own output.
    fresh: bool,
    done: bool,
    /// Since when a lease keeps the agent from opening it.
    refused: Option<Instant>,
}

/// A document that was unlinked.
#[derive(Debug)]
struct Removed {
    who: Key,
    file: FileId,
    seen: Instant,
}

/// The documents of a folder and their inodes. A rename does not say whether
/// it replaced something; this list does.
struct Folder {
    seen: Instant,
    documents: HashMap<std::ffi::OsString, u64>,
}

#[derive(PartialEq, Eq)]
struct Look {
    due: Instant,
    file: FileId,
}

impl Ord for Look {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // The earliest first.
        other.due.cmp(&self.due)
    }
}

impl PartialOrd for Look {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct Tracker {
    files: HashMap<FileId, Watched>,
    order: VecDeque<(u64, FileId)>,
    generation: u64,
    by_dir: HashMap<FileId, VecDeque<FileId>>,
    looks: BinaryHeap<Look>,
    removed: VecDeque<Removed>,
    folders: HashMap<FileId, Folder>,
    /// Documents moved to another name.
    moved: VecDeque<(FileId, (Kind, PathBuf), Instant)>,
    parents: HashMap<Key, Key>,
    parents_order: VecDeque<(Instant, Key)>,
    views: HashMap<Key, View>,
    /// The file each process opened last.
    last: HashMap<Key, FileId>,
    retries: VecDeque<(Instant, u8, Record)>,
    proofs: Proofs,
    /// Runs in which every file is proven.
    proven: Accounting,
    /// All runs.
    suspected: Accounting,
    /// Runs that keep the agent from looking.
    locked: Accounting,
    findings: Vec<Finding>,
}

fn directory(file: &FileId) -> FileId {
    (
        file.0,
        file.1.parent().map(Path::to_path_buf).unwrap_or_default(),
    )
}

fn document_at(path: &Path) -> Option<(Kind, PathBuf)> {
    let named = content::document_of(path.file_name()?.to_str()?)?;
    Some((named.kind, path.with_file_name(named.original)))
}

fn mount_namespace(pid: &str) -> Option<u64> {
    let link = std::fs::metadata(format!("/proc/{pid}/ns/mnt")).ok()?;
    Some(link.ino())
}

/// The mount namespace of the host and whether the agent is in it.
fn host_namespace() -> Option<(u64, bool)> {
    static HOST: std::sync::OnceLock<Option<(u64, bool)>> = std::sync::OnceLock::new();
    *HOST.get_or_init(|| {
        let own = mount_namespace("self")?;
        let host = mount_namespace("1").unwrap_or(own);
        Some((host, host == own))
    })
}

fn runs(key: Key) -> bool {
    process_start_time(key.pid) == Some(key.start)
}

/// Bytes a process has read, with those of the children it waited for.
fn bytes_read(key: Key) -> Option<u64> {
    let io = std::fs::read_to_string(format!("/proc/{}/io", key.pid)).ok()?;
    let read = io
        .lines()
        .find_map(|l| l.strip_prefix("rchar: "))?
        .trim()
        .parse()
        .ok()?;
    runs(key).then_some(read)
}

/// Resolve `.` and `..` by name only. The result is where to look, not proof.
fn tidy(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            _ => {}
        }
    }
    out
}

impl Tracker {
    fn next_due(&self) -> Option<Instant> {
        let look = self.looks.peek().map(|l| l.due);
        let retry = self.retries.front().map(|(due, ..)| *due);
        look.into_iter().chain(retry).min()
    }

    fn record(&mut self, record: Record) {
        self.take(record, 0);
    }

    fn take(&mut self, record: Record, tries: u8) {
        let done = match &record {
            Record::Open {
                who,
                path,
                dirfd,
                flags,
                at,
            } => self.opened(*who, path, *dirfd, *flags, *at),
            Record::Unlink { who, path, dirfd } => self.unlinked(*who, path, *dirfd),
            Record::Rename {
                who,
                old,
                old_dirfd,
                new,
                new_dirfd,
            } => self.renamed(*who, (old, *old_dirfd), (new, *new_dirfd)),
            Record::Fork { child, parent } => {
                self.remember_parent(*child, *parent);
                Some(())
            }
        };
        // Gone before it was looked at, and its fork record is still on its
        // way through another buffer.
        if done.is_some() {
            return;
        }
        if tries < RETRIES && self.retries.len() < QUEUE {
            self.retries
                .push_back((Instant::now() + RETRY, tries + 1, record));
            return;
        }
        // Tools that are gone at once are common. Only documents matter.
        let is_document = |path: &String| document_at(&Path::new("/").join(path)).is_some();
        let matters = match &record {
            Record::Open { path, .. } | Record::Unlink { path, .. } => is_document(path),
            Record::Rename { old, new, .. } => is_document(old) || is_document(new),
            Record::Fork { .. } => false,
        };
        if matters {
            gap("a file whose folder is not known");
        }
    }

    // ── Processes ────────────────────────────────────────────────────────────

    fn remember_parent(&mut self, child: Key, parent: Key) {
        if self.parents.insert(child, parent).is_none() {
            self.parents_order.push_back((Instant::now(), child));
            if self.parents_order.len() > MAX_PARENTS {
                if let Some((seen, old)) = self.parents_order.pop_front() {
                    self.parents.remove(&old);
                    if seen.elapsed() < PAIR {
                        gap("the parent of a process");
                    }
                }
            }
        }
    }

    fn parent(&mut self, key: Key) -> Option<Key> {
        if let Some(parent) = self.parents.get(&key) {
            return Some(*parent);
        }
        // Started before the sensor.
        let stat = std::fs::read(format!("/proc/{}/stat", key.pid)).ok()?;
        let close = stat.iter().rposition(|b| *b == b')')?;
        let pid: i32 = std::str::from_utf8(&stat[close + 1..])
            .ok()?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        let start = process_start_time(pid)?;
        if !runs(key) || start > key.start {
            return None;
        }
        let parent = Key { pid, start };
        self.remember_parent(key, parent);
        Some(parent)
    }

    /// `key` and up to two generations above it, without the init process.
    fn chain(&mut self, key: Key) -> Vec<Key> {
        let mut chain = vec![key];
        while chain.len() < 3 {
            match self.parent(chain[chain.len() - 1]) {
                Some(parent) if parent.pid > 1 => chain.push(parent),
                _ => break,
            }
        }
        chain
    }

    /// Whether two processes work together: the same one, parent and child, or
    /// two children of one parent.
    fn together(&mut self, a: Key, b: Key) -> bool {
        if a == b {
            return true;
        }
        let near = |t: &mut Self, key| {
            let mut chain = t.chain(key);
            chain.truncate(2);
            chain
        };
        let (a, b) = (near(self, a), near(self, b));
        a.iter().any(|k| b.contains(k))
    }

    /// Which tree `who` sees now. Read each time: a process can change it.
    fn root_of(&mut self, who: Key) -> Option<Root> {
        let tree = mount_namespace(&who.pid.to_string())?;
        let root = std::fs::read_link(format!("/proc/{}/root", who.pid)).ok()?;
        if host_namespace().is_some_and(|host| host.0 == tree) && root == Path::new("/") {
            return Some(Root::Host);
        }
        // A chroot shares the namespace: tell it apart by its root.
        let id = |pid: i32, tree: u64| {
            let root = std::fs::metadata(format!("/proc/{pid}/root/")).ok()?;
            let id = tree ^ root.dev().rotate_left(32) ^ root.ino().rotate_left(8);
            Some(id.max(1))
        };
        let own = id(who.pid, tree)?;
        // Tools of a script are gone before their file is looked at. Go in
        // through the oldest process above that sees the same.
        let mut through = who;
        for above in self.chain(who).into_iter().skip(1) {
            let same = mount_namespace(&above.pid.to_string()).and_then(|t| id(above.pid, t));
            if same != Some(own) || !runs(above) {
                break;
            }
            through = above;
        }
        Some(Root::Of(through, own))
    }

    fn view(&mut self, who: Key) -> Option<View> {
        let cwd = std::fs::read_link(format!("/proc/{}/cwd", who.pid)).ok();
        let root = self.root_of(who).filter(|_| runs(who));
        let Some(root) = root else {
            // Gone: a child starts with the view of its parent.
            if let Some(view) = self.views.get(&who) {
                return Some(view.clone());
            }
            let parent = self.parent(who).filter(|p| p.pid > 1)?;
            if runs(parent) {
                return self.view(parent);
            }
            return self.views.get(&parent).cloned();
        };
        let mut view = View {
            root,
            cwds: VecDeque::new(),
        };
        if let Some(old) = self.views.get(&who).filter(|old| old.root == view.root) {
            view.cwds.clone_from(&old.cwds);
        }
        if let Some(cwd) = cwd {
            view.cwds.retain(|c| *c != cwd);
            view.cwds.push_front(cwd);
            view.cwds.truncate(MAX_CWDS);
        }
        if self.views.len() >= MAX_VIEWS && !self.views.contains_key(&who) {
            self.views.retain(|key, _| runs(*key));
            if self.views.len() >= MAX_VIEWS {
                gap("the folders of processes");
                self.views.clear();
            }
        }
        self.views.insert(who, view.clone());
        Some(view)
    }

    /// Where `path` of a syscall lies. `None` when the process is gone and
    /// nothing says where it was.
    ///
    /// By now the process may have moved to its next folder. `fits` says whether
    /// a place is one where the call can have happened; the folders it was in
    /// lately are tried after the present one.
    fn place(
        &mut self,
        who: Key,
        path: &str,
        dirfd: i32,
        fits: impl Fn(&Self, &Place) -> bool,
    ) -> Option<Place> {
        let view = self.view(who)?;
        let path = Path::new(path);
        let at = |full: &Path| Place {
            root: view.root.clone(),
            path: tidy(full),
        };
        if path.is_absolute() {
            Some(at(path))
        } else if dirfd == AT_FDCWD {
            let places: Vec<_> = view.cwds.iter().map(|cwd| at(&cwd.join(path))).collect();
            let fitting = places.iter().find(|p| fits(self, p));
            fitting.or(places.first()).cloned()
        } else {
            let dir = std::fs::read_link(format!("/proc/{}/fd/{dirfd}", who.pid)).ok()?;
            runs(who).then(|| at(&dir.join(path)))
        }
    }

    /// `place` is gone and was known, or its new version is next to it.
    fn was_removed(&self, place: &Place) -> bool {
        let file = place.key();
        let dir = directory(&file);
        let listed = |f: &Folder| {
            let name = file.1.file_name();
            name.is_some_and(|name| f.documents.contains_key(name))
        };
        let left = |near: &FileId| {
            let watched = self.files.get(near).and_then(|w| w.document.as_ref());
            watched.is_some_and(|(_, original)| *original == file.1)
        };
        let known = self.folders.get(&dir).is_some_and(listed)
            || self.by_dir.get(&dir).is_some_and(|f| f.iter().any(left));
        known && place.is_absent()
    }

    // ── Records ──────────────────────────────────────────────────────────────

    fn opened(
        &mut self,
        who: Key,
        path: &str,
        dirfd: i32,
        flags: u64,
        at: SystemTime,
    ) -> Option<()> {
        // Documents can lie in /dev/shm as in any other folder.
        let system = ["/proc/", "/sys/", "/dev/"];
        if system.iter().any(|p| path.starts_with(p)) && !path.starts_with("/dev/shm/") {
            return Some(());
        }
        let place = self.place(who, path, dirfd, |_, p| !p.is_absent())?;
        let file = place.key();
        if flags & O_CREAT != 0 && document_at(&place.path).is_some_and(|(_, o)| o != place.path) {
            self.list_folder(&place);
        }
        let moved = self.moved.iter().rev().find(|(f, ..)| *f == file);
        let moved = moved.map(|(_, was, _)| was.clone());
        let document = document_at(&place.path);
        let was_document =
            moved.is_some() || document.as_ref().is_some_and(|(_, o)| *o == place.path);
        let document = document.or(moved);
        let now = Instant::now();
        // Opened again by the same process, e.g. to append: one operation.
        if let Some(known) = self.files.get_mut(&file) {
            let looked_at =
                known.looks >= LOOKS_MS.len() || now.duration_since(known.opened) > REOPENED;
            if known.who == who && !known.done && !looked_at {
                known.write_only &= flags & O_ACCMODE == libc::O_WRONLY as u64;
                return Some(());
            }
        }
        let fresh = self
            .files
            .get(&file)
            .is_some_and(|known| known.fresh && known.who == who);
        let watched = Watched {
            who,
            renamed_by: None,
            place,
            document,
            was_document,
            generation: 0,
            at,
            opened: now,
            write_only: flags & O_ACCMODE == libc::O_WRONLY as u64,
            creating: flags & O_CREAT != 0,
            looks: 0,
            due: None,
            fresh,
            done: false,
            // Opening it again does not start the time anew.
            refused: self.files.get(&file).and_then(|known| known.refused),
        };
        let worth_a_look = watched.document.is_some() || self.has_removed_near(who, &file);
        self.watch(file.clone(), watched);
        if worth_a_look {
            self.schedule(file.clone(), now);
        }
        // Whoever opens the next file is mostly done with the last one.
        if let Some(last) = self.last.insert(who, file) {
            self.look_soon(last, who, now);
        }
        if self.last.len() > MAX_VIEWS {
            self.last.clear();
        }
        Some(())
    }

    fn unlinked(&mut self, who: Key, path: &str, dirfd: i32) -> Option<()> {
        // Most removed files are no documents: decide before any lookup.
        document_at(&Path::new("/").join(path))
            .filter(|(_, original)| original.file_name() == Path::new(path).file_name())
            .map_or(Some(()), |_| {
                let place = self.place(who, path, dirfd, Self::was_removed)?;
                self.document_removed(who, place.key());
                Some(())
            })
    }

    /// List the folder of `place`, unless it was listed lately. Called when a
    /// file is about to be written next to a document: before the replacement
    /// for all but the fastest first file.
    fn list_folder(&mut self, place: &Place) {
        let dir = directory(&place.key());
        let valid = |f: &Folder| f.seen.elapsed() <= FOLDER_VALID;
        if self.folders.get(&dir).is_some_and(valid) {
            return;
        }
        let Some(entries) = place
            .real_path()
            .parent()
            .and_then(|p| std::fs::read_dir(p).ok())
        else {
            return;
        };
        let now = SystemTime::now();
        let documents = entries
            .take(4 * MAX_DOCUMENTS)
            .flatten()
            .filter(|e| document_at(Path::new(&e.file_name())).is_some())
            .take(MAX_DOCUMENTS)
            .filter_map(|e| {
                let meta = e.metadata().ok().filter(std::fs::Metadata::is_file)?;
                let old = meta.created().map_or(true, |born| born + EXISTED < now);
                old.then(|| (e.file_name(), meta.ino()))
            })
            .collect();
        if self.folders.len() >= MAX_FOLDERS {
            self.folders.retain(|_, f| valid(f));
        }
        if self.folders.len() >= MAX_FOLDERS {
            let oldest = self.folders.iter().min_by_key(|(_, f)| f.seen);
            if let Some(oldest) = oldest.map(|(dir, _)| dir.clone()) {
                gap("the documents of a folder");
                self.folders.remove(&oldest);
            }
        }
        let seen = Instant::now();
        self.folders.insert(dir, Folder { seen, documents });
    }

    fn document_removed(&mut self, who: Key, file: FileId) {
        // The program's own temporary file is no loss.
        let own = self.files.get(&file).map(|w| {
            let not_seen_yet = w.creating && w.looks == 0;
            (w.fresh || not_seen_yet, w.who)
        });
        if let Some((true, creator)) = own {
            if self.together(who, creator) {
                return;
            }
        }
        if let (Some(folder), Some(name)) =
            (self.folders.get_mut(&directory(&file)), file.1.file_name())
        {
            folder.documents.remove(name);
        }
        let now = Instant::now();
        while let Some(first) = self.removed.front() {
            let over = now.duration_since(first.seen) > PAIR;
            if !over && self.removed.len() < MAX_REMOVED {
                break;
            }
            if !over {
                gap("a removed document");
            }
            self.removed.pop_front();
        }
        let dir = directory(&file);
        self.removed.push_back(Removed {
            who,
            file,
            seen: now,
        });
        // What was written next to it may be what is left of it.
        let near: Vec<_> = self
            .by_dir
            .get(&dir)
            .into_iter()
            .flatten()
            .rev()
            .take(8)
            .cloned()
            .collect();
        for file in near {
            if let Some(w) = self.files.get_mut(&file).filter(|w| !w.done) {
                if now.duration_since(w.opened) <= PAIR {
                    w.looks = 0;
                    self.schedule(file, now);
                }
            }
        }
    }

    fn renamed(
        &mut self,
        who: Key,
        (old, old_dirfd): (&str, i32),
        (new, new_dirfd): (&str, i32),
    ) -> Option<()> {
        let new = self.place(who, new, new_dirfd, |_, p| !p.is_absent())?;
        let old = self.place(who, old, old_dirfd, |t, p| {
            t.files.contains_key(&p.key()) || t.was_removed(p)
        })?;
        let was = document_at(&old.path);
        let is = document_at(&new.path);
        let (from, to) = (old.key(), new.key());
        let was_moved = self.moved.iter().position(|(f, ..)| *f == from);
        let was_moved = was_moved.and_then(|at| self.moved.remove(at));
        self.moved.retain(|(f, ..)| *f != to);
        let itself = was.clone().filter(|(_, original)| *original == old.path);
        if let Some(was) = itself.or(was_moved.map(|(_, was, _)| was)) {
            if self.moved.len() == MAX_REMOVED {
                let oldest = self.moved.pop_front();
                if oldest.is_some_and(|(.., seen)| seen.elapsed() < PAIR) {
                    gap("a renamed document");
                }
            }
            self.moved.push_back((to.clone(), was, Instant::now()));
        }
        if is.is_some() && was.is_none() {
            self.list_folder(&new);
        }
        let Some(mut watched) = self.forget(&from) else {
            return Some(());
        };
        if watched.done && !watched.fresh {
            return Some(());
        }
        watched.renamed_by = (watched.who != who).then_some(who);
        watched.was_document |= is.as_ref().is_some_and(|(_, o)| *o == new.path);
        watched.document = is.or(watched.document);
        watched.place = new;
        watched.looks = 0;
        watched.done = false;
        watched.due = None;
        let worth_a_look = watched.document.is_some();
        self.watch(to.clone(), watched);
        if worth_a_look {
            self.schedule(to, Instant::now());
        }
        Some(())
    }

    fn forget(&mut self, file: &FileId) -> Option<Watched> {
        let watched = self.files.remove(file)?;
        let dir = directory(file);
        if let Some(files) = self.by_dir.get_mut(&dir) {
            files.retain(|f| f != file);
            if files.is_empty() {
                self.by_dir.remove(&dir);
            }
        }
        Some(watched)
    }

    fn watch(&mut self, file: FileId, mut watched: Watched) {
        self.generation += 1;
        watched.generation = self.generation;
        self.order.push_back((self.generation, file.clone()));
        if self.files.insert(file.clone(), watched).is_none() {
            let dir = self.by_dir.entry(directory(&file)).or_default();
            // Those still to be looked at stay in `files`.
            if dir.len() == MAX_PER_DIR {
                dir.pop_front();
            }
            dir.push_back(file);
        }
        // Renamed away or watched again since: that place in the order is void.
        let files = &self.files;
        let valid = |(generation, file): &(u64, FileId)| {
            files.get(file).is_some_and(|w| w.generation == *generation)
        };
        if self.order.len() > 2 * MAX_FILES {
            self.order.retain(valid);
        }
        while self.files.len() > MAX_FILES {
            let Some((generation, old)) = self.order.pop_front() else {
                break;
            };
            if self
                .files
                .get(&old)
                .is_none_or(|w| w.generation != generation)
            {
                continue;
            }
            // What still waits for a look is a loss, the rest is over.
            if self
                .forget(&old)
                .is_some_and(|w| !w.done && w.due.is_some())
            {
                gap("a file to be looked at");
            }
        }
    }

    fn schedule(&mut self, file: FileId, due: Instant) {
        if let Some(watched) = self.files.get_mut(&file) {
            watched.due = Some(due);
            self.looks.push(Look { due, file });
        }
    }

    fn look_soon(&mut self, file: FileId, who: Key, now: Instant) {
        let waiting = |w: &&Watched| w.who == who && !w.done && w.due.is_some_and(|d| d > now);
        if self.files.get(&file).filter(waiting).is_some() {
            self.schedule(file, now);
        }
    }

    fn has_removed_near(&mut self, who: Key, file: &FileId) -> bool {
        let dir = file.1.parent();
        let near: Vec<Key> = self
            .removed
            .iter()
            .filter(|r| r.file.0 == file.0 && r.file.1.parent() == dir && r.seen.elapsed() <= PAIR)
            .map(|r| r.who)
            .collect();
        near.into_iter().any(|other| self.together(who, other))
    }

    // ── Looking at files ─────────────────────────────────────────────────────

    fn look(&mut self, now: Instant) {
        while self.retries.front().is_some_and(|(due, ..)| *due <= now) {
            if let Some((_, tries, record)) = self.retries.pop_front() {
                self.take(record, tries);
            }
        }
        // Bounded, so records are taken in between.
        for _ in 0..64 {
            if self.looks.peek().is_none_or(|l| l.due > now) {
                break;
            }
            let Some(Look { file, due }) = self.looks.pop() else {
                break;
            };
            let Some(watched) = self.files.get(&file) else {
                continue;
            };
            if watched.due != Some(due) || watched.done {
                continue;
            }
            let state = judge(watched);
            self.apply(file, state, now);
        }
    }

    fn apply(&mut self, file: FileId, state: State, now: Instant) {
        let Some(watched) = self.files.get_mut(&file) else {
            return;
        };
        watched.due = None;
        if state == State::Locked {
            let since = *watched.refused.get_or_insert(now);
            let refused = now.saturating_duration_since(since);
            match next_try(refused, lease_break_time()) {
                Some(wait) => self.schedule(file.clone(), now + wait),
                None => gap("a file under a lease"),
            }
            if refused >= LEASE_HELD {
                self.charge_locked(&file, now);
            }
            return;
        }
        watched.refused = None;
        watched.looks += 1;
        let looks = watched.looks;
        let mut again = looks < LOOKS_MS.len();
        match state {
            State::Unchanged | State::Locked => {}
            State::Intact { fresh } => {
                watched.fresh |= fresh;
                // Encryption may still follow, or skip the first blocks.
                again &= looks <= 5;
            }
            State::Unreadable {
                fresh,
                inode,
                bytes,
                since,
                folder,
            } => {
                watched.fresh |= fresh;
                let fresh = watched.fresh;
                let who = watched.who;
                let writers = (who, watched.renamed_by);
                let write_only = watched.write_only;
                let document = watched.document.clone();
                let was_document = watched.was_document;
                let lost = if fresh {
                    self.original_lost(&file, document, writers, inode.1)
                } else {
                    // Under a name for encrypted files nothing readable was
                    // there: a new nightly dump over the last one is no loss.
                    let document = document.filter(|_| was_document);
                    document.map(|(_, original)| (original, writers.1))
                };
                if let Some((original, other)) = lost {
                    if let Some(w) = self.files.get_mut(&file) {
                        w.done = true;
                    }
                    // After the content was read: whoever wrote it is known now.
                    self.proofs.drain();
                    let bytes_of = |path: &Path| {
                        let name = path.file_name().unwrap_or_default();
                        std::os::unix::ffi::OsStrExt::as_bytes(name).to_vec()
                    };
                    let (was, is) = (bytes_of(&original), bytes_of(&file.1));
                    let loss = if fresh {
                        Loss::Name {
                            was: &was,
                            is: &is,
                            by: other,
                        }
                    } else {
                        Loss::Overwritten([&was, &is])
                    };
                    let harm = Harm {
                        chain: &[],
                        original: &original.to_string_lossy(),
                        bytes,
                        write_only,
                        owner: Owner::Own,
                        doubt: None,
                    };
                    let doubt = match self.proofs.prove(inode, since, loss, folder) {
                        Ok(proven) => self.charge_proven(proven, &harm, now),
                        Err(doubt) => Some(doubt),
                    };
                    let harm = Harm { doubt, ..harm };
                    let writer = self.proofs.seen_writer(inode, since);
                    self.charge(writer.unwrap_or(who), other, &harm, now);
                    return;
                }
            }
        }
        if again {
            let due = now + Duration::from_millis(LOOKS_MS[looks]);
            self.schedule(file, due);
        }
    }

    /// A new unreadable file: did it cost an original? Returns the original
    /// and the second process that took part.
    fn original_lost(
        &mut self,
        file: &FileId,
        document: Option<(Kind, PathBuf)>,
        (who, renamed_by): (Key, Option<Key>),
        ino: u64,
    ) -> Option<(PathBuf, Option<Key>)> {
        if document.as_ref().is_some_and(|(_, o)| *o == file.1) {
            // Renamed over the original.
            let had = self
                .folders
                .get(&directory(file))
                .and_then(|f| f.documents.get(file.1.file_name()?));
            if had.is_some_and(|had| *had != ino) {
                return Some((file.1.clone(), renamed_by));
            }
        }
        let dir = directory(file);
        let candidates: Vec<(usize, Key)> = self
            .removed
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, r)| r.seen.elapsed() <= PAIR)
            .filter(|(_, r)| match &document {
                Some((_, original)) => r.file.0 == file.0 && r.file.1 == *original,
                None => directory(&r.file) == dir,
            })
            .map(|(i, r)| (i, r.who))
            .collect();
        for (index, remover) in candidates {
            if !self.together(who, remover) {
                continue;
            }
            let gone = &self.removed[index];
            let place = Place {
                root: self.files.get(file)?.place.root.clone(),
                path: gone.file.1.clone(),
            };
            // The call may have failed, or the name is in use again.
            if gone.file != *file && !place.is_absent() {
                continue;
            }
            let removed = self.removed.remove(index)?;
            return Some((removed.file.1, (remover != who).then_some(remover)));
        }
        None
    }

    /// Whether `key` must not pay for what runs below it. What a service starts
    /// is not the doing of the service manager.
    fn is_spared(key: Key) -> bool {
        key.pid == std::process::id() as i32
            || runs(key) && crate::prevention::process::is_critical(key.pid)
    }

    /// The writer always stays: it is reported even if nothing may stop it.
    fn end_chain(chain: &mut Vec<Key>) {
        if let Some(end) = chain.iter().skip(1).position(|k| Self::is_spared(*k)) {
            chain.truncate(end + 1);
        }
    }

    /// Whoever holds the lease on a file, or opened it, keeps it from being
    /// looked at.
    fn charge_locked(&mut self, file: &FileId, now: Instant) {
        let Some(watched) = self.files.get(file) else {
            return;
        };
        let who = lease_holder(&watched.place).unwrap_or(watched.who);
        if self.suspected.is_named(&who) || self.proven.is_named(&who) {
            return;
        }
        let original = file.1.to_string_lossy();
        let harm = Harm {
            chain: &[who],
            original: &original,
            bytes: 0,
            write_only: false,
            owner: Owner::Own,
            doubt: Some("content_locked"),
        };
        if let Some(named) = self.locked.charge(&harm, now, |_| None) {
            self.report(named, &original, What::Locked);
        }
    }

    /// Returns why the file may still not count against one process.
    fn charge_proven(
        &mut self,
        proven: proof::Proven,
        harm: &Harm<'_>,
        now: Instant,
    ) -> Option<Doubt> {
        let mut chain = proven.chain;
        // The writer only: anybody can have such a program start another one.
        let writer = chain.first().map_or(0, |k| k.pid);
        if crate::prevention::process::is_mirror(writer) {
            return Some("mirror_program");
        }
        Self::end_chain(&mut chain);
        let harm = Harm {
            chain: &chain,
            // The kernel saw it read the original.
            write_only: false,
            owner: proven.owner,
            ..*harm
        };
        if let Some(named) = self.proven.charge(&harm, now, |_| None) {
            self.report(named, harm.original, What::Encrypted { proven: true });
        }
        (proven.owner != Owner::Own).then_some("controlled_by_other_user")
    }

    fn charge(&mut self, who: Key, other: Option<Key>, harm: &Harm<'_>, now: Instant) {
        let mut chain = self.chain(who);
        // Another user above is not to blame. For a process that is gone this
        // is not known, which is good enough where nothing acts.
        let foreign = |pair: &[Key]| {
            let (below, above) = (users(pair[0]), users(pair[1]));
            below.is_some() && above.is_some() && below != above
        };
        if let Some(end) = chain.windows(2).position(foreign) {
            chain.truncate(end + 1);
        }
        // Two processes shared the work: charge what they have in common.
        if let Some(other) = other.filter(|o| *o != who) {
            let others = self.chain(other);
            chain.retain(|k| others.contains(k));
        }
        Self::end_chain(&mut chain);
        // Reported with proof already.
        if chain.iter().any(|k| self.proven.is_named(k)) {
            return;
        }
        let harm = Harm {
            chain: &chain,
            ..*harm
        };
        if let Some(named) = self.suspected.charge(&harm, now, bytes_read) {
            self.report(named, harm.original, What::Encrypted { proven: false });
        }
    }

    fn report(&mut self, named: Named, original: &str, what: What) {
        self.findings.push(Finding {
            alive: runs(named.key),
            named,
            what,
            path: original.to_owned(),
        });
    }
}

/// When to try again to open a file that is under a lease since `refused`. The
/// kernel ends a lease `limit` after the first try to open the file.
fn next_try(refused: Duration, limit: Duration) -> Option<Duration> {
    let ends = (1..=LEASE_ENDS).map(|n| (limit + Duration::from_secs(1)) * n);
    LEASE_TRIES
        .into_iter()
        .chain(ends)
        .find(|at| *at > refused)
        .map(|at| at - refused)
}

/// How long the kernel lets a holder keep a lease that somebody waits for.
fn lease_break_time() -> Duration {
    let limit = std::fs::read_to_string("/proc/sys/fs/lease-break-time");
    let limit = limit.ok().and_then(|s| s.trim().parse().ok());
    // 0 means forever.
    Duration::from_secs(limit.filter(|s| *s > 0).unwrap_or(45).min(3600))
}

fn lease_holder(place: &Place) -> Option<Key> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(place.real_path()).ok()?;
    let mut locks = String::new();
    let all = std::fs::File::open("/proc/locks").ok()?;
    all.take(4 << 20).read_to_string(&mut locks).ok()?;
    let pid = holder_in(&locks, meta.dev(), meta.ino())?;
    let start = process_start_time(pid)?;
    Some(Key { pid, start })
}

/// `7: LEASE  BREAKING  READ 4711 fe:00:1234 0 EOF`
fn holder_in(locks: &str, dev: u64, ino: u64) -> Option<i32> {
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    let file = format!("{major:02x}:{minor:02x}:{ino}");
    locks.lines().find_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let lease = fields.next()? == "LEASE";
        let pid = fields.nth(2)?.parse().ok()?;
        (lease && fields.next()? == file && pid > 1).then_some(pid)
    })
}

/// Users and depth of the process list of a process, to compare two.
fn users(key: Key) -> Option<(Vec<u32>, usize, u64)> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", key.pid)).ok()?;
    let line = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
    let ids = line("Uid:")?.split_whitespace().take(3);
    let ids: Vec<u32> = ids.filter_map(|id| id.parse().ok()).collect();
    let depth = line("NSpid:").map_or(1, |l| l.split_whitespace().count());
    let namespace = std::fs::metadata(format!("/proc/{}/ns/user", key.pid)).ok()?;
    (runs(key) && ids.len() == 3).then_some((ids, depth, namespace.ino()))
}

/// What a look at a file found.
#[derive(Debug, PartialEq, Eq)]
enum State {
    /// Not there, empty or not written since the open.
    Unchanged,
    /// Not looked at: a lease is in the way.
    Locked,
    /// Written, and still what its name says.
    Intact { fresh: bool },
    /// Written, and unstructured bytes now.
    Unreadable {
        fresh: bool,
        inode: Inode,
        bytes: u64,
        /// Whoever wrote it since then is responsible for the content.
        since: u64,
        folder: proof::Folder,
    },
}

fn judge(watched: &Watched) -> State {
    let file = match watched.place.open() {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return State::Locked,
        Err(_) => return State::Unchanged,
    };
    let Ok(meta) = file.metadata() else {
        return State::Unchanged;
    };
    // The change time, because a program can set the modification time.
    let changed = SystemTime::UNIX_EPOCH
        + Duration::new(
            u64::try_from(meta.ctime()).unwrap_or(0),
            u32::try_from(meta.ctime_nsec()).unwrap_or(0),
        );
    if !meta.is_file() || meta.len() == 0 || changed + TIME_SLACK < watched.at {
        return State::Unchanged;
    }
    // Without a birth time only an open that cannot create proves it.
    let born = meta.created().ok();
    let fresh = born.map_or(watched.creating, |born| born + EXISTED > watched.at);
    let Ok(sample) = Sample::read(&file, meta.len()) else {
        return State::Unchanged;
    };
    let name = watched.place.path.file_name().unwrap_or_default();
    if content::is_unchecked(&name.to_string_lossy()) {
        return State::Unchanged;
    }
    let unreadable = match &watched.document {
        Some((kind, _)) => content::contradicts(*kind, &sample),
        // Nothing says what an existing file held before.
        None => fresh && content::is_unknown_noise(&sample),
    };
    if unreadable {
        let real = watched.place.real_path();
        let Some(folder) = real.parent().and_then(|p| std::fs::metadata(p).ok()) else {
            return State::Unchanged;
        };
        // A file made here was written from its birth on.
        let since = born.filter(|_| fresh).unwrap_or(watched.at);
        State::Unreadable {
            fresh,
            inode: proof::kernel_inode(meta.dev(), meta.ino()),
            bytes: meta.len(),
            since: proof::with_slack(proof::monotonic(since)),
            folder: proof::Folder {
                inode: proof::kernel_inode(folder.dev(), folder.ino()),
                uid: folder.uid(),
                gid: folder.gid(),
                mode: folder.mode(),
            },
        }
    } else {
        State::Intact { fresh }
    }
}

#[cfg(test)]
mod tests {
    use super::proof::tests::{raw, read_file, MAP, NAMES, WRITE};
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A folder with old documents and a tracker fed by hand on behalf of
    /// a child process.
    struct Fixture {
        dir: PathBuf,
        tracker: Tracker,
        who: Key,
        /// Files a process has read.
        reads: Arc<Mutex<HashMap<(String, Key), u64>>>,
        _child: Child,
    }

    struct Child(std::process::Child);

    fn sleeper(dir: &Path, uid: Option<u32>) -> Child {
        let mut command = std::process::Command::new("sleep");
        if let Some(uid) = uid {
            std::os::unix::process::CommandExt::uid(&mut command, uid);
        }
        // The folder may be closed to another user.
        let dir = uid.map_or(dir, |_| Path::new("/"));
        Child(command.arg("60").current_dir(dir).spawn().unwrap())
    }

    fn key_of(child: &Child) -> Key {
        let pid = child.0.id() as i32;
        let start = process_start_time(pid).unwrap();
        Key { pid, start }
    }

    fn inode(path: &str) -> Inode {
        let meta = std::fs::metadata(path).unwrap();
        proof::kernel_inode(meta.dev(), meta.ino())
    }

    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const FILES: usize = 6;
    const RDWR: u64 = libc::O_RDWR as u64;
    // For reading too: the process here is a `sleep` that has read nothing.
    const CREATE: u64 = (libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;

    fn noise() -> Vec<u8> {
        let mut data = vec![0; 5000];
        getrandom::fill(&mut data).unwrap();
        data
    }

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("trapd-enc-{}", uuid::Uuid::new_v4()));
            // Writable for its owner only, whatever the umask: that decides who controls a file.
            std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o755)
                .create(&dir)
                .unwrap();
            for i in 0..FILES {
                std::fs::write(dir.join(format!("{i}.txt")), "a line of text\n".repeat(300))
                    .unwrap();
            }
            std::thread::sleep(EXISTED + Duration::from_millis(100));
            let child = sleeper(&dir, None);
            let who = key_of(&child);
            let reads = Arc::new(Mutex::new(HashMap::new()));
            let known = Arc::clone(&reads);
            Self {
                dir,
                tracker: Tracker {
                    proofs: Proofs::with_reads(Box::new(move |folder, name, key| {
                        if folder.1 == 0 {
                            return None;
                        }
                        let name = String::from_utf8_lossy(name).into_owned();
                        let ino = *known.lock().unwrap().get(&(name, key))?;
                        Some(read_file(key, ino))
                    })),
                    ..Tracker::default()
                },
                who,
                reads,
                _child: child,
            }
        }

        /// What the kernel records when `who` does something to `path`.
        fn proof(&mut self, who: Key, kind: u32, path: &str) {
            let mut raw = raw(kind, who, inode(path));
            // The files belong to whoever runs the tests, root or not.
            // SAFETY: always succeeds and touches no memory.
            raw.uids = [unsafe { libc::geteuid() }; 3];
            self.tracker.proofs.take(&raw);
        }

        /// `who` reads what is in `path` and writes `content` there.
        fn replace(&mut self, who: Key, path: &str, content: &[u8]) {
            self.read(who, path);
            self.write(who, path, content);
        }

        fn read(&mut self, who: Key, path: &str) {
            let name = Path::new(path).file_name().unwrap().to_string_lossy();
            let key = (name.into_owned(), who);
            self.reads.lock().unwrap().insert(key, inode(path).1);
        }

        fn write(&mut self, who: Key, path: &str, content: &[u8]) {
            std::fs::write(path, content).unwrap();
            self.proof(who, WRITE, path);
        }

        fn path(&self, name: &str) -> String {
            self.dir.join(name).to_string_lossy().into_owned()
        }

        fn open(&mut self, path: String, flags: u64) {
            self.tracker.record(Record::Open {
                who: self.who,
                path,
                dirfd: AT_FDCWD,
                flags,
                at: SystemTime::now(),
            });
        }

        fn unlink(&mut self, path: String) {
            self.proof(self.who, NAMES, &path);
            std::fs::remove_file(&path).unwrap();
            self.tracker.record(Record::Unlink {
                who: self.who,
                path,
                dirfd: AT_FDCWD,
            });
        }

        fn found(&mut self) -> usize {
            self.tracker.look(Instant::now() + Duration::from_secs(30));
            self.tracker.findings.len()
        }

        /// The processes that may be acted on, and those only reported.
        fn named(&mut self) -> (Vec<Key>, Vec<Key>) {
            self.found();
            let all = self.tracker.findings.drain(..);
            let (proven, unproven): (Vec<_>, Vec<_>) =
                all.partition(|f| f.what == What::Encrypted { proven: true });
            let keys = |f: Vec<Finding>| f.iter().map(|f| f.named.key).collect();
            (keys(proven), keys(unproven))
        }
    }

    #[test]
    fn overwriting_documents_with_noise_is_found_and_with_text_is_not() {
        for (content, findings) in [(noise(), 1), (vec![b'x'; 5000], 0)] {
            let mut f = Fixture::new();
            for i in 0..FILES {
                let path = f.path(&format!("{i}.txt"));
                f.open(path.clone(), RDWR);
                f.replace(f.who, &path, &content);
            }
            assert_eq!(f.found(), findings);
            if let Some(finding) = f.tracker.findings.pop() {
                assert_eq!(finding.named.key, f.who);
                let event = finding.into_event("a", "h");
                let EventData::Detection(d) = event.data else {
                    panic!("not a finding")
                };
                assert_eq!(d.evidence["process_start_time"], f.who.start);
                assert_eq!(d.evidence["pid"], f.who.pid);
            }
        }
    }

    #[test]
    fn a_new_unreadable_file_counts_only_if_the_original_is_gone() {
        for (remove, findings) in [(true, 1), (false, 0)] {
            let mut f = Fixture::new();
            for i in 0..FILES {
                // Relative, as most tools are called.
                f.open(format!("{i}.txt.enc"), CREATE);
                f.read(f.who, &f.path(&format!("{i}.txt")));
                f.write(f.who, &f.path(&format!("{i}.txt.enc")), &noise());
                if remove {
                    f.unlink(f.path(&format!("{i}.txt")));
                }
            }
            assert_eq!(f.named().0.len(), findings);
        }
    }

    #[test]
    fn a_rename_over_the_original_counts_and_a_first_file_does_not() {
        for (existing, findings) in [(true, 1), (false, 0)] {
            let mut f = Fixture::new();
            for i in 0..FILES {
                let name = if existing {
                    format!("{i}.txt")
                } else {
                    format!("new{i}.txt")
                };
                let (temp, to) = (f.path(&format!("{name}.tmp")), f.path(&name));
                f.open(temp.clone(), CREATE);
                f.write(f.who, &temp, &noise());
                if existing {
                    f.read(f.who, &to);
                }
                f.proof(f.who, NAMES, &temp);
                std::fs::rename(&temp, &to).unwrap();
                f.tracker.record(Record::Rename {
                    who: f.who,
                    old: temp,
                    old_dirfd: AT_FDCWD,
                    new: to,
                    new_dirfd: AT_FDCWD,
                });
            }
            assert_eq!(f.named().0.len(), findings);
        }
    }

    #[test]
    fn a_process_that_is_gone_is_named_without_a_start_time() {
        let mut f = Fixture::new();
        for i in 0..FILES {
            let path = f.path(&format!("{i}.txt"));
            f.open(path.clone(), RDWR);
            f.replace(f.who, &path, &noise());
        }
        let _ = f._child.0.kill();
        let _ = f._child.0.wait();
        assert_eq!(f.found(), 1);
        let EventData::Detection(d) = f.tracker.findings.pop().unwrap().into_event("a", "h").data
        else {
            panic!("not a finding")
        };
        assert!(d.evidence.get("process_start_time").is_none());
        assert_eq!(d.evidence["process_exited"], true);
    }

    /// Someone holds old descriptors of files that a process of root opens. Only
    /// who wrote is to blame, and if both did, nobody is acted on.
    #[test]
    fn whoever_only_opens_is_not_named() {
        for (victim_writes, attacker_maps) in [(false, false), (true, false), (true, true)] {
            let mut f = Fixture::new();
            let attacker = sleeper(&f.dir, None);
            let attacker = (key_of(&attacker), attacker).0;
            for i in 0..FILES {
                let path = f.path(&format!("{i}.txt"));
                f.open(path.clone(), RDWR);
                f.read(f.who, &path);
                if victim_writes {
                    f.write(f.who, &path, b"a line of text\n");
                }
                if attacker_maps {
                    std::fs::write(&path, noise()).unwrap();
                    f.proof(attacker, MAP, &path);
                } else {
                    f.replace(attacker, &path, &noise());
                }
            }
            let (proven, unproven) = f.named();
            assert!(!proven.contains(&f.who), "{victim_writes} {attacker_maps}");
            if victim_writes {
                assert_eq!(proven, []);
            } else {
                assert!(!unproven.contains(&f.who), "the writer is known");
            }
        }
    }

    /// `cron`, `atd` or `su` run by root, with one process of a user per file.
    #[test]
    fn a_parent_of_another_user_is_not_named() {
        // SAFETY: no arguments.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        for proven in [true, false] {
            let mut f = Fixture::new();
            let children: Vec<_> = (0..FILES).map(|_| sleeper(&f.dir, Some(65534))).collect();
            for (i, child) in children.iter().enumerate() {
                let path = f.path(&format!("{i}.txt"));
                let who = key_of(child);
                f.tracker.record(Record::Fork {
                    child: who,
                    parent: f.who,
                });
                f.who = who;
                f.open(path.clone(), RDWR);
                if proven {
                    f.replace(who, &path, &noise());
                } else {
                    std::fs::write(&path, noise()).unwrap();
                }
                f.who = key_of(&f._child);
            }
            let (acted, reported) = f.named();
            assert_eq!((acted, reported), (vec![], vec![]), "{proven}");
        }
    }

    /// A copy or a restore brings its content from elsewhere.
    #[test]
    fn whoever_never_read_the_original_is_not_acted_on() {
        let mut f = Fixture::new();
        for i in 0..FILES {
            let path = f.path(&format!("{i}.txt"));
            f.open(path.clone(), RDWR);
            f.write(f.who, &path, &noise());
        }
        assert_eq!(f.named(), (vec![], vec![f.who]));
    }

    /// The nightly dump, encrypted, under the same names as yesterday.
    #[test]
    fn ciphertext_over_ciphertext_is_no_loss() {
        let mut f = Fixture::new();
        for i in 0..FILES {
            std::fs::write(f.path(&format!("db{i}.sql.gpg")), noise()).unwrap();
        }
        std::thread::sleep(EXISTED + Duration::from_millis(100));
        for i in 0..FILES {
            let path = f.path(&format!("db{i}.sql.gpg"));
            f.open(path.clone(), CREATE);
            f.replace(f.who, &path, &noise());
        }
        assert_eq!(f.found(), 0);
    }

    #[test]
    fn a_document_renamed_first_is_still_one() {
        let mut f = Fixture::new();
        for i in 0..FILES {
            let (old, new) = (
                f.path(&format!("{i}.txt")),
                f.path(&format!("{i}.txt.lock")),
            );
            std::fs::rename(&old, &new).unwrap();
            f.tracker.record(Record::Rename {
                who: f.who,
                old,
                old_dirfd: AT_FDCWD,
                new: new.clone(),
                new_dirfd: AT_FDCWD,
            });
            f.open(new.clone(), RDWR);
            f.replace(f.who, &new, &noise());
        }
        assert_eq!(f.named(), (vec![f.who], vec![]));
    }

    /// Brotli has no signature: its output looks like ciphertext.
    #[test]
    fn precompressed_assets_are_unknown_not_destroyed() {
        for suffix in ["br", "lzma", "Z", "lrz", "sz"] {
            let mut f = Fixture::new();
            for i in 0..FILES {
                let path = f.path(&format!("{i}.txt.{suffix}"));
                f.open(path.clone(), CREATE);
                f.write(f.who, &path, &noise());
                f.read(f.who, &f.path(&format!("{i}.txt")));
                f.unlink(f.path(&format!("{i}.txt")));
            }
            assert_eq!(f.found(), 0, "{suffix}");
        }
    }

    #[test]
    fn renaming_back_and_forth_evicts_nothing() {
        let mut f = Fixture::new();
        let (a, b, kept) = (f.path("0.txt"), f.path("b.txt"), f.path("1.txt"));
        f.open(kept.clone(), RDWR);
        f.open(a.clone(), RDWR);
        for i in 0..3 * MAX_FILES {
            let (old, new) = if i % 2 == 0 { (&a, &b) } else { (&b, &a) };
            std::fs::rename(old, new).unwrap();
            f.tracker.record(Record::Rename {
                who: f.who,
                old: old.clone(),
                old_dirfd: AT_FDCWD,
                new: new.clone(),
                new_dirfd: AT_FDCWD,
            });
        }
        assert_eq!(f.tracker.files.len(), 2);
        assert!(f.tracker.files.contains_key(&(0, PathBuf::from(kept))));
        assert!(f.tracker.order.len() <= 2 * MAX_FILES);
        assert_eq!(
            f.tracker.by_dir.values().map(VecDeque::len).sum::<usize>(),
            2
        );
    }

    #[test]
    fn only_regular_files_are_opened() {
        let f = Fixture::new();
        let (pipe, link) = (f.path("pipe.txt"), f.path("link.txt"));
        nix::unistd::mkfifo(pipe.as_str(), nix::sys::stat::Mode::S_IRWXU).unwrap();
        std::os::unix::fs::symlink(f.path("0.txt"), &link).unwrap();
        let writer = {
            let pipe = pipe.clone();
            std::thread::spawn(move || std::fs::OpenOptions::new().write(true).open(pipe))
        };
        std::thread::sleep(Duration::from_millis(100));
        let open = |path: &str| {
            let (root, path) = (Root::Host, PathBuf::from(path));
            Place { root, path }.open()
        };
        assert!(open(&pipe).is_err() && open(&link).is_err() && open("/dev/null").is_err());
        assert!(open(&f.path("0.txt")).is_ok());
        std::thread::sleep(Duration::from_millis(50));
        assert!(!writer.is_finished(), "a reader appeared");
        let _reader = std::fs::File::open(&pipe).unwrap();
        writer.join().unwrap().unwrap();
    }

    /// A child of another user that holds a lease on each of the files.
    fn lease_holder_of(dir: &Path, names: &[String], uid: u32) -> Child {
        use std::os::unix::process::CommandExt;
        let names: Vec<_> = names
            .iter()
            .map(|n| std::ffi::CString::new(n.as_str()).unwrap())
            .collect();
        let mut command = std::process::Command::new("sleep");
        command.arg("60").current_dir(dir);
        // SAFETY: only async-signal-safe calls; the strings live in the closure.
        unsafe {
            command.pre_exec(move || {
                libc::signal(libc::SIGIO, libc::SIG_IGN);
                // Only now: the way to the folder may be closed to the user.
                if libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for name in &names {
                    let fd = libc::open(name.as_ptr(), libc::O_RDWR);
                    if fd < 0 || libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Child(command.spawn().unwrap())
    }

    /// Any user can take a lease on its files. That delays the look, and is
    /// reported when it does so for several documents.
    #[test]
    fn a_lease_hides_nothing() {
        // SAFETY: no arguments.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let mut f = Fixture::new();
        let names: Vec<_> = (0..FILES).map(|i| format!("{i}.txt")).collect();
        for name in &names {
            let path = f.path(name);
            f.open(path.clone(), RDWR);
            std::fs::write(&path, noise()).unwrap();
            std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
        }
        let holder = lease_holder_of(&f.dir, &names, 65534);
        let start = Instant::now();
        f.tracker.look(start);
        assert_eq!(f.tracker.findings.len(), 0);
        assert!(f.tracker.files.values().all(|w| w.refused.is_some()));
        // Opening a file again does not start the time anew.
        f.open(f.path(&names[0]), RDWR);
        f.tracker.look(start + LEASE_HELD + Duration::from_secs(1));
        let finding = f.tracker.findings.pop().expect("reported while locked");
        assert_eq!(
            (finding.what, finding.named.key),
            (What::Locked, key_of(&holder))
        );
        let EventData::Detection(d) = finding.into_event("a", "h").data else {
            panic!("not a finding")
        };
        assert!(d.evidence.get("process_start_time").is_none());
        assert_eq!(d.evidence["unproven_because"][0], "content_locked");
        assert_eq!(f.tracker.findings.len(), 0, "once");
        drop(holder);
        f.tracker.look(start + Duration::from_secs(60));
        let finding = f.tracker.findings.pop().expect("found after the lease");
        assert_eq!(finding.what, What::Encrypted { proven: false });
    }

    #[test]
    fn a_leased_file_is_tried_until_the_kernel_has_ended_the_lease() {
        let limit = Duration::from_secs(45);
        let (mut at, mut tries) = (Duration::ZERO, Vec::new());
        while let Some(wait) = next_try(at, limit) {
            at += wait;
            tries.push(at.as_millis());
        }
        assert_eq!(tries, [100, 1000, 5000, 46_000, 92_000, 138_000, 184_000]);
    }

    #[test]
    fn the_holder_of_a_lease_is_read_from_the_list_of_locks() {
        let locks = "1: POSIX  ADVISORY  WRITE 9 fe:00:77 0 EOF\n\
                     2: LEASE  ACTIVE    WRITE 10 fe:00:78 0 EOF\n\
                     3: LEASE  BREAKING  READ 11 fe:00:77 0 EOF\n";
        let dev = libc::makedev(0xfe, 0);
        assert_eq!(holder_in(locks, dev, 77), Some(11));
        assert_eq!(holder_in(locks, dev, 79), None);
    }

    #[test]
    fn a_finding_says_why_it_is_not_proven() {
        let mut f = Fixture::new();
        f.tracker.proofs = Proofs::new(None);
        for i in 0..FILES {
            let path = f.path(&format!("{i}.txt"));
            f.open(path.clone(), RDWR);
            std::fs::write(&path, noise()).unwrap();
        }
        assert_eq!(f.found(), 1);
        let event = f.tracker.findings.pop().unwrap().into_event("a", "h");
        let EventData::Detection(d) = event.data else {
            panic!("not a finding")
        };
        assert_eq!(
            d.evidence["unproven_because"],
            serde_json::json!(["writers_not_watched"])
        );
        assert_eq!(d.confidence, 70);
    }

    #[test]
    fn documents_in_shared_memory_are_watched() {
        let mut f = Fixture::new();
        f.open("/dev/shm/a.txt".into(), RDWR);
        f.open("/dev/a.txt".into(), RDWR);
        assert_eq!(f.tracker.files.len(), 1);
    }

    #[test]
    fn state_stays_bounded() {
        let mut f = Fixture::new();
        for i in 0..MAX_FILES + 500 {
            let path = f.path(&format!("d{}/{i}.txt", i % 700));
            f.open(path, CREATE);
        }
        assert!(f.tracker.files.len() <= MAX_FILES);
        assert!(f.tracker.by_dir.len() <= MAX_FILES);
        assert!(f.tracker.folders.len() <= MAX_FOLDERS);
        for i in 0..MAX_PARENTS as i32 + 100 {
            let key = |pid| Key { pid, start: 1 };
            f.tracker.remember_parent(key(i + 10), key(5));
        }
        assert!(f.tracker.parents.len() <= MAX_PARENTS);
    }
}
