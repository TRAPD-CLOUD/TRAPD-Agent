use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use inotify::{EventMask, Inotify, WatchMask};
use tokio::sync::mpsc::Sender;
use tracing::{debug, info, warn};

use crate::collectors::fs_heuristics::{self as heur, CheckThrottle, Coalescer, MassModification};
use crate::collectors::supervisor::{supervise, RestartPolicy};
use crate::collectors::Collector;
use crate::config::AgentConfig;
use crate::schema::{
    AgentEvent, AgentTamperData, DetectionData, EventAction, EventClass, EventData,
    FileActorEvidence, FilesystemEventData, FilesystemOperation, FilesystemSource, IntegrityStatus,
    Severity,
};

// ── Watched path groups ───────────────────────────────────────────────────────

/// Paths monitored for ransomware-style mass writes / high-entropy content.
const RANSOM_WATCH_PATHS: &[&str] = &["/tmp", "/home", "/var/www", "/var/data"];

/// Deletion of files under these paths is flagged as backup sabotage.
const BACKUP_PATHS: &[&str] = &["/backup", "/var/backup", "/var/backups"];

/// Agent-owned config paths — any change is severity: critical.
const AGENT_CONFIG_PATHS: &[&str] = &["/etc/trapd"];

/// Scheduled-job spools outside every other root (issue #222): crontabs and
/// at jobs land here (`/var/spool/cron/{crontabs,atjobs}` on Debian/Ubuntu,
/// `/var/spool/cron` and `/var/spool/at` on RHEL/SUSE). Watched in real time
/// only; absent ones are skipped.
const SCHEDULER_SPOOL_PATHS: &[&str] = &["/var/spool/cron", "/var/spool/at"];

/// Entropy reads (up to 8 MiB each) per path and overall, as on Windows.
const ENTROPY_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const ENTROPY_CHECKS_PER_SEC: usize = 8;

/// Shared world-writable scratch roots. Writes there carry no writer identity
/// and any local user can make them, so they never feed the mass-modification
/// (Critical) indicator.
const SHARED_SCRATCH_PATHS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

const WATCH_MASK: WatchMask = WatchMask::CREATE
    .union(WatchMask::DELETE)
    .union(WatchMask::MODIFY)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO);

// ── Collector struct ──────────────────────────────────────────────────────────

pub struct FilesystemCollector {
    cfg: Arc<RwLock<AgentConfig>>,
}

impl FilesystemCollector {
    pub fn new(cfg: Arc<RwLock<AgentConfig>>) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl Collector for FilesystemCollector {
    fn name(&self) -> &'static str {
        "FilesystemCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let (fs_tx, mut fs_rx) = tokio::sync::mpsc::channel::<AgentEvent>(512);
        // Each sensor is supervised on its own: one that fails is started again
        // and the others go on. Dropping the set stops the supervisors, dropping
        // `fs_rx` ends the threads.
        let mut sensors = tokio::task::JoinSet::new();
        macro_rules! start {
            ($sensor:expr) => {
                sensors.spawn(supervise(
                    $sensor,
                    fs_tx.clone(),
                    agent_id.clone(),
                    hostname.clone(),
                    RestartPolicy::default(),
                    true,
                ))
            };
        }
        start!(HoneytokenFileWatcher);
        start!(RealtimeWatcher {
            cfg: Arc::clone(&self.cfg),
        });
        start!(super::fim::FimCollector::new(Arc::clone(&self.cfg)));
        drop(fs_tx);
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                ev = fs_rx.recv() => match ev {
                    Some(event) => { crate::pipeline::try_emit(&tx, event, "filesystem"); }
                    None => anyhow::bail!("all filesystem sensors stopped"),
                },
            }
        }
    }
}

/// Honeytoken FIM (issue #32, point 1): watch every deployed bait file for
/// tamper (content/attribute change) on a dedicated inotify instance, so a
/// read-then-modify against a token is caught even if the eBPF gate missed
/// it. Deletion/rename tamper is covered with full lineage by the eBPF
/// unlink/rename honeytoken gates, so this layer deliberately alerts only
/// on MODIFY/ATTRIB — that also sidesteps a false positive when the agent
/// itself revokes (deletes) a token.
struct HoneytokenFileWatcher;

#[async_trait]
impl Collector for HoneytokenFileWatcher {
    fn name(&self) -> &'static str {
        "HoneytokenFileWatcher"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        tokio::task::spawn_blocking(move || run_token_fim(tx, agent_id, hostname)).await?
    }
}

/// Real-time change notifications for the FIM paths and the detection roots.
struct RealtimeWatcher {
    cfg: Arc<RwLock<AgentConfig>>,
}

#[async_trait]
impl Collector for RealtimeWatcher {
    fn name(&self) -> &'static str {
        "FilesystemWatcher"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let cfg = Arc::clone(&self.cfg);
        tokio::task::spawn_blocking(move || run_sync(tx, agent_id, hostname, &cfg)).await?
    }
}

// ── Sync thread ───────────────────────────────────────────────────────────────

fn configured_fim_paths(cfg: &RwLock<AgentConfig>) -> Vec<String> {
    cfg.read()
        .unwrap_or_else(|e| e.into_inner())
        .fim_paths
        .clone()
}

/// Why [`watch_roots`] ended without an error.
#[derive(Debug, PartialEq, Eq)]
enum WatchEnd {
    PipelineClosed,
    PathsChanged,
}

fn run_sync(
    tx: tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
    cfg: &RwLock<AgentConfig>,
) -> Result<()> {
    loop {
        let paths = configured_fim_paths(cfg);
        match watch_roots(&tx, &agent_id, &hostname, &paths, cfg)? {
            WatchEnd::PipelineClosed => return Ok(()),
            WatchEnd::PathsChanged => info!("fim_paths changed: arming the new watch roots"),
        }
    }
}

/// Watch `fim_paths` and the fixed roots until the pipeline closes or `cfg`
/// names other paths.
fn watch_roots(
    tx: &tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    fim_paths: &[String],
    cfg: &RwLock<AgentConfig>,
) -> Result<WatchEnd> {
    let mut inotify = match Inotify::init() {
        Ok(i) => i,
        Err(e) => {
            crate::telemetry::coverage::set_collector_failed("FilesystemCollector/inotify", true);
            return Err(e).context("inotify init failed");
        }
    };
    for mark in ["inotify", "inotify-roots"] {
        crate::telemetry::coverage::set_collector_failed(
            &format!("FilesystemCollector/{mark}"),
            false,
        );
    }

    let mut wd_map = WatchMap::new();

    // FIM configuration governs both periodic hashing and real-time
    // notifications; the remaining roots exist only for their named detections.
    let mut all_paths = fim_paths.to_vec();
    all_paths.extend(
        RANSOM_WATCH_PATHS
            .iter()
            .chain(BACKUP_PATHS.iter())
            .chain(AGENT_CONFIG_PATHS.iter())
            .chain(SCHEDULER_SPOOL_PATHS.iter())
            .map(|path| (*path).to_string()),
    );

    // inotify reports only direct children, so every root is watched
    // recursively (bounded per root, so one user-writable tree such as /tmp
    // cannot use up the budget of the others) and new subdirectories are
    // added as they appear.
    let mut trees = WatchTrees::default();
    for path in &all_paths {
        // Skip optional watch roots that don't exist on this host (e.g. /var/www,
        // /backup on a minimal box) quietly — a missing root is not an error and
        // shouldn't spam WARN. Real failures on existing paths still warn.
        if matches!(std::path::Path::new(path).try_exists(), Ok(false)) {
            debug!("FilesystemCollector: watch path {path} absent, skipping");
            continue;
        }
        if let Err(e) = trees.add_tree(&mut inotify, &mut wd_map, path) {
            crate::telemetry::coverage::set_collector_failed(
                "FilesystemCollector/inotify-roots",
                true,
            );
            warn!("FilesystemCollector: cannot watch {path}: {e}");
        }
    }

    // Optional YARA scanner — loads *.yar rules once; inert if none present.
    #[cfg(feature = "yara")]
    let yara_scanner = crate::detection::yara_scanner::YaraScanner::load_from(
        &crate::paths::config_dir().join("rules"),
    );

    // Sliding window for mass-modification (ransomware) detection.
    let mut mod_window = MassModification::default();
    let mut entropy_throttle = CheckThrottle::new(
        ENTROPY_CHECK_INTERVAL,
        ENTROPY_CHECKS_PER_SEC,
        Instant::now(),
    );
    let mut coalescer = Coalescer::default();
    let mut pending = PendingChanges::default();

    let mut last_config_check = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        if tx.is_closed() {
            return Ok(WatchEnd::PipelineClosed);
        }
        if pending.flush(Instant::now(), |ev| send(tx, ev)) {
            return Ok(WatchEnd::PipelineClosed);
        }
        if last_config_check.elapsed() >= CONFIG_CHECK {
            last_config_check = Instant::now();
            if configured_fim_paths(cfg) != fim_paths {
                // Send what still waits for its writer.
                pending.flush(Instant::now() + ATTRIBUTION_WAIT, |ev| send(tx, ev));
                return Ok(WatchEnd::PathsChanged);
            }
        }
        let timeout = pending.wait_ms(Instant::now()).unwrap_or(IDLE_WAIT_MS);
        if !super::agent_protect::wait_readable_for(&inotify, timeout) {
            continue;
        }
        let events = match inotify.read_events(&mut buf) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                crate::telemetry::coverage::set_collector_failed(
                    "FilesystemCollector/inotify",
                    true,
                );
                return Err(e).context("inotify read error");
            }
        };

        for event in events {
            if event.mask.contains(EventMask::Q_OVERFLOW) {
                // inotify reports an overflow, without an exact loss count.
                crate::telemetry::metrics::metrics()
                    .event_dropped(crate::telemetry::DropReason::KernelRingbufferFull);
                continue;
            }
            if event.mask.contains(EventMask::IGNORED) {
                if let Some(gone) = wd_map.remove(&event.wd) {
                    trees.forget(&gone.path);
                }
                continue;
            }
            let dir = match wd_map.get(&event.wd) {
                Some(d) => d,
                None => continue,
            };
            let path = match &event.name {
                Some(name) => format!("{}/{}", dir.path, name.to_string_lossy()),
                None => dir.path.clone(),
            };
            let entry = event
                .name
                .and_then(|name| Some(dir.id?.entry(name.to_str()?)));
            let mask = event.mask;
            if mask.contains(EventMask::ISDIR) && mask.contains(EventMask::MOVED_FROM) {
                trees.remove_subtree(&mut inotify, &mut wd_map, &path);
            }
            if mask.contains(EventMask::ISDIR)
                && mask.intersects(EventMask::CREATE.union(EventMask::MOVED_TO))
            {
                let _ = trees.add_tree(&mut inotify, &mut wd_map, &path);
            }

            // ── Agent-config tampering (severity: critical) ───────────────────
            if is_agent_config_path(&path) {
                let action_str = if mask.contains(EventMask::DELETE)
                    || mask.contains(EventMask::MOVED_FROM)
                {
                    "delete"
                } else if mask.contains(EventMask::CREATE) || mask.contains(EventMask::MOVED_TO) {
                    "create"
                } else {
                    "modify"
                };
                if send(
                    tx,
                    AgentEvent::new(
                        agent_id.to_string(),
                        hostname.to_string(),
                        EventClass::Filesystem,
                        EventAction::AgentTamper,
                        Severity::Critical,
                        EventData::AgentTamper(AgentTamperData {
                            path: path.clone(),
                            action: action_str.to_string(),
                        }),
                    ),
                ) {
                    return Ok(WatchEnd::PipelineClosed);
                }
            }

            // ── Ransomware: Shannon entropy on MODIFY ─────────────────────────
            // Only for ransomware roots, and throttled (once per path per 5 s,
            // 8 reads/s overall) like the Windows planner: each check reads up
            // to 8 MiB on this single inotify thread.
            if mask.contains(EventMask::MODIFY) {
                let now = Instant::now();
                let user_data = is_ransom_path(&path) && !is_user_churn(&path);
                if user_data
                    && !heur::is_compressed_by_nature(&path)
                    && entropy_throttle.allow(&path, now)
                {
                    if let Some(entropy) = heur::file_entropy(&path) {
                        if entropy >= heur::ENTROPY_THRESHOLD
                            && send(
                                tx,
                                heur::high_entropy_event(agent_id, hostname, &path, entropy),
                            )
                        {
                            return Ok(WatchEnd::PipelineClosed);
                        }
                    }
                }

                // Distinct files modified inside the sliding window. Shared
                // world-writable directories (/tmp) are excluded: any local
                // user can write there, the event carries no writer, and a
                // Critical mass-modification indicator can drive automated
                // host isolation.
                if user_data && !is_shared_scratch_path(&path) {
                    if let Some(rate) = mod_window.record(&path, now) {
                        if send(
                            tx,
                            heur::high_write_rate_event(agent_id, hostname, rate as u64),
                        ) {
                            return Ok(WatchEnd::PipelineClosed);
                        }
                    }
                }
            }

            // ── Ransomware: suspicious extension on CREATE / RENAME ───────────
            if (mask.contains(EventMask::MOVED_TO) || mask.contains(EventMask::CREATE))
                && heur::has_ransom_extension(&path)
                && send(
                    tx,
                    heur::suspicious_extension_event(agent_id, hostname, &path),
                )
            {
                return Ok(WatchEnd::PipelineClosed);
            }

            // ── Ransomware: backup directory deletion ─────────────────────────
            if (mask.contains(EventMask::DELETE) || mask.contains(EventMask::MOVED_FROM))
                && is_backup_path(&path)
                && send(tx, heur::backup_deletion_event(agent_id, hostname, &path))
            {
                return Ok(WatchEnd::PipelineClosed);
            }

            // ── YARA: scan newly-created files (feature `yara`) ───────────────
            #[cfg(feature = "yara")]
            if mask.contains(EventMask::CREATE) {
                if let Some((sev, data)) = yara_scanner.scan_file(&path) {
                    if send(
                        tx,
                        AgentEvent::new(
                            agent_id.to_string(),
                            hostname.to_string(),
                            EventClass::Detection,
                            EventAction::Detected,
                            sev,
                            EventData::Detection(Box::new(data)),
                        ),
                    ) {
                        return Ok(WatchEnd::PipelineClosed);
                    }
                }
            }

            // ── Basic inotify event (always emitted) ──────────────────────────
            if let Some(action) = mask_to_action(mask) {
                if let Some(filtered) =
                    suppress_generic_event(&path, &action, &mut coalescer, Instant::now())
                {
                    crate::telemetry::metrics::metrics().fs_event_filtered(filtered);
                    continue;
                }
                let operation = match action {
                    EventAction::Create => FilesystemOperation::Created,
                    EventAction::Modify => FilesystemOperation::Modified,
                    EventAction::Delete => FilesystemOperation::Deleted,
                    _ => unreachable!("mask_to_action only returns filesystem actions"),
                };
                let changed = Changed {
                    entry,
                    // Opening a symbolic link for writing changes what it
                    // leads to, not the link.
                    link: operation == FilesystemOperation::Created
                        && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_symlink()),
                };
                let event = AgentEvent::new(
                    agent_id.to_string(),
                    hostname.to_string(),
                    EventClass::Filesystem,
                    action,
                    Severity::Info,
                    EventData::Filesystem(FilesystemEventData {
                        path,
                        operation,
                        source: FilesystemSource::Realtime,
                        integrity: IntegrityStatus::NotChecked,
                        expected_hash: None,
                        actual_hash: None,
                        size_delta: None,
                        actor: None,
                        actor_evidence: None,
                        change_summary: None,
                        content_kind: None,
                    }),
                );
                if pending.push(event, changed, Instant::now(), |ev| send(tx, ev)) {
                    return Ok(WatchEnd::PipelineClosed);
                }
            }
        }
    }
}

// ── Writer attribution ────────────────────────────────────────────────────────

/// Poll timeout with nothing awaiting attribution (the protect loop's rescan
/// cadence; only used to notice a closed channel).
const IDLE_WAIT_MS: i32 = 5_000;

/// How often the watched paths are compared with the config, at most (an idle
/// loop does it every [`IDLE_WAIT_MS`]).
const CONFIG_CHECK: Duration = Duration::from_secs(1);

/// How long a change notification waits for the eBPF sensor's record of its
/// writer. Both see the same syscall, but on different threads: the ring
/// buffer reader can lag the inotify read by a scheduling slice.
const ATTRIBUTION_WAIT: Duration = Duration::from_millis(150);

/// How far back before the notification a writer stamp may lie: covers a
/// write-open shortly before the write it enables, but not an earlier
/// writer of the same path.
const WRITER_FRESHNESS: Duration = Duration::from_secs(2);

/// Notifications held at most; beyond, the oldest is sent without waiting.
const MAX_PENDING: usize = 1024;

/// What a notification says about its file beyond the path.
#[derive(Default)]
struct Changed {
    /// Directory and name, see [`super::watched_dirs`].
    entry: Option<String>,
    /// It is a symbolic link.
    link: bool,
}

/// Change notifications awaiting their writer, in arrival order. Every
/// notification is held for the full [`ATTRIBUTION_WAIT`], even when a stamp
/// is already cached: that stamp could belong to an earlier writer while the
/// current writer's record is still in flight, and only the complete window
/// shows whether the writer is unambiguous. FIFO, so per-path order is kept.
#[derive(Default)]
struct PendingChanges {
    /// (notification read at, event, its file)
    queue: VecDeque<(Instant, AgentEvent, Changed)>,
}

impl PendingChanges {
    /// Queue `event` and send what is ready. True when the channel closed.
    fn push(
        &mut self,
        event: AgentEvent,
        changed: Changed,
        now: Instant,
        mut send: impl FnMut(AgentEvent) -> bool,
    ) -> bool {
        if self.queue.len() >= MAX_PENDING {
            // Sent before its window closed: the writer is not known to be
            // unique yet, so the notification leaves unattributed.
            if let Some((_, oldest, _)) = self.queue.pop_front() {
                if send(oldest) {
                    return true;
                }
            }
        }
        self.queue.push_back((now, event, changed));
        self.flush(now, send)
    }

    /// Send queued notifications whose wait is over, attributing each to its
    /// writer where that is unambiguous. True when the channel closed.
    fn flush(&mut self, now: Instant, mut send: impl FnMut(AgentEvent) -> bool) -> bool {
        while self
            .queue
            .front()
            .is_some_and(|(seen, ..)| *seen + ATTRIBUTION_WAIT <= now)
        {
            let Some((seen, mut event, changed)) = self.queue.pop_front() else {
                break;
            };
            attach_writer(&mut event, &changed, seen, now);
            if send(event) {
                return true;
            }
        }
        false
    }

    /// Milliseconds until the front notification is due, if any.
    fn wait_ms(&self, now: Instant) -> Option<i32> {
        let (seen, ..) = self.queue.front()?;
        let ms = (*seen + ATTRIBUTION_WAIT)
            .saturating_duration_since(now)
            .as_millis();
        Some(i32::try_from(ms).unwrap_or(i32::MAX).max(1))
    }
}

/// Name the one process the kernel saw perform the notified kind of change on
/// the path around the time inotify reported it. Stamps carry
/// what the kernel recorded with the access (pid, start time, ids and comm):
/// nothing is read from `/proc` afterwards, because the pid may have been
/// reused by then.
fn attach_writer(event: &mut AgentEvent, changed: &Changed, seen: Instant, now: Instant) {
    use crate::detection::file_actor::WriteOp;
    let EventData::Filesystem(d) = &mut event.data else {
        return;
    };
    if d.actor.is_some() {
        return;
    }
    let ops: &[WriteOp] = match d.operation {
        FilesystemOperation::Created if changed.link => &[WriteOp::Rename],
        FilesystemOperation::Created | FilesystemOperation::Modified => {
            &[WriteOp::Open, WriteOp::Rename]
        }
        FilesystemOperation::Deleted => &[WriteOp::Unlink, WriteOp::Rename],
    };
    let from = seen.checked_sub(WRITER_FRESHNESS).unwrap_or(seen);
    let until = now.min(seen + ATTRIBUTION_WAIT);
    let entry = changed.entry.as_deref();
    if let Some(writer) = crate::detection::file_actor::attribute(&d.path, entry, ops, from, until)
    {
        d.actor = Some(writer);
        d.actor_evidence = Some(FileActorEvidence::Kernel);
    }
}

/// Reduce low-value write amplification without touching security detections.
/// Critical persistence/credential paths bypass both filtering and coalescing.
fn suppress_generic_event(
    path: &str,
    action: &EventAction,
    coalescer: &mut Coalescer,
    now: Instant,
) -> Option<heur::FsFiltered> {
    let critical = is_security_critical_path(path);
    let noisy = noisy_class(path);
    let action_key = match action {
        EventAction::Create => "create",
        EventAction::Delete => "delete",
        EventAction::Modify => "modify",
        _ => "other",
    };
    coalescer.suppress(path, action_key, critical, noisy, now)
}

/// Noise class of a low-value path, or `None`. Events on these paths are
/// dropped but counted per class (TRAPD-Agent#399).
fn noisy_class(path: &str) -> Option<&'static str> {
    if path.contains("/__pycache__/") {
        Some("pycache")
    } else if path.contains("/.cache/") {
        Some("user_cache")
    } else if path.ends_with('~') {
        Some("backup")
    } else if path.ends_with(".swp") {
        Some("swap")
    } else if path.ends_with(".tmp") {
        Some("tmp")
    } else {
        None
    }
}

fn is_security_critical_path(path: &str) -> bool {
    matches!(path, "/etc/passwd" | "/etc/shadow" | "/etc/sudoers")
        || path.starts_with("/etc/ssh/")
        || path.contains("/.ssh/authorized_keys")
        || path.starts_with("/etc/systemd/system/")
        || path.starts_with("/usr/lib/systemd/system/")
        || path.starts_with("/etc/cron")
        || path.starts_with("/var/spool/cron/")
        || path.starts_with("/var/spool/at/")
        || path.starts_with("/etc/pam.d/")
        || path.starts_with("/etc/sudoers.d/")
        || path.starts_with("/etc/udev/rules.d/")
        || path == "/etc/ld.so.preload"
        || path.starts_with("/usr/bin/")
        || path.starts_with("/usr/sbin/")
        || path.starts_with("/etc/trapd/")
}

/// Directory depth below a root that is still watched.
const MAX_WATCH_DEPTH: usize = 8;
/// Watches one root's tree may hold.
const MAX_WATCHES_PER_ROOT: usize = 4096;
/// Directory entries one `add_tree` call may enumerate. Bounds time and
/// memory when a user fills one directory with huge numbers of children.
const MAX_ENTRIES_SCANNED_PER_TREE: usize = 65_536;

/// A watched directory. While it is in a [`WatchMap`] it is also known to
/// [`super::watched_dirs`].
struct WatchedDir {
    path: String,
    /// `None` when the file system does not identify it.
    id: Option<super::watched_dirs::DirId>,
}

impl WatchedDir {
    fn new(path: String, id: Option<super::watched_dirs::DirId>) -> Self {
        if let Some(id) = id {
            super::watched_dirs::add(&path, id);
        }
        Self { path, id }
    }
}

impl Drop for WatchedDir {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            super::watched_dirs::remove(&self.path, id);
        }
    }
}

type WatchMap = std::collections::HashMap<inotify::WatchDescriptor, WatchedDir>;

/// Watch the directory at `path` and say which one that is. The watch goes to
/// the opened directory, so both are about the same one even if `path` is being
/// replaced.
fn watch_dir(
    inotify: &mut Inotify,
    path: &str,
) -> std::io::Result<(inotify::WatchDescriptor, Option<super::watched_dirs::DirId>)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path);
    // Files are roots too, and a directory may refuse to be read.
    let Some((dir, id)) = opened
        .ok()
        .and_then(|dir| super::watched_dirs::DirId::of(&dir).map(|id| (dir, id)))
    else {
        return Ok((inotify.watches().add(path, WATCH_MASK)?, None));
    };
    let wd = inotify
        .watches()
        .add(format!("/proc/self/fd/{}", dir.as_raw_fd()), WATCH_MASK)?;
    Ok((wd, Some(id)))
}

/// Bounded recursive inotify watches, accounted per configured root.
#[derive(Default)]
struct WatchTrees {
    /// Root path → watches it holds.
    used: std::collections::HashMap<String, usize>,
    roots: Vec<String>,
}

impl WatchTrees {
    /// The configured root `path` belongs to (longest match).
    fn root_of(&self, path: &str) -> Option<String> {
        self.roots
            .iter()
            .filter(|r| under_root(path, r))
            .max_by_key(|r| r.len())
            .cloned()
    }

    /// A watch on `dir` disappeared: return its slot to the owning root.
    fn forget(&mut self, dir: &str) {
        if let Some(root) = self.root_of(dir) {
            if let Some(n) = self.used.get_mut(&root) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// `dir` left its place (moved away): drop the watches on it and on every
    /// directory below it and return their slots. inotify keeps watches on
    /// moved inodes without sending `IGNORED`, so without this the old paths
    /// would stay mapped and keep consuming the root's budget. If `dir` moved
    /// within a root, the matching `MOVED_TO` re-adds it at its new path.
    fn remove_subtree(&mut self, inotify: &mut Inotify, wd_map: &mut WatchMap, dir: &str) {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let gone: Vec<_> = wd_map
            .iter()
            .filter(|(_, d)| d.path == dir || d.path.starts_with(&prefix))
            .map(|(wd, _)| wd.clone())
            .collect();
        for wd in gone {
            if let Some(gone) = wd_map.remove(&wd) {
                let _ = inotify.watches().remove(wd);
                self.forget(&gone.path);
            }
        }
    }

    /// Watch `dir` and every subdirectory below it (symlinks are not followed),
    /// within the depth limit and the owning root's budget. A path that is not
    /// under a known root becomes a new root.
    fn add_tree(
        &mut self,
        inotify: &mut Inotify,
        wd_map: &mut WatchMap,
        dir: &str,
    ) -> std::io::Result<()> {
        let root = match self.root_of(dir) {
            Some(r) => r,
            None => {
                let r = dir.trim_end_matches('/').to_string();
                let r = if r.is_empty() { "/".to_string() } else { r };
                self.roots.push(r.clone());
                r
            }
        };
        let base_depth = depth_below(&root, dir);
        let mut stack = vec![(dir.to_string(), base_depth)];
        let mut first = true;
        let mut scanned = 0usize;
        'walk: while let Some((d, depth)) = stack.pop() {
            let used = self.used.entry(root.clone()).or_default();
            if *used >= MAX_WATCHES_PER_ROOT {
                crate::telemetry::metrics::metrics().state_capacity_dropped(1);
                break;
            }
            match watch_dir(inotify, &d) {
                Ok((wd, id)) => {
                    // The watch of a directory already watched under another
                    // path: that entry goes first, or it would take the new
                    // one's place in the register with it.
                    let known = wd_map.remove(&wd).is_some();
                    wd_map.insert(wd, WatchedDir::new(d.clone(), id));
                    if !known {
                        *used += 1;
                    }
                }
                Err(e) if first => return Err(e),
                Err(_) => continue,
            }
            first = false;
            if depth >= MAX_WATCH_DEPTH {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            // Pending work never exceeds the slots still free, and the total
            // enumeration is capped, so one wide directory cannot stall the
            // sensor or grow the stack without bound.
            let free =
                MAX_WATCHES_PER_ROOT.saturating_sub(self.used.get(&root).copied().unwrap_or(0));
            for entry in rd.flatten() {
                scanned += 1;
                if scanned > MAX_ENTRIES_SCANNED_PER_TREE {
                    crate::telemetry::metrics::metrics().state_capacity_dropped(1);
                    break 'walk;
                }
                if stack.len() >= free {
                    break;
                }
                // `file_type` does not follow symlinks.
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push((entry.path().to_string_lossy().into_owned(), depth + 1));
                }
            }
        }
        Ok(())
    }
}

/// Number of path components `path` lies below `root`.
fn depth_below(root: &str, path: &str) -> usize {
    path.strip_prefix(root)
        .map(|rest| rest.split('/').filter(|s| !s.is_empty()).count())
        .unwrap_or(0)
}

/// Returns `true` if the receiver was dropped (agent shutting down).
#[inline]
fn send(tx: &tokio::sync::mpsc::Sender<AgentEvent>, event: AgentEvent) -> bool {
    !crate::pipeline::try_emit(tx, event, "filesystem") && tx.is_closed()
}

// ── Honeytoken FIM ──────────────────────────────────────────────────────────

/// How often the token-FIM watcher re-reads the honeytoken register to pick up
/// newly-deployed (or revoked) tokens.
const TOKEN_FIM_RELOAD_SECS: u64 = 15;

/// inotify events that mean a *third party* altered a token in place. We watch
/// only MODIFY/ATTRIB: a deployed bait is never modified by the agent again, so
/// either is a tamper signal. Deletion/rename is left to the eBPF unlink/rename
/// honeytoken gates (which carry full process lineage and exclude the agent).
fn token_fim_mask() -> WatchMask {
    WatchMask::MODIFY.union(WatchMask::ATTRIB)
}

/// Read the on-disk honeytoken register (read-only) and return the token paths.
/// We deliberately parse the file directly rather than going through
/// [`crate::deception::HoneytokenStore`], whose `Drop` re-flushes the registry —
/// a side effect we must not trigger from a read-only poller.
fn current_token_paths() -> Vec<String> {
    let path = crate::deception::registry::registry_path();
    crate::collectors::read_capped(&path, 2 * 1024 * 1024)
        .ok()
        .and_then(|b| {
            serde_json::from_slice::<crate::deception::registry::HoneytokenRegistry>(&b).ok()
        })
        .map(|r| {
            crate::telemetry::metrics::metrics()
                .state_capacity_dropped(r.tokens.len().saturating_sub(512) as u64);
            r.tokens.into_iter().take(512).map(|t| t.path).collect()
        })
        .unwrap_or_default()
}

/// Dedicated watcher that keeps an inotify watch on every deployed honeytoken
/// file and emits a `deception.honeytoken_tamper` detection when one is modified
/// or has its attributes changed. Runs on its own thread for the agent's
/// lifetime, reconciling the watch set from the register every
/// [`TOKEN_FIM_RELOAD_SECS`].
fn run_token_fim(
    tx: tokio::sync::mpsc::Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) -> Result<()> {
    let mut inotify = match Inotify::init() {
        Ok(i) => i,
        Err(e) => {
            crate::telemetry::coverage::set_collector_failed("FilesystemCollector/token-FIM", true);
            return Err(e).context("inotify init failed");
        }
    };
    crate::telemetry::coverage::set_collector_failed("FilesystemCollector/token-FIM", false);

    // wd → token path, and the set of paths currently watched (for reconcile).
    let mut wd_map: std::collections::HashMap<inotify::WatchDescriptor, String> =
        std::collections::HashMap::new();
    let mut watched: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut last_reload = Instant::now()
        .checked_sub(Duration::from_secs(TOKEN_FIM_RELOAD_SECS + 1))
        .unwrap_or_else(Instant::now);

    let mut buf = [0u8; 4096];
    loop {
        if tx.is_closed() {
            return Ok(());
        }
        // ── Reconcile the watch set from the register ────────────────────────
        if last_reload.elapsed() >= Duration::from_secs(TOKEN_FIM_RELOAD_SECS) {
            last_reload = Instant::now();
            let desired: std::collections::HashSet<String> =
                current_token_paths().into_iter().collect();
            for p in desired.difference(&watched.clone()) {
                match inotify.watches().add(p, token_fim_mask()) {
                    Ok(wd) => {
                        wd_map.insert(wd, p.clone());
                        watched.insert(p.clone());
                    }
                    // The token file may not exist yet, or be unreadable — retry
                    // on the next reconcile rather than giving up.
                    Err(e) => {
                        tracing::debug!("token-FIM: cannot watch {p}: {e}");
                    }
                }
            }
            crate::telemetry::coverage::set_collector_failed(
                "FilesystemCollector/token-FIM-roots",
                !desired.is_subset(&watched),
            );
            // Drop watches for paths no longer registered (revoked).
            let stale: std::collections::HashSet<String> =
                watched.difference(&desired).cloned().collect();
            if !stale.is_empty() {
                let to_remove: Vec<inotify::WatchDescriptor> = wd_map
                    .iter()
                    .filter(|(_, v)| stale.contains(*v))
                    .map(|(k, _)| k.clone())
                    .collect();
                for wd in to_remove {
                    let _ = inotify.watches().remove(wd.clone());
                    wd_map.remove(&wd);
                }
                for p in &stale {
                    watched.remove(p);
                }
            }
        }

        // ── Drain any pending events (non-blocking) ──────────────────────────
        match inotify.read_events(&mut buf) {
            Ok(events) => {
                for event in events {
                    if event.mask.contains(EventMask::Q_OVERFLOW) {
                        // inotify reports an overflow, without an exact loss count.
                        crate::telemetry::metrics::metrics()
                            .event_dropped(crate::telemetry::DropReason::KernelRingbufferFull);
                        continue;
                    }
                    // The kernel auto-removes a watch when the file disappears and
                    // delivers IGNORED — forget it so a re-deploy can re-arm.
                    if event.mask.contains(EventMask::IGNORED) {
                        if let Some(p) = wd_map.remove(&event.wd) {
                            watched.remove(&p);
                        }
                        continue;
                    }
                    let Some(path) = wd_map.get(&event.wd).cloned() else {
                        continue;
                    };

                    // An attribute change the agent announced itself (living-decoy upkeep).
                    if event.mask == EventMask::ATTRIB
                        && trapd_detection::self_touch::is_expected(&path)
                    {
                        continue;
                    }

                    let (indicator, technique, tactic) = if event.mask.contains(EventMask::ATTRIB) {
                        ("attribute_change", "T1070.006", "TA0005 Defense Evasion")
                    } else {
                        ("content_modified", "T1565.001", "TA0040 Impact")
                    };

                    if send(
                        &tx,
                        AgentEvent::new(
                            agent_id.clone(),
                            hostname.clone(),
                            EventClass::Detection,
                            EventAction::Detected,
                            Severity::Critical,
                            EventData::Detection(Box::new(DetectionData {
                                rule_id: "deception.honeytoken_tamper".to_string(),
                                title: "Honeytoken file tampered".to_string(),
                                category: "deception".to_string(),
                                mitre_tactic: Some(tactic.to_string()),
                                mitre_technique: Some(technique.to_string()),
                                confidence: 90,
                                subject: path.clone(),
                                detail: format!(
                                "Deployed honeytoken {path} was altered in place ({indicator}); \
                                 the agent never modifies a placed token, so this is tamper."
                            ),
                                evidence: serde_json::json!({
                                    "indicator": indicator,
                                    "inotify_mask": format!("{:?}", event.mask),
                                }),
                                ..Default::default()
                            })),
                        ),
                    ) {
                        return Ok(());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                crate::telemetry::coverage::set_collector_failed(
                    "FilesystemCollector/token-FIM",
                    true,
                );
                return Err(e).context("inotify read error");
            }
        }

        // Poll cadence: tamper is rare, sub-second latency is plenty and keeps
        // the thread near-idle.
        super::agent_protect::wait_readable(&inotify);
    }
}

// ── Path classification helpers ───────────────────────────────────────────────

/// `path` equals `root` or lies below it (directory boundary aware).
fn under_root(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_ransom_path(path: &str) -> bool {
    RANSOM_WATCH_PATHS.iter().any(|r| under_root(path, r))
}

/// Caches, VCS and dependency trees inside user data: constant write churn that
/// is not "user data being modified" (the Linux analogue of the Windows
/// planner's `is_user_noise`). Builds and package managers would otherwise
/// trip the mass-modification indicator now that home trees are watched
/// recursively.
fn is_user_churn(path: &str) -> bool {
    [
        "/.cache/",
        "/.git/",
        "/node_modules/",
        "/__pycache__/",
        "/.npm/",
        "/.cargo/",
        "/.rustup/",
        "/.local/share/Trash/",
    ]
    .iter()
    .any(|m| path.contains(m))
}

fn is_shared_scratch_path(path: &str) -> bool {
    SHARED_SCRATCH_PATHS.iter().any(|r| under_root(path, r))
}

fn is_backup_path(path: &str) -> bool {
    BACKUP_PATHS.iter().any(|&p| path.starts_with(p))
}

fn is_agent_config_path(path: &str) -> bool {
    AGENT_CONFIG_PATHS.iter().any(|&p| path.starts_with(p))
}

fn mask_to_action(mask: EventMask) -> Option<EventAction> {
    if mask.contains(EventMask::CREATE) || mask.contains(EventMask::MOVED_TO) {
        Some(EventAction::Create)
    } else if mask.contains(EventMask::DELETE) || mask.contains(EventMask::MOVED_FROM) {
        Some(EventAction::Delete)
    } else if mask.contains(EventMask::MODIFY) {
        Some(EventAction::Modify)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watch_is_armed_again_when_the_configured_paths_change() {
        let cfg = Arc::new(RwLock::new(AgentConfig {
            fim_paths: Vec::new(),
            ..AgentConfig::default()
        }));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        let watch = |paths: Vec<String>, cfg: Arc<RwLock<AgentConfig>>| {
            let tx = tx.clone();
            std::thread::spawn(move || watch_roots(&tx, "a", "h", &paths, &cfg).unwrap())
        };
        let first = watch(Vec::new(), Arc::clone(&cfg));
        std::thread::sleep(Duration::from_millis(100));
        cfg.write().unwrap().fim_paths = vec!["/etc/trapd-test-missing".into()];
        assert_eq!(first.join().unwrap(), WatchEnd::PathsChanged);
        let second = watch(configured_fim_paths(&cfg), cfg);
        rx.close();
        assert_eq!(second.join().unwrap(), WatchEnd::PipelineClosed);
    }

    /// The supervised sensors and their threads end with the collector, so a
    /// restarted one never runs next to its predecessor.
    #[tokio::test]
    async fn a_cancelled_collector_leaves_no_sensor_behind() {
        let cfg = Arc::new(RwLock::new(AgentConfig {
            fim_enabled: false,
            fim_paths: Vec::new(),
            ..AgentConfig::default()
        }));
        let mut collector = FilesystemCollector::new(Arc::clone(&cfg));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        let task = tokio::spawn(async move { collector.run(tx, "a".into(), "h".into()).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!task.is_finished());
        task.abort();
        let gone = async {
            while rx.recv().await.is_some() {}
            // Every sensor holds the config.
            while Arc::strong_count(&cfg) > 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), gone)
            .await
            .expect("a sensor outlived the collector");
    }

    fn change(path: &str) -> AgentEvent {
        AgentEvent::new(
            "agent".into(),
            "host".into(),
            EventClass::Filesystem,
            EventAction::Create,
            Severity::Info,
            EventData::Filesystem(FilesystemEventData {
                path: path.into(),
                operation: FilesystemOperation::Created,
                source: FilesystemSource::Realtime,
                integrity: IntegrityStatus::NotChecked,
                expected_hash: None,
                actual_hash: None,
                size_delta: None,
                actor: None,
                actor_evidence: None,
                change_summary: None,
                content_kind: None,
            }),
        )
    }

    fn writer_of(ev: &AgentEvent) -> Option<(i32, Option<FileActorEvidence>)> {
        match &ev.data {
            EventData::Filesystem(d) => d.actor.as_ref().map(|a| (a.pid, d.actor_evidence)),
            _ => None,
        }
    }

    fn path_of(ev: &AgentEvent) -> String {
        match &ev.data {
            EventData::Filesystem(d) => d.path.clone(),
            _ => String::new(),
        }
    }

    fn stamp(path: &str, op: crate::detection::file_actor::WriteOp, pid: i32) {
        crate::detection::file_actor::record_op(
            path,
            op,
            Arc::new(crate::schema::ProcessLineage {
                pid,
                process_start_time: None,
                uid: 0,
                gid: 0,
                username: "root".into(),
                comm: "crontab".into(),
                exe: None,
                cmdline: None,
                ancestors: vec![],
            }),
        );
    }

    fn collect(sent: &mut Vec<AgentEvent>) -> impl FnMut(AgentEvent) -> bool + '_ {
        |e| {
            sent.push(e);
            false
        }
    }

    #[test]
    fn notifications_wait_the_full_window_and_keep_order() {
        use crate::detection::file_actor::WriteOp::Open;
        // Unique paths: the stamp cache is process-global.
        let first = "/var/spool/cron/crontabs/t-order-first";
        let second = "/var/spool/cron/crontabs/t-order-second";
        let mut pending = PendingChanges::default();
        let mut sent = Vec::new();
        let t0 = Instant::now();

        // A cached stamp does not release `second` early: an in-flight record
        // of a different writer could still arrive.
        stamp(second, Open, 22);
        assert!(!pending.push(change(first), Changed::default(), t0, collect(&mut sent)));
        assert!(!pending.push(change(second), Changed::default(), t0, collect(&mut sent)));
        stamp(first, Open, 11);
        assert!(!pending.flush(t0 + Duration::from_millis(5), collect(&mut sent)));
        assert!(sent.is_empty());
        assert_eq!(pending.wait_ms(t0), Some(150));

        assert!(!pending.flush(t0 + ATTRIBUTION_WAIT, collect(&mut sent)));
        let got: Vec<_> = sent.iter().map(|e| (path_of(e), writer_of(e))).collect();
        assert_eq!(
            got,
            vec![
                (
                    first.to_string(),
                    Some((11, Some(FileActorEvidence::Kernel)))
                ),
                (
                    second.to_string(),
                    Some((22, Some(FileActorEvidence::Kernel)))
                ),
            ]
        );
        assert_eq!(pending.wait_ms(t0), None);
    }

    #[test]
    fn a_change_is_joined_by_directory_and_name_but_never_through_a_link() {
        use crate::detection::file_actor::WriteOp::{Open, Rename};
        let named = |changed: Changed, path: &str| {
            let mut pending = PendingChanges::default();
            let mut sent = Vec::new();
            let t0 = Instant::now();
            pending.push(change(path), changed, t0, collect(&mut sent));
            pending.flush(t0 + ATTRIBUTION_WAIT, collect(&mut sent));
            writer_of(&sent[0]).map(|(pid, _)| pid)
        };
        let changed = |link| Changed {
            entry: Some("fe:1:2/t-entry".into()),
            link,
        };
        stamp("fe:1:2/t-entry", Open, 31);
        assert_eq!(named(changed(false), "/etc/t-entry"), Some(31));
        assert_eq!(named(Changed::default(), "/etc/t-entry"), None);
        // `ln -s y x; echo > x` writes y. Who created x was not seen.
        assert_eq!(named(changed(true), "/etc/t-entry"), None);
        stamp("fe:1:2/t-entry", Rename, 32);
        assert_eq!(named(changed(true), "/etc/t-entry"), Some(32));
    }

    #[test]
    fn two_writers_in_the_window_leave_the_change_unattributed() {
        use crate::detection::file_actor::WriteOp::Open;
        let path = "/etc/t-two-writers";
        let mut pending = PendingChanges::default();
        let mut sent = Vec::new();
        let t0 = Instant::now();
        // An earlier writer is still cached when the current one's record
        // arrives during the wait: neither is named.
        stamp(path, Open, 1);
        pending.push(change(path), Changed::default(), t0, collect(&mut sent));
        stamp(path, Open, 2);
        pending.flush(t0 + ATTRIBUTION_WAIT, collect(&mut sent));
        assert_eq!(sent.len(), 1);
        assert_eq!(writer_of(&sent[0]), None);
    }

    #[test]
    fn a_stamp_of_another_kind_does_not_explain_the_change() {
        use crate::detection::file_actor::WriteOp::Unlink;
        let path = "/etc/t-wrong-kind";
        let mut pending = PendingChanges::default();
        let mut sent = Vec::new();
        let t0 = Instant::now();
        // A (possibly failed) unlink attempt cannot be the writer of a create.
        stamp(path, Unlink, 7);
        pending.push(change(path), Changed::default(), t0, collect(&mut sent));
        pending.flush(t0 + ATTRIBUTION_WAIT, collect(&mut sent));
        assert_eq!(writer_of(&sent[0]), None);
    }

    #[test]
    fn unattributed_notification_is_sent_after_the_wait() {
        let path = "/etc/t-unattributed";
        let mut pending = PendingChanges::default();
        let mut sent = Vec::new();
        let t0 = Instant::now();
        pending.push(change(path), Changed::default(), t0, collect(&mut sent));
        pending.flush(
            t0 + ATTRIBUTION_WAIT - Duration::from_millis(1),
            collect(&mut sent),
        );
        assert!(sent.is_empty());
        pending.flush(t0 + ATTRIBUTION_WAIT, collect(&mut sent));
        assert_eq!(sent.len(), 1);
        assert_eq!(writer_of(&sent[0]), None);
    }

    #[test]
    fn pending_queue_is_bounded_and_reports_a_closed_channel() {
        let mut pending = PendingChanges::default();
        let mut sent = 0;
        let t0 = Instant::now();
        for i in 0..MAX_PENDING + 3 {
            pending.push(
                change(&format!("/etc/t-bound-{i}")),
                Changed::default(),
                t0,
                |_| {
                    sent += 1;
                    false
                },
            );
        }
        assert_eq!(pending.queue.len(), MAX_PENDING);
        assert_eq!(sent, 3);
        assert!(pending.flush(t0 + ATTRIBUTION_WAIT, |_| true));
    }

    #[test]
    fn f89_watches_are_recursive_and_follow_new_directories() {
        let root = std::env::temp_dir().join(format!("trapd-fs-f89-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("alice/docs")).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        let mut inotify = Inotify::init().unwrap();
        let mut wd_map = std::collections::HashMap::new();
        let mut trees = WatchTrees::default();
        trees.add_tree(&mut inotify, &mut wd_map, &root_s).unwrap();
        assert_eq!(wd_map.len(), 3, "root, alice, alice/docs");
        // A directory created later is added under the same root budget.
        let newdir = root.join("alice/docs/new");
        std::fs::create_dir(&newdir).unwrap();
        trees
            .add_tree(&mut inotify, &mut wd_map, &newdir.to_string_lossy())
            .unwrap();
        assert_eq!(wd_map.len(), 4);
        assert_eq!(trees.roots.len(), 1);
        assert_eq!(trees.used[&root_s], 4);
        assert_eq!(depth_below(&root_s, &newdir.to_string_lossy()), 3);
        trees.forget(&newdir.to_string_lossy());
        assert_eq!(trees.used[&root_s], 3, "a removed watch frees its slot");
        // Moving a subtree away retires its watches and frees their slots.
        let alice = root.join("alice").to_string_lossy().into_owned();
        let nd = newdir.to_string_lossy().into_owned();
        wd_map.retain(|_, d| d.path != nd);
        trees.remove_subtree(&mut inotify, &mut wd_map, &alice);
        assert_eq!(wd_map.len(), 1, "only the root stays watched");
        assert_eq!(trees.used[&root_s], 1);
        assert!(is_user_churn("/home/a/proj/node_modules/x/index.js"));
        assert!(!is_user_churn("/home/a/Documents/report.docx"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wide_directory_enumeration_is_bounded() {
        let root = std::env::temp_dir().join(format!("trapd-fs-wide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for i in 0..(MAX_WATCHES_PER_ROOT + 50) {
            std::fs::create_dir_all(root.join(format!("d{i}"))).unwrap();
        }
        let root_s = root.to_string_lossy().into_owned();
        let mut inotify = Inotify::init().unwrap();
        let mut wd_map = std::collections::HashMap::new();
        let mut trees = WatchTrees::default();
        trees.add_tree(&mut inotify, &mut wd_map, &root_s).unwrap();
        assert!(trees.used[&root_s] <= MAX_WATCHES_PER_ROOT);
        assert!(wd_map.len() <= MAX_WATCHES_PER_ROOT);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn f10_shared_scratch_never_feeds_mass_modification() {
        assert!(is_shared_scratch_path("/tmp/a"));
        assert!(is_shared_scratch_path("/tmp"));
        assert!(!is_shared_scratch_path("/tmpfoo/a"));
        assert!(!is_shared_scratch_path("/home/alice/doc.txt"));
    }

    #[test]
    fn f80_entropy_only_for_ransom_roots_and_throttled() {
        assert!(is_ransom_path("/home/alice/doc.txt"));
        assert!(!is_ransom_path("/etc/passwd"));
        assert!(!is_ransom_path("/homework/x"));
        let t0 = Instant::now();
        let mut th = CheckThrottle::new(ENTROPY_CHECK_INTERVAL, ENTROPY_CHECKS_PER_SEC, t0);
        assert!(th.allow("/tmp/a", t0));
        assert!(!th.allow("/tmp/a", t0), "same path within the interval");
        let allowed = (0..100)
            .filter(|i| th.allow(&format!("/tmp/f{i}"), t0))
            .count();
        assert_eq!(allowed, ENTROPY_CHECKS_PER_SEC - 1, "global reads/s cap");
    }

    #[test]
    fn repetitive_generic_events_are_coalesced() {
        let now = Instant::now();
        let mut recent = Coalescer::default();
        assert!(suppress_generic_event(
            "/tmp/trapd-detection-test",
            &EventAction::Modify,
            &mut recent,
            now
        )
        .is_none());
        assert!(suppress_generic_event(
            "/tmp/trapd-detection-test",
            &EventAction::Modify,
            &mut recent,
            now + Duration::from_millis(10)
        )
        .is_some());
        assert!(suppress_generic_event(
            "/tmp/trapd-detection-test",
            &EventAction::Modify,
            &mut recent,
            now + heur::GENERIC_COALESCE_WINDOW
        )
        .is_none());
    }

    #[test]
    fn scheduler_spools_are_watch_roots() {
        // Not below /etc or any other root, so they need their own (#222).
        for spool in SCHEDULER_SPOOL_PATHS {
            assert!(!RANSOM_WATCH_PATHS
                .iter()
                .chain(BACKUP_PATHS)
                .chain(AGENT_CONFIG_PATHS)
                .any(|r| under_root(spool, r)));
            assert!(is_security_critical_path(&format!("{spool}/x")));
        }
    }

    #[test]
    fn critical_paths_are_never_coalesced_or_ignored() {
        let now = Instant::now();
        let mut recent = Coalescer::default();
        for path in [
            "/etc/shadow",
            "/etc/ssh/sshd_config",
            "/home/alice/.ssh/authorized_keys",
            "/etc/systemd/system/persist.service",
            "/var/spool/cron/root",
            "/var/spool/cron/atjobs/a0000101b3c4d5",
            "/var/spool/at/a0000101b3c4d5",
            "/etc/pam.d/common-auth",
            "/etc/sudoers.d/90-backdoor",
            "/etc/udev/rules.d/99-persist.rules",
            "/etc/ld.so.preload",
            "/usr/bin/sudo",
        ] {
            assert!(suppress_generic_event(path, &EventAction::Modify, &mut recent, now).is_none());
            assert!(suppress_generic_event(path, &EventAction::Modify, &mut recent, now).is_none());
        }
    }

    #[test]
    fn noisy_drops_report_their_path_class() {
        // TRAPD-Agent#399: staging locations are still filtered, but every
        // drop names its class so the loss can be counted.
        let mut recent = Coalescer::default();
        let now = Instant::now();
        for (path, class) in [
            ("/home/a/.cache/pip/x.whl", "user_cache"),
            ("/srv/app/__pycache__/m.pyc", "pycache"),
            ("/tmp/payload.tmp", "tmp"),
            ("/tmp/.notes.swp", "swap"),
            ("/home/a/notes~", "backup"),
        ] {
            assert_eq!(
                suppress_generic_event(path, &EventAction::Create, &mut recent, now),
                Some(heur::FsFiltered {
                    reason: "noisy",
                    class,
                    action: "create"
                }),
                "{path}"
            );
        }
        // Not a noise class: forwarded.
        assert!(suppress_generic_event(
            "/tmp/payload.part",
            &EventAction::Create,
            &mut recent,
            now
        )
        .is_none());
    }

    #[test]
    fn cache_and_editor_artifacts_are_suppressed() {
        let mut recent = Coalescer::default();
        let now = Instant::now();
        for path in ["/home/a/.cache/x", "/tmp/a.swp", "/tmp/a.tmp", "/tmp/a~"] {
            assert!(suppress_generic_event(path, &EventAction::Modify, &mut recent, now).is_some());
        }
    }
}
