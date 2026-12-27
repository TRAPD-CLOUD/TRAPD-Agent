//! Generic Linux log collector.
//!
//! Architecture (one pipeline, many sources — never a per-product collector):
//!
//! ```text
//! LogSource → Reader → Framing / Multiline → Parser → Normalizer → Canonical Event
//! ```
//!
//! Readers: file (inode + rotation + truncation + glob), systemd journal,
//! syslog UDP/unix. Parsers: json, syslog, nginx, apache, postgres, mysql,
//! docker, sshd, sudo, auditd, kv, cef, auto. Offsets persist across
//! restarts; floods are rate-limited with a named drop reason; a full
//! pipeline channel blocks the *log* reader (correct backpressure — logs
//! are not a kernel ring buffer) without stalling eBPF collectors.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::mpsc::Sender;
use tracing::{debug, info, warn};

use crate::collectors::Collector;
use crate::config::{AgentConfig, LogSourceConfig, SourceKind};
use crate::schema::AgentEvent;
use crate::telemetry::{coverage::SourceCoverage, metrics::metrics, DropReason};

mod catalogue;
mod checkpoint;
mod framing;
mod journal;
mod normalize;
mod parser;
mod reader;
mod syslog;

use checkpoint::{file_key, journal_key, CheckpointStore, JournalCheckpoint};
use framing::{AuditAggregator, MultilineAggregator, W3cAggregator};
use reader::{expand_paths, FileTail, RateLimiter};

/// Debounce for the on-disk offset file.
const CHECKPOINT_FLUSH: Duration = Duration::from_secs(1);
/// File-tail poll interval. Rotation/truncation are detected on the same
/// cadence; 250 ms is well inside a security-relevant window and does not
/// depend on inotify (which is unavailable on NFS and some containers).
const FILE_POLL: Duration = Duration::from_millis(250);
/// How often globs are re-expanded (new files matching `*.log`).
const GLOB_REFRESH: Duration = Duration::from_secs(15);
/// How often the supervisor re-reads signed config and (re)arms sources.
const SOURCE_SUPERVISE: Duration = Duration::from_secs(15);
/// Back-off before restarting a source that exited (missing journalctl, …).
const SOURCE_COOLDOWN: Duration = Duration::from_secs(30);

pub struct LogCollector {
    cfg: Arc<std::sync::RwLock<AgentConfig>>,
}

impl LogCollector {
    pub fn new(cfg: Arc<std::sync::RwLock<AgentConfig>>) -> Self {
        Self { cfg }
    }
}

impl Default for LogCollector {
    fn default() -> Self {
        Self {
            cfg: Arc::new(std::sync::RwLock::new(AgentConfig::default())),
        }
    }
}

/// What one `run()` started. A task handle that is only dropped leaves its task
/// running, and a restarted collector would then read every source twice.
struct Running {
    sources: HashMap<String, tokio::task::JoinHandle<()>>,
    flush: tokio::task::JoinHandle<()>,
    store: Arc<Mutex<CheckpointStore>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        for source in self.sources.values() {
            source.abort();
        }
        self.flush.abort();
        if let Ok(mut s) = self.store.lock() {
            s.flush(Duration::ZERO, true);
        }
    }
}

#[async_trait]
impl Collector for LogCollector {
    fn name(&self) -> &'static str {
        "LogCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let cp_path = crate::paths::state_dir().join("log_offsets.json");
        let store = Arc::new(Mutex::new(CheckpointStore::load(cp_path)));

        let store_flush = Arc::clone(&store);
        let flush_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(CHECKPOINT_FLUSH);
            loop {
                tick.tick().await;
                if let Ok(mut s) = store_flush.lock() {
                    s.flush(CHECKPOINT_FLUSH, false);
                }
            }
        });

        // Supervisor: signed-config updates can add/remove sources without
        // restarting the agent. File tails themselves never exit; journal/
        // syslog tasks that die are retried after SOURCE_COOLDOWN.
        let mut running = Running {
            sources: HashMap::new(),
            flush: flush_task,
            store: Arc::clone(&store),
        };
        let tasks = &mut running.sources;
        let mut cooldown: HashMap<String, Instant> = HashMap::new();
        let mut retry_coverage = SourceCoverage::new("LogCollector/source-retry".into());
        info!("LogCollector starting");

        loop {
            if tx.is_closed() {
                break;
            }

            let sources = {
                let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner());
                crate::telemetry::detectors::set_policy_enabled("LogCollector", cfg.logs_enabled);
                catalogue::resolve(&cfg)
            };
            let desired: HashSet<String> = sources.iter().map(|s| s.name.clone()).collect();

            cooldown.retain(|name, _| desired.contains(name));
            let stale: Vec<String> = tasks
                .keys()
                .filter(|n| !desired.contains(*n))
                .cloned()
                .collect();
            for name in stale {
                if let Some(h) = tasks.remove(&name) {
                    h.abort();
                    let _ = h.await;
                    info!(source = %name, "log source disarmed");
                }
            }

            for src in sources {
                if tasks.contains_key(&src.name) {
                    continue;
                }
                if cooldown
                    .get(&src.name)
                    .is_some_and(|t| t.elapsed() < SOURCE_COOLDOWN)
                {
                    continue;
                }
                let name = src.name.clone();
                cooldown.remove(&name);
                info!(
                    source = %name,
                    kind = src.kind().as_str(),
                    "log source armed"
                );
                let tx = tx.clone();
                let store = Arc::clone(&store);
                let agent_id = agent_id.clone();
                let hostname = hostname.clone();
                tasks.insert(
                    name,
                    tokio::spawn(async move {
                        run_source(src, tx, store, agent_id, hostname).await;
                    }),
                );
            }

            let finished: Vec<String> = tasks
                .iter()
                .filter(|(_, h)| h.is_finished())
                .map(|(n, _)| n.clone())
                .collect();
            for name in finished {
                if let Some(h) = tasks.remove(&name) {
                    let _ = h.await;
                    cooldown.insert(name.clone(), Instant::now());
                    warn!(source = %name, "log source exited — retry after cooldown");
                }
            }

            retry_coverage.set_failed(!cooldown.is_empty());

            tokio::select! {
                _ = tx.closed() => break,
                _ = tokio::time::sleep(SOURCE_SUPERVISE) => {}
            }
        }

        Ok(())
    }
}

async fn run_source(
    src: LogSourceConfig,
    tx: Sender<AgentEvent>,
    store: Arc<Mutex<CheckpointStore>>,
    agent_id: String,
    hostname: String,
) {
    match src.kind() {
        SourceKind::File => run_file_source(src, tx, store, agent_id, hostname).await,
        SourceKind::Journal => run_journal_source(src, tx, store, agent_id, hostname).await,
        SourceKind::Syslog => run_syslog_source(src, tx, store, agent_id, hostname).await,
    }
}

/// The committed cursor stays before all physical/logical data that only
/// exists in memory. A restart replays it instead of silently skipping it.
struct FileWatch {
    tail: FileTail,
    framer: SourceFramer,
    pending_start: Option<checkpoint::FileCheckpoint>,
    pending_end: Option<checkpoint::FileCheckpoint>,
}

async fn run_file_source(
    src: LogSourceConfig,
    tx: Sender<AgentEvent>,
    store: Arc<Mutex<CheckpointStore>>,
    agent_id: String,
    hostname: String,
) {
    let mut coverage = SourceCoverage::new(format!("log:{}", src.name));
    const MAX_TAILS: usize = 8;
    let mut watches: Vec<FileWatch> = Vec::new();
    let mut limiter = RateLimiter::new(src.max_eps);
    // `None`: refresh at once. `now - GLOB_REFRESH` would panic when the agent
    // starts within 15 s of boot (`Instant` counts from boot on Linux).
    let mut last_glob: Option<std::time::Instant> = None;
    let mut ticker = tokio::time::interval(FILE_POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if tx.is_closed() {
            return;
        }
        ticker.tick().await;

        if last_glob.is_none_or(|t| t.elapsed() >= GLOB_REFRESH) {
            last_glob = Some(std::time::Instant::now());
            let paths = expand_paths(&src.path, &src.exclude);
            watches.retain(|w| {
                !w.tail.can_retire() || paths.contains(&w.tail.path) || w.framer.has_pending()
            });
            let mut refused = 0;
            for p in paths {
                if !watches.iter().any(|w| w.tail.path == p) {
                    if watches.len() == MAX_TAILS {
                        refused += 1;
                        continue;
                    }
                    let key = file_key(&src.name, &p.to_string_lossy());
                    let cp = store.lock().ok().and_then(|s| s.get_file(&key).cloned());
                    info!(source = %src.name, path = %p.display(), "file tail armed");
                    watches.push(FileWatch {
                        tail: FileTail::new(&src, p, cp.as_ref()),
                        framer: SourceFramer::new(&src),
                        pending_start: None,
                        pending_end: None,
                    });
                }
            }
            metrics().state_capacity_dropped(refused);
        }

        let mut poll_failed = false;
        let mut i = 0;
        while i < watches.len() {
            let records = match watches[i].tail.poll() {
                Ok(r) => r,
                Err(e) => {
                    poll_failed = true;
                    coverage.set_failed(true);
                    debug!(source = %src.name, path = %watches[i].tail.path.display(), error = %e, "file poll");
                    i += 1;
                    continue;
                }
            };
            let path = watches[i].tail.path.clone();
            let path_s = path.to_string_lossy().into_owned();
            for rec in records {
                // A logical record cannot span two file generations. Release
                // the old record before accepting a line from a new inode.
                if watches[i].pending_start.as_ref().is_some_and(|cp| {
                    cp.inode != rec.inode
                        || cp.dev != rec.checkpoint.dev
                        || watches[i]
                            .pending_end
                            .as_ref()
                            .is_some_and(|end| rec.start_offset < end.offset)
                }) {
                    if let (Some(logical), Some(cp)) =
                        (watches[i].framer.flush(), watches[i].pending_end.take())
                    {
                        if !emit_one(
                            &src,
                            &logical,
                            normalize::EmitMeta {
                                source_path: &path_s,
                                offset: Some(cp.offset),
                                inode: Some(cp.inode),
                                truncated: false,
                                original_len: 0,
                            },
                            &tx,
                            &agent_id,
                            &hostname,
                            &mut limiter,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    watches[i].pending_start = None;
                }
                let previous_end = watches[i].pending_end.clone();
                if let (SourceFramer::W3c(w), Some(fields)) =
                    (&mut watches[i].framer, rec.w3c_fields)
                {
                    w.restore_fields(fields);
                }
                let logical_records = watches[i].framer.push(&rec.line.as_str());
                let pending = watches[i].framer.has_pending();
                let count = logical_records.len();
                for (index, logical) in logical_records.into_iter().enumerate() {
                    let completed_previous =
                        previous_end.is_some() && (pending || index + 1 < count);
                    let cp = if completed_previous {
                        previous_end.as_ref().unwrap()
                    } else {
                        &rec.checkpoint
                    };
                    if !emit_one(
                        &src,
                        &logical,
                        normalize::EmitMeta {
                            source_path: &path_s,
                            offset: Some(cp.offset),
                            inode: Some(cp.inode),
                            truncated: rec.line.truncated,
                            original_len: rec.line.original_len,
                        },
                        &tx,
                        &agent_id,
                        &hostname,
                        &mut limiter,
                    )
                    .await
                    {
                        return;
                    }
                }
                if pending {
                    if watches[i].pending_start.is_none() || count > 0 {
                        let mut start = rec.checkpoint.clone();
                        start.offset = rec.start_offset;
                        watches[i].pending_start = Some(start);
                    }
                    watches[i].pending_end = Some(rec.checkpoint);
                } else {
                    watches[i].pending_start = None;
                    watches[i].pending_end = None;
                }
            }
            // Rotation/truncation may lead into an empty file, producing no
            // TailedLine that could carry the generation change. Flush the
            // old logical buffer against its original identity in that case.
            let tail_cp = watches[i].tail.checkpoint();
            let changed = watches[i]
                .pending_end
                .as_ref()
                .zip(tail_cp.as_ref())
                .is_some_and(|(old, current)| {
                    old.dev != current.dev
                        || old.inode != current.inode
                        || current.offset < old.offset
                });
            if changed {
                if let (Some(logical), Some(cp)) =
                    (watches[i].framer.flush(), watches[i].pending_end.take())
                {
                    if !emit_one(
                        &src,
                        &logical,
                        normalize::EmitMeta {
                            source_path: &path_s,
                            offset: Some(cp.offset),
                            inode: Some(cp.inode),
                            truncated: false,
                            original_len: 0,
                        },
                        &tx,
                        &agent_id,
                        &hostname,
                        &mut limiter,
                    )
                    .await
                    {
                        return;
                    }
                }
                watches[i].pending_start = None;
            }
            while let Some(logical) = watches[i].framer.poll_timeout() {
                let cp = watches[i]
                    .pending_end
                    .take()
                    .or_else(|| watches[i].tail.checkpoint());
                if !emit_one(
                    &src,
                    &logical,
                    normalize::EmitMeta {
                        source_path: &path_s,
                        offset: cp.as_ref().map(|c| c.offset),
                        inode: cp.as_ref().map(|c| c.inode),
                        truncated: false,
                        original_len: 0,
                    },
                    &tx,
                    &agent_id,
                    &hostname,
                    &mut limiter,
                )
                .await
                {
                    return;
                }
                watches[i].pending_start = None;
            }
            let cp = watches[i]
                .pending_start
                .clone()
                .or_else(|| watches[i].tail.checkpoint());
            if let Some(cp) = cp {
                if let Ok(mut s) = store.lock() {
                    s.put_file(file_key(&src.name, &path.to_string_lossy()), cp);
                }
            }
            i += 1;
        }
        coverage.set_failed(poll_failed);
    }
}

async fn run_journal_source(
    src: LogSourceConfig,
    tx: Sender<AgentEvent>,
    store: Arc<Mutex<CheckpointStore>>,
    agent_id: String,
    hostname: String,
) {
    let key = journal_key(&src.name);
    let cursor = store.lock().ok().and_then(|s| s.get_journal(&key).cloned());
    let Some(mut tail) = journal::JournalTail::spawn(&src, cursor.as_ref()).await else {
        return;
    };
    let mut limiter = RateLimiter::new(src.max_eps);
    while let Some((mut parsed, cursor)) = tail.next_record().await {
        if tx.is_closed() {
            break;
        }
        // Product parser on the MESSAGE (sshd/sudo/json/…).
        if !src.parser.eq_ignore_ascii_case("raw") && !src.parser.eq_ignore_ascii_case("none") {
            let inner = parser::parse(&src.parser, &parsed.message);
            overlay_parsed(&mut parsed, inner);
        }
        if !limiter.allow() {
            metrics().event_dropped(DropReason::RateLimitApplied);
            continue;
        }
        let ev = normalize::to_event(
            &agent_id,
            &hostname,
            &src,
            parsed,
            normalize::EmitMeta {
                source_path: src.units.first().map(String::as_str).unwrap_or("journal"),
                offset: None,
                inode: None,
                truncated: false,
                original_len: 0,
            },
        );
        if tx.send(ev).await.is_err() {
            break;
        }
        if !cursor.is_empty() {
            if let Ok(mut s) = store.lock() {
                s.put_journal(
                    key.clone(),
                    JournalCheckpoint {
                        source: src.name.clone(),
                        cursor,
                        updated_at: Utc::now(),
                    },
                );
            }
        }
    }
    if tail.finish().await && cursor.is_some() {
        metrics().event_dropped(DropReason::InternalError);
        if let Ok(mut store) = store.lock() {
            store.forget_journal(&key);
            store.flush(Duration::ZERO, true);
        }
    }
}

async fn run_syslog_source(
    src: LogSourceConfig,
    tx: Sender<AgentEvent>,
    _store: Arc<Mutex<CheckpointStore>>,
    agent_id: String,
    hostname: String,
) {
    let Some(sock) = syslog::SyslogListen::bind(&src).await else {
        return;
    };
    let mut limiter = RateLimiter::new(src.max_eps);
    let mut coverage = SourceCoverage::new(format!("log:{}", src.name));
    // Reserve one sentinel byte to distinguish a complete datagram at the
    // limit from a truncated one.
    let mut buf = vec![0u8; src.max_line_bytes.max(2048).saturating_add(1)];
    loop {
        let n = match sock.recv_record(&mut buf, metrics()).await {
            Ok(Some(n)) => n,
            Ok(None) => {
                coverage.set_failed(false);
                continue;
            }
            Err(e) => {
                coverage.set_failed(true);
                warn!(source = %src.name, error = %e, "syslog recv failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if tx.is_closed() {
            return;
        }
        coverage.set_failed(false);
        let raw = String::from_utf8_lossy(&buf[..n]);
        if !emit_one(
            &src,
            raw.trim_end(),
            normalize::EmitMeta {
                source_path: &src.path,
                offset: None,
                inode: None,
                truncated: false,
                original_len: n,
            },
            &tx,
            &agent_id,
            &hostname,
            &mut limiter,
        )
        .await
        {
            return;
        }
    }
}

fn overlay_parsed(dst: &mut parser::ParsedLog, src: parser::ParsedLog) {
    if src.category != "application" && src.category != "syslog" {
        dst.category = src.category;
    }
    if dst.username.is_none() {
        dst.username = src.username;
    }
    if dst.severity_hint.is_none() {
        dst.severity_hint = src.severity_hint;
    }
    if dst.mitre_tactic.is_none() {
        dst.mitre_tactic = src.mitre_tactic;
        dst.mitre_technique = src.mitre_technique;
    }
    for (k, v) in src.fields {
        dst.fields.entry(k).or_insert(v);
    }
}

async fn emit_one(
    src: &LogSourceConfig,
    raw: &str,
    meta: normalize::EmitMeta<'_>,
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    limiter: &mut RateLimiter,
) -> bool {
    if raw.is_empty() {
        return true;
    }
    if !limiter.allow() {
        metrics().event_dropped(DropReason::RateLimitApplied);
        return true;
    }
    let parsed = parser::parse(&src.parser, raw);
    let ev = normalize::to_event(agent_id, hostname, src, parsed, meta);
    tx.send(ev).await.is_ok()
}

/// Per-source logical-record assembler.
enum SourceFramer {
    Pass,
    Multiline(MultilineAggregator),
    Audit(AuditAggregator),
    W3c(W3cAggregator),
}

impl SourceFramer {
    fn new(src: &LogSourceConfig) -> Self {
        if src.parser.eq_ignore_ascii_case("auditd") || src.parser.eq_ignore_ascii_case("audit") {
            return Self::Audit(AuditAggregator::new(
                src.multiline.as_ref().map(|m| m.max_lines).unwrap_or(64),
            ));
        }
        if matches!(
            src.parser.to_ascii_lowercase().as_str(),
            "iis" | "iis_w3c" | "w3c"
        ) {
            return Self::W3c(W3cAggregator::default());
        }
        if let Some(ml) = &src.multiline {
            return Self::Multiline(MultilineAggregator::new(ml));
        }
        Self::Pass
    }

    fn push(&mut self, line: &str) -> Vec<String> {
        match self {
            Self::Pass => vec![line.to_string()],
            Self::Multiline(m) => m.push(line).into_iter().collect(),
            Self::Audit(a) => a.push(line),
            Self::W3c(w) => w.push(line),
        }
    }

    fn has_pending(&self) -> bool {
        match self {
            Self::Pass => false,
            Self::Multiline(m) => m.has_pending(),
            Self::Audit(a) => a.has_pending(),
            Self::W3c(_) => false,
        }
    }

    fn flush(&mut self) -> Option<String> {
        match self {
            Self::Pass => None,
            Self::Multiline(m) => m.flush(),
            Self::Audit(a) => a.flush(),
            Self::W3c(w) => w.flush(),
        }
    }

    fn poll_timeout(&mut self) -> Option<String> {
        match self {
            Self::Multiline(m) => m.poll_timeout(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventAction, EventClass, EventData};

    /// A source task that outlived its collector would report every line a
    /// second time next to the restarted one.
    #[tokio::test]
    async fn the_sources_end_with_the_collector() {
        let path =
            std::env::temp_dir().join(format!("trapd_log_owner_{}.log", uuid::Uuid::new_v4()));
        std::fs::write(&path, "one line\n").unwrap();
        let cfg = AgentConfig {
            logs_enabled: true,
            logs: vec![
                LogSourceConfig::file("owner-test", &path.to_string_lossy(), "raw")
                    .read_from_beginning(),
            ],
            ..AgentConfig::default()
        };
        let mut collector = LogCollector::new(Arc::new(std::sync::RwLock::new(cfg)));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move { collector.run(tx, "a".into(), "h".into()).await });
        let line = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
        assert!(line.unwrap().is_some());
        task.abort();
        // `None` only once every sender is gone.
        let end = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
        assert!(end.expect("a source task is still running").is_none());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn iis_resume_restores_custom_fields_at_the_checkpoint() {
        for header in [
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query s-port cs-username s-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n",
            "#Fields: date time c-ip s-ip cs-method cs-uri-stem sc-status\n",
        ] {
            let dir = std::env::temp_dir().join(format!("trapd_iis_resume_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("iis.log");
            std::fs::write(&path, header).unwrap();
            let src = LogSourceConfig::file("iis", &path.to_string_lossy(), "iis").read_from_beginning();
            let mut previous = FileTail::new(&src, path.clone(), None);
            previous.poll().unwrap();
            let cp = previous.checkpoint().unwrap();
            drop(previous);
            let line = if header.split_whitespace().count() == 16 {
                "2026-10-08 12:00:01 203.0.113.9 GET /a - 443 - 10.0.0.5 curl/8 - 200 0 0 12\n"
            } else {
                "2026-10-08 12:00:01 203.0.113.9 10.0.0.5 GET /a 200\n"
            };
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(line.as_bytes()).unwrap();
            let store = Arc::new(Mutex::new(CheckpointStore::load(dir.join("cp.json"))));
            store.lock().unwrap().put_file(file_key(&src.name, &path.to_string_lossy()), cp);
            let (tx, mut rx) = tokio::sync::mpsc::channel(16);
            let task = tokio::spawn(run_file_source(src, tx, store, "a".into(), "h".into()));
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
            task.abort();
            let _ = task.await;
            let EventData::Log(log) = event.data else { panic!("expected log") };
            assert_eq!(log.fields["remote_addr"], "203.0.113.9", "resume must keep the custom client IP column");
            assert_eq!(log.fields["server_ip"], "10.0.0.5");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn file_generation_change_flushes_pending_audit_into_empty_file() {
        for copytruncate in [false, true] {
            let dir = std::env::temp_dir()
                .join(format!("trapd_audit_generation_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("audit.log");
            let first = "type=SYSCALL msg=audit(1.0:9): syscall=59 comm=\"bash\"\n";
            std::fs::write(&path, first).unwrap();
            let src = LogSourceConfig::file("audit", &path.to_string_lossy(), "auditd")
                .read_from_beginning();
            let store = Arc::new(Mutex::new(CheckpointStore::load(dir.join("cp.json"))));
            let (tx, mut rx) = tokio::sync::mpsc::channel(16);
            let task = tokio::spawn(run_file_source(
                src.clone(),
                tx,
                store.clone(),
                "a".into(),
                "h".into(),
            ));
            let key = file_key(&src.name, &path.to_string_lossy());
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if store.lock().unwrap().get_file(&key).is_some() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(rx.try_recv().is_err());
            if !copytruncate {
                std::fs::rename(&path, dir.join("audit.log.1")).unwrap();
            }
            std::fs::write(&path, "").unwrap();
            let result = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
            task.abort();
            let _ = task.await;
            std::fs::remove_dir_all(dir).unwrap();
            let event = result
                .expect("generation boundary must release the old audit record")
                .unwrap();
            let EventData::Log(log) = event.data else {
                panic!("expected log");
            };
            assert!(log.message.contains("msg=audit(1.0:9)"));
        }
    }

    #[tokio::test]
    async fn restart_checkpoint_retains_pending_multiline() {
        let dir = std::env::temp_dir().join(format!("trapd_multiline_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        let first = "2024-01-15 12:00:00.000 UTC [1] LOG: SELECT\n    FROM users\n";
        std::fs::write(&path, first).unwrap();
        let mut src =
            LogSourceConfig::file("app", &path.to_string_lossy(), "raw").read_from_beginning();
        let mut ml = crate::config::MultilineConfig::postgres();
        ml.timeout_ms = 60_000;
        src.multiline = Some(ml);
        let store = Arc::new(Mutex::new(CheckpointStore::load(dir.join("cp.json"))));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(run_file_source(
            src.clone(),
            tx,
            store.clone(),
            "a".into(),
            "h".into(),
        ));
        let key = file_key(&src.name, &path.to_string_lossy());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store.lock().unwrap().get_file(&key).is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let cp = store.lock().unwrap().get_file(&key).unwrap().clone();
        task.abort();
        let _ = task.await;
        assert_eq!(cp.offset, 0, "pending logical record must be replayable");
        assert!(rx.try_recv().is_err());
        let mut resumed = FileTail::new(&src, path, Some(&cp));
        assert_eq!(resumed.poll().unwrap().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn file_source_emits_canonical_log_event() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("trapd_logcol_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        std::fs::write(&path, "hello world\n").unwrap();

        let src =
            LogSourceConfig::file("app", &path.to_string_lossy(), "raw").read_from_beginning();
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let store = Arc::new(Mutex::new(CheckpointStore::load(dir.join("cp.json"))));
        let src2 = src.clone();
        let store2 = Arc::clone(&store);
        let h = tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(3),
                run_file_source(src2, tx, store2, "agent".into(), "host".into()),
            )
            .await
            .ok();
        });

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout")
            .expect("event");
        assert!(matches!(ev.class, EventClass::Log));
        assert!(matches!(ev.action, EventAction::Log));
        let EventData::Log(d) = ev.data else {
            panic!("expected log payload")
        };
        assert_eq!(d.source, "app");
        assert_eq!(d.message, "hello world");
        h.abort();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = src;
        let _ = store;
    }
}
