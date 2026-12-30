//! Real-time ETW sensor: process, image-load, network and DNS events.
//!
//! The polling [`super::process`] / [`super::network`] collectors miss
//! anything shorter than their interval and never see DNS. This collector runs
//! a real-time ETW session (`TRAPD-Agent`), enables the Kernel-Process,
//! Kernel-Network and DNS-Client providers (GUIDs and keywords in
//! [`crate::collectors::etw_map`]) and turns each decoded record into the same
//! OS-neutral schema events the rest of the agent consumes.
//!
//! Decoding is split so it can be tested off-Windows: the unsafe TDH plumbing
//! here produces an [`EtwRecord`] (provider, id, named property values); the
//! pure mapping in `etw_map` turns that into events. A process start is
//! enriched (command line, account, image hash) from `sysinfo` while the
//! process is still alive — the start event itself is emitted even when it has
//! already exited, which is exactly the case polling loses.
//!
//! Robustness: lost buffers/events and a stopped session are surfaced through
//! [`crate::telemetry::coverage`], and a session left over from a previous run
//! (crash, forced kill) is stopped before a new one starts.
//!
//! No kernel driver is installed; everything here is user-mode ETW. This does
//! not see, and must not be reported as seeing, LSASS handle access or a
//! privileged attacker who stops the session itself (that stop *is* detected).

use std::collections::HashMap;

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;

use sysinfo::{Pid, ProcessRefreshKind, System, UpdateKind};
use tokio::sync::mpsc::Sender;
use tracing::{info, warn};
use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, MAX_PATH};
use windows_sys::Win32::System::Diagnostics::Etw::*;

use super::image_signature::{self, hash_and_signature};
use crate::collectors::etw_map::{self, DeviceMap, EtwRecord, EtwValue, ProcessEnrichment};
use crate::collectors::Collector;
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, Severity};
use crate::telemetry::coverage;
use crate::telemetry::image_hash::{self, HashOutcome};

const SESSION_NAME: &str = "TRAPD-Agent";
/// Cap on a single property's decoded size (defensive).
const MAX_PROP_BYTES: usize = 64 * 1024;
// Both limits include records waiting for the blocking decoder. Small records
// can absorb normal bursts while large records share a fixed heap budget.
const QUEUE_RECORDS: usize = 8192;
const QUEUE_BYTES: usize = 6 * 1024 * 1024;

struct QueuedRecord {
    record: EtwRecord,
    _budget: tokio::sync::OwnedSemaphorePermit,
}

fn record_charge(record: &EtwRecord) -> usize {
    // Include room for allocator metadata, channel slots and the hash table.
    let mut bytes = std::mem::size_of::<QueuedRecord>()
        + 128
        + record.props.capacity() * (std::mem::size_of::<(String, EtwValue)>() + 64);
    for (name, value) in &record.props {
        bytes += name.capacity()
            + match value {
                EtwValue::Str(text) => text.capacity(),
                EtwValue::Int(_, raw) | EtwValue::Bytes(raw) => raw.capacity(),
            };
    }
    if let Some(context) = &record.captured {
        bytes += [
            &context.exe,
            &context.cmdline,
            &context.username,
            &context.exe_sha256,
        ]
        .into_iter()
        .flatten()
        .map(String::capacity)
        .sum::<usize>();
    }
    bytes
}

/// Shared sink the C callback writes decoded records into, drained by the async
/// side. A plain channel keeps the `unsafe extern "system"` callback tiny.
struct Sink {
    tx: tokio::sync::mpsc::Sender<QueuedRecord>,
    budget: Arc<tokio::sync::Semaphore>,
    lost: std::sync::atomic::AtomicU64,
    /// Main session: Kernel-File is subscribed only for named pipes, so every
    /// other Kernel-File record is dropped in the callback. The file-actor
    /// session needs all of them and leaves this off.
    kernel_file_pipes_only: bool,
}

/// Stops the native session when its async consumer is cancelled or exits.
pub(super) struct NativeControl {
    handle: CONTROLTRACE_HANDLE,
    stopped: std::sync::atomic::AtomicBool,
}
impl NativeControl {
    pub(super) fn stop(&self) {
        if !self.stopped.swap(true, std::sync::atomic::Ordering::AcqRel) {
            unsafe {
                let _ = control_session(self.handle, EVENT_TRACE_CONTROL_STOP);
            }
        }
    }

    /// Hand the session's partly filled buffers to the consumer now instead
    /// of at the next flush timer. Returns the Win32 status.
    pub(super) fn flush(&self) -> u32 {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return ERROR_SUCCESS;
        }
        // SAFETY: the handle stays valid until `stop`; a flush racing a stop
        // fails with an error status and touches nothing else.
        unsafe { control_session(self.handle, EVENT_TRACE_CONTROL_FLUSH) }
    }
}
impl NativeControl {
    /// Switch one provider off while the session keeps running.
    fn disable_provider(&self, guid: u128) -> u32 {
        let g = guid_from_u128(guid);
        unsafe {
            EnableTraceEx2(
                self.handle,
                &g,
                EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                0,
                0,
                0,
                0,
                std::ptr::null(),
            )
        }
    }
}

/// The running main session, for [`deliver_pending`].
static MAIN_SESSION: std::sync::Mutex<std::sync::Weak<NativeControl>> =
    std::sync::Mutex::new(std::sync::Weak::new());
/// How long a stop waits until flushed records have gone through the decoder.
const PENDING_DELIVERY: std::time::Duration = std::time::Duration::from_millis(500);

/// Call before the collectors are stopped. The session hands its records over
/// once a second, so without this the starts of the last second are lost here
/// and known from the event log alone, without a start time.
pub(crate) async fn deliver_pending() {
    let session = MAIN_SESSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .upgrade();
    if session.is_some_and(|session| session.flush() == ERROR_SUCCESS) {
        tokio::time::sleep(PENDING_DELIVERY).await;
    }
}

struct RunGuard(Arc<NativeControl>);
impl Drop for RunGuard {
    fn drop(&mut self) {
        self.0.stop();
        coverage::update(|c| c.etw_session = Some(false));
    }
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Whether AMSI script text may be read at all. Mirrors
/// `script_block_capture_enabled`; checked in the ETW callback so that, when
/// off, the content property is never read into memory.
static AMSI_CAPTURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub struct EtwCollector {
    config: Arc<std::sync::RwLock<crate::config::AgentConfig>>,
}

impl EtwCollector {
    pub fn new(config: Arc<std::sync::RwLock<crate::config::AgentConfig>>) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Collector for EtwCollector {
    fn name(&self) -> &'static str {
        "WindowsEtwCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        // The opt-in must hold before the first record is decoded.
        sync_amsi_capture(&self.config);
        let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<QueuedRecord>(QUEUE_RECORDS);
        let sink = Arc::new(Sink {
            tx: rec_tx,
            budget: Arc::new(tokio::sync::Semaphore::new(QUEUE_BYTES)),
            lost: std::sync::atomic::AtomicU64::new(0),
            kernel_file_pipes_only: true,
        });
        // The blocking ProcessTrace loop owns a dedicated OS thread.
        let session = Session::start(sink).context("start ETW session")?;
        let _guard = RunGuard(Arc::clone(&session.control));
        let control = Arc::clone(&session.control);
        *MAIN_SESSION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::downgrade(&control);
        // The session is shared with process/network telemetry; named pipes
        // are the optional, noisiest stream and are shed first.
        let mut pipe_guard =
            etw_map::LossGuard::new(coverage::snapshot().etw_events_lost, PIPE_SHED_AFTER_LOST);
        let trace_thread = std::thread::Builder::new()
            .name("trapd-etw".into())
            .spawn(move || session.process())
            .context("spawn ETW process thread")?;

        coverage::update(|c| {
            c.process_sensor = Some("etw".into());
            c.etw_session = Some(true);
        });
        info!("WindowsEtwCollector: real-time ETW session started");
        crate::telemetry::metrics::metrics()
            .set_collector_mode(crate::telemetry::metrics::CollectorMode::WindowsEtw);

        let mut state = DecodeState::new();
        // The loop below wakes at least once a second, so a long silence means
        // it is blocked (full pipeline or a hung decode).
        // Dropped on every exit, including cancellation when a signed config
        // disables ETW while it runs.
        let _liveness = crate::telemetry::liveness::watch(
            "WindowsEtwCollector",
            std::time::Duration::from_secs(120),
        );
        // Records are decoded in batches: one blocking task per batch instead of
        // one per record, with the decode state moved in and out once. Order is
        // preserved (a batch is decoded sequentially, batches are sequential).
        let mut batch: Vec<QueuedRecord> = Vec::with_capacity(DECODE_BATCH);
        loop {
            crate::telemetry::liveness::beat("WindowsEtwCollector");
            sync_amsi_capture(&self.config);
            if pipe_guard.observe(coverage::snapshot().etw_events_lost) {
                let rc = control.disable_provider(etw_map::KERNEL_FILE);
                coverage::update(|c| c.etw_pipe_provider = Some(false));
                warn!(
                    rc,
                    "ETW session is losing events; named-pipe telemetry switched off to protect process and network coverage"
                );
            }
            batch.clear();
            tokio::select! {
                n = rec_rx.recv_many(&mut batch, DECODE_BATCH) => if n == 0 { break },
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                    for event in state.expired() {
                        if tx.send(event).await.is_err() {
                            return Ok(());
                        }
                    }
                    if trace_thread.is_finished() { break; }
                    continue;
                }
                _ = tx.closed() => return Ok(()),
            }
            let aid = agent_id.clone();
            let host = hostname.clone();
            let records = std::mem::take(&mut batch);
            let (next_state, recycled, events) = tokio::task::spawn_blocking(move || {
                let events = map_batch(
                    &mut state,
                    records.iter().map(|queued| &queued.record),
                    &aid,
                    &host,
                );
                (state, records, events)
            })
            .await?;
            state = next_state;
            batch = recycled;
            for event in events {
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
        for event in state.awaiting_stop.drain() {
            if tx.send(event).await.is_err() {
                return Ok(());
            }
        }
        // The session stopped: either we are shutting down, or something (a
        // tampering actor stopping the logger, a provider reset) killed it.
        coverage::update(|c| c.etw_session = Some(false));
        warn!("WindowsEtwCollector: ETW session ended");
        let det = crate::schema::DetectionData {
            rule_id: "selfprotect.etw_session_stopped".into(),
            title: "TRAPD ETW telemetry session stopped".into(),
            category: "defense_evasion".into(),
            mitre_tactic: Some("TA0005 Defense Evasion".into()),
            mitre_technique: Some("T1562.006".into()),
            confidence: 80,
            subject: SESSION_NAME.into(),
            detail: "The real-time ETW session ended; process/network/DNS visibility is degraded until it restarts".into(),
            evidence: serde_json::json!({ "session": SESSION_NAME }),
            ..Default::default()
        };
        let _ = tx
            .send(AgentEvent::new(
                agent_id.clone(),
                hostname.clone(),
                EventClass::Detection,
                EventAction::Detected,
                Severity::High,
                EventData::Detection(Box::new(det)),
            ))
            .await;
        Err(anyhow!("ETW session ended"))
    }
}

/// Own session for Kernel-File: the volume (every create/write on the host)
/// must never compete with process events for the main session's buffers.
const FILE_SESSION_NAME: &str = "TRAPD-Agent-File";

/// Environment switch for the file-actor sensor. Off by default until its CPU
/// cost has been measured on a Windows host.
pub fn file_actor_enabled() -> bool {
    std::env::var("TRAPD_ETW_FILE_ACTOR")
        .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Feeds `detection::file_actor` so the filesystem collector can name the
/// process that wrote a changed path, and reports dump and hive files by
/// their content (`collectors::file_artifact`) with the writing process.
pub struct EtwFileActorCollector;

struct FileActorState {
    devices: DeviceMap,
    objects: etw_map::FileObjects,
    /// pid → (creation FILETIME, lineage); an entry is used only while the
    /// pid's live creation time still equals the cached one.
    lineages: HashMap<i32, (u64, Arc<crate::schema::ProcessLineage>)>,
    artifacts: crate::collectors::file_artifact::ArtifactProbes,
    writers: crate::collectors::file_artifact::Writers,
    started: std::time::Instant,
}

impl FileActorState {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn handle(&mut self, rec: &EtwRecord) {
        use crate::collectors::file_artifact::writer_eligible;
        let Some(touch) = self.objects.observe(rec, &self.devices) else {
            return;
        };
        if touch.closed {
            // The writer's handle was cleaned up: read now. Only the lineage
            // verified when that writer's touch was handled is used; the PID
            // is never looked up again (it may have been reused since).
            if writer_eligible(touch.pid) {
                let actor = self.writers.closed(touch.object);
                let now = self.now_ms();
                self.artifacts.note(&touch.path, actor, true, now);
            } else {
                self.writers.closed(touch.object);
            }
            return;
        }
        let actor = self.actor(touch.pid, rec.timestamp);
        self.writers.touched(touch.object, actor.clone());
        if writer_eligible(touch.pid) {
            let now = self.now_ms();
            self.artifacts.note(&touch.path, actor.clone(), false, now);
        }
        if let Some(actor) = actor {
            crate::detection::file_actor::record(&touch.path, actor);
        }
    }

    /// Lineage of `pid`, when its live generation existed before `observed`.
    fn actor(&mut self, pid: i32, observed: i64) -> Option<Arc<crate::schema::ProcessLineage>> {
        let start = crate::telemetry::identity::process_start_time(pid)?;
        // PID reuse guard: the process must have existed before the record.
        if !etw_map::same_process_generation(Some(start), Some(start), observed) {
            return None;
        }
        let actor = match self.lineages.get(&pid) {
            Some((s, l)) if *s == start => Arc::clone(l),
            _ => {
                let exe = crate::telemetry::identity::windows_process_image(pid);
                let comm = exe
                    .as_deref()
                    .and_then(|e| e.rsplit('\\').next())
                    .unwrap_or_default()
                    .to_string();
                let lineage = Arc::new(crate::schema::ProcessLineage {
                    pid,
                    process_start_time: Some(start),
                    uid: 0,
                    gid: 0,
                    username: crate::telemetry::identity::windows_process_account(pid)
                        .unwrap_or_default(),
                    comm,
                    exe,
                    cmdline: None,
                    ancestors: Vec::new(),
                });
                if self.lineages.len() >= 1024 {
                    crate::telemetry::metrics::metrics()
                        .state_capacity_dropped(self.lineages.len() as u64);
                    self.lineages.clear();
                }
                self.lineages.insert(pid, (start, Arc::clone(&lineage)));
                lineage
            }
        };
        Some(actor)
    }

    /// Read the files whose probe is due (bounded per call) and turn
    /// recognised ones into filesystem events. Blocking I/O: call from
    /// `spawn_blocking`.
    fn probe_artifacts(&mut self, agent_id: &str, hostname: &str) -> Vec<AgentEvent> {
        use crate::collectors::file_artifact::{artifact_event, classify, PROBES_PER_SEC};
        let mut out = Vec::new();
        let now = self.now_ms();
        for probe in self.artifacts.due(now, PROBES_PER_SEC) {
            let Some(header) = read_header(&probe.path) else {
                continue;
            };
            let Some(kind) = classify(&header) else {
                continue;
            };
            if !self.artifacts.first_report(&probe.path, kind, now) {
                continue;
            }
            out.push(AgentEvent::new(
                agent_id.to_string(),
                hostname.to_string(),
                EventClass::Filesystem,
                EventAction::Create,
                Severity::Info,
                EventData::Filesystem(artifact_event(probe.path, kind, probe.actor)),
            ));
        }
        out
    }
}

/// First bytes of a regular local file, without following reparse points and
/// sharing read/write/delete, so the writer is never blocked by the probe.
/// `None` for anything else (missing, directory, reparse point, no access).
fn read_header(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // Pin every parent directory, root first, each opened without following
    // a reparse point and without DELETE sharing, so no component can be (or
    // become) a junction/symlink/mount point redirecting the read elsewhere,
    // e.g. to a network share. Held until the read is done.
    let mut parents = Vec::new();
    let ancestors: Vec<_> = std::path::Path::new(path).parent()?.ancestors().collect();
    for parent in ancestors.into_iter().rev() {
        let dir = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)
            .ok()?;
        let meta = dir.metadata().ok()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
        parents.push(dir);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let attrs = file.metadata().ok()?.file_attributes();
    // Cloud placeholders would be downloaded by a read; never trigger that.
    if attrs
        & (FILE_ATTRIBUTE_DIRECTORY
            | FILE_ATTRIBUTE_REPARSE_POINT
            | FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
    {
        return None;
    }
    let mut buf = Vec::with_capacity(crate::collectors::file_artifact::HEADER_LEN);
    file.take(crate::collectors::file_artifact::HEADER_LEN as u64)
        .read_to_end(&mut buf)
        .ok()?;
    drop(parents);
    Some(buf)
}

struct FileSessionGuard(Arc<NativeControl>);
impl Drop for FileSessionGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

#[async_trait]
impl Collector for EtwFileActorCollector {
    fn name(&self) -> &'static str {
        "WindowsEtwFileActorCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<QueuedRecord>(QUEUE_RECORDS);
        let sink = Arc::new(Sink {
            tx: rec_tx,
            budget: Arc::new(tokio::sync::Semaphore::new(QUEUE_BYTES)),
            lost: std::sync::atomic::AtomicU64::new(0),
            kernel_file_pipes_only: false,
        });
        let session = Session::start_named(
            sink,
            FILE_SESSION_NAME,
            &[(etw_map::KERNEL_FILE, etw_map::KERNEL_FILE_KEYWORDS, true)],
        )
        .context("start file-actor ETW session")?;
        let _guard = FileSessionGuard(Arc::clone(&session.control));
        let trace_thread = std::thread::Builder::new()
            .name("trapd-etw-file".into())
            .spawn(move || session.process())
            .context("spawn file-actor ETW thread")?;
        info!("WindowsEtwFileActorCollector: Kernel-File session started");
        let mut state = FileActorState {
            devices: device_map(),
            objects: etw_map::FileObjects::default(),
            lineages: HashMap::new(),
            artifacts: Default::default(),
            writers: Default::default(),
            started: std::time::Instant::now(),
        };
        let mut batch: Vec<QueuedRecord> = Vec::with_capacity(DECODE_BATCH);
        // Probes run at most once per second, whatever the record rate.
        let mut probe_tick = tokio::time::interval(std::time::Duration::from_secs(1));
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            batch.clear();
            let probe = tokio::select! {
                n = rec_rx.recv_many(&mut batch, DECODE_BATCH) => {
                    if n == 0 { break }
                    false
                }
                _ = probe_tick.tick() => {
                    if trace_thread.is_finished() { break; }
                    true
                }
                _ = tx.closed() => return Ok(()),
            };
            let records = std::mem::take(&mut batch);
            let aid = agent_id.clone();
            let host = hostname.clone();
            let (next_state, recycled, events) = tokio::task::spawn_blocking(move || {
                for rec in &records {
                    state.handle(&rec.record);
                }
                let events = if probe {
                    state.probe_artifacts(&aid, &host)
                } else {
                    Vec::new()
                };
                (state, records, events)
            })
            .await?;
            state = next_state;
            batch = recycled;
            for event in events {
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
        warn!("WindowsEtwFileActorCollector: Kernel-File session ended");
        Err(anyhow!("Kernel-File ETW session ended"))
    }
}

/// Copy the operator's script-content opt-in into the callback-visible flag
/// and the coverage record. Off when the config cannot be read.
fn sync_amsi_capture(config: &std::sync::RwLock<crate::config::AgentConfig>) {
    let on = config
        .read()
        .map(|c| c.script_block_capture_enabled)
        .unwrap_or(false);
    if AMSI_CAPTURE.swap(on, std::sync::atomic::Ordering::AcqRel) != on
        || coverage::snapshot().amsi_content_capture.is_none()
    {
        coverage::update(|c| c.amsi_content_capture = Some(on));
    }
}

/// Events the session may lose after start before named-pipe telemetry is shed.
const PIPE_SHED_AFTER_LOST: u64 = 2000;

/// Records decoded per blocking task.
const DECODE_BATCH: usize = 32;

/// Decode `records` in order with one shared state.
fn map_batch<'a>(
    state: &mut DecodeState,
    records: impl IntoIterator<Item = &'a EtwRecord>,
    agent_id: &str,
    hostname: &str,
) -> Vec<AgentEvent> {
    let mut events: Vec<AgentEvent> = records
        .into_iter()
        .flat_map(|rec| state.map(rec, agent_id, hostname))
        .collect();
    events.extend(state.expired());
    events
}

/// `(provider GUID, any-keyword mask, required)`. A session does not start
/// without its required providers; the others only cost their own telemetry.
pub(super) type Provider = (u128, u64, bool);

pub(super) type EventCallback = unsafe extern "system" fn(*mut EVENT_RECORD);
pub(super) type BufferCallback = unsafe extern "system" fn(*mut EVENT_TRACE_LOGFILEW) -> u32;

/// Owns the controller + consumer handles and the enabled providers.
pub(super) struct Session {
    pub(super) control: Arc<NativeControl>,
    trace: PROCESSTRACE_HANDLE,
    /// What the callbacks' context pointer refers to; kept alive as long as
    /// the consumer can still call them.
    _context: Arc<dyn std::any::Any + Send + Sync>,
}

// The handles are process-wide kernel objects; the struct is only moved to the
// trace thread, never shared.
unsafe impl Send for Session {}

impl Session {
    fn start(sink: Arc<Sink>) -> Result<Self> {
        Self::start_named(
            sink,
            SESSION_NAME,
            &[
                (
                    etw_map::KERNEL_PROCESS,
                    etw_map::KERNEL_PROCESS_KEYWORDS,
                    true,
                ),
                (
                    etw_map::KERNEL_NETWORK,
                    etw_map::KERNEL_NETWORK_KEYWORDS,
                    false,
                ),
                (etw_map::DNS_CLIENT, 0u64, false),
                // Optional pipe telemetry on this session.
                (
                    etw_map::KERNEL_FILE,
                    etw_map::KERNEL_FILE_PIPE_KEYWORDS,
                    false,
                ),
                (etw_map::AMSI, 0u64, false),
            ],
        )
    }

    fn start_named(sink: Arc<Sink>, session: &str, providers: &[Provider]) -> Result<Self> {
        let context = Arc::as_ptr(&sink) as *mut std::ffi::c_void;
        // SAFETY: `context` points into `sink`, which the session keeps alive.
        unsafe {
            Self::start_with(
                session,
                providers,
                event_callback,
                buffer_callback,
                context,
                sink,
            )
        }
    }

    /// Start a real-time session and open its consumer.
    ///
    /// # Safety
    /// `context` must be what `event` and `buffer` expect behind
    /// `UserContext` / `Context`, and must stay valid for as long as `keep`
    /// lives.
    pub(super) unsafe fn start_with(
        session: &str,
        providers: &[Provider],
        event: EventCallback,
        buffer: BufferCallback,
        context: *mut std::ffi::c_void,
        keep: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<Self> {
        {
            // Stop a leftover session of the same name first.
            let _ = stop_named(session);

            let name = utf16(session);
            // EVENT_TRACE_PROPERTIES is followed in memory by the logger name.
            let buf_len = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
            let mut buf = vec![0u64; buf_len.div_ceil(8)];
            let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*props).Wnode.BufferSize = buf_len as u32;
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props).Wnode.ClientContext = 2; // system time / FILETIME
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            (*props).BufferSize = 64; // KB
            (*props).MinimumBuffers = 8;
            (*props).MaximumBuffers = 64;
            (*props).FlushTimer = 1;

            let mut control = CONTROLTRACE_HANDLE { Value: 0 };
            let rc = StartTraceW(&mut control, name.as_ptr(), props);
            if rc == ERROR_ALREADY_EXISTS {
                return Err(anyhow!("an ETW session named {session} already exists"));
            }
            if rc != ERROR_SUCCESS {
                return Err(anyhow!("StartTraceW failed: {rc}"));
            }

            for &(guid, any_keyword, required) in providers {
                let g = guid_from_u128(guid);
                let rc = EnableTraceEx2(
                    control,
                    &g,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    any_keyword,
                    0,
                    0,
                    std::ptr::null(),
                );
                // The provider flags describe the main session only; the
                // file-actor and registry sessions report through their own tasks.
                if session == SESSION_NAME {
                    coverage::update(|c| match guid {
                        etw_map::KERNEL_PROCESS => {
                            c.etw_process_provider = Some(rc == ERROR_SUCCESS);
                            // Driver loads ride on the image-load keyword of this provider.
                            c.etw_driver_load = Some(rc == ERROR_SUCCESS);
                        }
                        etw_map::KERNEL_NETWORK => {
                            c.etw_network_provider = Some(rc == ERROR_SUCCESS)
                        }
                        etw_map::DNS_CLIENT => c.etw_dns_provider = Some(rc == ERROR_SUCCESS),
                        etw_map::KERNEL_FILE => c.etw_pipe_provider = Some(rc == ERROR_SUCCESS),
                        etw_map::AMSI => c.etw_amsi_provider = Some(rc == ERROR_SUCCESS),
                        _ => {}
                    });
                }
                if rc != ERROR_SUCCESS {
                    warn!(provider = %format!("{guid:032x}"), rc, "EnableTraceEx2 failed");
                    if required {
                        let _ = control_session(control, EVENT_TRACE_CONTROL_STOP);
                        return Err(anyhow!("ETW provider {guid:032x} unavailable: {rc}"));
                    }
                }
            }

            // Open the real-time consumer.
            let mut logfile: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
            logfile.LoggerName = name.as_ptr() as PWSTR;
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event);
            logfile.Context = context;
            logfile.BufferCallback = Some(buffer);
            let trace = OpenTraceW(&mut logfile);
            if trace.Value == u64::MAX {
                let _ = stop_named(session);
                return Err(anyhow!(
                    "OpenTraceW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                control: Arc::new(NativeControl {
                    handle: control,
                    stopped: std::sync::atomic::AtomicBool::new(false),
                }),
                trace,
                _context: keep,
            })
        }
    }

    /// Blocks until the session stops (ProcessTrace returns).
    pub(super) fn process(self) {
        unsafe {
            let handles = [self.trace];
            let _ = ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            CloseTrace(self.trace);
            self.control.stop();
        }
    }
}

/// `ControlTraceW` on a session handle: `EVENT_TRACE_CONTROL_STOP` or
/// `EVENT_TRACE_CONTROL_FLUSH`.
unsafe fn control_session(control: CONTROLTRACE_HANDLE, code: u32) -> u32 {
    let buf_len = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * (MAX_PATH as usize);
    let mut buf = vec![0u64; buf_len.div_ceil(8)];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    (*props).Wnode.BufferSize = buf_len as u32;
    ControlTraceW(control, std::ptr::null(), props, code)
}

unsafe fn stop_named(name: &str) -> u32 {
    let wname = utf16(name);
    let buf_len = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + wname.len() * 2;
    let mut buf = vec![0u64; buf_len.div_ceil(8)];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    (*props).Wnode.BufferSize = buf_len as u32;
    (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    ControlTraceW(
        CONTROLTRACE_HANDLE { Value: 0 },
        wname.as_ptr(),
        props,
        EVENT_TRACE_CONTROL_STOP,
    )
}

fn guid_from_u128(v: u128) -> GUID {
    GUID::from_u128(v)
}

/// ETW record callback — kept minimal: decode to [`EtwRecord`], push to the
/// channel. Runs on the ProcessTrace thread.
unsafe extern "system" fn buffer_callback(log: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if let Some(log) = log.as_ref() {
        if let Some(sink) = (log.Context as *const Sink).as_ref() {
            let count = log.EventsLost as u64;
            let before = sink
                .lost
                .fetch_max(count, std::sync::atomic::Ordering::Relaxed);
            let lost = count.saturating_sub(before);
            coverage::update(|c| c.etw_events_lost = c.etw_events_lost.saturating_add(lost));
            crate::telemetry::metrics::metrics()
                .events_dropped(crate::telemetry::DropReason::KernelRingbufferFull, lost);
        }
    }
    1
}

unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    let Some(record) = record.as_ref() else {
        return;
    };
    let Some(sink) = (record.UserContext as *const Sink).as_ref() else {
        return;
    };
    // Kernel-File create events are orders of magnitude more frequent than
    // anything else on the main session and only named pipes are wanted: decide
    // on the raw payload, before TDH decoding or the channel. Not an error and
    // not a loss, so nothing is counted.
    if sink.kernel_file_pipes_only
        && guid_to_u128(&record.EventHeader.ProviderId) == etw_map::KERNEL_FILE
    {
        let payload: &[u8] = if record.UserData.is_null() {
            &[]
        } else {
            std::slice::from_raw_parts(
                record.UserData as *const u8,
                (record.UserDataLength as usize).min(4096),
            )
        };
        if record.EventHeader.EventDescriptor.Id != 12 || !etw_map::payload_mentions_pipe(payload) {
            return;
        }
    }
    let Ok(slot) = sink.tx.try_reserve() else {
        crate::telemetry::metrics::metrics()
            .event_dropped(crate::telemetry::DropReason::UserspaceChannelFull);
        return;
    };
    if let Some(mut decoded) = decode_record(record) {
        if decoded.provider == etw_map::KERNEL_PROCESS && decoded.id == 1 {
            decoded.captured = Some(capture_at_start(&decoded));
        }
        let charge = record_charge(&decoded);
        if charge > QUEUE_BYTES {
            crate::telemetry::metrics::metrics()
                .event_dropped(crate::telemetry::DropReason::EventTooLarge);
        } else if let Ok(permit) = Arc::clone(&sink.budget).try_acquire_many_owned(charge as u32) {
            slot.send(QueuedRecord {
                record: decoded,
                _budget: permit,
            });
        } else {
            crate::telemetry::metrics::metrics()
                .event_dropped(crate::telemetry::DropReason::UserspaceChannelFull);
        }
    } else if [
        etw_map::KERNEL_PROCESS,
        etw_map::KERNEL_NETWORK,
        etw_map::DNS_CLIENT,
        etw_map::KERNEL_FILE,
        etw_map::AMSI,
    ]
    .contains(&guid_to_u128(&record.EventHeader.ProviderId))
    {
        crate::telemetry::metrics::metrics()
            .event_dropped(crate::telemetry::DropReason::InternalError);
    }
}

/// A process start without an image is forwarded marked (`enrichment_errors.exe`).
/// Say once per run which properties the record did carry, so a host that
/// shows such starts can be diagnosed from its log; names only, no values.
fn warn_unnamed_start(rec: &EtwRecord) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        let mut properties: Vec<&str> = rec.props.keys().map(String::as_str).collect();
        properties.sort_unstable();
        tracing::warn!(
            ?properties,
            "process start without an image name in the ETW record and no live process to ask; \
             forwarded with the image marked unknown (logged once)"
        );
    });
}

/// Reads command line and account of a just-started process on the ETW
/// delivery thread, the earliest user-mode point and before the record waits
/// in the channel behind other events. A one-shot `cmd /c echo` can exit within
/// milliseconds, so every hop of latency here costs command lines.
///
/// Both reads are bracketed by the process creation time: a PID recycled
/// meanwhile never lends its command line or account to the wrong start.
fn capture_at_start(rec: &EtwRecord) -> ProcessEnrichment {
    use crate::telemetry::identity::{
        process_start_time, windows_process_account, windows_process_command_line,
    };
    let pid = rec
        .int(&["ProcessID", "ProcessId"])
        .and_then(|p| i32::try_from(p).ok())
        .unwrap_or(0);
    let event_start = etw_map::create_time(rec);
    if pid <= 0 || event_start.is_none() || process_start_time(pid) != event_start {
        return ProcessEnrichment::default();
    }
    let cmdline = windows_process_command_line(pid);
    let username = windows_process_account(pid);
    // Normally the record names the image. When it does not, this is the last
    // point at which the process may still be asked for it.
    let exe = if etw_map::start_image_name(rec).is_none() {
        crate::telemetry::identity::windows_process_image(pid)
    } else {
        None
    };
    if process_start_time(pid) != event_start {
        return ProcessEnrichment::default();
    }
    ProcessEnrichment {
        exe,
        cmdline,
        username,
        ..Default::default()
    }
}

/// Decode an EVENT_RECORD into provider/id/properties using TDH.
pub(super) unsafe fn decode_record(record: &EVENT_RECORD) -> Option<EtwRecord> {
    let header = &record.EventHeader;
    let provider = guid_to_u128(&header.ProviderId);
    // Only the providers we map; skip the TDH cost for anything else.
    if provider != etw_map::KERNEL_PROCESS
        && provider != etw_map::KERNEL_NETWORK
        && provider != etw_map::DNS_CLIENT
        && provider != etw_map::KERNEL_FILE
        && provider != etw_map::AMSI
    {
        return None;
    }
    let id = header.EventDescriptor.Id;

    // Fetch the schema (TRACE_EVENT_INFO) to learn the property names/types.
    let mut size = 0u32;
    TdhGetEventInformation(record, 0, std::ptr::null(), std::ptr::null_mut(), &mut size);
    if size == 0 || size > 1024 * 1024 {
        return None;
    }
    let allocated = size as usize;
    let mut info_buf = vec![0u64; allocated.div_ceil(8)];
    let info = info_buf.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if TdhGetEventInformation(record, 0, std::ptr::null(), info, &mut size) != ERROR_SUCCESS {
        return None;
    }
    let returned = size as usize;
    let prop_offset = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    if returned < prop_offset || returned > allocated {
        return None;
    }
    let count = (*info).TopLevelPropertyCount as usize;
    if count > 128
        || prop_offset
            .checked_add(count.checked_mul(std::mem::size_of::<EVENT_PROPERTY_INFO>())?)?
            > returned
    {
        return None;
    }
    let props_base = info
        .cast::<u8>()
        .add(prop_offset)
        .cast::<EVENT_PROPERTY_INFO>();
    let mut props = HashMap::new();
    for i in 0..count {
        let pi = &*props_base.add(i);
        // Structs and arrays are not needed by our mappings; skip them.
        if pi.Flags & PropertyStruct != 0 {
            continue;
        }
        let offset = pi.NameOffset as usize;
        if !offset.is_multiple_of(2) || offset >= returned {
            continue;
        }
        let raw = std::slice::from_raw_parts(
            (info as *const u8).add(offset) as *const u16,
            ((returned - offset) / 2).min(512),
        );
        let Some(end) = raw.iter().position(|c| *c == 0) else {
            continue;
        };
        let name = String::from_utf16_lossy(&raw[..end]);
        if name.is_empty() {
            continue;
        }
        // Script text is read only with the operator's opt-in.
        if provider == etw_map::AMSI
            && name.eq_ignore_ascii_case("content")
            && !AMSI_CAPTURE.load(std::sync::atomic::Ordering::Acquire)
        {
            continue;
        }
        let in_type = pi.Anonymous1.nonStructType.InType;
        // `raw[..=end]` is the NUL-terminated UTF-16 name TDH expects, so
        // reuse it rather than re-encoding `name` for every property.
        if let Some(value) = read_property(record, &raw[..=end], in_type) {
            props.insert(name, value);
        }
    }
    Some(EtwRecord {
        provider,
        id,
        header_pid: header.ProcessId,
        timestamp: header.TimeStamp,
        props,
        captured: None,
    })
}

/// Read one named property via TDH (it does the per-event offset arithmetic).
/// `wname` is the property name as NUL-terminated UTF-16.
unsafe fn read_property(record: &EVENT_RECORD, wname: &[u16], in_type: u16) -> Option<EtwValue> {
    debug_assert_eq!(wname.last(), Some(&0));
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wname.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    if TdhGetPropertySize(record, 0, std::ptr::null(), 1, &descriptor, &mut size) != ERROR_SUCCESS {
        return None;
    }
    if size == 0 || size as usize > MAX_PROP_BYTES {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if TdhGetProperty(
        record,
        0,
        std::ptr::null(),
        1,
        &descriptor,
        size,
        buf.as_mut_ptr(),
    ) != ERROR_SUCCESS
    {
        return None;
    }
    Some(interpret(in_type, buf))
}

fn interpret(in_type: u16, raw: Vec<u8>) -> EtwValue {
    let as_int = |raw: &[u8]| -> u64 {
        let mut b = [0u8; 8];
        let n = raw.len().min(8);
        b[..n].copy_from_slice(&raw[..n]);
        u64::from_le_bytes(b)
    };
    match in_type as i32 {
        TDH_INTYPE_FILETIME => match raw.as_slice().try_into() {
            Ok(bytes) => EtwValue::Int(u64::from_le_bytes(bytes), raw),
            Err(_) => EtwValue::Bytes(raw),
        },
        TDH_INTYPE_UNICODESTRING => {
            // Decode straight from the byte pairs (no intermediate Vec<u16>),
            // stopping at the first NUL; same output as `from_utf16_lossy`.
            let units = raw
                .chunks(2)
                .take_while(|c| c.len() == 2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0);
            EtwValue::Str(
                char::decode_utf16(units)
                    .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect(),
            )
        }
        TDH_INTYPE_ANSISTRING => {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            EtwValue::Str(String::from_utf8_lossy(&raw[..end]).into_owned())
        }
        TDH_INTYPE_INT8 | TDH_INTYPE_UINT8 | TDH_INTYPE_INT16 | TDH_INTYPE_UINT16
        | TDH_INTYPE_INT32 | TDH_INTYPE_UINT32 | TDH_INTYPE_INT64 | TDH_INTYPE_UINT64
        | TDH_INTYPE_HEXINT32 | TDH_INTYPE_HEXINT64 | TDH_INTYPE_POINTER | TDH_INTYPE_BOOLEAN => {
            EtwValue::Int(as_int(&raw), raw)
        }
        // Addresses and ports arrive as BINARY / network-order fields; keep the
        // raw bytes so etw_map decodes them.
        _ => EtwValue::Bytes(raw),
    }
}

pub(super) fn guid_to_u128(g: &GUID) -> u128 {
    ((g.data1 as u128) << 96)
        | ((g.data2 as u128) << 80)
        | ((g.data3 as u128) << 64)
        | (u64::from_be_bytes(g.data4) as u128)
}

/// Turns decoded records into events, enriching process starts and mapping the
/// device→drive table.
///
/// It deliberately holds no `sysinfo::System`: `refresh_process_specifics` adds
/// the process to the table and never removes it, and every entry keeps an open
/// process handle. A long-lived `System` here grew by every process that was
/// ever enriched (about 6 handles a minute on a workstation), and each held
/// handle keeps the exited process object alive in the kernel.
struct DecodeState {
    devices: DeviceMap,
    system_root: String,
    started: std::time::Instant,
    driver_gate: etw_map::RateGate,
    pipe_gate: etw_map::RateGate,
    amsi_gate: etw_map::RateGate,
    /// Identical scans (same content hash, or same app/name/verdict) once a minute.
    amsi_seen: etw_map::RecentSet<String>,
    /// (pid, pipe path): a client reopening one pipe is reported once a minute.
    pipes_seen: etw_map::RecentSet<(u32, String)>,
    /// image digest -> signature verdict, so a reloaded driver is verified once.
    driver_signatures: HashMap<String, &'static str>,
    /// pid → image path, so a network/DNS event can name its process.
    proc_images: HashMap<i32, (String, u64)>,
    /// Recent process starts, to name a parent that has exited by now.
    starts: etw_map::SeenStarts,
    /// Life spans of exited processes, to name the one behind a record that is
    /// read after its process is gone.
    ended: etw_map::EndedProcesses,
    awaiting_stop: etw_map::AwaitingStop<AgentEvent>,
    /// Per-connection byte totals (Kernel-Network send/receive).
    flows: etw_map::NetFlows,
    /// DNS server per recent query (DNS-Client "query sent" events).
    dns_servers: etw_map::DnsServerHints,
}

impl DecodeState {
    fn new() -> Self {
        Self {
            devices: device_map(),
            system_root: std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()),
            started: std::time::Instant::now(),
            // Boot-time driver storms fit the burst; sustained 5/s is not a driver load rate.
            driver_gate: etw_map::RateGate::new(5, 256),
            driver_signatures: HashMap::new(),
            pipe_gate: etw_map::RateGate::new(20, 100),
            amsi_gate: etw_map::RateGate::new(10, 50),
            amsi_seen: etw_map::RecentSet::new(60_000, 4096),
            pipes_seen: etw_map::RecentSet::new(60_000, 4096),
            proc_images: HashMap::new(),
            starts: etw_map::SeenStarts::default(),
            ended: etw_map::EndedProcesses::default(),
            awaiting_stop: etw_map::AwaitingStop::default(),
            flows: etw_map::NetFlows::default(),
            dns_servers: etw_map::DnsServerHints::default(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Who held `pid` when a record of the time `observed` was written.
    fn owner(&self, pid: i32, observed: i64) -> etw_map::Owner {
        self.ended.owner(
            pid,
            observed,
            crate::telemetry::identity::process_start_time(pid),
            self.proc_images.get(&pid).map(|(_, start)| *start),
        )
    }

    /// Waiting events whose stop record did not come in time.
    fn expired(&mut self) -> Vec<AgentEvent> {
        self.awaiting_stop.expire(self.now_ms())
    }

    fn map(&mut self, rec: &EtwRecord, agent_id: &str, hostname: &str) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        if rec.provider == etw_map::KERNEL_PROCESS && rec.id == 2 {
            self.ended.note(rec);
            // Before the terminate event of the same process.
            if let Some(pid) = rec
                .int(&["ProcessID", "ProcessId"])
                .and_then(|p| i32::try_from(p).ok())
            {
                for (mut event, start) in self.awaiting_stop.resolve(pid, &self.ended) {
                    etw_map::set_start_time(&mut event.data, pid, start);
                    out.push(event);
                }
            }
        }
        // Set when the last event of this record waits for the stop record of
        // its process: PID and the time at which it acted.
        let mut exiting: Option<(i32, i64)> = None;
        let mut emit = |class, action, data| {
            out.push(AgentEvent::new(
                agent_id.to_string(),
                hostname.to_string(),
                class,
                action,
                Severity::Info,
                data,
            ));
            if let Some(time) = etw_map::filetime_timestamp(rec.timestamp) {
                if let Some(event) = out.last_mut() {
                    event.timestamp = time;
                }
            }
            if let Some(event) = out.last_mut() {
                if let Some(origin) = &mut event.origin {
                    origin.source = Some("windows_etw".into());
                }
            }
        };
        match rec.provider {
            p if p == etw_map::KERNEL_PROCESS => match rec.id {
                1 => {
                    let pid = rec
                        .int(&["ProcessID", "ProcessId"])
                        .and_then(|p| i32::try_from(p).ok())
                        .unwrap_or(0);
                    let event_start = etw_map::create_time(rec);
                    self.starts.note(rec);
                    let live_start = crate::telemetry::identity::process_start_time(pid);
                    let late = if event_start.is_some() && event_start == live_start {
                        let enrich = self.enrich_process(pid);
                        if crate::telemetry::identity::process_start_time(pid) == event_start {
                            enrich
                        } else {
                            ProcessEnrichment::default()
                        }
                    } else {
                        ProcessEnrichment::default()
                    };
                    // What the callback read at delivery time wins; the late
                    // lookup only fills the gaps (exe, hash, or a field the
                    // early read could not get).
                    let mut enrich = rec.captured.clone().unwrap_or_default().prefer_over(late);
                    if let (None, None, Some(start)) =
                        (&enrich.exe_sha256, enrich.exe_sha256_error, event_start)
                    {
                        self.hash_exited(rec, &mut enrich, start);
                    }
                    if let Some(mut data) = etw_map::process_start(rec, &self.devices, enrich) {
                        if data.exe.is_empty() {
                            warn_unnamed_start(rec);
                        }
                        // A parent that still runs is asked. One that is gone
                        // (records arrive about a second late) is named by its
                        // own start record.
                        data.parent_start_time =
                            crate::telemetry::identity::parent_generation_before_child(
                                data.process_start_time,
                                crate::telemetry::identity::process_start_time(data.ppid),
                            )
                            .or_else(|| self.starts.parent_start(rec));
                        // Only the cached image of the very generation that created
                        // this child: a reused PID must not lend its predecessor's
                        // image to a different parent.
                        if let Some(parent_start) = data.parent_start_time {
                            data.parent_exe = self
                                .proc_images
                                .get(&data.ppid)
                                .filter(|(_, start)| *start == parent_start)
                                .map(|(image, _)| image.clone());
                        }
                        crate::deception::activity::record_exec(&data.username, &data.exe);
                        crate::detection::accessor_correlation::record_process(&data);
                        // `Add-Type` compiling under PowerShell: scan the
                        // PowerShell parent now and in the next seconds
                        // rather than at the next sweep.
                        if let Some(parent_start) = data.parent_start_time {
                            use crate::collectors::win_scan_trigger as trigger;
                            if trigger::is_compiler_under_powershell(
                                &data.exe,
                                data.parent_exe.as_deref(),
                            ) {
                                trigger::request_scan(
                                    data.ppid,
                                    parent_start,
                                    trigger::COMPILER_UNDER_POWERSHELL,
                                );
                            }
                        }
                        if self.proc_images.len() >= 8192 {
                            crate::telemetry::metrics::metrics()
                                .state_capacity_dropped(self.proc_images.len() as u64);
                            self.proc_images.clear();
                        }
                        if let Some(start) = event_start {
                            self.proc_images.insert(data.pid, (data.exe.clone(), start));
                        }
                        emit(
                            EventClass::Process,
                            EventAction::Create,
                            EventData::ProcessCreate(data),
                        );
                    }
                }
                2 => {
                    let cached = |pid| self.proc_images.get(&pid).map(|(_, start)| *start);
                    let live = crate::telemetry::identity::process_start_time;
                    if let Some(data) = etw_map::process_stop(rec, &self.devices, cached, live) {
                        // A stop of an earlier generation keeps the entry of
                        // the process that took over its PID.
                        if cached(data.pid).is_some_and(|start| match data.process_start_time {
                            Some(stopped) => stopped == start,
                            None => rec.timestamp >= 0 && rec.timestamp as u64 >= start,
                        }) {
                            self.proc_images.remove(&data.pid);
                        }
                        emit(
                            EventClass::Process,
                            EventAction::Terminate,
                            EventData::ProcessTerminate(data),
                        );
                    }
                }
                5 => {
                    if let Some(drv) = etw_map::driver_load(rec, &self.devices, &self.system_root) {
                        if let Some(data) = self.driver_module(drv) {
                            emit(
                                EventClass::Kernel,
                                EventAction::ModuleLoad,
                                EventData::ModuleLoad(data),
                            );
                        }
                    } else if let Some((pid, dll)) = etw_map::image_load(rec, &self.devices) {
                        let process = self
                            .proc_images
                            .get(&pid)
                            .filter(|(_, start)| {
                                etw_map::same_process_generation(
                                    Some(*start),
                                    crate::telemetry::identity::process_start_time(pid),
                                    rec.timestamp,
                                )
                            })
                            .cloned();
                        // Only side-load candidates are shipped (a volume filter,
                        // not a verdict); the backend judges them.
                        if let Some((exe, start)) =
                            process.filter(|(exe, _)| etw_map::is_side_load_candidate(exe, &dll))
                        {
                            emit(
                                EventClass::Kernel,
                                EventAction::ModuleLoad,
                                EventData::ModuleLoad(crate::schema::ModuleLoadData {
                                    pid,
                                    uid: 0,
                                    gid: 0,
                                    username: String::new(),
                                    name: dll.rsplit('\\').next().unwrap_or(&dll).to_string(),
                                    taints: 0,
                                    path: Some(dll),
                                    process_exe: Some(exe),
                                    process_start_time: Some(start),
                                    sha256: None,
                                    hash_error: None,
                                    signature: None,
                                    image_size: None,
                                }),
                            );
                        }
                    }
                }
                _ => {}
            },
            p if p == etw_map::KERNEL_NETWORK => {
                // Send/receive/disconnect only fold into a tracked flow; the
                // disconnect yields the `closed` record with the byte totals.
                if let Some((mut closed, opened)) = self.flows.observe(rec) {
                    // The process was unknown when it opened the flow.
                    if let (Some(pid), None) = (closed.pid, closed.process_start_time) {
                        match self.owner(pid, opened) {
                            etw_map::Owner::Known(start) => closed.process_start_time = Some(start),
                            etw_map::Owner::Exiting => exiting = Some((pid, opened)),
                            etw_map::Owner::Unknown => {}
                        }
                    }
                    emit(
                        EventClass::Network,
                        EventAction::Connection,
                        EventData::NetworkConnection(closed),
                    );
                }
                if let Some(mut data) = etw_map::network_connection(rec, None) {
                    // A live creation time must precede this ETW record. A PID
                    // recycled while the record waited cannot authorize action.
                    if let Some(pid) = data.pid {
                        match self.owner(pid, rec.timestamp) {
                            etw_map::Owner::Known(start) => {
                                data.process_start_time = Some(start);
                                data.process = self
                                    .proc_images
                                    .get(&pid)
                                    .filter(|(_, started)| *started == start)
                                    .map(|(e, _)| e.rsplit('\\').next().unwrap_or(e).to_string());
                            }
                            etw_map::Owner::Exiting => exiting = Some((pid, rec.timestamp)),
                            etw_map::Owner::Unknown => {}
                        }
                    }
                    if let Some(snapshot) = self.flows.open(&data, rec.timestamp) {
                        emit(
                            EventClass::Network,
                            EventAction::Connection,
                            EventData::NetworkConnection(snapshot),
                        );
                    }
                    emit(
                        EventClass::Network,
                        EventAction::Connection,
                        EventData::NetworkConnection(data),
                    );
                }
            }
            p if p == etw_map::KERNEL_FILE => {
                if let Some((pid, path)) = etw_map::pipe_create(rec) {
                    if let Some((data, waits)) = self.pipe_event(rec.timestamp, pid, path) {
                        exiting = waits.map(|pid| (pid, rec.timestamp));
                        emit(
                            EventClass::Filesystem,
                            EventAction::Create,
                            EventData::Filesystem(data),
                        );
                    }
                }
            }
            p if p == etw_map::AMSI => {
                let capture = AMSI_CAPTURE.load(std::sync::atomic::Ordering::Acquire);
                if let Some(mut scan) = etw_map::amsi_scan(rec, capture) {
                    let now_ms = self.started.elapsed().as_millis() as u64;
                    let key = scan.content_sha256.clone().unwrap_or_else(|| {
                        format!(
                            "{}|{}|{}",
                            scan.data.proc.as_deref().unwrap_or_default(),
                            scan.data
                                .fields
                                .get("content_name")
                                .unwrap_or(&serde_json::Value::Null),
                            scan.data
                                .fields
                                .get("scan_result")
                                .unwrap_or(&serde_json::Value::Null),
                        )
                    });
                    let flagged = amsi_flagged(&scan.data.fields);
                    // F109: a flood of benign scans must not spend the budget
                    // that malicious verdicts need; flagged scans skip the gate.
                    if !self.amsi_seen.first_seen(key, now_ms)
                        || !(flagged || self.amsi_gate.allow(now_ms))
                    {
                        crate::telemetry::metrics::metrics()
                            .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
                    } else {
                        if let Some(pid) = scan.data.pid {
                            match self.owner(pid, rec.timestamp) {
                                etw_map::Owner::Known(start) => {
                                    scan.data.process_start_time = Some(start)
                                }
                                etw_map::Owner::Exiting => exiting = Some((pid, rec.timestamp)),
                                etw_map::Owner::Unknown => {}
                            }
                        }
                        emit(
                            EventClass::Log,
                            EventAction::Log,
                            EventData::Log(Box::new(scan.data)),
                        );
                    }
                }
            }
            p if p == etw_map::DNS_CLIENT => {
                self.dns_servers.note(rec);
                if let Some((pid, mut data)) = etw_map::dns_query(rec) {
                    exiting = self
                        .attribute_dns(rec.timestamp, pid, &mut data)
                        .map(|pid| (pid, rec.timestamp));
                    let qtype = rec.int(&["QueryType"]).unwrap_or(0);
                    if let Some(server) = self.dns_servers.take(&data.qname, qtype, rec.timestamp) {
                        data.server_addr = server;
                    }
                    crate::deception::activity::record_hostname(&data.qname);
                    emit(
                        EventClass::Network,
                        EventAction::DnsResponse,
                        EventData::DnsResolution(data),
                    );
                }
            }
            _ => {}
        }
        if let Some((pid, observed)) = exiting {
            if let Some(event) = out.pop() {
                let now = self.now_ms();
                out.extend(self.awaiting_stop.hold(pid, observed, now, event));
            }
        }
        out
    }

    /// A kernel-mode image load as a `kernel/module_load` event: path, size,
    /// image hash and embedded-signature verdict. Rate-limited; a refusal is
    /// counted as `rate_limit_applied`. Runs inside `spawn_blocking`, so the
    /// file reads do not occupy an async worker.
    fn driver_module(&mut self, drv: etw_map::DriverLoad) -> Option<crate::schema::ModuleLoadData> {
        let now_ms = self.started.elapsed().as_millis() as u64;
        if !self.driver_gate.allow(now_ms) {
            crate::telemetry::metrics::metrics()
                .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
            return None;
        }
        let path = std::path::Path::new(&drv.path);
        let hash = image_hash::hash_image(path);
        let signature = match hash.digest() {
            Some(digest) => {
                if self.driver_signatures.len() >= 1024 {
                    crate::telemetry::metrics::metrics()
                        .state_capacity_dropped(self.driver_signatures.len() as u64);
                    self.driver_signatures.clear();
                }
                *self
                    .driver_signatures
                    .entry(digest.to_string())
                    .or_insert_with(|| signature_verdict(path))
            }
            // No digest: the file is unreadable or too large, so a verdict
            // about it would not describe what was loaded.
            None => "unverified",
        };
        Some(crate::schema::ModuleLoadData {
            // Kernel images belong to the System process.
            pid: 4,
            uid: 0,
            gid: 0,
            username: "SYSTEM".into(),
            name: drv.name,
            taints: 0,
            path: Some(drv.path),
            process_exe: None,
            process_start_time: None,
            sha256: hash.digest().map(str::to_owned),
            hash_error: hash.failure(),
            signature: Some(signature.into()),
            image_size: drv.image_size,
        })
    }

    /// A named-pipe create/connect as a filesystem create under `\\.\pipe\`.
    /// Pipe names are never allow-listed (a Cobalt Strike profile can imitate
    /// any browser's pipe names), so volume is bounded by per-(pid, name)
    /// deduplication and a token bucket; both refusals are counted as
    /// `rate_limit_applied`. Also returns the PID when its process has exited
    /// and its stop record is still to come.
    fn pipe_event(
        &mut self,
        observed: i64,
        pid: u32,
        path: String,
    ) -> Option<(crate::schema::FilesystemEventData, Option<i32>)> {
        let now_ms = self.started.elapsed().as_millis() as u64;
        let limited = !self.pipes_seen.first_seen((pid, path.clone()), now_ms)
            || !self.pipe_gate.allow(now_ms);
        if limited {
            crate::telemetry::metrics::metrics()
                .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
            return None;
        }
        let pid = i32::try_from(pid).ok().filter(|p| *p > 0);
        // Same generation rule as network events: a recycled PID never lends
        // its image to a pipe it did not open.
        let mut exiting = None;
        let actor = pid.map(|pid| {
            let start = match self.owner(pid, observed) {
                etw_map::Owner::Known(start) => Some(start),
                etw_map::Owner::Exiting => {
                    exiting = Some(pid);
                    None
                }
                etw_map::Owner::Unknown => None,
            };
            let exe = start.and_then(|s| {
                self.proc_images
                    .get(&pid)
                    .filter(|(_, started)| *started == s)
                    .map(|(image, _)| image.clone())
            });
            crate::schema::ProcessLineage {
                pid,
                process_start_time: start,
                uid: 0,
                gid: 0,
                username: String::new(),
                comm: exe
                    .as_deref()
                    .map(|e| e.rsplit('\\').next().unwrap_or(e).to_string())
                    .unwrap_or_default(),
                exe,
                cmdline: None,
                ancestors: Vec::new(),
            }
        });
        let data = crate::schema::FilesystemEventData {
            path,
            operation: crate::schema::FilesystemOperation::Created,
            source: crate::schema::FilesystemSource::Realtime,
            integrity: crate::schema::IntegrityStatus::NotChecked,
            expected_hash: None,
            actual_hash: None,
            size_delta: None,
            actor_evidence: actor
                .is_some()
                .then_some(crate::schema::FileActorEvidence::Kernel),
            actor,
            change_summary: None,
            content_kind: None,
        };
        Some((data, exiting))
    }

    /// Names the process behind a DNS-Client event. The DNS-Client library runs
    /// in the requesting process, so the event's logging PID is the requester
    /// (or the Dnscache service host). Attribution is dropped when the PID's
    /// creation time is not proven for the time of the record (PID reuse).
    /// Returns the PID when its process has exited and its stop record is
    /// still to come.
    fn attribute_dns(
        &mut self,
        observed: i64,
        pid: u32,
        data: &mut crate::schema::DnsResolutionData,
    ) -> Option<i32> {
        let pid = i32::try_from(pid).ok().filter(|pid| *pid > 0)?;
        let start = match self.owner(pid, observed) {
            etw_map::Owner::Known(start) => start,
            etw_map::Owner::Exiting => return Some(pid),
            etw_map::Owner::Unknown => return None,
        };
        let known = self
            .proc_images
            .get(&pid)
            .filter(|(_, s)| *s == start)
            .map(|(image, _)| image.rsplit('\\').next().unwrap_or(image).to_string());
        let spid = Pid::from_u32(pid as u32);
        let name = known.or_else(|| {
            // A throwaway table: its handle is released on return.
            let mut sys = System::new();
            sys.refresh_process_specifics(spid, ProcessRefreshKind::new());
            let name = sys.process(spid).map(|p| p.name().to_string());
            // An exited process has no name to ask for; whoever holds its PID
            // now must not lend one.
            name.filter(|_| crate::telemetry::identity::process_start_time(pid) == Some(start))
        });
        data.pid = Some(pid);
        data.process = name.filter(|n| !n.is_empty());
        data.process_start_time = Some(start);
        None
    }

    /// The image hash of a process that was gone before [`Self::enrich_process`]
    /// could look: most short-lived tools. No signature verdict, because that
    /// can calm an alert and the file could have been swapped.
    fn hash_exited(&self, rec: &EtwRecord, enrich: &mut ProcessEnrichment, start: u64) {
        let Some(image) = enrich
            .exe
            .clone()
            .or_else(|| etw_map::start_image(rec, &self.devices))
        else {
            return;
        };
        // Local drives only: a dead network share would block the decoder.
        if image.as_bytes().get(1..3) != Some(br":\") {
            return;
        }
        let hash = crate::telemetry::image_hash::hash_image_unchanged_since(
            std::path::Path::new(&image),
            start,
        );
        enrich.exe_sha256 = hash.digest().map(str::to_owned);
        enrich.exe_sha256_error = hash.failure();
    }

    /// Command line, account and image hash for a process that is (usually)
    /// still alive. Best-effort: a process gone before this runs still yields
    /// its start event without these.
    fn enrich_process(&mut self, pid: i32) -> ProcessEnrichment {
        if pid <= 0 {
            return ProcessEnrichment::default();
        }
        let spid = Pid::from_u32(pid as u32);
        // A throwaway table: its handle is released when this function returns.
        let mut sys = System::new();
        sys.refresh_process_specifics(
            spid,
            ProcessRefreshKind::new()
                .with_cmd(UpdateKind::Always)
                .with_exe(UpdateKind::Always)
                .with_user(UpdateKind::Always),
        );
        let Some(proc_) = sys.process(spid) else {
            return ProcessEnrichment::default();
        };
        let exe = proc_.exe().map(|p| p.to_string_lossy().into_owned());
        let cmdline = {
            let c = proc_.cmd().join(" ");
            (!c.is_empty()).then_some(c)
        };
        let username = crate::telemetry::identity::windows_process_account(pid);
        // Runs inside `spawn_blocking` (see the decode loop), so the streaming
        // hash never occupies an async worker.
        let (hash, signature) = exe
            .as_deref()
            .map(|e| hash_and_signature(std::path::Path::new(e)))
            .unwrap_or((HashOutcome::NoPath, None));
        ProcessEnrichment {
            exe,
            cmdline,
            username,
            exe_sha256: hash.digest().map(str::to_owned),
            exe_sha256_error: hash.failure(),
            signature: signature.map(str::to_owned),
        }
    }
}

fn signature_verdict(path: &std::path::Path) -> &'static str {
    if crate::inventory::windows_drivers::embedded_signature_valid(path) {
        image_signature::VALID
    } else {
        image_signature::UNVERIFIED
    }
}

/// Map `\Device\HarddiskVolumeN` → `C:` for every drive letter, via
/// QueryDosDeviceW. Rebuilt once at startup (mounts rarely change).
pub(super) fn device_map() -> DeviceMap {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut map = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wdrive = utf16(&drive);
        let mut target = [0u16; MAX_PATH as usize];
        let n =
            unsafe { QueryDosDeviceW(wdrive.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if n > 0 {
            let end = target.iter().position(|&c| c == 0).unwrap_or(target.len());
            let device = String::from_utf16_lossy(&target[..end]);
            if device.starts_with("\\Device\\") {
                map.push((device, drive));
            }
        }
    }
    map
}

/// Whether an AMSI scan record carries a malware or admin-block verdict
/// (`AMSI_RESULT_BLOCKED_BY_ADMIN_START` = 0x4000 and above, as in `etw_map`).
fn amsi_flagged(fields: &serde_json::Map<String, serde_json::Value>) -> bool {
    fields
        .get("scan_result")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|r| r >= 0x4000)
}

#[cfg(test)]
mod native_tests {
    use super::*;

    /// Regression (F109): flagged verdicts bypass the shared AMSI rate gate.
    #[test]
    fn amsi_flagged_reads_the_verdict_threshold() {
        let mut fields = serde_json::Map::new();
        assert!(!amsi_flagged(&fields));
        for (result, flagged) in [
            (0u32, false),
            (1, false),
            (0x3fff, false),
            (0x4000, true),
            (32768, true),
        ] {
            fields.insert("scan_result".into(), result.into());
            assert_eq!(amsi_flagged(&fields), flagged, "{result}");
        }
    }

    #[test]
    fn batch_of_unrelated_records_decodes_to_nothing() {
        let mut state = DecodeState::new();
        let records = vec![EtwRecord::default(), EtwRecord::default()];
        assert!(map_batch(&mut state, &records, "agent", "host").is_empty());
        assert!(map_batch(&mut state, &[], "agent", "host").is_empty());
    }

    #[test]
    fn tdh_filetime_preserves_create_time_generation() {
        let created = 133_400_000_000_000_000u64;
        let v = interpret(TDH_INTYPE_FILETIME as u16, created.to_le_bytes().to_vec());
        assert!(matches!(v, EtwValue::Int(n, _) if n == created));
        assert!(matches!(
            interpret(TDH_INTYPE_FILETIME as u16, vec![0; 7]),
            EtwValue::Bytes(_)
        ));
    }

    fn own_handle_count() -> u32 {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
        let mut count = 0u32;
        // SAFETY: the pseudo handle is always valid; `count` is a valid out slot.
        assert_ne!(
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
            0
        );
        count
    }

    /// Regression: the decoder kept a `sysinfo::System` that accumulated every
    /// enriched process together with an open handle to it. After the children
    /// have exited and been reaped, no handle to them may be left behind.
    #[test]
    fn enriching_processes_does_not_retain_their_handles() {
        const CHILDREN: usize = 40;
        // The count is for the whole test process, and hundreds of other tests
        // run in it concurrently, so a single reading can be pushed over the
        // threshold by unrelated handles. A real leak retains about one handle
        // per enrichment on *every* attempt; noise does not repeat, so one clean
        // attempt out of three shows there is no leak.
        let mut last = (0, 0);
        for _ in 0..3 {
            let mut state = DecodeState::new();
            // Warm up lazily initialised OS state.
            let _ = state.enrich_process(std::process::id() as i32);
            let mut children: Vec<std::process::Child> = (0..CHILDREN)
                .map(|_| {
                    std::process::Command::new("cmd.exe")
                        .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
                        .spawn()
                        .unwrap()
                })
                .collect();
            // Measure only around the enrichments, with every child alive: the
            // window is short, so handles of tests running alongside rarely
            // land in it, and Rust's own `Child` handles are in both readings.
            let baseline = own_handle_count();
            for child in &children {
                let _ = state.enrich_process(child.id() as i32);
            }
            let after = own_handle_count();
            for child in &mut children {
                let _ = child.kill();
                let _ = child.wait();
            }
            drop(children);
            if after < baseline + 8 {
                return;
            }
            last = (baseline, after);
        }
        panic!(
            "{} process handles were retained across {CHILDREN} enrichments ({} -> {}) on every one of 3 attempts",
            last.1.saturating_sub(last.0),
            last.0,
            last.1
        );
    }

    /// Requires elevation; deliberately fails instead of claiming a skipped sensor worked.
    #[tokio::test]
    #[ignore = "native ETW acceptance; run elevated on Windows"]
    async fn native_etw_two_sessions_deliver_to_their_own_sink() {
        for _ in 0..2 {
            let (tx, mut rx) = tokio::sync::mpsc::channel(8192);
            let sink = Arc::new(Sink {
                tx,
                budget: Arc::new(tokio::sync::Semaphore::new(QUEUE_BYTES)),
                lost: std::sync::atomic::AtomicU64::new(0),
                kernel_file_pipes_only: true,
            });
            let session =
                Session::start(sink).expect("ETW session requires an elevated Windows runner");
            let control = Arc::clone(&session.control);
            let trace = std::thread::spawn(move || session.process());
            let guard = RunGuard(control);
            // A real-time session drops events logged before its consumer is
            // attached, and `process()` attaches on another thread. Start a
            // fresh child every second until one of them is seen, instead of
            // racing a single child against the consumer start.
            let spawn = || {
                std::process::Command::new("cmd.exe")
                    .args(["/C", "ping -n 3 127.0.0.1 >NUL"])
                    .spawn()
                    .unwrap()
            };
            let mut children = vec![spawn()];
            let received = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                tick.tick().await;
                loop {
                    tokio::select! {
                        record = rx.recv() => {
                            let Some(queued) = record else { return false };
                            let record = &queued.record;
                            let pid = record.int(&["ProcessID", "ProcessId"]);
                            if record.provider == etw_map::KERNEL_PROCESS
                                && record.id == 1
                                && children.iter().any(|c| Some(c.id() as u64) == pid)
                            {
                                assert!(
                                    etw_map::create_time(record).is_some(),
                                    "real FILETIME was not decoded"
                                );
                                assert!(etw_map::filetime_timestamp(record.timestamp).is_some());
                                return true;
                            }
                        }
                        _ = tick.tick() => children.push(spawn()),
                    }
                }
            })
            .await;
            drop(guard);
            trace.join().unwrap();
            for mut child in children {
                let _ = child.kill();
                let _ = child.wait();
            }
            assert!(
                received.unwrap(),
                "new session did not deliver the process start"
            );
        }
    }
}

#[cfg(test)]
mod record_budget_tests {
    use super::*;

    #[test]
    fn byte_budget_accounts_for_heap_payloads_and_is_returned_after_mapping() {
        let mut record = EtwRecord::default();
        record
            .props
            .insert("one".into(), EtwValue::Bytes(vec![0; MAX_PROP_BYTES]));
        let original = record_charge(&record);
        record.captured = Some(ProcessEnrichment {
            cmdline: Some("x".repeat(MAX_PROP_BYTES)),
            ..Default::default()
        });
        let charge = record_charge(&record);
        assert!(charge >= original + MAX_PROP_BYTES);
        let budget = Arc::new(tokio::sync::Semaphore::new(charge));
        let queued = QueuedRecord {
            record,
            _budget: Arc::clone(&budget)
                .try_acquire_many_owned(charge as u32)
                .unwrap(),
        };
        assert!(budget.try_acquire().is_err());
        drop(queued);
        assert_eq!(budget.available_permits(), charge);
    }
}
