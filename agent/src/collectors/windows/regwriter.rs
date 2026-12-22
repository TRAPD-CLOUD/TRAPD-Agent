//! `Microsoft-Windows-Kernel-Registry` session for registry writer
//! attribution.
//!
//! Emits no events itself. It feeds
//! [`crate::collectors::registry_writer::hub`], and the registry watcher in
//! `regwatch.rs` reconciles those writes with its snapshot diff: a reported
//! change gains the writing process, and a value that was set and removed
//! between two snapshots is reported at all.
//!
//! Own session (`TRAPD-Agent-Registry`), like the file-actor sensor: the
//! provider logs every registry open on the host, and that volume must never
//! compete with process events for the main session's buffers. Everything is
//! filtered in the callback, on the raw payload, by the watch table; nothing
//! unfiltered leaves this file. Parsing, key tracking, bounds and rate limits
//! are in the platform-neutral `registry_writer.rs`; this file is the ETW
//! plumbing only.
//!
//! Failure handling: if the session cannot start, ends, or loses too many
//! events, the sensor reports its state through `telemetry::coverage` and the
//! registry watcher keeps working exactly as without it (snapshot and diff,
//! no writer).
//!
//! Not field-verified on a Windows host. The assumptions are listed in
//! `registry_writer.rs`; the CPU cost has not been measured.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use tracing::{info, warn};
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_RECORD, EVENT_TRACE_LOGFILEW};

use super::etw::{decode_record, guid_to_u128, NativeControl, Session};
use super::registry::{self, Hive};
use crate::collectors::etw_map::{self, LossGuard};
use crate::collectors::registry_watch::SPECS;
use crate::collectors::registry_writer::{
    self, parse_key_open, parse_value_delete, parse_value_set, PathRules, Tracker,
    EVENT_CREATE_KEY, EVENT_DELETE_VALUE, EVENT_OPEN_KEY, EVENT_SET_VALUE, KERNEL_REGISTRY,
    KERNEL_REGISTRY_KEYWORDS, PROCESS_LIFETIME_KEYWORDS,
};
use crate::config::AgentConfig;
use crate::telemetry::coverage;

const SESSION_NAME: &str = "TRAPD-Agent-Registry";
/// `EVENT_HEADER_FLAG_32_BIT_HEADER`: pointers in the payload are 4 bytes.
const HEADER_32_BIT: u16 = 0x0020;
/// Largest payload looked at. Registry events are far smaller.
const MAX_PAYLOAD: usize = 64 * 1024;
/// How often counters reach coverage and the switch is re-read.
const PUBLISH_EVERY: Duration = Duration::from_secs(5);
/// Events the session may lose before it is stopped: a consumer that cannot
/// keep up produces wrong names, and its attribution is worth less than the
/// CPU it then burns.
const SHED_AFTER_LOST: u64 = 5000;
/// How long a shed sensor stays off before it is tried again.
const SHED_PAUSE: Duration = Duration::from_secs(15 * 60);
/// Wait before a session that could not start or ended is tried again.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// What the callbacks see behind their context pointer.
struct Context {
    tracker: Mutex<Tracker>,
    /// Highest `EventsLost` the consumer reported.
    lost: AtomicU64,
}

/// The running session, for [`flush`].
static ACTIVE: Mutex<Option<Arc<NativeControl>>> = Mutex::new(None);

/// Ask the running session to deliver its buffered events now. The registry
/// watcher calls this before a snapshot so the writes that led to it are in
/// the hub when the diff is planned. Without a session it does nothing.
pub fn flush() {
    let control = ACTIVE.lock().ok().and_then(|active| active.clone());
    if let Some(control) = control {
        let _ = control.flush();
    }
}

/// Marks the session active and stops it when dropped, on every exit path
/// including cancellation.
struct ActiveGuard(Arc<NativeControl>);

impl ActiveGuard {
    fn new(control: Arc<NativeControl>) -> Self {
        if let Ok(mut active) = ACTIVE.lock() {
            *active = Some(Arc::clone(&control));
        }
        registry_writer::hub().set_active(true);
        Self(control)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        registry_writer::hub().set_active(false);
        if let Ok(mut active) = ACTIVE.lock() {
            *active = None;
        }
        self.0.stop();
    }
}

fn enabled(config: &RwLock<AgentConfig>) -> bool {
    config
        .read()
        .map(|c| c.etw_enabled && c.registry_writer_etw_enabled)
        .unwrap_or(false)
}

fn publish(state: &str, rate_limited_reported: &mut u64) {
    let counters = &registry_writer::hub().counters;
    let refused =
        counters.rate_limited.load(Ordering::Relaxed) + counters.queue_full.load(Ordering::Relaxed);
    let newly_refused = refused.saturating_sub(*rate_limited_reported);
    if newly_refused > 0 {
        crate::telemetry::metrics::metrics().events_dropped(
            crate::telemetry::DropReason::RateLimitApplied,
            newly_refused,
        );
        *rate_limited_reported = refused;
    }
    let snapshot = counters.snapshot();
    coverage::update(|c| {
        c.registry_writer_sensor = Some(state.to_string());
        c.registry_writer_counters = snapshot;
    });
}

/// Runs the sensor while `etw_enabled` and `registry_writer_etw_enabled` are
/// both set in the signed config, and retries it when it fails. Never returns;
/// the caller aborts the task.
pub async fn supervise(config: Arc<RwLock<AgentConfig>>) {
    let mut reported = 0u64;
    loop {
        if enabled(&config) {
            match run(&config, &mut reported).await {
                Ok(()) => info!("registry writer sensor switched off by config"),
                Err(error) => {
                    warn!(%error, "registry writer sensor unavailable; registry changes are reported without their writer");
                    publish("unavailable", &mut reported);
                    tokio::time::sleep(RETRY_AFTER).await;
                    continue;
                }
            }
        }
        publish("off", &mut reported);
        tokio::time::sleep(PUBLISH_EVERY).await;
    }
}

async fn run(config: &RwLock<AgentConfig>, reported: &mut u64) -> Result<()> {
    // Which numbered control set `CurrentControlSet` stands for. Without it
    // only writes that name the alias itself are matched.
    let current_set = registry::dword_in(Hive::LocalMachine, r"SYSTEM\Select", "Current", 0);
    let context = Arc::new(Context {
        tracker: Mutex::new(Tracker::new(PathRules::new(SPECS, current_set))),
        lost: AtomicU64::new(0),
    });
    let pointer = Arc::as_ptr(&context) as *mut std::ffi::c_void;
    // SAFETY: `pointer` refers to `context`, which the session keeps alive
    // until its consumer thread has returned; both callbacks expect a
    // `Context` behind it.
    let session = unsafe {
        Session::start_with(
            SESSION_NAME,
            &[
                (KERNEL_REGISTRY, KERNEL_REGISTRY_KEYWORDS, true),
                // Names writers that exit before their write is delivered.
                (etw_map::KERNEL_PROCESS, PROCESS_LIFETIME_KEYWORDS, false),
            ],
            event_callback,
            buffer_callback,
            pointer,
            Arc::clone(&context) as Arc<dyn std::any::Any + Send + Sync>,
        )
    }
    .context("start Kernel-Registry ETW session")?;
    let guard = ActiveGuard::new(Arc::clone(&session.control));
    let trace_thread = std::thread::Builder::new()
        .name("trapd-etw-registry".into())
        .spawn(move || session.process())
        .context("spawn Kernel-Registry ETW thread")?;
    info!(
        current_control_set = ?current_set,
        "registry writer sensor: Kernel-Registry session started"
    );
    let mut loss = LossGuard::new(0, SHED_AFTER_LOST);
    loop {
        publish("etw", reported);
        tokio::time::sleep(PUBLISH_EVERY).await;
        if trace_thread.is_finished() {
            return Err(anyhow!("Kernel-Registry ETW session ended"));
        }
        if !enabled(config) {
            return Ok(());
        }
        if loss.observe(context.lost.load(Ordering::Relaxed)) {
            drop(guard);
            warn!(
                lost = context.lost.load(Ordering::Relaxed),
                "registry writer sensor is losing events; switched off for a while"
            );
            publish("shed", reported);
            tokio::time::sleep(SHED_PAUSE).await;
            return Err(anyhow!("Kernel-Registry ETW session shed after event loss"));
        }
    }
}

unsafe extern "system" fn buffer_callback(log: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if let Some(log) = log.as_ref() {
        if let Some(context) = (log.Context as *const Context).as_ref() {
            let count = u64::from(log.EventsLost);
            let before = context.lost.fetch_max(count, Ordering::Relaxed);
            let lost = count.saturating_sub(before);
            if lost > 0 {
                registry_writer::hub()
                    .counters
                    .events_lost
                    .fetch_add(lost, Ordering::Relaxed);
                crate::telemetry::metrics::metrics()
                    .events_dropped(crate::telemetry::DropReason::KernelRingbufferFull, lost);
                if let Ok(mut tracker) = context.tracker.lock() {
                    tracker.events_lost();
                }
            }
        }
    }
    1
}

/// Runs on the ProcessTrace thread for every event of the session. Registry
/// events are read from the raw payload and dropped here unless they concern
/// a watched key or one of its parents.
unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    let Some(record) = record.as_ref() else {
        return;
    };
    let Some(context) = (record.UserContext as *const Context).as_ref() else {
        return;
    };
    let header = &record.EventHeader;
    let provider = guid_to_u128(&header.ProviderId);
    let id = header.EventDescriptor.Id;
    if provider == etw_map::KERNEL_PROCESS {
        if !matches!(id, 1 | 2) {
            return;
        }
        let Some(decoded) = decode_record(record) else {
            return;
        };
        let pid = decoded
            .int(&["ProcessID", "ProcessId"])
            .and_then(|pid| i32::try_from(pid).ok());
        let (Some(pid), Ok(mut tracker)) = (pid, context.tracker.lock()) else {
            return;
        };
        if id == 1 {
            if let Some(start) = etw_map::create_time(&decoded) {
                tracker.process_started(pid, start, &registry_writer::hub().counters);
            }
        } else {
            tracker.process_stopped(pid, decoded.timestamp);
        }
        return;
    }
    if provider != KERNEL_REGISTRY {
        return;
    }
    let hub = registry_writer::hub();
    hub.counters.events_seen.fetch_add(1, Ordering::Relaxed);
    if !matches!(
        id,
        EVENT_CREATE_KEY | EVENT_OPEN_KEY | EVENT_SET_VALUE | EVENT_DELETE_VALUE
    ) {
        return;
    }
    let payload: &[u8] = if record.UserData.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(
            record.UserData as *const u8,
            usize::from(record.UserDataLength).min(MAX_PAYLOAD),
        )
    };
    let pointer_size = if header.Flags & HEADER_32_BIT != 0 {
        4
    } else {
        8
    };
    let live = |pid: i32| crate::telemetry::identity::process_start_time(pid);
    let malformed = || {
        hub.counters.malformed.fetch_add(1, Ordering::Relaxed);
    };
    match id {
        EVENT_CREATE_KEY | EVENT_OPEN_KEY => {
            let Some(open) = parse_key_open(payload, pointer_size) else {
                return malformed();
            };
            // Most opens fail (probing for optional keys): done before the lock.
            if open.status != 0 {
                return;
            }
            if let Ok(mut tracker) = context.tracker.lock() {
                tracker.key_opened(&open, &hub.counters);
            }
        }
        EVENT_SET_VALUE => {
            let Some(set) = parse_value_set(payload, pointer_size) else {
                return malformed();
            };
            if set.status != 0 {
                return;
            }
            let op = context.tracker.lock().ok().and_then(|tracker| {
                tracker.value_set(&set, header.ProcessId, header.TimeStamp, &live)
            });
            if let Some(op) = op {
                hub.record(op);
            }
        }
        _ => {
            let Some(delete) = parse_value_delete(payload, pointer_size) else {
                return malformed();
            };
            if delete.status != 0 {
                return;
            }
            let op = context.tracker.lock().ok().and_then(|tracker| {
                tracker.value_deleted(&delete, header.ProcessId, header.TimeStamp, &live)
            });
            if let Some(op) = op {
                hub.record(op);
            }
        }
    }
}
