//! ETW session for process access and remote threads (spike, issue #302).
//!
//! Subscribes to `Microsoft-Windows-Kernel-Audit-API-Calls` (OpenProcess,
//! OpenThread, TerminateProcess) and to the process and thread keywords of
//! `Microsoft-Windows-Kernel-Process`, in its own session
//! (`TRAPD-Agent-ProcAccess`) so its volume never competes with the main
//! session's buffers. Parsing, filters and counters are in the
//! platform-neutral `process_access.rs`; this file is the ETW plumbing.
//!
//! Off by default. It runs only when the signed config has `etw_enabled` and
//! the protected `agent.env` sets `TRAPD_ETW_PROCESS_ACCESS=1`, like the
//! file-actor sensor, until its cost has been measured on real hosts. It
//! emits no events: matches go to the debug log under
//! `trapd::process_access`, counters and the consumer thread's CPU share to
//! coverage (`process_access_sensor`, `process_access_counters`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_RECORD, EVENT_TRACE_LOGFILEW};
use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

use super::etw::{guid_to_u128, Session};
use crate::collectors::etw_map::{self, LossGuard};
use crate::collectors::process_access::{
    Callers, Counters, CpuMeter, Event, Matched, Sensor, Source, AUDIT_API_CALLS,
    KERNEL_PROCESS_KEYWORDS, LOG,
};
use crate::config::AgentConfig;
use crate::telemetry::coverage;

const SESSION_NAME: &str = "TRAPD-Agent-ProcAccess";
/// Environment switch in the protected `agent.env`.
const SWITCH: &str = "TRAPD_ETW_PROCESS_ACCESS";
/// Largest payload looked at; the events used here are a few dozen bytes.
const MAX_PAYLOAD: usize = 4096;
const PUBLISH_EVERY: Duration = Duration::from_secs(5);
/// How often the callback samples its own thread's CPU time.
const CPU_SAMPLE_EVERY: Duration = Duration::from_secs(1);
const SHED_AFTER_LOST: u64 = 5000;
const SHED_PAUSE: Duration = Duration::from_secs(15 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// What the callbacks see behind their context pointer.
struct Context {
    sensor: Mutex<Sensor>,
    counters: Counters,
    /// Highest `EventsLost` the consumer reported.
    lost: AtomicU64,
    /// Origin of `cpu_sampled_ms`.
    started: Instant,
    cpu_sampled_ms: AtomicU64,
}

/// `TRAPD_ETW_PROCESS_ACCESS` is set to a true value.
pub fn switched_on() -> bool {
    std::env::var(SWITCH)
        .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn enabled(config: &RwLock<AgentConfig>) -> bool {
    switched_on() && config.read().map(|c| c.etw_enabled).unwrap_or(false)
}

fn publish(state: &str, counters: Option<&Counters>) {
    let snapshot = counters.map(Counters::snapshot).unwrap_or_default();
    coverage::update(|c| {
        c.process_access_sensor = Some(state.to_string());
        c.process_access_counters = snapshot;
    });
}

/// The pid of `services.exe`, only if its image is the one in System32: a
/// process that merely carries the name must not be filtered.
fn services_pid() -> Option<u32> {
    use sysinfo::{ProcessRefreshKind, System};
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let expected = format!(r"{root}\System32\services.exe");
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessRefreshKind::new());
    sys.processes()
        .iter()
        .filter(|(_, p)| p.name().eq_ignore_ascii_case("services.exe"))
        .map(|(pid, _)| pid.as_u32())
        .find(|pid| {
            i32::try_from(*pid)
                .ok()
                .and_then(crate::telemetry::identity::windows_process_image)
                .is_some_and(|image| image.eq_ignore_ascii_case(&expected))
        })
}

/// Runs the sensor while it is switched on and retries it when it fails.
/// Never returns; the caller aborts the task.
pub async fn supervise(config: Arc<RwLock<AgentConfig>>) {
    loop {
        if enabled(&config) {
            match run(&config).await {
                Ok(Exit::Off) => info!("process access sensor switched off"),
                Ok(Exit::Shed) => {
                    // `run` already published `shed`; wait before retrying.
                    tokio::time::sleep(SHED_PAUSE).await;
                    continue;
                }
                Err(error) => {
                    warn!(%error, "process access sensor unavailable");
                    publish("unavailable", None);
                    tokio::time::sleep(RETRY_AFTER).await;
                    continue;
                }
            }
        }
        publish("off", None);
        tokio::time::sleep(PUBLISH_EVERY).await;
    }
}

/// Why a running session ended without an error.
enum Exit {
    /// Switched off in config or agent.env.
    Off,
    /// Lost too many events; paused for [`SHED_PAUSE`].
    Shed,
}

async fn run(config: &RwLock<AgentConfig>) -> Result<Exit> {
    let callers = Callers {
        own: std::process::id(),
        services: tokio::task::spawn_blocking(services_pid)
            .await
            .ok()
            .flatten(),
    };
    if callers.services.is_none() {
        warn!("process access sensor: services.exe not verified; its calls are not filtered");
    }
    let context = Arc::new(Context {
        sensor: Mutex::new(Sensor::new(callers)),
        counters: Counters::default(),
        lost: AtomicU64::new(0),
        started: Instant::now(),
        cpu_sampled_ms: AtomicU64::new(0),
    });
    let pointer = Arc::as_ptr(&context) as *mut std::ffi::c_void;
    // SAFETY: `pointer` refers to `context`, which the session keeps alive
    // until its consumer thread has returned; both callbacks expect a
    // `Context` behind it.
    let session = unsafe {
        Session::start_with(
            SESSION_NAME,
            &[
                (AUDIT_API_CALLS, u64::MAX, true),
                (etw_map::KERNEL_PROCESS, KERNEL_PROCESS_KEYWORDS, true),
            ],
            event_callback,
            buffer_callback,
            pointer,
            Arc::clone(&context) as Arc<dyn std::any::Any + Send + Sync>,
        )
    }
    .context("start process access ETW session")?;
    let control = Arc::clone(&session.control);
    let trace_thread = std::thread::Builder::new()
        .name("trapd-etw-procaccess".into())
        .spawn(move || session.process())
        .context("spawn process access ETW thread")?;
    // Stops the session on every exit path, cancellation included.
    struct Stop(Arc<super::etw::NativeControl>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.stop();
        }
    }
    let stop = Stop(control);
    info!(
        own = callers.own,
        services = ?callers.services,
        "process access sensor: session started"
    );
    let mut loss = LossGuard::new(0, SHED_AFTER_LOST);
    let mut meter = CpuMeter::default();
    loop {
        let counters = &context.counters;
        let cpu_us = counters.consumer_cpu_us.load(Ordering::Relaxed);
        if let Some(ppm) = meter.sample(cpu_us, context.started.elapsed()) {
            counters.cpu_core_ppm.store(ppm, Ordering::Relaxed);
            counters.cpu_core_ppm_peak.fetch_max(ppm, Ordering::Relaxed);
        }
        publish("etw", Some(counters));
        tokio::time::sleep(PUBLISH_EVERY).await;
        if trace_thread.is_finished() {
            return Err(anyhow!("process access ETW session ended"));
        }
        if !enabled(config) {
            return Ok(Exit::Off);
        }
        if loss.observe(context.lost.load(Ordering::Relaxed)) {
            drop(stop);
            warn!(
                lost = context.lost.load(Ordering::Relaxed),
                "process access sensor is losing events; switched off for a while"
            );
            publish("shed", Some(&context.counters));
            return Ok(Exit::Shed);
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
                context
                    .counters
                    .events_lost
                    .fetch_add(lost, Ordering::Relaxed);
            }
        }
    }
    1
}

fn filetime_u64(t: &FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

/// Stores the consumer thread's CPU time, at most once per
/// [`CPU_SAMPLE_EVERY`]. Runs on the ProcessTrace thread.
fn sample_cpu(context: &Context, now: Instant) {
    let now_ms = u64::try_from(now.duration_since(context.started).as_millis()).unwrap_or(0);
    let last = context.cpu_sampled_ms.load(Ordering::Relaxed);
    if last != 0 && now_ms.saturating_sub(last) < CPU_SAMPLE_EVERY.as_millis() as u64 {
        return;
    }
    context
        .cpu_sampled_ms
        .store(now_ms.max(1), Ordering::Relaxed);
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the pseudo handle of the calling thread is always valid.
    let ok = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if ok != 0 {
        let total_100ns = filetime_u64(&kernel) + filetime_u64(&user);
        context
            .counters
            .consumer_cpu_us
            .store(total_100ns / 10, Ordering::Relaxed);
    }
}

fn log_match(matched: &Matched) {
    let a = &matched.access;
    let image = |pid: u32| {
        i32::try_from(pid)
            .ok()
            .and_then(crate::telemetry::identity::windows_process_image)
            .unwrap_or_default()
    };
    debug!(
        target: LOG,
        kind = a.kind.label(),
        caller = a.caller,
        caller_image = %image(a.caller),
        target_pid = a.target,
        target_image = %image(a.target),
        thread = ?a.thread,
        access = ?a.mask.map(|m| format!("{m:#x}")),
        classes = ?matched.classes.labels(a.kind),
        granted = a.granted(),
        status = ?a.status.map(|s| format!("{s:#x}")),
        "process access"
    );
}

/// Runs on the ProcessTrace thread for every event of the session.
unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    let entered = Instant::now();
    let Some(record) = record.as_ref() else {
        return;
    };
    let Some(context) = (record.UserContext as *const Context).as_ref() else {
        return;
    };
    let header = &record.EventHeader;
    let source = match guid_to_u128(&header.ProviderId) {
        AUDIT_API_CALLS => Some(Source::AuditApiCalls),
        etw_map::KERNEL_PROCESS => Some(Source::KernelProcess),
        _ => None,
    };
    if let Some(source) = source {
        let payload: &[u8] = if record.UserData.is_null() {
            &[]
        } else {
            std::slice::from_raw_parts(
                record.UserData as *const u8,
                usize::from(record.UserDataLength).min(MAX_PAYLOAD),
            )
        };
        let logging = tracing::enabled!(target: LOG, tracing::Level::DEBUG);
        let matched = context.sensor.lock().ok().and_then(|mut sensor| {
            let event = Event {
                source,
                id: header.EventDescriptor.Id,
                header_pid: header.ProcessId,
                at: header.TimeStamp,
                payload,
            };
            sensor.on_event(event, logging, &context.counters)
        });
        if let Some(matched) = matched.filter(|m| m.log) {
            log_match(&matched);
        }
    }
    sample_cpu(context, entered);
    let spent = u64::try_from(entered.elapsed().as_nanos()).unwrap_or(u64::MAX);
    context
        .counters
        .callback_ns
        .fetch_add(spent, Ordering::Relaxed);
}
