//! ETW session for process access and remote threads (issue #302).
//!
//! Subscribes to `Microsoft-Windows-Kernel-Audit-API-Calls` (OpenProcess,
//! OpenThread, TerminateProcess) and to the process and thread keywords of
//! `Microsoft-Windows-Kernel-Process`, in its own session
//! (`TRAPD-Agent-ProcAccess`) so its volume never competes with the main
//! session's buffers. Parsing, filters, identities, folding and counters are in
//! the platform-neutral `process_access.rs`; this file is the ETW plumbing.
//!
//! The callback only filters and queues; reading a live process happens on a
//! worker thread, which also sends the `process/process_access` events.
//!
//! Off by default. It runs only when the signed config has `etw_enabled` and
//! the protected `agent.env` sets `TRAPD_ETW_PROCESS_ACCESS=1`, like the
//! file-actor sensor, until its cost has been measured on real hosts
//! (`docs/process-access-validation-windows.md`). The backend must know the
//! action before the switch is set: an older one rejects the events. State, counters and the
//! consumer thread's CPU share go to coverage (`process_access_sensor`,
//! `process_access_counters`). The state is `etw` only while both providers
//! deliver.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_RECORD, EVENT_TRACE_LOGFILEW};
use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

use tokio::sync::mpsc::Sender;

use super::etw::{decode_record, device_map, guid_to_u128, Session};
use crate::collectors::etw_map;
use crate::collectors::process_access::{
    self, complete, Callers, Counters, CpuMeter, Delivery, Event, Health, Kind, Listed, Live,
    LossPolicy, Matched, Origin, Relief, Report, Sensor, ShedPause, Source, AUDIT_API_CALLS,
    EVENT_PROCESS_START, EVENT_PROCESS_STOP, KERNEL_PROCESS_KEYWORDS, LOG,
};
use crate::collectors::registry_writer::filetime_now;
use crate::config::AgentConfig;
use crate::schema::AgentEvent;
use crate::telemetry::{coverage, identity, metrics::metrics, DropReason};

const SESSION_NAME: &str = "TRAPD-Agent-ProcAccess";
/// Environment switch in the protected `agent.env`.
const SWITCH: &str = "TRAPD_ETW_PROCESS_ACCESS";
/// Largest payload looked at; the events used here are a few dozen bytes.
const MAX_PAYLOAD: usize = 4096;
const PUBLISH_EVERY: Duration = Duration::from_secs(5);
/// How often the callback samples its own thread's CPU time.
const CPU_SAMPLE_EVERY: Duration = Duration::from_secs(1);
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// Reports waiting for the worker; more are dropped and counted.
const QUEUE: usize = 1024;
/// Per-CPU buffers are flushed every second, so a start record can arrive this
/// much later than an access by or to that process.
const SETTLE: Duration = Duration::from_millis(1200);
const FLUSH_EVERY: Duration = Duration::from_secs(5);

/// A report and when it was queued.
type Queued = (Report, Instant);

/// What the callbacks see behind their context pointer. Dropping it ends the
/// worker: it holds the only sender.
struct Context {
    sensor: Arc<Mutex<Sensor>>,
    counters: Arc<Counters>,
    queue: SyncSender<Queued>,
    devices: etw_map::DeviceMap,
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

/// `reported`: accesses lost here that the drop metrics already know. Without
/// `counters` the last published ones stay, except when switched off.
fn publish(state: &str, counters: Option<(&Counters, &mut u64)>, loudest: Option<&str>) {
    let snapshot = counters.map(|(counters, reported)| {
        let lost = counters.rate_limited.load(Ordering::Relaxed)
            + counters.queue_full.load(Ordering::Relaxed);
        let new = lost.saturating_sub(*reported);
        if new > 0 {
            metrics().events_dropped(DropReason::RateLimitApplied, new);
            *reported = lost;
        }
        counters.snapshot()
    });
    coverage::update(|c| c.set_process_access(state, snapshot, loudest));
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())
}

/// The pid of `services.exe`, only if its image is the one in System32: a
/// process that merely carries the name must not be filtered.
fn services_pid() -> Option<u32> {
    use sysinfo::{ProcessRefreshKind, System};
    let expected = format!(r"{}\System32\services.exe", system_root());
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

fn origin(pid: u32) -> Origin {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let system = i32::try_from(pid)
        .ok()
        .and_then(identity::windows_process_is_system);
    let mut session = 0;
    // SAFETY: valid out-pointer.
    let known = unsafe { ProcessIdToSessionId(pid, &mut session) } != 0;
    Origin::of(system, known.then_some(session))
}

/// Every running process. The creation time is read twice around the rest, so
/// a reused pid does not lend its image or account to its predecessor.
fn running_processes() -> Vec<Listed> {
    use sysinfo::{ProcessRefreshKind, System};
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessRefreshKind::new());
    sys.processes()
        .keys()
        .filter_map(|pid| {
            let pid = pid.as_u32();
            let start = NativeLive.start(pid)?;
            let image = NativeLive.image(pid);
            // Only asked where it is used: it costs two more system calls.
            let origin = match image.as_deref() {
                Some(image) if process_access::has_sensitive_name(image) => origin(pid),
                _ => Origin::Unproven,
            };
            (NativeLive.start(pid) == Some(start)).then_some(Listed {
                pid,
                start,
                exe: image,
                origin,
            })
        })
        .collect()
}

async fn take_baseline(context: &Arc<Context>) {
    let context = Arc::clone(context);
    let done = tokio::task::spawn_blocking(move || {
        let taken_at = filetime_now();
        let running = running_processes();
        if let Ok(mut sensor) = context.sensor.lock() {
            sensor.baseline(running, taken_at, &context.counters);
        }
    });
    if let Err(error) = done.await {
        warn!(%error, "process access sensor: running processes not read");
    }
}

struct NativeLive;

impl Live for NativeLive {
    fn now(&self) -> i64 {
        filetime_now()
    }
    fn start(&self, pid: u32) -> Option<u64> {
        identity::process_start_time(i32::try_from(pid).ok()?)
    }
    fn image(&self, pid: u32) -> Option<String> {
        identity::windows_process_image(i32::try_from(pid).ok()?)
    }
    fn user(&self, pid: u32) -> Option<String> {
        identity::windows_process_account(i32::try_from(pid).ok()?)
    }
    fn remembered(&self, pid: u32, start: u64) -> Option<(String, String)> {
        let pid = i32::try_from(pid).ok()?;
        crate::detection::accessor_correlation::recent_identity(pid, start)
    }
}

/// Completes the identities of a report. `None` when it was the first thread of
/// a new process after all.
fn finish(
    (mut report, queued): Queued,
    sensor: &Mutex<Sensor>,
    counters: &Counters,
) -> Option<Report> {
    let a = report.access;
    // Its process start had not been delivered when the thread start was.
    let unplaced = a.kind == Kind::RemoteThread && report.target.start.is_none();
    // At once: the process may be about to exit.
    complete(&mut report.source, a.caller, a.at, true, &NativeLive);
    complete(&mut report.target, a.target, a.at, false, &NativeLive);
    if unplaced || report.source.start.is_none() || report.target.start.is_none() {
        std::thread::sleep(SETTLE.saturating_sub(queued.elapsed()));
        let mut sensor = sensor.lock().ok()?;
        if unplaced && sensor.was_initial_thread(&a, counters) {
            return None;
        }
        let source = sensor.party(a.caller, a.at);
        let target = sensor.party(a.target, a.at);
        drop(sensor);
        if report.source.start.is_none() {
            report.source = source;
            complete(&mut report.source, a.caller, a.at, true, &NativeLive);
        }
        if report.target.start.is_none() {
            report.target = target;
            complete(&mut report.target, a.target, a.at, false, &NativeLive);
        }
    }
    if unplaced {
        process_access::scan_target(&a, report.target.start);
    }
    Some(report)
}

/// Turns queued reports into events until the session is gone. `emit` returns
/// whether the pipeline took the event.
fn work(
    queue: Receiver<Queued>,
    sensor: Arc<Mutex<Sensor>>,
    counters: Arc<Counters>,
    emit: impl Fn(&Report) -> bool,
) {
    let send = |report: Report| {
        for (unknown, counter) in [
            (report.source.start.is_none(), &counters.source_unknown),
            (report.target.start.is_none(), &counters.target_unknown),
        ] {
            if unknown {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        if emit(&report) {
            counters.emitted.fetch_add(1, Ordering::Relaxed);
        }
    };
    let mut flushed = Instant::now();
    loop {
        let ended = match queue.recv_timeout(FLUSH_EVERY) {
            Ok(queued) => {
                if let Some(report) = finish(queued, &sensor, &counters) {
                    send(report);
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        if ended || flushed.elapsed() >= FLUSH_EVERY {
            flushed = Instant::now();
            let due = sensor
                .lock()
                .map(|mut s| s.flush(filetime_now(), ended))
                .unwrap_or_default();
            for mut report in due {
                let a = report.access;
                complete(&mut report.source, a.caller, a.at, true, &NativeLive);
                complete(&mut report.target, a.target, a.at, false, &NativeLive);
                send(report);
            }
        }
        if ended {
            return;
        }
    }
}

/// Causes one event of each provider, so that silence means a fault.
fn probe() {
    let _ = NativeLive.image(std::process::id());
    if let Ok(thread) = std::thread::Builder::new().spawn(|| {}) {
        let _ = thread.join();
    }
}

/// Runs the sensor while it is switched on and retries it when it fails.
/// Never returns; the caller aborts the task.
pub async fn supervise(
    config: Arc<RwLock<AgentConfig>>,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) {
    let mut pause = ShedPause::default();
    loop {
        if enabled(&config) {
            let started = Instant::now();
            match run(&config, &tx, &agent_id, &hostname).await {
                Ok(Exit::Off) => info!("process access sensor switched off"),
                Ok(Exit::Shed) => {
                    // `run` already published `shed`; wait before retrying.
                    let pause = pause.next(started.elapsed());
                    warn!(
                        seconds = pause.as_secs(),
                        "process access sensor paused after losing events"
                    );
                    tokio::time::sleep(pause).await;
                    continue;
                }
                Err(error) => {
                    warn!(%error, "process access sensor unavailable");
                    publish("unavailable", None, None);
                    tokio::time::sleep(RETRY_AFTER).await;
                    continue;
                }
            }
        }
        publish("off", None, None);
        tokio::time::sleep(PUBLISH_EVERY).await;
    }
}

/// Why a running session ended without an error.
enum Exit {
    /// Switched off in config or agent.env.
    Off,
    /// Lost too many events; paused as [`ShedPause`] says.
    Shed,
}

/// A started session; dropping it stops the session on every exit path,
/// cancellation included.
struct Running {
    context: Arc<Context>,
    trace: std::thread::JoinHandle<()>,
    /// Sends the reports on. It ends with the session; earlier means it
    /// panicked.
    worker: std::thread::JoinHandle<()>,
    control: Arc<super::etw::NativeControl>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.control.stop();
    }
}

fn start(callers: Callers, emit: impl Fn(&Report) -> bool + Send + 'static) -> Result<Running> {
    let own_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let (queue, reports) = std::sync::mpsc::sync_channel(QUEUE);
    let sensor = Arc::new(Mutex::new(
        Sensor::new(callers)
            .protecting(&own_dir)
            .system_root(&system_root()),
    ));
    let counters = Arc::new(Counters::default());
    let context = Arc::new(Context {
        sensor: Arc::clone(&sensor),
        counters: Arc::clone(&counters),
        queue,
        devices: device_map(),
        lost: AtomicU64::new(0),
        started: Instant::now(),
        cpu_sampled_ms: AtomicU64::new(0),
    });
    let worker = std::thread::Builder::new()
        .name("trapd-procaccess".into())
        .spawn(move || work(reports, sensor, counters, emit))
        .context("spawn process access worker")?;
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
    let trace = std::thread::Builder::new()
        .name("trapd-etw-procaccess".into())
        .spawn(move || session.process())
        .context("spawn process access ETW thread")?;
    Ok(Running {
        context,
        trace,
        worker,
        control,
    })
}

async fn run(
    config: &RwLock<AgentConfig>,
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
) -> Result<Exit> {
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
    let (tx, agent_id, hostname) = (tx.clone(), agent_id.to_string(), hostname.to_string());
    let running = start(callers, move |report| {
        let event = process_access::to_event(report, &agent_id, &hostname);
        crate::pipeline::try_emit(&tx, event, "process_access")
    })?;
    // Processes that start from here on are in the session's own records.
    take_baseline(&running.context).await;
    let (context, counters) = (&running.context, &running.context.counters);
    info!(
        own = callers.own,
        services = ?callers.services,
        "process access sensor: session started"
    );
    let mut loss = LossPolicy::default();
    // The caller that was muted, while it is.
    let mut named: Option<String> = None;
    let mut meter = CpuMeter::default();
    let mut delivery = Delivery::default();
    let mut reported = 0u64;
    let mut known_lost = 0u64;
    loop {
        let _ = tokio::task::spawn_blocking(probe).await;
        tokio::time::sleep(PUBLISH_EVERY).await;
        let cpu_us = counters.consumer_cpu_us.load(Ordering::Relaxed);
        if let Some(ppm) = meter.sample(cpu_us, context.started.elapsed()) {
            counters.cpu_core_ppm.store(ppm, Ordering::Relaxed);
            counters.cpu_core_ppm_peak.fetch_max(ppm, Ordering::Relaxed);
        }
        if running.trace.is_finished() {
            publish(
                "unavailable",
                Some((counters.as_ref(), &mut reported)),
                None,
            );
            return Err(anyhow!("process access ETW session ended"));
        }
        if !enabled(config) {
            return Ok(Exit::Off);
        }
        let lost = context.lost.load(Ordering::Relaxed);
        let relief = {
            let mut sensor = context
                .sensor
                .lock()
                .map_err(|_| anyhow!("process access sensor state is poisoned"))?;
            let loudest = sensor.loudest();
            let can_mute = loudest.as_ref().is_some_and(|l| sensor.can_mute(l));
            let relief = loss.check(lost, context.started.elapsed(), can_mute);
            if let (Relief::Mute, Some(loudest)) = (relief, &loudest) {
                sensor.mute(loudest);
            }
            if relief != Relief::Nothing {
                named = loudest.map(|l| l.to_string());
            } else if !sensor.is_muting() {
                named = None;
            }
            relief
        };
        let loudest = named.as_deref();
        match relief {
            Relief::Nothing => {}
            Relief::Mute => warn!(
                lost,
                loudest, "process access sensor is losing events; ignoring the loudest caller"
            ),
            Relief::Shed => {
                running.control.stop();
                warn!(
                    lost,
                    loudest, "process access sensor is losing events; switched off for a while"
                );
                publish("shed", Some((counters.as_ref(), &mut reported)), loudest);
                return Ok(Exit::Shed);
            }
        }
        if lost > known_lost {
            known_lost = lost;
            take_baseline(context).await;
        }
        let health = delivery.check(counters, !running.worker.is_finished());
        match health {
            // Not reported as working before it has delivered.
            Health::Waiting => {}
            Health::Delivering => publish("etw", Some((counters.as_ref(), &mut reported)), loudest),
            Health::Silent | Health::WorkerGone => {
                publish(
                    "unavailable",
                    Some((counters.as_ref(), &mut reported)),
                    None,
                );
                return Err(if health == Health::Silent {
                    anyhow!("a process access ETW provider stopped delivering")
                } else {
                    anyhow!("the process access worker thread ended")
                });
            }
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
                metrics().events_dropped(DropReason::KernelRingbufferFull, lost);
                if let Ok(mut sensor) = context.sensor.lock() {
                    sensor.events_lost();
                }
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

fn log_match(matched: &Matched, sensor: &Sensor) {
    let a = &matched.access;
    let image = |pid: u32| sensor.party(pid, a.at).exe.unwrap_or_default();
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
        let id = header.EventDescriptor.Id;
        // Creation time and image of a new process; the field offsets differ
        // between Windows versions, so TDH reads them. Starts are rare.
        let started = (source == Source::KernelProcess && id == EVENT_PROCESS_START)
            .then(|| decode_record(record))
            .flatten()
            .and_then(|r| {
                let pid = u32::try_from(r.int(&["ProcessID", "ProcessId"])?).ok()?;
                let image = etw_map::start_image_name(&r)
                    .map(|image| etw_map::device_to_dos(&image, &context.devices));
                Some((pid, etw_map::create_time(&r)?, image))
            });
        let mut report = None;
        if let Ok(mut sensor) = context.sensor.lock() {
            if let Some((pid, start, image)) = started {
                sensor.identify(pid, start, image, &context.counters);
            }
            if source == Source::KernelProcess && id == EVENT_PROCESS_STOP {
                if let Some(pid) = process_access::process_id(payload) {
                    sensor.stopped(pid, header.TimeStamp);
                }
            }
            let event = Event {
                source,
                id,
                header_pid: header.ProcessId,
                at: header.TimeStamp,
                payload,
            };
            if let Some(matched) = sensor.on_event(event, logging, &context.counters) {
                if matched.log {
                    log_match(&matched, &sensor);
                }
                report = matched.report;
            }
        }
        if let Some(report) = report {
            if context.queue.try_send((report, entered)).is_err() {
                context.counters.queue_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    sample_cpu(context, entered);
    let spent = u64::try_from(entered.elapsed().as_nanos()).unwrap_or(u64::MAX);
    context
        .counters
        .callback_ns
        .fetch_add(spent, Ordering::Relaxed);
}

#[cfg(test)]
mod native_tests {
    use super::*;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Threading::{
        CreateRemoteThread, OpenProcess, WaitForSingleObject, PROCESS_CREATE_THREAD,
        PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    };

    /// Ends the child on every exit path of the test.
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Opens `pid` with the rights of an injector and runs `Sleep(0)` in it.
    fn open_and_start_thread(pid: u32) {
        let rights = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE;
        let kernel32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        // SAFETY: both names are NUL-terminated; the handles are checked and
        // closed. `Sleep` takes one integer like a thread routine, and
        // kernel32 has one address in all processes of a boot.
        unsafe {
            let sleep = GetProcAddress(
                GetModuleHandleW(kernel32.as_ptr()),
                c"Sleep".as_ptr().cast(),
            )
            .expect("kernel32!Sleep");
            let process = OpenProcess(rights, 0, pid);
            assert!(!process.is_null(), "{}", std::io::Error::last_os_error());
            let thread = CreateRemoteThread(
                process,
                std::ptr::null(),
                0,
                Some(std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                >(sleep)),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            );
            assert!(!thread.is_null(), "{}", std::io::Error::last_os_error());
            WaitForSingleObject(thread, 5_000);
            CloseHandle(thread);
            CloseHandle(process);
        }
    }

    /// Requires elevation; deliberately fails instead of claiming a skipped
    /// sensor worked.
    #[test]
    #[ignore = "native ETW acceptance; run elevated on Windows"]
    fn native_process_access_reports_an_open_and_a_remote_thread() {
        let (tx, rx) = std::sync::mpsc::channel();
        // The test process is the "attacker", so it must not be filtered as
        // the agent itself.
        let callers = Callers {
            own: 0,
            services: None,
        };
        let running = start(callers, move |report: &Report| {
            tx.send(report.clone()).is_ok()
        })
        .expect("ETW session requires an elevated Windows runner");
        let requests = || {
            crate::collectors::win_scan_trigger::counters()
                .get("trigger_requests")
                .copied()
                .unwrap_or_default()
        };
        let before = requests();
        // The consumer attaches on another thread, and a process needs a
        // moment before a thread can run in it: use a fresh child per attempt.
        let own = std::process::id();
        let (mut opened, mut injected) = (None, None);
        let mut children = Vec::new();
        for _ in 0..8 {
            let child = Child(
                std::process::Command::new("ping.exe")
                    .args(["-n", "60", "127.0.0.1"])
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let pid = child.0.id();
            children.push(child);
            std::thread::sleep(Duration::from_secs(1));
            open_and_start_thread(pid);
            let until = Instant::now() + Duration::from_secs(5);
            while let Ok(r) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                let a = r.access;
                if a.caller != own || !children.iter().any(|c| c.0.id() == a.target) {
                    continue;
                }
                match a.kind {
                    Kind::OpenProcess => opened = Some(r),
                    Kind::RemoteThread => injected = Some(r),
                    _ => {}
                }
            }
            if opened.is_some() && injected.is_some() {
                break;
            }
        }
        let counters = running.context.counters.snapshot();
        drop(running);
        let opened = opened.unwrap_or_else(|| panic!("no open_process event: {counters:?}"));
        let injected = injected.unwrap_or_else(|| panic!("no remote_thread event: {counters:?}"));
        for report in [&opened, &injected] {
            assert_eq!(report.source.start, NativeLive.start(own), "{report:?}");
            assert_eq!(
                report.target.start,
                NativeLive.start(report.access.target),
                "{report:?}"
            );
            let target = report.target.exe.as_deref().unwrap_or_default();
            assert!(
                target.to_ascii_lowercase().ends_with("ping.exe"),
                "{report:?}"
            );
        }
        let labels = opened.classes.labels(Kind::OpenProcess);
        assert!(labels.contains(&"vm_write"), "{labels:?}");
        assert!(injected.access.thread.is_some());
        assert!(requests() > before, "the remote thread asked for no scan");
    }

    #[test]
    fn running_processes_name_this_one() {
        let own = std::process::id();
        let all = running_processes();
        let this = all.iter().find(|p| p.pid == own).unwrap();
        assert_eq!(Some(this.start), NativeLive.start(own));
        assert!(this.exe.is_some());
    }

    #[test]
    #[ignore = "reads lsass.exe; run elevated on Windows"]
    fn native_process_access_proves_the_real_lsass() {
        let expected = format!(r"{}\System32\lsass.exe", system_root());
        let all = running_processes();
        let lsass = all
            .iter()
            .find(|p| {
                p.exe
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&expected))
            })
            .expect("lsass.exe is listed");
        assert_ne!(lsass.origin, Origin::Unproven);
    }
}
