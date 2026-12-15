//! Process access and remote threads without a driver (spike, issue #302):
//! the pure core.
//!
//! A user-mode ETW session (`windows/procaccess.rs`) subscribes to
//! `Microsoft-Windows-Kernel-Audit-API-Calls` (OpenProcess, OpenThread,
//! TerminateProcess) and to the thread keyword of
//! `Microsoft-Windows-Kernel-Process` (a thread started by another process).
//! This module holds everything that does not need Windows: raw payload
//! parsing, the early filters, the access-mask classes, the counters, and the
//! dedup and rate limit of the debug log.
//!
//! The spike emits no telemetry events. It answers the two questions of the
//! issue on a real host: are caller and target delivered reliably (debug log
//! under [`LOG`]), and what does it cost (counters in coverage, including the
//! CPU time of the consumer thread). An edge kind for the story tree follows
//! only if both hold.
//!
//! # Verified against the provider manifest (Windows 11, 2026-12-15)
//!
//! | Provider | Event | Fields in payload order |
//! |---|---|---|
//! | Kernel-Audit-API-Calls | 2 TerminateProcess v0/v1 | TargetProcessId u32, ReturnCode u32 (v1 adds StartKey u64, CreationTime) |
//! | Kernel-Audit-API-Calls | 5 OpenProcess | TargetProcessId u32, DesiredAccess u32, ReturnCode u32 |
//! | Kernel-Audit-API-Calls | 6 OpenThread | TargetProcessId u32, TargetThreatId u32, DesiredAccess u32, ReturnCode u32 |
//! | Kernel-Process | 1 ProcessStart | ProcessID u32, ... |
//! | Kernel-Process | 3 ThreadStart | ProcessID u32, ThreadID u32, ... |
//!
//! `EVENT_HEADER.ProcessId` is the caller of the audited API, and for a
//! thread start the process that created the thread. Observed on the test VM:
//! the first thread of a new process is logged with its parent as the
//! creator, so it is dropped here as `initial_thread`.
//!
//! Not covered by design: process hollowing reuses the initial thread, and a
//! handle obtained without OpenProcess (inherited, duplicated, returned by
//! CreateProcess) is not audited.

// Only the Windows session uses the constants and labels outside tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

/// Log target of the sensor's debug lines.
pub const LOG: &str = "trapd::process_access";

/// `Microsoft-Windows-Kernel-Audit-API-Calls`.
pub const AUDIT_API_CALLS: u128 = 0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23;
pub const EVENT_TERMINATE_PROCESS: u16 = 2;
pub const EVENT_OPEN_PROCESS: u16 = 5;
pub const EVENT_OPEN_THREAD: u16 = 6;
/// Kernel-Process events used here.
pub const EVENT_PROCESS_START: u16 = 1;
pub const EVENT_PROCESS_STOP: u16 = 2;
pub const EVENT_THREAD_START: u16 = 3;
/// Kernel-Process `WINEVENT_KEYWORD_PROCESS | WINEVENT_KEYWORD_THREAD`.
pub const KERNEL_PROCESS_KEYWORDS: u64 = 0x10 | 0x20;

/// `PROCESS_VM_READ`; on a thread handle `THREAD_SET_CONTEXT`.
pub const MASK_VM_READ: u32 = 0x10;
/// `PROCESS_CREATE_THREAD`; on a thread handle `THREAD_SUSPEND_RESUME`.
pub const MASK_CREATE_THREAD: u32 = 0x2;
/// `PROCESS_ALL_ACCESS` (Windows XP form, contained in the current one).
pub const MASK_ALL_ACCESS: u32 = 0x1F_0FFF;
/// `MAXIMUM_ALLOWED`: the caller gets whatever it may have, VM read included.
pub const MASK_MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`, mapped to all access by the object manager.
pub const MASK_GENERIC_ALL: u32 = 0x1000_0000;

/// The same caller, target and mask is logged at most once per window.
const DEDUP_WINDOW_TICKS: i64 = 60 * 10_000_000;
const DEDUP_CAP: usize = 4096;
/// Debug lines per second; the rest is counted as `log_suppressed`.
const LOG_PER_SECOND: u32 = 20;
const SECOND_TICKS: i64 = 10_000_000;
/// New processes whose first thread has not been seen yet.
const FRESH_CAP: usize = 4096;
/// A first thread later than this after its process start is not expected.
const FRESH_TTL_TICKS: i64 = 30 * SECOND_TICKS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    OpenProcess,
    OpenThread,
    TerminateProcess,
    RemoteThread,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::OpenProcess => "open_process",
            Kind::OpenThread => "open_thread",
            Kind::TerminateProcess => "terminate_process",
            Kind::RemoteThread => "remote_thread",
        }
    }
}

/// One audited call or remote thread start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub kind: Kind,
    /// The calling (or thread-creating) process.
    pub caller: u32,
    pub target: u32,
    /// Target thread of OpenThread, new thread of a remote thread start.
    pub thread: Option<u32>,
    pub mask: Option<u32>,
    /// `ReturnCode` (NTSTATUS); `None` for thread starts.
    pub status: Option<u32>,
    /// FILETIME ticks from the event header.
    pub at: i64,
}

impl Access {
    pub fn granted(&self) -> bool {
        self.status.is_none_or(|s| s == 0)
    }
}

/// Access-mask classes of a matched open, as bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Classes(u8);

impl Classes {
    const VM_READ: u8 = 1;
    const CREATE_THREAD: u8 = 2;
    const ALL_ACCESS: u8 = 4;
    const MAXIMUM_ALLOWED: u8 = 8;
    const GENERIC_ALL: u8 = 16;

    /// Classes of an access mask for a process or thread handle. Empty when
    /// the mask asks for nothing this sensor reports.
    pub fn of(mask: u32) -> Self {
        let mut bits = 0;
        if mask & MASK_VM_READ != 0 {
            bits |= Self::VM_READ;
        }
        if mask & MASK_CREATE_THREAD != 0 {
            bits |= Self::CREATE_THREAD;
        }
        if mask & MASK_ALL_ACCESS == MASK_ALL_ACCESS {
            bits |= Self::ALL_ACCESS;
        }
        if mask & MASK_MAXIMUM_ALLOWED != 0 {
            bits |= Self::MAXIMUM_ALLOWED;
        }
        if mask & MASK_GENERIC_ALL != 0 {
            bits |= Self::GENERIC_ALL;
        }
        Self(bits)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Names for the log; the same bits mean other rights on a thread.
    pub fn labels(self, kind: Kind) -> Vec<&'static str> {
        let thread = kind == Kind::OpenThread;
        let mut out = Vec::new();
        if self.0 & Self::VM_READ != 0 {
            out.push(if thread { "set_context" } else { "vm_read" });
        }
        if self.0 & Self::CREATE_THREAD != 0 {
            out.push(if thread {
                "suspend_resume"
            } else {
                "create_thread"
            });
        }
        if self.0 & Self::ALL_ACCESS != 0 {
            out.push("all_access");
        }
        if self.0 & Self::MAXIMUM_ALLOWED != 0 {
            out.push("maximum_allowed");
        }
        if self.0 & Self::GENERIC_ALL != 0 {
            out.push("generic_all");
        }
        out
    }
}

/// Which provider an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    AuditApiCalls,
    KernelProcess,
}

fn u32_at(payload: &[u8], offset: usize) -> Option<u32> {
    let bytes = payload.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Reads an audited call from its raw payload. `None` when the payload is
/// shorter than the manifest layout.
pub fn parse_audit(id: u16, caller: u32, at: i64, payload: &[u8]) -> Option<Access> {
    let target = u32_at(payload, 0)?;
    let (kind, thread, mask, status) = match id {
        EVENT_OPEN_PROCESS => (
            Kind::OpenProcess,
            None,
            Some(u32_at(payload, 4)?),
            u32_at(payload, 8)?,
        ),
        EVENT_OPEN_THREAD => (
            Kind::OpenThread,
            Some(u32_at(payload, 4)?),
            Some(u32_at(payload, 8)?),
            u32_at(payload, 12)?,
        ),
        EVENT_TERMINATE_PROCESS => (Kind::TerminateProcess, None, None, u32_at(payload, 4)?),
        _ => return None,
    };
    Some(Access {
        kind,
        caller,
        target,
        thread,
        mask,
        status: Some(status),
        at,
    })
}

/// Reads a Kernel-Process thread start: the process the thread runs in and
/// the thread id.
pub fn parse_thread_start(creator: u32, at: i64, payload: &[u8]) -> Option<Access> {
    Some(Access {
        kind: Kind::RemoteThread,
        caller: creator,
        target: u32_at(payload, 0)?,
        thread: Some(u32_at(payload, 4)?),
        mask: None,
        status: None,
        at,
    })
}

/// Why an event was not reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// The agent itself.
    Own,
    /// PID 0 or 4: the kernel.
    System,
    /// The service control manager starts and stops services all the time.
    Services,
    /// A process opening, terminating or starting a thread in itself.
    SameProcess,
    /// An open whose mask asks for nothing reported here.
    Mask,
    /// The first thread of a new process, created by its parent.
    InitialThread,
}

/// Callers that are never reported, decided from the header alone before
/// the payload is read.
#[derive(Debug, Clone, Copy)]
pub struct Callers {
    pub own: u32,
    /// `services.exe`, only when its image path was verified.
    pub services: Option<u32>,
}

impl Callers {
    pub fn drop_reason(&self, caller: u32) -> Option<Dropped> {
        if caller == self.own {
            Some(Dropped::Own)
        } else if caller == 0 || caller == 4 {
            Some(Dropped::System)
        } else if Some(caller) == self.services {
            Some(Dropped::Services)
        } else {
            None
        }
    }
}

/// Everything the sensor counts. Cumulative since the sensor started; the
/// CPU fields are set by the Windows side.
#[derive(Default)]
pub struct Counters {
    pub events_seen: AtomicU64,
    pub events_lost: AtomicU64,
    pub malformed: AtomicU64,
    /// Audited calls and thread starts, before any filter.
    pub open_process: AtomicU64,
    pub open_thread: AtomicU64,
    pub terminate_process: AtomicU64,
    pub thread_start: AtomicU64,
    pub dropped_own: AtomicU64,
    pub dropped_system: AtomicU64,
    pub dropped_services: AtomicU64,
    pub dropped_same_process: AtomicU64,
    pub dropped_mask: AtomicU64,
    pub initial_thread: AtomicU64,
    pub matched_open_process: AtomicU64,
    pub matched_open_thread: AtomicU64,
    pub matched_terminate_process: AtomicU64,
    pub matched_remote_thread: AtomicU64,
    /// Matched calls the kernel refused (`ReturnCode` not 0).
    pub denied: AtomicU64,
    pub deduplicated: AtomicU64,
    pub log_suppressed: AtomicU64,
    pub fresh_overflow: AtomicU64,
    /// Time spent in the event callback, in nanoseconds.
    pub callback_ns: AtomicU64,
    /// CPU time (user + kernel) of the consumer thread, in microseconds.
    pub consumer_cpu_us: AtomicU64,
    /// Share of one core the consumer thread used over the last publish
    /// interval, in parts per million (10 000 = one percentage point).
    pub cpu_core_ppm: AtomicU64,
    pub cpu_core_ppm_peak: AtomicU64,
}

impl Counters {
    fn dropped(&self, reason: Dropped) {
        let counter = match reason {
            Dropped::Own => &self.dropped_own,
            Dropped::System => &self.dropped_system,
            Dropped::Services => &self.dropped_services,
            Dropped::SameProcess => &self.dropped_same_process,
            Dropped::Mask => &self.dropped_mask,
            Dropped::InitialThread => &self.initial_thread,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn seen(&self, kind: Kind) {
        let counter = match kind {
            Kind::OpenProcess => &self.open_process,
            Kind::OpenThread => &self.open_thread,
            Kind::TerminateProcess => &self.terminate_process,
            Kind::RemoteThread => &self.thread_start,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn matched(&self, kind: Kind) {
        let counter = match kind {
            Kind::OpenProcess => &self.matched_open_process,
            Kind::OpenThread => &self.matched_open_thread,
            Kind::TerminateProcess => &self.matched_terminate_process,
            Kind::RemoteThread => &self.matched_remote_thread,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Non-zero counters by their stable label.
    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("events_seen", load(&self.events_seen)),
            ("events_lost", load(&self.events_lost)),
            ("malformed", load(&self.malformed)),
            ("open_process", load(&self.open_process)),
            ("open_thread", load(&self.open_thread)),
            ("terminate_process", load(&self.terminate_process)),
            ("thread_start", load(&self.thread_start)),
            ("dropped_own", load(&self.dropped_own)),
            ("dropped_system", load(&self.dropped_system)),
            ("dropped_services", load(&self.dropped_services)),
            ("dropped_same_process", load(&self.dropped_same_process)),
            ("dropped_mask", load(&self.dropped_mask)),
            ("initial_thread", load(&self.initial_thread)),
            ("matched_open_process", load(&self.matched_open_process)),
            ("matched_open_thread", load(&self.matched_open_thread)),
            (
                "matched_terminate_process",
                load(&self.matched_terminate_process),
            ),
            ("matched_remote_thread", load(&self.matched_remote_thread)),
            ("denied", load(&self.denied)),
            ("deduplicated", load(&self.deduplicated)),
            ("log_suppressed", load(&self.log_suppressed)),
            ("fresh_overflow", load(&self.fresh_overflow)),
            ("callback_us", load(&self.callback_ns) / 1000),
            ("consumer_cpu_us", load(&self.consumer_cpu_us)),
            ("cpu_core_ppm", load(&self.cpu_core_ppm)),
            ("cpu_core_ppm_peak", load(&self.cpu_core_ppm_peak)),
        ]
        .into_iter()
        .filter(|(_, v)| *v > 0)
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }
}

/// Share of one core between two samples of a thread's CPU time, in parts
/// per million.
#[derive(Debug, Default)]
pub struct CpuMeter {
    last: Option<(u64, std::time::Duration)>,
}

impl CpuMeter {
    /// `cpu_us`: cumulative CPU time of the thread; `wall`: monotonic time
    /// since any fixed origin. `None` on the first sample.
    pub fn sample(&mut self, cpu_us: u64, wall: std::time::Duration) -> Option<u64> {
        let previous = self.last.replace((cpu_us, wall));
        let (last_cpu, last_wall) = previous?;
        let elapsed = wall.checked_sub(last_wall)?.as_micros();
        if elapsed == 0 {
            return None;
        }
        let used = u128::from(cpu_us.saturating_sub(last_cpu));
        u64::try_from(used * 1_000_000 / elapsed).ok()
    }
}

/// One ETW event as the callback hands it over.
#[derive(Debug, Clone, Copy)]
pub struct Event<'a> {
    pub source: Source,
    pub id: u16,
    /// `EVENT_HEADER.ProcessId`: the caller, or the thread's creator.
    pub header_pid: u32,
    /// `EVENT_HEADER.TimeStamp` as FILETIME ticks.
    pub at: i64,
    pub payload: &'a [u8],
}

/// What the Windows side should do with a matched event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Matched {
    pub access: Access,
    pub classes: Classes,
    /// Write a debug line for it (not a duplicate, within the rate limit,
    /// and debug logging on).
    pub log: bool,
}

/// The sensor's state behind the callback's lock.
pub struct Sensor {
    callers: Callers,
    /// New processes whose first thread is still to come, by pid.
    fresh: HashMap<u32, i64>,
    /// Last logged time by (kind, caller, target, mask).
    logged: HashMap<(Kind, u32, u32, u32), i64>,
    log_window: i64,
    log_count: u32,
}

impl Sensor {
    pub fn new(callers: Callers) -> Self {
        Self {
            callers,
            fresh: HashMap::new(),
            logged: HashMap::new(),
            log_window: i64::MIN,
            log_count: 0,
        }
    }

    /// Handles one event. The caller filter runs on the header pid before
    /// the payload is read. `logging` says whether debug lines are wanted;
    /// without it no dedup state is kept.
    pub fn on_event(
        &mut self,
        event: Event<'_>,
        logging: bool,
        counters: &Counters,
    ) -> Option<Matched> {
        let Event {
            source,
            id,
            header_pid,
            at,
            payload,
        } = event;
        counters.events_seen.fetch_add(1, Ordering::Relaxed);
        let access = match (source, id) {
            (Source::KernelProcess, EVENT_PROCESS_START) => {
                match u32_at(payload, 0) {
                    Some(pid) => self.process_started(pid, at, counters),
                    None => {
                        counters.malformed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                return None;
            }
            (Source::KernelProcess, EVENT_PROCESS_STOP) => {
                if let Some(pid) = u32_at(payload, 0) {
                    self.fresh.remove(&pid);
                }
                return None;
            }
            (Source::KernelProcess, EVENT_THREAD_START) => {
                counters.seen(Kind::RemoteThread);
                let parsed = parse_thread_start(header_pid, at, payload);
                // The first thread of a new process is consumed whoever
                // created it: a filtered creator (services.exe starting a
                // service) must not leave the entry behind for the next,
                // real remote thread.
                if parsed.is_some_and(|a| self.take_fresh(a.target, at)) {
                    counters.dropped(Dropped::InitialThread);
                    return None;
                }
                if let Some(reason) = self.callers.drop_reason(header_pid) {
                    counters.dropped(reason);
                    return None;
                }
                parsed
            }
            (Source::AuditApiCalls, EVENT_OPEN_PROCESS) => {
                counters.seen(Kind::OpenProcess);
                self.early(header_pid, id, at, payload, counters)?
            }
            (Source::AuditApiCalls, EVENT_OPEN_THREAD) => {
                counters.seen(Kind::OpenThread);
                self.early(header_pid, id, at, payload, counters)?
            }
            (Source::AuditApiCalls, EVENT_TERMINATE_PROCESS) => {
                counters.seen(Kind::TerminateProcess);
                self.early(header_pid, id, at, payload, counters)?
            }
            _ => return None,
        };
        let Some(access) = access else {
            counters.malformed.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let classes = match self.judge(&access) {
            Ok(classes) => classes,
            Err(reason) => {
                counters.dropped(reason);
                return None;
            }
        };
        counters.matched(access.kind);
        if !access.granted() {
            counters.denied.fetch_add(1, Ordering::Relaxed);
        }
        let log = logging && self.admit_log(&access, counters);
        Some(Matched {
            access,
            classes,
            log,
        })
    }

    /// Caller filter, then the payload. `None` when dropped; `Some(None)`
    /// when the payload is malformed.
    fn early(
        &self,
        header_pid: u32,
        id: u16,
        at: i64,
        payload: &[u8],
        counters: &Counters,
    ) -> Option<Option<Access>> {
        if let Some(reason) = self.callers.drop_reason(header_pid) {
            counters.dropped(reason);
            return None;
        }
        Some(parse_audit(id, header_pid, at, payload))
    }

    fn judge(&mut self, access: &Access) -> Result<Classes, Dropped> {
        if access.caller == access.target {
            return Err(Dropped::SameProcess);
        }
        match access.kind {
            Kind::RemoteThread | Kind::TerminateProcess => Ok(Classes::default()),
            Kind::OpenProcess | Kind::OpenThread => {
                let classes = Classes::of(access.mask.unwrap_or(0));
                if classes.is_empty() {
                    Err(Dropped::Mask)
                } else {
                    Ok(classes)
                }
            }
        }
    }

    /// Whether `pid` is a new process still waiting for its first thread;
    /// the entry is consumed. An entry past [`FRESH_TTL_TICKS`] no longer
    /// counts.
    fn take_fresh(&mut self, pid: u32, at: i64) -> bool {
        self.fresh
            .remove(&pid)
            .is_some_and(|started| at.saturating_sub(started) < FRESH_TTL_TICKS)
    }

    fn process_started(&mut self, pid: u32, at: i64, counters: &Counters) {
        if self.fresh.len() >= FRESH_CAP {
            self.fresh
                .retain(|_, started| at.saturating_sub(*started) < FRESH_TTL_TICKS);
            if self.fresh.len() >= FRESH_CAP {
                counters.fresh_overflow.fetch_add(1, Ordering::Relaxed);
                self.fresh.clear();
            }
        }
        self.fresh.insert(pid, at);
    }

    fn admit_log(&mut self, access: &Access, counters: &Counters) -> bool {
        let key = (
            access.kind,
            access.caller,
            access.target,
            access.mask.unwrap_or(0),
        );
        if let Some(last) = self.logged.get(&key) {
            if access.at.saturating_sub(*last) < DEDUP_WINDOW_TICKS {
                counters.deduplicated.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        if access.at.saturating_sub(self.log_window) >= SECOND_TICKS {
            self.log_window = access.at;
            self.log_count = 0;
        }
        if self.log_count >= LOG_PER_SECOND {
            counters.log_suppressed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.log_count += 1;
        if self.logged.len() >= DEDUP_CAP {
            self.logged
                .retain(|_, last| access.at.saturating_sub(*last) < DEDUP_WINDOW_TICKS);
            if self.logged.len() >= DEDUP_CAP {
                self.logged.clear();
            }
        }
        self.logged.insert(key, access.at);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: u32 = 7000;
    const SERVICES: u32 = 700;
    const T0: i64 = 134_000_000_000_000_000;

    fn sensor() -> Sensor {
        Sensor::new(Callers {
            own: OWN,
            services: Some(SERVICES),
        })
    }

    fn open_process(target: u32, mask: u32, status: u32) -> Vec<u8> {
        [target, mask, status]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }

    fn open_thread(target: u32, thread: u32, mask: u32) -> Vec<u8> {
        [target, thread, mask, 0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }

    fn thread_start(target: u32, thread: u32) -> Vec<u8> {
        // ProcessID, ThreadID, then seven pointers and SubProcessTag (v1).
        let mut p: Vec<u8> = [target, thread]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        p.extend_from_slice(&[0u8; 7 * 8 + 4]);
        p
    }

    fn pid_only(pid: u32) -> Vec<u8> {
        let mut p = pid.to_le_bytes().to_vec();
        p.extend_from_slice(&[0u8; 32]);
        p
    }

    fn event(
        s: &mut Sensor,
        c: &Counters,
        source: Source,
        id: u16,
        caller: u32,
        at: i64,
        payload: &[u8],
    ) -> Option<Matched> {
        let e = Event {
            source,
            id,
            header_pid: caller,
            at,
            payload,
        };
        s.on_event(e, true, c)
    }

    fn get(c: &Counters, label: &str) -> u64 {
        c.snapshot().get(label).copied().unwrap_or(0)
    }

    #[test]
    fn parses_the_manifest_layouts() {
        let a = parse_audit(
            EVENT_OPEN_PROCESS,
            10,
            T0,
            &open_process(20, 0x1410, 0xC000_0022),
        )
        .unwrap();
        assert_eq!(
            (a.kind, a.caller, a.target, a.mask, a.status, a.thread),
            (
                Kind::OpenProcess,
                10,
                20,
                Some(0x1410),
                Some(0xC000_0022),
                None
            )
        );
        assert!(!a.granted());
        let t = parse_audit(EVENT_OPEN_THREAD, 10, T0, &open_thread(20, 33, 0x10)).unwrap();
        assert_eq!(
            (t.target, t.thread, t.mask, t.status),
            (20, Some(33), Some(0x10), Some(0))
        );
        // TerminateProcess v1 carries more fields after the two read here.
        let mut v1 = open_process(20, 0, 0)[..8].to_vec();
        v1.extend_from_slice(&[0u8; 16]);
        let k = parse_audit(EVENT_TERMINATE_PROCESS, 10, T0, &v1).unwrap();
        assert_eq!(
            (k.kind, k.target, k.status, k.mask),
            (Kind::TerminateProcess, 20, Some(0), None)
        );
        let r = parse_thread_start(10, T0, &thread_start(20, 44)).unwrap();
        assert_eq!(
            (r.kind, r.caller, r.target, r.thread, r.status),
            (Kind::RemoteThread, 10, 20, Some(44), None)
        );
        assert!(r.granted());
    }

    #[test]
    fn short_payloads_are_malformed_not_misread() {
        assert!(parse_audit(EVENT_OPEN_PROCESS, 1, T0, &[0u8; 11]).is_none());
        assert!(parse_audit(EVENT_OPEN_THREAD, 1, T0, &[0u8; 15]).is_none());
        assert!(parse_audit(EVENT_TERMINATE_PROCESS, 1, T0, &[0u8; 7]).is_none());
        assert!(parse_thread_start(1, T0, &[0u8; 7]).is_none());
        assert!(parse_audit(99, 1, T0, &[0u8; 64]).is_none());
        let (mut s, c) = (sensor(), Counters::default());
        assert!(event(&mut s, &c, Source::AuditApiCalls, 5, 10, T0, &[1, 2, 3]).is_none());
        assert_eq!(get(&c, "malformed"), 1);
        assert_eq!(get(&c, "open_process"), 1);
    }

    #[test]
    fn the_three_masks_match_and_idle_masks_do_not() {
        for mask in [0x10, 0x1F_0FFF, 0x2, 0x1410, 0x1010, 0x1F_FFFF] {
            assert!(!Classes::of(mask).is_empty(), "{mask:#x}");
        }
        // The masks seen at idle on the test VM.
        for mask in [0x1000, 0x3000, 0x400, 0x0] {
            assert!(Classes::of(mask).is_empty(), "{mask:#x}");
        }
        assert_eq!(
            Classes::of(0x1F_0FFF).labels(Kind::OpenProcess),
            vec!["vm_read", "create_thread", "all_access"]
        );
        assert_eq!(
            Classes::of(0x12).labels(Kind::OpenThread),
            vec!["set_context", "suspend_resume"]
        );
        assert_eq!(
            Classes::of(MASK_MAXIMUM_ALLOWED).labels(Kind::OpenProcess),
            vec!["maximum_allowed"]
        );
        assert_eq!(
            Classes::of(MASK_GENERIC_ALL).labels(Kind::OpenProcess),
            vec!["generic_all"]
        );
    }

    #[test]
    fn own_system_and_services_are_dropped_before_the_payload_is_read() {
        let (mut s, c) = (sensor(), Counters::default());
        // A malformed payload proves the payload was never parsed.
        for caller in [OWN, 0, 4, SERVICES] {
            assert!(event(&mut s, &c, Source::AuditApiCalls, 5, caller, T0, &[]).is_none());
            assert!(event(&mut s, &c, Source::KernelProcess, 3, caller, T0, &[]).is_none());
        }
        assert_eq!(get(&c, "malformed"), 0);
        assert_eq!(get(&c, "dropped_own"), 2);
        assert_eq!(get(&c, "dropped_system"), 4);
        assert_eq!(get(&c, "dropped_services"), 2);
    }

    #[test]
    fn an_unverified_services_pid_is_not_trusted() {
        let mut s = Sensor::new(Callers {
            own: OWN,
            services: None,
        });
        let c = Counters::default();
        let m = event(
            &mut s,
            &c,
            Source::AuditApiCalls,
            5,
            SERVICES,
            T0,
            &open_process(900, 0x1F_0FFF, 0),
        );
        assert!(m.is_some());
        assert_eq!(get(&c, "dropped_services"), 0);
    }

    #[test]
    fn a_vm_read_open_on_another_process_is_matched_once_in_the_log() {
        let (mut s, c) = (sensor(), Counters::default());
        let p = open_process(640, 0x1010, 0);
        let first = event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0, &p).unwrap();
        assert_eq!(first.access.target, 640);
        assert!(first.log);
        let again = event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0 + 1, &p).unwrap();
        assert!(!again.log);
        assert_eq!(get(&c, "matched_open_process"), 2);
        assert_eq!(get(&c, "deduplicated"), 1);
        // After the window it is logged again.
        let later = event(
            &mut s,
            &c,
            Source::AuditApiCalls,
            5,
            1234,
            T0 + DEDUP_WINDOW_TICKS,
            &p,
        )
        .unwrap();
        assert!(later.log);
    }

    #[test]
    fn idle_masks_and_self_opens_are_dropped() {
        let (mut s, c) = (sensor(), Counters::default());
        let idle = open_process(640, 0x1000, 0);
        assert!(event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0, &idle).is_none());
        let own_target = open_process(1234, 0x1F_0FFF, 0);
        assert!(event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0, &own_target).is_none());
        let self_kill = open_process(1234, 0, 0);
        assert!(event(&mut s, &c, Source::AuditApiCalls, 2, 1234, T0, &self_kill).is_none());
        assert_eq!(get(&c, "dropped_mask"), 1);
        assert_eq!(get(&c, "dropped_same_process"), 2);
    }

    #[test]
    fn denied_opens_are_still_reported_and_counted() {
        let (mut s, c) = (sensor(), Counters::default());
        let p = open_process(640, 0x10, 0xC000_0022);
        let m = event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0, &p).unwrap();
        assert!(!m.access.granted());
        assert_eq!(get(&c, "denied"), 1);
    }

    #[test]
    fn terminate_and_open_thread_of_another_process_match() {
        let (mut s, c) = (sensor(), Counters::default());
        let kill = open_process(640, 0, 0);
        let m = event(&mut s, &c, Source::AuditApiCalls, 2, 1234, T0, &kill).unwrap();
        assert_eq!(m.access.kind, Kind::TerminateProcess);
        let t = open_thread(640, 99, 0x10);
        let m = event(&mut s, &c, Source::AuditApiCalls, 6, 1234, T0, &t).unwrap();
        assert_eq!(
            (m.access.kind, m.access.thread),
            (Kind::OpenThread, Some(99))
        );
        let idle_thread = open_thread(640, 99, 0x800);
        assert!(event(&mut s, &c, Source::AuditApiCalls, 6, 1234, T0, &idle_thread).is_none());
        assert_eq!(get(&c, "matched_terminate_process"), 1);
        assert_eq!(get(&c, "matched_open_thread"), 1);
        assert_eq!(get(&c, "dropped_mask"), 1);
    }

    #[test]
    fn the_first_thread_of_a_new_process_is_not_remote_but_a_second_one_is() {
        let (mut s, c) = (sensor(), Counters::default());
        assert!(event(
            &mut s,
            &c,
            Source::KernelProcess,
            1,
            1234,
            T0,
            &pid_only(5000)
        )
        .is_none());
        // The parent creates the initial thread.
        let first = thread_start(5000, 1);
        assert!(event(&mut s, &c, Source::KernelProcess, 3, 1234, T0 + 1, &first).is_none());
        assert_eq!(get(&c, "initial_thread"), 1);
        // A second thread from outside is a remote thread.
        let second = thread_start(5000, 2);
        let m = event(&mut s, &c, Source::KernelProcess, 3, 1234, T0 + 2, &second).unwrap();
        assert_eq!(
            (m.access.kind, m.access.caller, m.access.target),
            (Kind::RemoteThread, 1234, 5000)
        );
        // A thread a process starts in itself is not.
        let own = thread_start(5000, 3);
        assert!(event(&mut s, &c, Source::KernelProcess, 3, 5000, T0 + 3, &own).is_none());
        assert_eq!(get(&c, "matched_remote_thread"), 1);
        assert_eq!(get(&c, "dropped_same_process"), 1);
        assert_eq!(get(&c, "thread_start"), 3);
    }

    #[test]
    fn a_filtered_creator_still_consumes_the_initial_thread() {
        let (mut s, c) = (sensor(), Counters::default());
        // services.exe starts a service process and its first thread.
        event(
            &mut s,
            &c,
            Source::KernelProcess,
            1,
            SERVICES,
            T0,
            &pid_only(5000),
        );
        let first = thread_start(5000, 1);
        assert!(event(
            &mut s,
            &c,
            Source::KernelProcess,
            3,
            SERVICES,
            T0 + 1,
            &first
        )
        .is_none());
        assert_eq!(get(&c, "initial_thread"), 1);
        assert!(s.fresh.is_empty());
        // The next thread from an unfiltered caller is remote.
        let injected = thread_start(5000, 2);
        let m = event(
            &mut s,
            &c,
            Source::KernelProcess,
            3,
            1234,
            T0 + 2,
            &injected,
        );
        assert!(m.is_some());
    }

    #[test]
    fn a_stale_fresh_entry_does_not_hide_a_remote_thread() {
        let (mut s, c) = (sensor(), Counters::default());
        event(
            &mut s,
            &c,
            Source::KernelProcess,
            1,
            1234,
            T0,
            &pid_only(5000),
        );
        let late = thread_start(5000, 9);
        let m = event(
            &mut s,
            &c,
            Source::KernelProcess,
            3,
            1234,
            T0 + FRESH_TTL_TICKS,
            &late,
        );
        assert!(m.is_some());
        assert_eq!(get(&c, "initial_thread"), 0);
    }

    #[test]
    fn a_process_that_exits_before_its_first_thread_leaves_no_state() {
        let (mut s, c) = (sensor(), Counters::default());
        event(&mut s, &c, Source::KernelProcess, 1, 1, T0, &pid_only(5000));
        event(&mut s, &c, Source::KernelProcess, 2, 1, T0, &pid_only(5000));
        assert!(s.fresh.is_empty());
        // A later remote thread into a reused pid is not mistaken for an
        // initial thread.
        let m = event(
            &mut s,
            &c,
            Source::KernelProcess,
            3,
            1234,
            T0 + 1,
            &thread_start(5000, 1),
        );
        assert!(m.is_some());
    }

    #[test]
    fn fresh_processes_stay_bounded() {
        let (mut s, c) = (sensor(), Counters::default());
        for pid in 0..FRESH_CAP as u32 {
            s.process_started(pid, T0, &c);
        }
        // Old entries expire first.
        s.process_started(1_000_000, T0 + FRESH_TTL_TICKS, &c);
        assert_eq!(s.fresh.len(), 1);
        assert_eq!(get(&c, "fresh_overflow"), 0);
        for pid in 0..FRESH_CAP as u32 {
            s.process_started(pid, T0 + FRESH_TTL_TICKS, &c);
        }
        assert_eq!(get(&c, "fresh_overflow"), 1);
        assert!(s.fresh.len() <= FRESH_CAP);
    }

    #[test]
    fn the_log_is_rate_limited_per_second() {
        let (mut s, c) = (sensor(), Counters::default());
        let mut logged = 0;
        for target in 0..30u32 {
            let p = open_process(10_000 + target, 0x10, 0);
            if event(&mut s, &c, Source::AuditApiCalls, 5, 1234, T0, &p)
                .unwrap()
                .log
            {
                logged += 1;
            }
        }
        assert_eq!(logged, LOG_PER_SECOND);
        assert_eq!(get(&c, "log_suppressed"), 10);
        assert_eq!(get(&c, "matched_open_process"), 30);
        let p = open_process(20_000, 0x10, 0);
        let next = event(
            &mut s,
            &c,
            Source::AuditApiCalls,
            5,
            1234,
            T0 + SECOND_TICKS,
            &p,
        );
        assert!(next.unwrap().log);
    }

    #[test]
    fn without_debug_logging_no_dedup_state_is_kept() {
        let (mut s, c) = (sensor(), Counters::default());
        let p = open_process(640, 0x10, 0);
        let m = s
            .on_event(
                Event {
                    source: Source::AuditApiCalls,
                    id: 5,
                    header_pid: 1234,
                    at: T0,
                    payload: &p,
                },
                false,
                &c,
            )
            .unwrap();
        assert!(!m.log);
        assert!(s.logged.is_empty());
    }

    #[test]
    fn other_events_of_both_providers_are_ignored() {
        let (mut s, c) = (sensor(), Counters::default());
        // Thread stop, image load, and an audit event not used here.
        assert!(event(&mut s, &c, Source::KernelProcess, 4, 1234, T0, &[0; 64]).is_none());
        assert!(event(&mut s, &c, Source::KernelProcess, 5, 1234, T0, &[0; 64]).is_none());
        assert!(event(&mut s, &c, Source::AuditApiCalls, 1, 1234, T0, &[0; 64]).is_none());
        assert_eq!(get(&c, "events_seen"), 3);
        assert_eq!(get(&c, "malformed"), 0);
    }

    #[test]
    fn cpu_share_is_measured_between_samples() {
        let mut m = CpuMeter::default();
        let s = std::time::Duration::from_secs;
        assert_eq!(m.sample(0, s(10)), None);
        // 50 ms of CPU in 5 s: 1 % of a core = 10 000 ppm.
        assert_eq!(m.sample(50_000, s(15)), Some(10_000));
        assert_eq!(m.sample(50_000, s(20)), Some(0));
        assert_eq!(m.sample(60_000, s(20)), None);
    }

    #[test]
    fn counters_name_their_labels_and_omit_zeros() {
        let c = Counters::default();
        assert!(c.snapshot().is_empty());
        c.callback_ns.store(2_500, Ordering::Relaxed);
        c.cpu_core_ppm.store(800, Ordering::Relaxed);
        let snap = c.snapshot();
        assert_eq!(snap.get("callback_us"), Some(&2));
        assert_eq!(snap.get("cpu_core_ppm"), Some(&800));
    }
}
