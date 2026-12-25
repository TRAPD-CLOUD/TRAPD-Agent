//! Process access and remote threads without a driver (issue #302): the pure
//! core.
//!
//! A user-mode ETW session (`windows/procaccess.rs`) subscribes to
//! `Microsoft-Windows-Kernel-Audit-API-Calls` (OpenProcess, OpenThread,
//! TerminateProcess) and to the thread keyword of
//! `Microsoft-Windows-Kernel-Process` (a thread started by another process).
//! This module holds everything that does not need Windows: raw payload
//! parsing, the filters, the access-mask classes, process identities, folding
//! and rate limits, the counters, and the wire event.
//!
//! # What becomes a `process/process_access` event
//!
//! Only calls that succeeded, by a process other than the agent, the kernel and
//! the verified `services.exe`:
//!
//! - any memory, thread, handle-duplication or clone right on a sensitive
//!   process ([`SENSITIVE`], the agent's own processes);
//! - on any other process, a set of rights that is enough to inject code
//!   ([`Classes::injects`]);
//! - a thread started in another process, except its first one.
//!
//! The mask is the one the caller asked for; the provider does not report the
//! granted one. Identical accesses are folded ([`Folds`]) and each kind of
//! access has its own rate limit, so flooding one cannot hide another. What is
//! not sent is counted.
//!
//! # Identity
//!
//! A pid names a process only together with its creation time. [`Processes`]
//! keeps both from the provider's own start and stop records, so an attacker
//! process that has exited is still named, and a reused pid is not mistaken for
//! its predecessor. What cannot be proven stays absent.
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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::broadcast;

use crate::collectors::etw_map::{self, RateGate};
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, ProcessAccessData, Severity};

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
/// `PROCESS_VM_OPERATION`; on a thread handle `THREAD_GET_CONTEXT`.
pub const MASK_VM_OPERATION: u32 = 0x8;
/// `PROCESS_VM_WRITE`; not reported on a thread handle.
pub const MASK_VM_WRITE: u32 = 0x20;
/// `PROCESS_DUP_HANDLE`: duplicating the pseudo handle of the target yields a
/// full-access handle without another OpenProcess.
pub const MASK_DUP_HANDLE: u32 = 0x40;
/// `PROCESS_CREATE_PROCESS`: enough to clone the target and read the clone.
pub const MASK_CREATE_PROCESS: u32 = 0x80;
/// `GENERIC_READ` / `GENERIC_WRITE`, mapped to specific rights by the kernel.
pub const MASK_GENERIC_READ: u32 = 0x8000_0000;
pub const MASK_GENERIC_WRITE: u32 = 0x4000_0000;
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
pub struct Classes(u16);

impl Classes {
    const VM_READ: u16 = 1;
    const CREATE_THREAD: u16 = 2;
    const ALL_ACCESS: u16 = 4;
    const MAXIMUM_ALLOWED: u16 = 8;
    const GENERIC_ALL: u16 = 16;
    const VM_OPERATION: u16 = 32;
    const VM_WRITE: u16 = 64;
    const DUP_HANDLE: u16 = 128;
    const CREATE_PROCESS: u16 = 256;

    /// Classes of an access mask for a process handle. Empty when the mask
    /// asks for nothing this sensor looks at.
    #[cfg(test)]
    pub fn of(mask: u32) -> Self {
        Self::of_kind(mask, Kind::OpenProcess)
    }

    /// Classes of an access mask for a handle of `kind`.
    pub fn of_kind(mask: u32, kind: Kind) -> Self {
        let thread = kind == Kind::OpenThread;
        // The generic rights stand for specific ones, so asking for them
        // must not be a way around the filter.
        let mut effective = mask;
        if mask & MASK_GENERIC_READ != 0 {
            effective |= if thread {
                MASK_VM_OPERATION // THREAD_GET_CONTEXT
            } else {
                MASK_VM_READ
            };
        }
        if mask & MASK_GENERIC_WRITE != 0 {
            effective |= if thread {
                MASK_VM_READ | MASK_CREATE_THREAD // SET_CONTEXT, SUSPEND_RESUME
            } else {
                MASK_CREATE_THREAD
                    | MASK_VM_OPERATION
                    | MASK_VM_WRITE
                    | MASK_DUP_HANDLE
                    | MASK_CREATE_PROCESS
            };
        }
        let mut bits = 0;
        for (right, bit, on_threads) in [
            (MASK_VM_READ, Self::VM_READ, true),
            (MASK_CREATE_THREAD, Self::CREATE_THREAD, true),
            (MASK_VM_OPERATION, Self::VM_OPERATION, true),
            (MASK_VM_WRITE, Self::VM_WRITE, false),
            (MASK_DUP_HANDLE, Self::DUP_HANDLE, false),
            (MASK_CREATE_PROCESS, Self::CREATE_PROCESS, false),
            (MASK_MAXIMUM_ALLOWED, Self::MAXIMUM_ALLOWED, true),
            (MASK_GENERIC_ALL, Self::GENERIC_ALL, true),
        ] {
            if effective & right != 0 && (on_threads || !thread) {
                bits |= bit;
            }
        }
        if mask & MASK_ALL_ACCESS == MASK_ALL_ACCESS {
            bits |= Self::ALL_ACCESS;
        }
        Self(bits)
    }

    fn has(self, bits: u16) -> bool {
        self.0 & bits == bits
    }

    /// Whether these rights are enough to run code in the target. For a
    /// process: write memory, or map memory and start a thread. For a thread:
    /// set its context, which also covers queueing an APC. A lone
    /// `create_thread` is not enough; its use is seen as a remote thread.
    pub fn injects(self, kind: Kind) -> bool {
        let any = self.0 & (Self::ALL_ACCESS | Self::MAXIMUM_ALLOWED | Self::GENERIC_ALL) != 0;
        any || match kind {
            Kind::OpenProcess => {
                self.has(Self::VM_OPERATION | Self::VM_WRITE)
                    || self.has(Self::VM_OPERATION | Self::CREATE_THREAD)
            }
            // The bit of PROCESS_VM_READ is THREAD_SET_CONTEXT.
            Kind::OpenThread => self.has(Self::VM_READ),
            Kind::TerminateProcess | Kind::RemoteThread => false,
        }
    }

    /// Whether these rights matter on a sensitive process: everything but
    /// merely suspending or inspecting one of its threads.
    fn matters_on_sensitive(self, kind: Kind) -> bool {
        match kind {
            Kind::OpenProcess => !self.is_empty(),
            _ => self.injects(kind),
        }
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Names for the event and the log; the same bits mean other rights on a thread.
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
        if self.0 & Self::VM_OPERATION != 0 {
            out.push(if thread {
                "get_context"
            } else {
                "vm_operation"
            });
        }
        if self.0 & Self::VM_WRITE != 0 {
            out.push("vm_write");
        }
        if self.0 & Self::DUP_HANDLE != 0 {
            out.push("dup_handle");
        }
        if self.0 & Self::CREATE_PROCESS != 0 {
            out.push("create_process");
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

/// The process id every Kernel-Process record starts with.
pub fn process_id(payload: &[u8]) -> Option<u32> {
    u32_at(payload, 0)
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
    /// Matched, but rights that say nothing on that target.
    pub not_relevant: AtomicU64,
    /// Relevant accesses left out of an event of their own and counted in its
    /// `repeats`.
    pub folded: AtomicU64,
    /// Relevant accesses lost to a rate limit.
    pub rate_limited: AtomicU64,
    /// Relevant accesses lost because the worker fell behind.
    pub queue_full: AtomicU64,
    /// Accesses reported without folding because its table was full.
    pub fold_overflow: AtomicU64,
    /// Processes not remembered because the identity table was full.
    pub identity_overflow: AtomicU64,
    pub emitted: AtomicU64,
    /// Events sent without the creation time of source or target.
    pub source_unknown: AtomicU64,
    pub target_unknown: AtomicU64,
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
            ("not_relevant", load(&self.not_relevant)),
            ("folded", load(&self.folded)),
            ("rate_limited", load(&self.rate_limited)),
            ("queue_full", load(&self.queue_full)),
            ("fold_overflow", load(&self.fold_overflow)),
            ("identity_overflow", load(&self.identity_overflow)),
            ("emitted", load(&self.emitted)),
            ("source_unknown", load(&self.source_unknown)),
            ("target_unknown", load(&self.target_unknown)),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matched {
    pub access: Access,
    pub classes: Classes,
    /// Write a debug line for it (not a duplicate, within the rate limit,
    /// and debug logging on).
    pub log: bool,
    /// The event to send for it; `None` when it is not relevant, was refused
    /// by the kernel, or was folded or rate-limited.
    pub report: Option<Report>,
}

/// Processes whose memory holds credentials or that keep the session and the
/// protection of the host together. By file name: a look-alike elsewhere is
/// worth reporting too.
pub const SENSITIVE: &[&str] = &[
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
];

/// Pids remembered. Exited processes go first.
const PROCESSES_CAP: usize = 8192;
/// How long an exited process stays known, for records that arrive late.
const EXITED_TTL_TICKS: i64 = 60 * SECOND_TICKS;
/// Far above the delay between per-CPU buffers (about a second).
const CLOCK_STEP_TICKS: u64 = 60 * SECOND_TICKS as u64;
/// Generations of one pid kept, newest last.
const GENERATIONS: usize = 2;
const UNPLACED_CAP: usize = 256;

#[derive(Debug, Clone)]
struct Generation {
    start: u64,
    stopped: Option<i64>,
    exe: Option<Arc<str>>,
    /// Cleared when events were lost: the process may have exited and its pid
    /// may belong to another one since.
    trusted: bool,
}

/// What is known about one side of an access.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Party {
    /// Creation FILETIME; absent when the process could not be identified.
    pub start: Option<u64>,
    pub exe: Option<Arc<str>>,
    pub user: Option<String>,
    /// The identity must be confirmed against the live process.
    pub verify: bool,
}

/// Creation times and images by pid, from start and stop records.
#[derive(Default)]
struct Processes {
    by_pid: HashMap<u32, VecDeque<Generation>>,
}

impl Processes {
    fn started(&mut self, pid: u32, start: u64, exe: Option<String>, counters: &Counters) {
        if !self.by_pid.contains_key(&pid) && self.by_pid.len() >= PROCESSES_CAP {
            let now = i64::try_from(start).unwrap_or(i64::MAX);
            self.expire(now, EXITED_TTL_TICKS);
            if self.by_pid.len() >= PROCESSES_CAP {
                self.expire(now, 0);
            }
            if self.by_pid.len() >= PROCESSES_CAP {
                counters.identity_overflow.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        let exe = exe.filter(|e| !e.is_empty()).map(Arc::from);
        let generations = self.by_pid.entry(pid).or_default();
        if let Some(known) = generations.iter_mut().find(|g| g.start == start) {
            known.trusted = true;
            if known.exe.is_none() {
                known.exe = exe;
            }
            return;
        }
        let i = generations.partition_point(|g| g.start < start);
        generations.insert(
            i,
            Generation {
                start,
                stopped: None,
                exe,
                trusted: true,
            },
        );
        if generations.len() > GENERATIONS {
            generations.pop_front();
        }
    }

    /// Drops the pids whose newest process exited more than `ttl` before
    /// `now`.
    fn expire(&mut self, now: i64, ttl: i64) {
        self.by_pid.retain(|_, g| {
            g.back()
                .and_then(|g| g.stopped)
                .is_none_or(|at| now.saturating_sub(at) < ttl)
        });
    }

    fn stopped(&mut self, pid: u32, at: i64) {
        let Some(generations) = self.by_pid.get_mut(&pid) else {
            return;
        };
        let newest = generations
            .iter_mut()
            .rev()
            .find(|g| started_by(g.start, at));
        if let Some(generation) = newest {
            generation.stopped.get_or_insert(at);
        }
    }

    fn at(&self, pid: u32, at: i64) -> Party {
        self.by_pid
            .get(&pid)
            .and_then(|g| g.iter().rev().find(|g| started_by(g.start, at)))
            .filter(|g| g.stopped.is_none_or(|stopped| at <= stopped))
            .map(|g| Party {
                start: Some(g.start),
                exe: g.exe.clone(),
                user: None,
                verify: !g.trusted,
            })
            .unwrap_or_default()
    }

    fn distrust(&mut self) {
        for generation in self.by_pid.values_mut().flatten() {
            // An exited one has a known end and stays right.
            generation.trusted &= generation.stopped.is_some();
        }
    }

    fn baseline(
        &mut self,
        running: Vec<(u32, u64, Option<String>)>,
        taken_at: i64,
        counters: &Counters,
    ) {
        let live: HashMap<u32, u64> = running.iter().map(|(p, s, _)| (*p, *s)).collect();
        // A process that is gone without a stop record: the record was lost,
        // or is still on its way for one that started after `taken_at`.
        self.by_pid.retain(|pid, generations| {
            generations.retain(|g| {
                g.stopped.is_some()
                    || live.get(pid) == Some(&g.start)
                    || !started_by(g.start, taken_at)
            });
            !generations.is_empty()
        });
        for (pid, start, exe) in running {
            self.started(pid, start, exe, counters);
        }
    }
}

/// Whether a process created at `start` can be the one an event at `at` is
/// about: it existed, or it seems to be from the future by more than records
/// can overtake each other. Then the clock was set back, which must not hide
/// the processes that were already running.
fn started_by(start: u64, at: i64) -> bool {
    let Ok(at) = u64::try_from(at) else {
        return false;
    };
    start <= at || start - at > CLOCK_STEP_TICKS
}

/// One relevant access on its way to the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub access: Access,
    pub classes: Classes,
    pub source: Party,
    pub target: Party,
    pub sensitive: bool,
    /// Identical accesses since the previous event for them.
    pub repeats: u32,
}

/// How a live process is read. Every answer may be about a successor of the
/// process asked for, so [`complete`] brackets it with the creation time.
pub trait Live {
    fn start(&self, pid: u32) -> Option<u64>;
    fn image(&self, pid: u32) -> Option<String>;
    fn user(&self, pid: u32) -> Option<String>;
    /// (account, image) remembered for exactly this process, dead or alive.
    fn remembered(&self, pid: u32, start: u64) -> Option<(String, String)>;
}

/// Fills in what the callback did not know about `pid` at time `at`.
/// Anything that is not proven to belong to that process stays absent.
pub fn complete(party: &mut Party, pid: u32, at: i64, want_user: bool, live: &dyn Live) {
    let now = live.start(pid);
    if std::mem::take(&mut party.verify) && now != party.start {
        *party = Party::default();
    }
    if party.start.is_none() {
        // A process that is older than the access and still runs had the pid
        // at that time.
        party.start = now.filter(|start| started_by(*start, at));
    }
    let Some(start) = party.start else {
        return;
    };
    let known = |s: &String| !s.is_empty() && s != "unknown";
    if let Some((user, exe)) = live.remembered(pid, start) {
        if want_user && party.user.is_none() {
            party.user = Some(user).filter(known);
        }
        if party.exe.is_none() {
            party.exe = Some(exe).filter(known).map(Arc::from);
        }
    }
    let (no_exe, no_user) = (party.exe.is_none(), want_user && party.user.is_none());
    if now != Some(start) || !(no_exe || no_user) {
        return;
    }
    let exe = no_exe.then(|| live.image(pid)).flatten().filter(known);
    let user = no_user.then(|| live.user(pid)).flatten().filter(known);
    if live.start(pid) == Some(start) {
        party.exe = party.exe.take().or(exe.map(Arc::from));
        party.user = party.user.take().or(user);
    }
}

/// The wire event of a report.
pub fn to_event(report: &Report, agent_id: &str, hostname: &str) -> AgentEvent {
    let a = &report.access;
    let mut event = AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Process,
        EventAction::ProcessAccess,
        Severity::Info,
        EventData::ProcessAccess(Box::new(ProcessAccessData {
            kind: a.kind.label().into(),
            source_pid: a.caller,
            source_exe: report.source.exe.as_deref().map(str::to_owned),
            source_start_time: report.source.start,
            source_user: report.source.user.clone(),
            target_pid: a.target,
            target_exe: report.target.exe.as_deref().map(str::to_owned),
            target_start_time: report.target.start,
            granted_access: a.mask.map(|m| format!("{m:#x}")),
            access_classes: report
                .classes
                .labels(a.kind)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            target_tid: a.thread,
            repeats: report.repeats,
        })),
    );
    if let Some(time) = etw_map::filetime_timestamp(a.at) {
        event.timestamp = time;
    }
    if let Some(origin) = &mut event.origin {
        origin.source = Some("windows_etw".into());
    }
    event
}

/// First window in which identical accesses are folded. It doubles with every
/// event for them up to [`FOLD_MAX_TICKS`], so a tool that polls all day costs
/// a few events an hour.
const FOLD_TICKS: i64 = 60 * SECOND_TICKS;
const FOLD_MAX_TICKS: i64 = 16 * FOLD_TICKS;
const FOLD_CAP: usize = 4096;

/// Same kind, caller, target and mask, each process by pid and creation time.
type FoldKey = (Kind, u32, Option<u64>, u32, Option<u64>, u32);

struct Fold {
    /// The latest access; it stands for the ones counted.
    report: Report,
    opened: i64,
    window: i64,
    count: u32,
}

impl Fold {
    fn open(&self, now: i64) -> bool {
        // A clock set back must not keep a window open for hours.
        now.saturating_sub(self.opened).unsigned_abs() < self.window.unsigned_abs()
    }

    fn renew(&mut self, at: i64) {
        self.opened = at;
        self.window = (self.window * 2).min(FOLD_MAX_TICKS);
        self.count = 0;
    }
}

/// Folding and rate limits. Every relevant access ends up in an event, in the
/// `repeats` of one, or in a drop counter.
struct Folds {
    folds: HashMap<FoldKey, Fold>,
    sensitive: RateGate,
    remote_thread: RateGate,
    other: RateGate,
    newest: i64,
}

impl Folds {
    fn new() -> Self {
        Self {
            folds: HashMap::new(),
            sensitive: RateGate::new(10, 100),
            remote_thread: RateGate::new(10, 100),
            other: RateGate::new(5, 50),
            newest: 0,
        }
    }

    fn allow(&mut self, report: &Report, now: i64) -> bool {
        if now < self.newest.saturating_sub(SECOND_TICKS) {
            // The clock was set back; the gates would wait for it to catch up.
            let folds = std::mem::take(&mut self.folds);
            *self = Self {
                folds,
                ..Self::new()
            };
        }
        self.newest = self.newest.max(now);
        let gate = if report.sensitive {
            &mut self.sensitive
        } else if report.access.kind == Kind::RemoteThread {
            &mut self.remote_thread
        } else {
            &mut self.other
        };
        gate.allow(u64::try_from(now / (SECOND_TICKS / 1000)).unwrap_or(0))
    }

    fn admit(&mut self, mut report: Report, counters: &Counters) -> Option<Report> {
        let at = report.access.at;
        let a = &report.access;
        let key = (
            a.kind,
            a.caller,
            report.source.start,
            a.target,
            report.target.start,
            a.mask.unwrap_or(0),
        );
        let known = self.folds.get(&key).map(|f| f.open(at));
        if known == Some(true) || (known == Some(false) && !self.allow(&report, at)) {
            if let Some(fold) = self.folds.get_mut(&key) {
                fold.count = fold.count.saturating_add(1);
                fold.report = report;
            }
            counters.folded.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(fold) = self.folds.get_mut(&key) {
            report.repeats = fold.count;
            fold.renew(at);
            fold.report = report.clone();
            return Some(report);
        }
        if !self.allow(&report, at) {
            counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self.folds.len() >= FOLD_CAP {
            self.folds.retain(|_, f| f.count > 0 || f.open(at));
        }
        if self.folds.len() >= FOLD_CAP {
            counters.fold_overflow.fetch_add(1, Ordering::Relaxed);
        } else {
            self.folds.insert(
                key,
                Fold {
                    report: report.clone(),
                    opened: at,
                    window: FOLD_TICKS,
                    count: 0,
                },
            );
        }
        Some(report)
    }

    fn flush(&mut self, now: i64, all: bool) -> Vec<Report> {
        self.folds.retain(|_, f| f.count > 0 || f.open(now));
        let due: Vec<FoldKey> = self
            .folds
            .iter()
            .filter(|(_, f)| f.count > 0 && (all || !f.open(now)))
            .map(|(key, _)| *key)
            .collect();
        let mut out = Vec::new();
        for key in due {
            let Some(mut report) = self.folds.get(&key).map(|f| f.report.clone()) else {
                continue;
            };
            // Refused now: it stays counted and is due again next time.
            if !all && !self.allow(&report, now) {
                continue;
            }
            if let Some(fold) = self.folds.get_mut(&key) {
                // The event stands for the latest access itself.
                report.repeats = fold.count - 1;
                fold.renew(now);
            }
            out.push(report);
        }
        out
    }
}

/// A thread was started in `pid` by another process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteThread {
    pub pid: u32,
    /// Creation FILETIME of `pid`, to rule out a reused pid; absent when the
    /// process could not be identified.
    pub process_start_time: Option<u64>,
    pub thread: Option<u32>,
    pub source_pid: u32,
}

fn remote_threads() -> &'static broadcast::Sender<RemoteThread> {
    static SENDER: OnceLock<broadcast::Sender<RemoteThread>> = OnceLock::new();
    SENDER.get_or_init(|| broadcast::channel(64).0)
}

/// Hook for other collectors: every remote thread the sensor sees, before
/// folding and rate limits, for example to scan the target at once. A receiver
/// that falls more than 64 behind is told how many it missed (`Lagged`).
/// Delivers nothing while the sensor is off.
// Not used inside the agent yet.
#[allow(dead_code)]
pub fn on_remote_thread() -> broadcast::Receiver<RemoteThread> {
    remote_threads().subscribe()
}

/// Tells the [`on_remote_thread`] subscribers. Never blocks.
pub fn announce(access: &Access, process_start_time: Option<u64>) {
    // Err: nobody listens.
    let _ = remote_threads().send(RemoteThread {
        pid: access.target,
        process_start_time,
        thread: access.thread,
        source_pid: access.caller,
    });
}

/// Whether both providers deliver. A session can run while a provider was
/// taken out of it, and must then not be reported as working. The Windows side
/// causes one event of each per check, so silence means a fault, not a quiet
/// host.
#[derive(Debug, Default)]
pub struct Delivery {
    last: (u64, u64),
    silent: u32,
    delivered: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Nothing from one of the providers yet.
    Waiting,
    Delivering,
    /// [`SILENT_CHECKS`] checks in a row without an event of one provider.
    Silent,
}

/// Checks without delivery before the session counts as broken.
pub const SILENT_CHECKS: u32 = 6;

impl Delivery {
    pub fn check(&mut self, counters: &Counters) -> Health {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let audit = load(&counters.open_process)
            + load(&counters.open_thread)
            + load(&counters.terminate_process);
        let now = (audit, load(&counters.thread_start));
        if now.0 > self.last.0 && now.1 > self.last.1 {
            self.last = now;
            self.silent = 0;
            self.delivered = true;
        } else {
            self.silent += 1;
        }
        match (self.silent >= SILENT_CHECKS, self.delivered) {
            (true, _) => Health::Silent,
            (false, true) => Health::Delivering,
            (false, false) => Health::Waiting,
        }
    }
}

/// The sensor's state behind the callback's lock.
pub struct Sensor {
    callers: Callers,
    /// Directory of the agent's executables, lower case, no trailing
    /// backslash; empty when unknown.
    own_dir: String,
    processes: Processes,
    folds: Folds,
    /// Thread starts in a process whose start record had not arrived yet:
    /// (pid, thread, time). Buffers are per CPU, so records can overtake.
    unplaced: VecDeque<(u32, u32, i64)>,
    /// Those that turned out to be the first thread of their process.
    late_initial: VecDeque<(u32, u32)>,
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
            own_dir: String::new(),
            processes: Processes::default(),
            folds: Folds::new(),
            unplaced: VecDeque::new(),
            late_initial: VecDeque::new(),
            fresh: HashMap::new(),
            logged: HashMap::new(),
            log_window: i64::MIN,
            log_count: 0,
        }
    }

    /// Also treats every process started from `dir` as sensitive.
    pub fn protecting(mut self, dir: &str) -> Self {
        self.own_dir = dir.trim_end_matches('\\').to_ascii_lowercase();
        self
    }

    /// A process start with its creation time and image.
    pub fn identify(&mut self, pid: u32, start: u64, exe: Option<String>, counters: &Counters) {
        self.processes.started(pid, start, exe, counters);
    }

    /// A process exit at `at`.
    pub fn stopped(&mut self, pid: u32, at: i64) {
        self.processes.stopped(pid, at);
    }

    /// Events were lost, start and stop records possibly among them.
    pub fn events_lost(&mut self) {
        self.processes.distrust();
    }

    /// Takes over the running processes: (pid, creation time, image).
    /// `taken_at` is the time before the list was read.
    pub fn baseline(
        &mut self,
        running: Vec<(u32, u64, Option<String>)>,
        taken_at: i64,
        counters: &Counters,
    ) {
        self.processes.baseline(running, taken_at, counters);
    }

    /// What is known about the process that had `pid` at `at`.
    pub fn party(&self, pid: u32, at: i64) -> Party {
        self.processes.at(pid, at)
    }

    /// Whether a thread start that arrived before its process start turned
    /// out to be the first thread of that process. Asked once the records had
    /// time to arrive; consumes the answer.
    pub fn was_initial_thread(&mut self, access: &Access, counters: &Counters) -> bool {
        let key = (access.target, access.thread.unwrap_or(0));
        let found = self.late_initial.iter().position(|k| *k == key);
        if let Some(i) = found {
            self.late_initial.remove(i);
            counters.dropped(Dropped::InitialThread);
        }
        found.is_some()
    }

    /// Events for folded accesses whose window has ended; with `all` for
    /// every folded access, when the session ends.
    pub fn flush(&mut self, now: i64, all: bool) -> Vec<Report> {
        self.folds.flush(now, all)
    }

    fn sensitive(&self, target: u32, exe: Option<&str>) -> bool {
        if target == self.callers.own {
            return true;
        }
        let Some(path) = exe.map(str::to_ascii_lowercase) else {
            return false;
        };
        let name = path.rsplit('\\').next().unwrap_or("");
        SENSITIVE.contains(&name)
            || (!self.own_dir.is_empty()
                && path
                    .strip_prefix(self.own_dir.as_str())
                    .is_some_and(|rest| rest.starts_with('\\')))
    }

    fn report(&mut self, access: &Access, classes: Classes, counters: &Counters) -> Option<Report> {
        if !access.granted() || access.kind == Kind::TerminateProcess {
            return None;
        }
        let target = self.processes.at(access.target, access.at);
        let sensitive = self.sensitive(access.target, target.exe.as_deref());
        let relevant = match access.kind {
            Kind::RemoteThread => true,
            kind if sensitive => classes.matters_on_sensitive(kind),
            kind => classes.injects(kind),
        };
        if !relevant {
            counters.not_relevant.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if access.kind == Kind::RemoteThread {
            if target.start.is_some() {
                announce(access, target.start);
            } else {
                if self.unplaced.len() >= UNPLACED_CAP {
                    self.unplaced.pop_front();
                }
                self.unplaced
                    .push_back((access.target, access.thread.unwrap_or(0), access.at));
            }
        }
        let report = Report {
            access: *access,
            classes,
            source: self.processes.at(access.caller, access.at),
            target,
            sensitive,
            repeats: 0,
        };
        self.folds.admit(report, counters)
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
        let report = self.report(&access, classes, counters);
        Some(Matched {
            access,
            classes,
            log,
            report,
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
                let classes = Classes::of_kind(access.mask.unwrap_or(0), access.kind);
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
        // Its first thread may have been delivered before it.
        let early = self
            .unplaced
            .iter()
            .position(|(p, _, t)| *p == pid && *t >= at && *t - at < FRESH_TTL_TICKS);
        if let Some((_, thread, _)) = early.and_then(|i| self.unplaced.remove(i)) {
            if self.late_initial.len() >= UNPLACED_CAP {
                self.late_initial.pop_front();
            }
            self.late_initial.push_back((pid, thread));
            return;
        }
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
            vec![
                "vm_read",
                "create_thread",
                "all_access",
                "vm_operation",
                "vm_write",
                "dup_handle",
                "create_process"
            ]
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

    // ── Events ──────────────────────────────────────────────────────────

    const LSASS: u32 = 640;
    const APP: u32 = 900;
    const TOOL: u32 = 1234;
    const SECOND: i64 = SECOND_TICKS;

    fn born(ago_secs: i64) -> u64 {
        (T0 - ago_secs * SECOND) as u64
    }

    /// lsass, an ordinary application and a tool, all identified.
    fn host() -> (Sensor, Counters) {
        let (mut s, c) = (
            sensor().protecting(r"C:\Program Files\TRAPD Agent"),
            Counters::default(),
        );
        s.identify(
            LSASS,
            born(900),
            Some(r"C:\Windows\System32\lsass.exe".into()),
            &c,
        );
        s.identify(APP, born(800), Some(r"C:\Apps\app.exe".into()), &c);
        s.identify(TOOL, born(10), Some(r"C:\Temp\tool.exe".into()), &c);
        (s, c)
    }

    fn open(s: &mut Sensor, c: &Counters, target: u32, mask: u32, at: i64) -> Option<Report> {
        let p = open_process(target, mask, 0);
        event(s, c, Source::AuditApiCalls, 5, TOOL, at, &p).and_then(|m| m.report)
    }

    fn remote(s: &mut Sensor, c: &Counters, target: u32, tid: u32, at: i64) -> Option<Report> {
        let p = thread_start(target, tid);
        event(s, c, Source::KernelProcess, 3, TOOL, at, &p).and_then(|m| m.report)
    }

    fn data(report: &Report) -> serde_json::Value {
        let event = to_event(report, "agent", "host");
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(
            (&v["class"], &v["action"]),
            (&"process".into(), &"process_access".into())
        );
        v["data"].clone()
    }

    #[test]
    fn reading_lsass_becomes_an_event_that_names_both_sides() {
        let (mut s, c) = host();
        let r = open(&mut s, &c, LSASS, 0x1010, T0).unwrap();
        assert!(r.sensitive);
        assert_eq!(
            data(&r),
            serde_json::json!({
                "kind": "open_process",
                "source_pid": TOOL, "source_exe": r"C:\Temp\tool.exe", "source_start_time": born(10),
                "target_pid": LSASS, "target_exe": r"C:\Windows\System32\lsass.exe",
                "target_start_time": born(900),
                "granted_access": "0x1010", "access_classes": ["vm_read"], "repeats": 0
            })
        );
        let event = to_event(&r, "agent", "host");
        assert_eq!(Some(event.timestamp), etw_map::filetime_timestamp(T0));
        assert_eq!(event.origin.unwrap().source.as_deref(), Some("windows_etw"));
    }

    #[test]
    fn a_remote_thread_has_no_mask_and_names_the_new_thread() {
        let (mut s, c) = host();
        let d = data(&remote(&mut s, &c, APP, 77, T0).unwrap());
        assert_eq!(d["kind"], "remote_thread");
        assert_eq!(d["target_tid"], 77);
        assert_eq!(d["access_classes"], serde_json::json!([]));
        assert!(d.get("granted_access").is_none());
    }

    #[test]
    fn only_rights_that_matter_on_the_target_are_reported() {
        // (mask, on lsass, on an ordinary process)
        for (mask, on_lsass, on_app) in [
            (0x1000, false, false), // query limited
            (0x0400, false, false), // query
            (0x0800, false, false), // suspend
            (0x0010, true, false),  // read
            (0x0040, true, false),  // duplicate handles
            (0x0080, true, false),  // clone
            (0x0020, true, false),  // write without VM_OPERATION cannot write
            (0x0002, true, false),  // its use is seen as a remote thread
            (0x0028, true, true),   // write
            (0x000a, true, true),   // map and start
            (0x002a, true, true),
            (0x1F_0FFF, true, true),
            (0x1F_FFFF, true, true),
            (MASK_MAXIMUM_ALLOWED, true, true),
            (MASK_GENERIC_ALL, true, true),
            (MASK_GENERIC_READ, true, false),
            (MASK_GENERIC_WRITE, true, true),
        ] {
            let (mut s, c) = host();
            assert_eq!(
                open(&mut s, &c, LSASS, mask, T0).is_some(),
                on_lsass,
                "{mask:#x}"
            );
            assert_eq!(
                open(&mut s, &c, APP, mask, T0).is_some(),
                on_app,
                "{mask:#x}"
            );
        }
    }

    #[test]
    fn thread_handles_are_judged_by_thread_rights() {
        for (mask, reported) in [
            (0x10, true), // set context
            (0x1F_FFFF, true),
            (MASK_GENERIC_WRITE, true),
            (0x02, false), // suspend
            (0x08, false), // get context
            (0x28, false), // not VM_WRITE | VM_OPERATION here
            (0xC0, false), // query and impersonation rights
            (MASK_GENERIC_READ, false),
        ] {
            for target in [LSASS, APP] {
                let (mut s, c) = host();
                let p = open_thread(target, 5, mask);
                let r = event(&mut s, &c, Source::AuditApiCalls, 6, TOOL, T0, &p)
                    .and_then(|m| m.report);
                assert_eq!(r.is_some(), reported, "{mask:#x}");
                if let Some(r) = r {
                    assert_eq!(data(&r)["target_tid"], 5);
                }
            }
        }
        assert!(Classes::of_kind(0xE0, Kind::OpenThread).is_empty());
        assert_eq!(
            Classes::of_kind(0x18, Kind::OpenThread).labels(Kind::OpenThread),
            vec!["set_context", "get_context"]
        );
    }

    #[test]
    fn failed_calls_and_terminations_are_never_events() {
        let (mut s, c) = host();
        for status in [0xC000_0022u32, 0xC000_000B, 1] {
            let p = open_process(LSASS, 0x1F_FFFF, status);
            let m = event(&mut s, &c, Source::AuditApiCalls, 5, TOOL, T0, &p).unwrap();
            assert_eq!(m.report, None);
        }
        let kill = open_process(LSASS, 0, 0);
        let m = event(&mut s, &c, Source::AuditApiCalls, 2, TOOL, T0, &kill).unwrap();
        assert_eq!(m.report, None);
        assert_eq!(get(&c, "denied"), 3);
        // A refused call must not fold away the one that succeeds.
        assert_eq!(open(&mut s, &c, LSASS, 0x1F_FFFF, T0).unwrap().repeats, 0);
    }

    #[test]
    fn the_agent_itself_is_sensitive_by_pid_and_by_directory() {
        let (mut s, c) = host();
        assert!(open(&mut s, &c, OWN, 0x10, T0).unwrap().sensitive);
        s.identify(
            50,
            born(5),
            Some(r"c:\program files\trapd agent\guard.exe".into()),
            &c,
        );
        s.identify(
            51,
            born(5),
            Some(r"C:\Program Files\TRAPD Agent2\x.exe".into()),
            &c,
        );
        assert!(open(&mut s, &c, 50, 0x10, T0).is_some());
        assert!(open(&mut s, &c, 51, 0x10, T0).is_none());
        // Without a known directory nothing is protected by it.
        let mut bare = sensor();
        bare.identify(52, born(5), Some(r"C:\x.exe".into()), &c);
        assert!(open(&mut bare, &c, 52, 0x10, T0).is_none());
    }

    #[test]
    fn an_unknown_process_stays_unknown_in_the_event() {
        let (mut s, c) = (sensor(), Counters::default());
        let d = data(&open(&mut s, &c, 4242, 0x1F_FFFF, T0).unwrap());
        for field in [
            "source_exe",
            "source_start_time",
            "source_user",
            "target_exe",
            "target_start_time",
        ] {
            assert!(d.get(field).is_none(), "{field}");
        }
    }

    // ── Folding and limits ──────────────────────────────────────────────

    #[test]
    fn repeats_are_folded_and_every_access_is_accounted_for() {
        let (mut s, c) = host();
        let mut told = 0;
        let mut events = 0;
        let mut take = |r: Report| {
            events += 1;
            told += 1 + r.repeats;
        };
        // One access a second for an hour, as a monitoring tool does.
        for i in 0..3600 {
            let at = T0 + i * SECOND;
            if let Some(r) = open(&mut s, &c, LSASS, 0x1010, at) {
                take(r);
            }
            if i % 5 == 0 {
                s.flush(at, false).into_iter().for_each(&mut take);
            }
        }
        s.flush(T0 + 3600 * SECOND, true)
            .into_iter()
            .for_each(&mut take);
        assert_eq!(told, 3600);
        assert!(events <= 10, "{events}");
        assert_eq!(get(&c, "rate_limited"), 0);
    }

    #[test]
    fn a_folded_burst_is_reported_once_its_window_ends() {
        let (mut s, c) = host();
        assert!(open(&mut s, &c, LSASS, 0x10, T0).is_some());
        for i in 1..=3 {
            assert!(open(&mut s, &c, LSASS, 0x10, T0 + i).is_none());
        }
        assert!(s.flush(T0 + FOLD_TICKS - 1, false).is_empty());
        let due = s.flush(T0 + FOLD_TICKS, false);
        assert_eq!(due.len(), 1);
        // The event is the last of the three; two more happened before it.
        assert_eq!((due[0].repeats, due[0].access.at), (2, T0 + 3));
        assert!(s.flush(T0 + 2 * FOLD_TICKS, true).is_empty());
        assert_eq!(get(&c, "folded"), 3);
    }

    #[test]
    fn a_single_access_leaves_nothing_behind() {
        let (mut s, c) = host();
        open(&mut s, &c, LSASS, 0x10, T0).unwrap();
        assert!(s.flush(T0 + FOLD_TICKS, false).is_empty());
        assert!(s.folds.folds.is_empty());
    }

    #[test]
    fn another_mask_target_kind_or_process_is_not_a_repeat() {
        let (mut s, c) = host();
        assert!(open(&mut s, &c, LSASS, 0x10, T0).is_some());
        assert!(open(&mut s, &c, LSASS, 0x1010, T0).is_some());
        assert!(open(&mut s, &c, APP, 0x2a, T0).is_some());
        assert!(remote(&mut s, &c, APP, 1, T0).is_some());
        assert!(remote(&mut s, &c, APP, 2, T0).is_none());
        // The tool exits and its pid goes to another process.
        s.stopped(TOOL, T0 + 1);
        s.identify(TOOL, (T0 + 2) as u64, Some(r"C:\other.exe".into()), &c);
        let r = open(&mut s, &c, LSASS, 0x10, T0 + 3).unwrap();
        assert_eq!(r.source.exe.as_deref(), Some(r"C:\other.exe"));
    }

    #[test]
    fn a_flood_of_one_kind_is_counted_and_hides_no_other() {
        let (mut s, c) = host();
        let sent = (0..500)
            .filter(|i| open(&mut s, &c, 10_000 + i, 0x2a, T0).is_some())
            .count();
        assert_eq!(sent, 50);
        assert_eq!(get(&c, "rate_limited"), 450);
        assert!(open(&mut s, &c, LSASS, 0x10, T0).is_some());
        assert!(remote(&mut s, &c, APP, 1, T0).is_some());
        // The budget comes back, and a dropped access was not remembered as
        // reported.
        assert_eq!(
            open(&mut s, &c, 10_499, 0x2a, T0 + SECOND).unwrap().repeats,
            0
        );
    }

    #[test]
    fn a_repeat_refused_by_the_limit_stays_counted() {
        let (mut s, c) = host();
        open(&mut s, &c, APP, 0x2a, T0).unwrap();
        open(&mut s, &c, APP, 0x2a, T0 + 1);
        let late = T0 + FOLD_TICKS;
        for i in 0..100 {
            open(&mut s, &c, 10_000 + i, 0x2a, late);
        }
        assert!(open(&mut s, &c, APP, 0x2a, late).is_none());
        assert!(s.flush(late, false).is_empty());
        let due = s.flush(late + SECOND, false);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].repeats, 1);
    }

    #[test]
    fn a_clock_set_back_stops_neither_folding_nor_the_limits() {
        let (mut s, c) = host();
        for i in 0..100 {
            open(&mut s, &c, 10_000 + i, 0x2a, T0);
        }
        open(&mut s, &c, LSASS, 0x10, T0).unwrap();
        let earlier = T0 - 3600 * SECOND;
        assert!(open(&mut s, &c, 20_000, 0x2a, earlier).is_some());
        // lsass is older than the new time and still recognised.
        let r = open(&mut s, &c, LSASS, 0x10, earlier).unwrap();
        assert_eq!(r.target.start, Some(born(900)));
        assert!(!started_by(born(0) + 1, T0), "no step, only a later start");
    }

    #[test]
    fn a_full_fold_table_still_reports() {
        let (mut s, c) = host();
        let template = open(&mut s, &c, APP, 0x2a, T0).unwrap();
        for i in 0..FOLD_CAP as u32 {
            let key = (Kind::OpenProcess, TOOL, None, 10_000 + i, None, 0x2a);
            s.folds.folds.insert(
                key,
                Fold {
                    report: template.clone(),
                    opened: T0,
                    window: FOLD_TICKS,
                    count: 0,
                },
            );
        }
        assert!(open(&mut s, &c, LSASS, 0x10, T0 + 1).is_some());
        assert_eq!(get(&c, "fold_overflow"), 1);
        // Ended windows make room again.
        assert!(open(&mut s, &c, LSASS, 0x10, T0 + FOLD_TICKS).is_some());
        assert_eq!((s.folds.folds.len(), get(&c, "fold_overflow")), (1, 1));
    }

    // ── Identity ────────────────────────────────────────────────────────

    #[test]
    fn a_pid_is_resolved_to_the_process_that_had_it_at_that_time() {
        let (mut s, c) = (sensor(), Counters::default());
        s.identify(30, 100, Some("a".into()), &c);
        s.stopped(30, 200);
        s.identify(30, 300, Some("b".into()), &c);
        let exe = |at| s.party(30, at).exe.map(|e| e.to_string());
        assert_eq!(exe(99), None);
        assert_eq!(exe(100).as_deref(), Some("a"));
        assert_eq!(exe(200).as_deref(), Some("a"), "named after it exited");
        assert_eq!(exe(250), None, "between two owners");
        assert_eq!(exe(300).as_deref(), Some("b"));
        assert_eq!(s.party(31, 100), Party::default());
        assert_eq!(s.party(30, -5), Party::default());
    }

    #[test]
    fn a_stop_that_arrives_after_the_next_start_ends_the_right_process() {
        let (mut s, c) = (sensor(), Counters::default());
        s.identify(30, 100, Some("a".into()), &c);
        s.identify(30, 300, Some("b".into()), &c);
        s.stopped(30, 200);
        assert_eq!(s.party(30, 250), Party::default());
        assert_eq!(s.party(30, 400).start, Some(300));
        s.stopped(99, 200);
    }

    #[test]
    fn after_lost_events_running_processes_must_be_confirmed() {
        let (mut s, c) = (sensor(), Counters::default());
        s.identify(30, 100, Some("a".into()), &c);
        s.identify(31, 100, Some("exited".into()), &c);
        s.identify(32, 100, Some("gone".into()), &c);
        s.identify(33, 100, Some("replaced".into()), &c);
        s.stopped(31, 200);
        s.events_lost();
        assert!(s.party(30, 150).verify);
        assert!(!s.party(31, 150).verify, "its end is known");
        s.identify(34, 500, Some("new".into()), &c);
        s.baseline(vec![(30, 100, Some("a".into())), (33, 350, None)], 400, &c);
        assert!(!s.party(30, 450).verify);
        assert_eq!(s.party(31, 150).start, Some(100));
        assert_eq!(s.party(32, 450), Party::default());
        assert_eq!(s.party(33, 450).start, Some(350));
        assert_eq!(s.party(34, 600).start, Some(500), "started after the list");
    }

    #[test]
    fn the_identity_table_is_bounded_and_keeps_running_processes() {
        let (mut s, c) = (sensor(), Counters::default());
        s.identify(1, born(100), Some("old".into()), &c);
        for pid in 10..(PROCESSES_CAP as u32 * 2) {
            s.identify(pid, T0 as u64, None, &c);
            s.stopped(pid, T0);
        }
        assert!(s.processes.by_pid.len() <= PROCESSES_CAP);
        assert_eq!(get(&c, "identity_overflow"), 0);
        assert_eq!(s.party(1, T0).exe.as_deref(), Some("old"));
        let mut full = sensor();
        for pid in 0..=PROCESSES_CAP as u32 {
            full.identify(pid, T0 as u64, None, &c);
        }
        assert_eq!(full.processes.by_pid.len(), PROCESSES_CAP);
        assert_eq!(get(&c, "identity_overflow"), 1);
    }

    /// One pid. `starts` are the answers to successive creation-time reads;
    /// the last one repeats.
    struct Fake {
        starts: std::cell::RefCell<VecDeque<Option<u64>>>,
        remembered: Option<u64>,
    }

    impl Fake {
        fn new(starts: &[Option<u64>]) -> Self {
            Self {
                starts: std::cell::RefCell::new(starts.iter().copied().collect()),
                remembered: None,
            }
        }
    }

    impl Live for Fake {
        fn start(&self, _: u32) -> Option<u64> {
            let mut starts = self.starts.borrow_mut();
            if starts.len() > 1 {
                starts.pop_front().flatten()
            } else {
                starts.front().copied().flatten()
            }
        }
        fn image(&self, _: u32) -> Option<String> {
            Some("live.exe".into())
        }
        fn user(&self, _: u32) -> Option<String> {
            Some("LAB\\live".into())
        }
        fn remembered(&self, _: u32, start: u64) -> Option<(String, String)> {
            (self.remembered == Some(start)).then(|| ("LAB\\cached".into(), "cached.exe".into()))
        }
    }

    fn completed(mut party: Party, user: bool, live: &Fake) -> (Option<u64>, String, String) {
        complete(&mut party, 30, 500, user, live);
        assert!(!party.verify);
        (
            party.start,
            party.exe.as_deref().unwrap_or("-").to_string(),
            party.user.unwrap_or("-".into()),
        )
    }

    fn known(start: u64, verify: bool) -> Party {
        Party {
            start: Some(start),
            exe: Some("table.exe".into()),
            user: None,
            verify,
        }
    }

    #[test]
    fn a_live_process_fills_in_what_is_missing() {
        let live = || Fake::new(&[Some(100)]);
        let all = |s: Option<u64>, e: &str, u: &str| (s, e.to_string(), u.to_string());
        assert_eq!(
            completed(Party::default(), true, &live()),
            all(Some(100), "live.exe", "LAB\\live")
        );
        assert_eq!(
            completed(known(100, false), true, &live()),
            all(Some(100), "table.exe", "LAB\\live")
        );
        assert_eq!(
            completed(known(100, true), false, &live()),
            all(Some(100), "table.exe", "-")
        );
    }

    #[test]
    fn a_reused_pid_never_lends_its_identity() {
        let nothing = (None, "-".to_string(), "-".to_string());
        // The holder started just after the access.
        assert_eq!(
            completed(Party::default(), true, &Fake::new(&[Some(501)])),
            nothing
        );
        assert_eq!(
            completed(Party::default(), true, &Fake::new(&[None])),
            nothing
        );
        // An unconfirmed entry whose process is gone, or replaced later.
        assert_eq!(
            completed(known(100, true), true, &Fake::new(&[None])),
            nothing
        );
        assert_eq!(
            completed(known(100, true), true, &Fake::new(&[Some(501)])),
            nothing
        );
        // The pid changes hands while image and account are read.
        assert_eq!(
            completed(Party::default(), true, &Fake::new(&[Some(100), Some(600)])),
            (Some(100), "-".into(), "-".into())
        );
        // A successor adds nothing to a known, exited process.
        assert_eq!(
            completed(known(100, false), true, &Fake::new(&[Some(600)])),
            (Some(100), "table.exe".into(), "-".into())
        );
    }

    #[test]
    fn an_exited_process_is_named_from_the_process_cache() {
        let mut live = Fake::new(&[None]);
        live.remembered = Some(100);
        assert_eq!(
            completed(known(100, false), true, &live),
            (Some(100), "table.exe".into(), "LAB\\cached".into())
        );
        let mut party = known(100, false);
        party.exe = None;
        assert_eq!(
            completed(party, false, &live),
            (Some(100), "cached.exe".into(), "-".into())
        );
        // Another generation of the pid in the cache.
        live.remembered = Some(90);
        assert_eq!(completed(known(100, false), true, &live).2, "-");
    }

    // ── Remote threads ──────────────────────────────────────────────────

    #[test]
    fn a_first_thread_delivered_before_its_process_is_recognised_later() {
        let (mut s, c) = host();
        let first = remote(&mut s, &c, 5000, 1, T0 + 10).unwrap();
        assert_eq!(first.target.start, None);
        assert!(!s.was_initial_thread(&first.access, &c), "not known yet");
        event(
            &mut s,
            &c,
            Source::KernelProcess,
            1,
            TOOL,
            T0 + 5,
            &pid_only(5000),
        );
        assert!(s.was_initial_thread(&first.access, &c));
        assert!(!s.was_initial_thread(&first.access, &c), "consumed");
        assert_eq!(get(&c, "initial_thread"), 1);
        // Its initial thread is accounted for: the next one is remote.
        s.identify(5000, (T0 + 5) as u64, None, &c);
        let second = remote(&mut s, &c, 5000, 2, T0 + 20).unwrap();
        assert!(!s.was_initial_thread(&second.access, &c));
    }

    #[test]
    fn a_later_process_with_the_same_pid_does_not_excuse_a_remote_thread() {
        let (mut s, c) = host();
        let r = remote(&mut s, &c, 5000, 1, T0).unwrap();
        event(
            &mut s,
            &c,
            Source::KernelProcess,
            1,
            TOOL,
            T0 + 1,
            &pid_only(5000),
        );
        assert!(!s.was_initial_thread(&r.access, &c));
        for i in 0..UNPLACED_CAP as u32 * 2 {
            remote(&mut s, &c, 100_000 + i, 1, T0);
        }
        assert!(s.unplaced.len() <= UNPLACED_CAP);
    }

    #[test]
    fn subscribers_hear_of_every_remote_thread_even_a_folded_one() {
        // Other tests announce too: use a source of its own.
        const SOURCE: u32 = 777_001;
        let (mut s, c) = host();
        let mut hook = on_remote_thread();
        for tid in 1..=2 {
            let p = thread_start(APP, tid);
            event(&mut s, &c, Source::KernelProcess, 3, SOURCE, T0, &p).unwrap();
        }
        let mut heard = Vec::new();
        loop {
            match hook.try_recv() {
                Ok(t) if t.source_pid == SOURCE => heard.push(t),
                Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
        assert_eq!(heard.len(), 2);
        assert_eq!((heard[1].pid, heard[1].thread), (APP, Some(2)));
        assert_eq!(heard[1].process_start_time, Some(born(800)));
    }

    // ── Health ──────────────────────────────────────────────────────────

    #[test]
    fn the_sensor_counts_as_working_only_while_both_providers_deliver() {
        let (mut d, c) = (Delivery::default(), Counters::default());
        assert_eq!(d.check(&c), Health::Waiting);
        c.seen(Kind::OpenProcess);
        assert_eq!(d.check(&c), Health::Waiting, "no thread start yet");
        c.seen(Kind::RemoteThread);
        assert_eq!(d.check(&c), Health::Delivering);
        // One provider falls silent.
        for _ in 1..SILENT_CHECKS {
            c.seen(Kind::RemoteThread);
            assert_eq!(d.check(&c), Health::Delivering);
        }
        assert_eq!(d.check(&c), Health::Silent);
        let mut never = Delivery::default();
        let last = (0..SILENT_CHECKS)
            .map(|_| never.check(&Counters::default()))
            .last();
        assert_eq!(last, Some(Health::Silent));
    }
}
