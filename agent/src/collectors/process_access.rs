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
//!   process ([`SENSITIVE`], the agent's own processes) and on one whose image
//!   is unknown;
//! - on any other process, a set of rights that is enough to inject code
//!   ([`Classes::injects`]);
//! - a thread started in another process, except its first one.
//!
//! The mask is the one the caller asked for; the provider does not report the
//! granted one. Identical accesses are folded ([`Folds`]), each [`Role`] of a
//! target has its own rate limit, and one caller gets at most half of it, so
//! flooding one cannot hide another. What is not sent is counted.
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
use std::sync::Arc;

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
    /// Those of `rate_limited` whose caller had used up its own share.
    pub caller_limited: AtomicU64,
    /// Those of `folded` that differ from the reported access in the mask
    /// (see [`MASKS_PER_PAIR`]).
    pub masks_folded: AtomicU64,
    /// Opens ignored because their caller floods the sensor. None of them
    /// asks for enough rights to inject code, or for any right that matters on
    /// a target that is or could be a protected process.
    pub caller_flood: AtomicU64,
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
            ("caller_limited", load(&self.caller_limited)),
            ("masks_folded", load(&self.masks_folded)),
            ("caller_flood", load(&self.caller_flood)),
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
/// protection of the host together. A look-alike elsewhere is worth reporting
/// too, but as [`Role::Named`].
pub const SENSITIVE: &[&str] = &[
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
];

/// What the target of an access is. Decides which rights are reported and
/// which rate limit applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The agent, or the oldest process of its image `System32\<name>` with
    /// a name in [`SENSITIVE`] that the system itself started ([`Origin`]). An ordinary user can start neither, so nobody
    /// can use up this limit on targets of their own.
    Protected,
    /// Any other process with such a name (a copy elsewhere, or a further
    /// start of the real file), or one started from the agent's directory.
    Named,
    /// The image is not known, so it could be any of the above.
    Unknown,
    Other,
}

/// A process in the list for [`Sensor::baseline`].
#[derive(Debug, Clone)]
pub struct Listed {
    pub pid: u32,
    pub start: u64,
    pub exe: Option<String>,
    pub origin: Origin,
}

/// Who started a process, as far as the kernel says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Runs as SYSTEM.
    System,
    /// Its account could not be read, but it is in session 0, where no user
    /// logs on.
    SessionZero,
    /// Another account, or nothing could be read. Such a process is never
    /// [`Role::Protected`], but accesses to it are reported all the same.
    Unproven,
}

impl Origin {
    /// `system`: whether its token is that of SYSTEM; `None` when unreadable.
    pub fn of(system: Option<bool>, session: Option<u32>) -> Self {
        match (system, session) {
            (Some(true), _) => Self::System,
            (None, Some(0)) => Self::SessionZero,
            _ => Self::Unproven,
        }
    }
}

/// Pids remembered. Exited processes go first.
const PROCESSES_CAP: usize = 8192;
/// How long an exited process stays known, for records that arrive late.
const EXITED_TTL_TICKS: i64 = 60 * SECOND_TICKS;
/// Far above the delay between per-CPU buffers (about a second).
const CLOCK_STEP_TICKS: i64 = 60 * SECOND_TICKS;
/// Records of one CPU can be this much older than those of another.
const OVERTAKE_TICKS: i64 = 2 * SECOND_TICKS;
/// Generations of one pid kept, newest last.
const GENERATIONS: usize = 2;
const UNPLACED_CAP: usize = 256;

#[derive(Debug, Clone)]
struct Generation {
    start: u64,
    /// The earliest time it is known to have had the pid: its creation, or
    /// less when the clock was set back while it was running.
    since: i64,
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
    /// Time of the latest event.
    clock: i64,
}

impl Processes {
    /// Follows the time of the events. When the clock was set back, the
    /// processes running then must stay known although their creation time now
    /// lies in the future.
    fn observe(&mut self, at: i64) {
        if at >= self.clock.saturating_sub(CLOCK_STEP_TICKS) {
            self.clock = self.clock.max(at);
            return;
        }
        self.clock = at;
        let since = at.saturating_sub(OVERTAKE_TICKS);
        self.by_pid.retain(|_, generations| {
            generations.retain(|g| g.stopped.is_none() || g.since <= since);
            for g in generations.iter_mut() {
                g.since = g.since.min(since);
            }
            !generations.is_empty()
        });
    }

    fn started(
        &mut self,
        pid: u32,
        start: u64,
        since: i64,
        exe: Option<String>,
        counters: &Counters,
    ) {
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
            known.since = known.since.min(since);
            if known.exe.is_none() {
                known.exe = exe;
            }
            return;
        }
        let i = generations.partition_point(|g| g.since < since);
        generations.insert(
            i,
            Generation {
                start,
                since,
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
        let newest = generations.iter_mut().rev().find(|g| g.since <= at);
        if let Some(generation) = newest {
            generation.stopped.get_or_insert(at);
        }
    }

    fn at(&self, pid: u32, at: i64) -> Party {
        self.by_pid
            .get(&pid)
            .and_then(|g| g.iter().rev().find(|g| g.since <= at))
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
                g.stopped.is_some() || live.get(pid) == Some(&g.start) || g.since > taken_at
            });
            !generations.is_empty()
        });
        for (pid, start, exe) in running {
            // It runs, so a creation time far ahead means the clock was set
            // back since.
            let since = match ticks(start) {
                ahead if ahead.saturating_sub(taken_at) > CLOCK_STEP_TICKS => taken_at,
                since => since,
            };
            self.started(pid, start, since, exe, counters);
        }
    }
}

/// Whether the origin of a process with this image matters.
pub fn has_sensitive_name(path: &str) -> bool {
    sensitive_name(path.rsplit('\\').next().unwrap_or("")).is_some()
}

fn sensitive_name(file: &str) -> Option<&'static str> {
    SENSITIVE
        .iter()
        .find(|name| name.eq_ignore_ascii_case(file))
        .copied()
}

fn ticks(start: u64) -> i64 {
    i64::try_from(start).unwrap_or(i64::MAX)
}

/// One relevant access on its way to the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub access: Access,
    pub classes: Classes,
    pub source: Party,
    pub target: Party,
    pub role: Role,
    /// Identical accesses since the previous event for them. For a pair with
    /// many masks also those with a further mask (see [`MASKS_PER_PAIR`]).
    pub repeats: u32,
}

/// How a live process is read. Every answer may be about a successor of the
/// process asked for, so [`complete`] brackets it with the creation time.
pub trait Live {
    /// The current time as FILETIME ticks.
    fn now(&self) -> i64;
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
        // at that time. A report can be folded for minutes, so there is no
        // tolerance: a later start is a successor. Creation times prove
        // nothing when the clock was set back after the access.
        let comparable = at <= live.now().saturating_add(OVERTAKE_TICKS);
        party.start = now.filter(|start| comparable && ticks(*start) <= at);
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

/// Masks of one caller on one target (same kind) that are folded each on its
/// own. A further mask gets an event of its own only if it asks for a class
/// that was not reported yet; the rest is folded together, so changing the
/// mask does not multiply the events.
const MASKS_PER_PAIR: u8 = 4;
/// Mask in the [`FoldKey`] of those; a relevant open always has a mask.
const FURTHER_MASKS: u32 = 0;

/// A [`FoldKey`] without the mask.
type PairKey = (Kind, u32, Option<u64>, u32, Option<u64>);

/// What was reported for a pair lately.
struct Pair {
    masks: u8,
    classes: u16,
    last: i64,
}

/// Rate limits, one each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Gate {
    Protected,
    Named,
    Unknown,
    RemoteThread,
    Other,
}

impl Gate {
    fn of(report: &Report) -> Self {
        match (report.role, report.access.kind) {
            (Role::Protected, _) => Self::Protected,
            (_, Kind::RemoteThread) => Self::RemoteThread,
            (Role::Named, _) => Self::Named,
            (Role::Unknown, _) => Self::Unknown,
            (Role::Other, _) => Self::Other,
        }
    }

    /// Events per second and burst.
    fn limit(self) -> (u32, u32) {
        match self {
            Self::Protected | Self::RemoteThread => (10, 100),
            Self::Named | Self::Unknown | Self::Other => (5, 50),
        }
    }
}

/// Callers with a budget of their own. When all are busy the table starts
/// over; the shared limits still hold.
const BUDGETS_CAP: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allowed,
    /// This caller used up its share.
    CallerLimited,
    Limited,
}

/// Folding and rate limits. Every relevant access ends up in an event, in the
/// `repeats` of one, or in a drop counter.
struct Folds {
    folds: HashMap<FoldKey, Fold>,
    pairs: HashMap<PairKey, Pair>,
    gates: HashMap<Gate, RateGate>,
    /// Half of each limit for one caller, with the time of its last use.
    budgets: HashMap<(Gate, u32, Option<u64>), (RateGate, i64)>,
    newest: i64,
}

impl Folds {
    fn new() -> Self {
        Self {
            folds: HashMap::new(),
            pairs: HashMap::new(),
            gates: HashMap::new(),
            budgets: HashMap::new(),
            newest: 0,
        }
    }

    fn allow(&mut self, report: &Report, now: i64) -> Verdict {
        if now < self.newest.saturating_sub(SECOND_TICKS) {
            // The clock was set back; the gates would wait for it to catch up.
            let folds = std::mem::take(&mut self.folds);
            *self = Self {
                folds,
                ..Self::new()
            };
        }
        self.newest = self.newest.max(now);
        let ms = u64::try_from(now / (SECOND_TICKS / 1000)).unwrap_or(0);
        let gate = Gate::of(report);
        let (per_sec, burst) = gate.limit();
        let caller = (gate, report.access.caller, report.source.start);
        if !self.budgets.contains_key(&caller) && self.budgets.len() >= BUDGETS_CAP {
            // Refilled after this long, so nothing is forgotten.
            let refill = i64::from(burst.div_ceil(per_sec) + 1) * SECOND_TICKS;
            self.budgets.retain(|_, (_, last)| now - *last < refill);
            if self.budgets.len() >= BUDGETS_CAP {
                self.budgets.clear();
            }
        }
        let (budget, last) = self
            .budgets
            .entry(caller)
            .or_insert_with(|| (RateGate::new(per_sec / 2, burst / 2), now));
        *last = now;
        if !budget.allow(ms) {
            return Verdict::CallerLimited;
        }
        let shared = self
            .gates
            .entry(gate)
            .or_insert_with(|| RateGate::new(per_sec, burst));
        if shared.allow(ms) {
            Verdict::Allowed
        } else {
            Verdict::Limited
        }
    }

    /// The fold a report belongs to: that of its mask, or the one for further
    /// masks of the pair.
    fn key(&mut self, pair: PairKey, report: &Report) -> FoldKey {
        let mask = report.access.mask.unwrap_or(0);
        let (kind, caller, start, target, target_start) = pair;
        let own = (kind, caller, start, target, target_start, mask);
        let at = report.access.at;
        let Some(known) = self.pairs.get_mut(&pair) else {
            return own;
        };
        if at.saturating_sub(known.last).unsigned_abs() >= FOLD_TICKS.unsigned_abs() {
            self.pairs.remove(&pair);
            return own;
        }
        known.last = at;
        let nothing_new = report.classes.0 & !known.classes == 0;
        if known.masks >= MASKS_PER_PAIR && nothing_new && !self.folds.contains_key(&own) {
            return (kind, caller, start, target, target_start, FURTHER_MASKS);
        }
        own
    }

    /// Notes that a mask of the pair got an event.
    fn reported(&mut self, pair: PairKey, report: &Report) {
        let at = report.access.at;
        if report.access.mask.is_none() {
            return;
        }
        if !self.pairs.contains_key(&pair) && self.pairs.len() >= FOLD_CAP {
            self.pairs
                .retain(|_, p| at.saturating_sub(p.last) < FOLD_TICKS);
            if self.pairs.len() >= FOLD_CAP {
                self.pairs.clear();
            }
        }
        let known = self.pairs.entry(pair).or_insert(Pair {
            masks: 0,
            classes: 0,
            last: at,
        });
        known.masks = known.masks.saturating_add(1);
        known.classes |= report.classes.0;
    }

    fn admit(&mut self, mut report: Report, counters: &Counters) -> Option<Report> {
        let at = report.access.at;
        let a = &report.access;
        let pair = (
            a.kind,
            a.caller,
            report.source.start,
            a.target,
            report.target.start,
        );
        let key = self.key(pair, &report);
        let known = self.folds.get(&key).map(|f| f.open(at));
        if known == Some(true)
            || (known == Some(false) && self.allow(&report, at) != Verdict::Allowed)
        {
            if let Some(fold) = self.folds.get_mut(&key) {
                if fold.report.access.mask != report.access.mask {
                    counters.masks_folded.fetch_add(1, Ordering::Relaxed);
                }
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
        let verdict = self.allow(&report, at);
        if verdict != Verdict::Allowed {
            counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            if verdict == Verdict::CallerLimited {
                counters.caller_limited.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
        self.reported(pair, &report);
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
            if !all && self.allow(&report, now) != Verdict::Allowed {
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

/// Ask the memory scanner to look at the target of a remote thread now and in
/// the next seconds. Called before folding and rate limits; it only appends to
/// a bounded queue. Without a proven creation time nothing is requested: the
/// pid may belong to another process by then, and the next sweep covers it.
pub fn scan_target(access: &Access, process_start_time: Option<u64>) -> bool {
    use crate::collectors::win_scan_trigger::{request_scan, REMOTE_THREAD};
    match (i32::try_from(access.target), process_start_time) {
        (Ok(pid), Some(start)) => request_scan(pid, start, REMOTE_THREAD),
        _ => false,
    }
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
    /// Events arrive, but the thread that sends them on is gone.
    WorkerGone,
}

/// Checks without delivery before the session counts as broken.
pub const SILENT_CHECKS: u32 = 6;

impl Delivery {
    pub fn check(&mut self, counters: &Counters, worker_alive: bool) -> Health {
        if !worker_alive {
            return Health::WorkerGone;
        }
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

/// Events a second from one caller above which its opens are ignored for the
/// rest of that second. Chosen, not measured.
const FLOOD_PER_SECOND: u32 = 2000;
/// How long a caller stays muted that made the session lose events.
const MUTE_TICKS: i64 = 60 * SECOND_TICKS;
const MUTED_CAP: usize = 4;
/// Callers counted between two looks at the loudest one.
const LOAD_CAP: usize = 1024;

#[derive(Debug, Default)]
struct Load {
    second: u32,
    interval: u32,
    last: i64,
}

/// How many events each caller causes.
#[derive(Debug, Default)]
struct Loads {
    by_caller: HashMap<u32, Load>,
    second: i64,
    total: u32,
    /// Callers and when they were muted.
    muted: Vec<(u32, i64)>,
}

impl Loads {
    /// Counts an event; `true` when the caller's opens are to be ignored.
    fn count(&mut self, caller: u32, at: i64) -> bool {
        let second = at / SECOND_TICKS;
        // Records of another CPU may still be from the second before.
        let late = second < self.second && (self.second - second) * SECOND_TICKS <= OVERTAKE_TICKS;
        if second != self.second && !late {
            self.second = second;
            self.by_caller.values_mut().for_each(|l| l.second = 0);
        }
        self.total = self.total.saturating_add(1);
        if !self.by_caller.contains_key(&caller) && self.by_caller.len() >= LOAD_CAP {
            self.by_caller.retain(|_, l| l.interval > 1);
        }
        let mut flooding = false;
        if self.by_caller.contains_key(&caller) || self.by_caller.len() < LOAD_CAP {
            let load = self.by_caller.entry(caller).or_default();
            load.second = load.second.saturating_add(1);
            load.interval = load.interval.saturating_add(1);
            load.last = at;
            flooding = load.second > FLOOD_PER_SECOND;
        }
        if !self.muted.is_empty() {
            self.muted
                .retain(|(_, since)| at.saturating_sub(*since).unsigned_abs() < MUTE_TICKS as u64);
        }
        flooding || self.muted.iter().any(|(pid, _)| *pid == caller)
    }
}

/// The caller of most events since the last look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loudest {
    pub pid: u32,
    pub exe: Option<Arc<str>>,
    pub events: u32,
    pub total: u32,
    last: i64,
}

impl std::fmt::Display for Loudest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The path is chosen by whoever started it: bounded, one line.
        let exe: String = self
            .exe
            .as_deref()
            .unwrap_or("unknown")
            .chars()
            .filter(|c| !c.is_control())
            .take(260)
            .collect();
        let (pid, events, total) = (self.pid, self.events, self.total);
        write!(f, "{exe} (pid {pid}, {events} of {total} events)")
    }
}

/// What to do about lost events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relief {
    Nothing,
    /// One caller causes most events: ignore its opens first.
    Mute,
    /// End the session for a while.
    Shed,
}

/// Decides from the total of lost events. Only losses within
/// [`LossPolicy::WINDOW`] count, so rare ones do not add up over weeks.
#[derive(Debug, Default)]
pub struct LossPolicy {
    baseline: u64,
    since: std::time::Duration,
}

impl LossPolicy {
    pub const MAX_LOST: u64 = 5000;
    pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

    /// `running`: time since the session started; `can_mute`: whether
    /// [`Sensor::can_mute`] says so.
    pub fn check(&mut self, lost: u64, running: std::time::Duration, can_mute: bool) -> Relief {
        let excessive = lost.saturating_sub(self.baseline) > Self::MAX_LOST;
        if excessive || running.saturating_sub(self.since) >= Self::WINDOW {
            self.baseline = lost;
            self.since = running;
        }
        match (excessive, can_mute) {
            (false, _) => Relief::Nothing,
            (true, true) => Relief::Mute,
            (true, false) => Relief::Shed,
        }
    }
}

/// Pause after a session was shed: short at first, longer while it keeps
/// happening, short again after a session that lasted.
#[derive(Debug, Default)]
pub struct ShedPause {
    sheds: u32,
}

impl ShedPause {
    pub const FIRST: std::time::Duration = std::time::Duration::from_secs(30);
    pub const LONGEST: std::time::Duration = std::time::Duration::from_secs(240);
    const LASTED: std::time::Duration = std::time::Duration::from_secs(600);

    /// `ran`: how long the session ran that was shed now.
    pub fn next(&mut self, ran: std::time::Duration) -> std::time::Duration {
        if ran >= Self::LASTED {
            self.sheds = 0;
        }
        let pause = Self::FIRST * (1 << self.sheds.min(3));
        self.sheds = self.sheds.saturating_add(1);
        pause.min(Self::LONGEST)
    }
}

/// The sensor's state behind the callback's lock.
pub struct Sensor {
    callers: Callers,
    /// Directory of the agent's executables, lower case, no trailing
    /// backslash; empty when unknown.
    own_dir: String,
    /// `<SystemRoot>\System32`, lower case; empty when unknown.
    system32: String,
    /// The [`Role::Protected`] processes by name: pid and creation time.
    core: HashMap<&'static str, (u32, u64)>,
    loads: Loads,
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
            system32: String::new(),
            core: HashMap::new(),
            loads: Loads::default(),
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

    /// `root` is the Windows directory. Without it no process counts as the
    /// real one of its name.
    pub fn system_root(mut self, root: &str) -> Self {
        let root = root.trim_end_matches('\\').to_ascii_lowercase();
        self.system32 = format!(r"{root}\system32");
        self
    }

    /// Also treats every process started from `dir` as sensitive.
    pub fn protecting(mut self, dir: &str) -> Self {
        self.own_dir = dir.trim_end_matches('\\').to_ascii_lowercase();
        self
    }

    /// A process start with its creation time and image.
    pub fn identify(&mut self, pid: u32, start: u64, exe: Option<String>, counters: &Counters) {
        self.processes
            .started(pid, start, ticks(start), exe, counters);
    }

    /// A process exit at `at`.
    pub fn stopped(&mut self, pid: u32, at: i64) {
        self.processes.observe(at);
        self.processes.stopped(pid, at);
        self.loads.muted.retain(|(muted, _)| *muted != pid);
    }

    /// Events were lost, start and stop records possibly among them.
    pub fn events_lost(&mut self) {
        self.processes.distrust();
    }

    /// Takes over the running processes. `taken_at` is the time before the
    /// list was read.
    pub fn baseline(&mut self, running: Vec<Listed>, taken_at: i64, counters: &Counters) {
        self.find_core(&running);
        let running = running
            .into_iter()
            .map(|p| (p.pid, p.start, p.exe))
            .collect();
        self.processes.baseline(running, taken_at, counters);
    }

    /// Finds the processes behind [`Role::Protected`]: those of the system
    /// itself. A user can start the same files, also one that does not run
    /// otherwise (`lsaiso.exe` without Credential Guard). Of several the best
    /// proven one counts, then the oldest. Start records are not used: they
    /// only name younger ones.
    fn find_core(&mut self, running: &[Listed]) {
        self.core
            .retain(|_, (pid, start)| running.iter().any(|p| (p.pid, p.start) == (*pid, *start)));
        let mut found: HashMap<&'static str, (bool, u64, u32)> = HashMap::new();
        for process in running {
            let name = process.exe.as_deref().and_then(|e| self.system_name(e));
            let (Some(name), true) = (name, process.origin != Origin::Unproven) else {
                continue;
            };
            let rank = (
                process.origin == Origin::SessionZero,
                process.start,
                process.pid,
            );
            let best = found.entry(name).or_insert(rank);
            *best = rank.min(*best);
        }
        for (name, (_, start, pid)) in found {
            self.core.entry(name).or_insert((pid, start));
        }
    }

    /// The name in [`SENSITIVE`] when `path` is that file in System32.
    fn system_name(&self, path: &str) -> Option<&'static str> {
        let (dir, file) = path.rsplit_once('\\')?;
        let real = !self.system32.is_empty() && dir.eq_ignore_ascii_case(&self.system32);
        sensitive_name(file).filter(|_| real)
    }

    /// The caller of most events since the last call.
    pub fn loudest(&mut self) -> Option<Loudest> {
        let total = std::mem::take(&mut self.loads.total);
        let loudest = self
            .loads
            .by_caller
            .iter()
            .max_by_key(|(_, l)| l.interval)
            .filter(|(_, l)| l.interval > 0)
            .map(|(pid, l)| (*pid, l.interval, l.last));
        self.loads.by_caller.retain(|_, l| {
            l.interval = 0;
            l.second > 0
        });
        let (pid, events, last) = loudest?;
        Some(Loudest {
            pid,
            exe: self.party(pid, last).exe,
            events,
            total,
            last,
        })
    }

    /// Whether ignoring this caller could help: it causes at least half of
    /// the events, and they are not ignored already.
    pub fn can_mute(&self, loudest: &Loudest) -> bool {
        loudest.events >= loudest.total.div_ceil(2)
            && self.callers.drop_reason(loudest.pid).is_none()
            && self.loads.muted.len() < MUTED_CAP
            && self.loads.muted.iter().all(|(pid, _)| *pid != loudest.pid)
    }

    /// Ignores its opens for [`MUTE_TICKS`], except of protected processes.
    pub fn mute(&mut self, loudest: &Loudest) {
        self.loads.muted.push((loudest.pid, loudest.last));
    }

    pub fn is_muting(&self) -> bool {
        !self.loads.muted.is_empty()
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

    fn is_protected(&self, pid: u32, start: Option<u64>) -> bool {
        pid == self.callers.own
            || self
                .core
                .values()
                .any(|(p, s)| (*p, Some(*s)) == (pid, start))
    }

    fn role(&self, pid: u32, party: &Party) -> Role {
        if self.is_protected(pid, party.start) {
            return Role::Protected;
        }
        let Some(path) = party.exe.as_deref() else {
            return Role::Unknown;
        };
        let name = path.rsplit('\\').next().unwrap_or("");
        let own = !self.own_dir.is_empty()
            && path
                .to_ascii_lowercase()
                .strip_prefix(self.own_dir.as_str())
                .is_some_and(|rest| rest.starts_with('\\'));
        if own || sensitive_name(name).is_some() {
            Role::Named
        } else {
            Role::Other
        }
    }

    fn report(&mut self, access: &Access, classes: Classes, counters: &Counters) -> Option<Report> {
        if !access.granted() || access.kind == Kind::TerminateProcess {
            return None;
        }
        let target = self.processes.at(access.target, access.at);
        let role = self.role(access.target, &target);
        let relevant = match access.kind {
            Kind::RemoteThread => true,
            kind if role != Role::Other => classes.matters_on_sensitive(kind),
            kind => classes.injects(kind),
        };
        if !relevant {
            counters.not_relevant.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if access.kind == Kind::RemoteThread {
            if target.start.is_some() {
                scan_target(access, target.start);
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
            role,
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
        self.processes.observe(at);
        let flooding = self.loads.count(header_pid, at);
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
        if flooding && self.is_noise(&access) {
            counters.caller_flood.fetch_add(1, Ordering::Relaxed);
            return None;
        }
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

    /// Whether an access of a flooding caller may be ignored. It must not hide
    /// an injection or an access to a protected process in its own noise;
    /// those are bounded by its budget.
    fn is_noise(&self, access: &Access) -> bool {
        let classes = match access.kind {
            Kind::RemoteThread => return false,
            Kind::TerminateProcess => return true,
            Kind::OpenProcess | Kind::OpenThread => {
                Classes::of_kind(access.mask.unwrap_or(0), access.kind)
            }
        };
        if classes.injects(access.kind) {
            return false;
        }
        if !classes.matters_on_sensitive(access.kind) {
            return true;
        }
        // What cannot be told from a protected process is treated as one.
        let target = self.processes.at(access.target, access.at);
        let maybe_real = match target.exe.as_deref() {
            Some(path) => self.system_name(path).is_some(),
            None => true,
        };
        !maybe_real && !self.is_protected(access.target, target.start)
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

    fn listed(pid: u32, start: u64, exe: Option<&str>) -> Listed {
        Listed {
            pid,
            start,
            exe: exe.map(str::to_owned),
            origin: Origin::System,
        }
    }

    /// lsass, an ordinary application and a tool, all identified.
    fn host() -> (Sensor, Counters) {
        let (mut s, c) = (
            sensor()
                .protecting(r"C:\Program Files\TRAPD Agent")
                .system_root(r"C:\WINDOWS"),
            Counters::default(),
        );
        let running = [
            (LSASS, 900, r"C:\Windows\System32\lsass.exe"),
            (APP, 800, r"C:\Apps\app.exe"),
            (TOOL, 10, r"C:\Temp\tool.exe"),
        ];
        let running = running.map(|(pid, ago, exe)| listed(pid, born(ago), Some(exe)));
        s.baseline(running.into(), T0 - SECOND, &c);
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
        assert_eq!(r.role, Role::Protected);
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
        let own = open(&mut s, &c, OWN, 0x10, T0).unwrap();
        assert_eq!(own.role, Role::Protected);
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
        let mut sent = 0;
        // Three callers, because one gets only half of the limit.
        for i in 0..500 {
            s.identify(10_000 + i, born(5), Some(r"C:\Apps\b.exe".into()), &c);
            let p = open_process(10_000 + i, 0x2a, 0);
            let m = event(&mut s, &c, Source::AuditApiCalls, 5, 2000 + i % 3, T0, &p);
            sent += usize::from(m.unwrap().report.is_some());
        }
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

    fn open_by(s: &mut Sensor, c: &Counters, caller: u32, target: u32, mask: u32) -> bool {
        let p = open_process(target, mask, 0);
        event(s, c, Source::AuditApiCalls, 5, caller, T0, &p).is_some_and(|m| m.report.is_some())
    }

    #[test]
    fn only_the_real_system_process_uses_the_protected_limit() {
        let (mut s, c) = host();
        for (pid, exe) in [
            (50, Some(r"C:\Users\a\Temp\lsass.exe")),
            // The real file, started again by anybody.
            (51, Some(r"C:\Windows\System32\lsass.exe")),
            (52, Some(r"C:\Windows\System32\evil\lsass.exe")),
            (53, None),
        ] {
            s.identify(pid, born(5), exe.map(str::to_owned), &c);
        }
        let mut role = |pid| open(&mut s, &c, pid, 0x10, T0).unwrap().role;
        assert_eq!(role(LSASS), Role::Protected);
        assert_eq!(role(50), Role::Named);
        assert_eq!(role(51), Role::Named);
        assert_eq!(role(52), Role::Named);
        // Not known: every right that matters on lsass is reported.
        assert_eq!(role(53), Role::Unknown);
        // Renewing the list does not promote the younger one, nor does the
        // order of the list.
        let exe = Some(r"C:\Windows\System32\lsass.exe");
        let list = vec![listed(51, born(5), exe), listed(LSASS, born(900), exe)];
        s.baseline(list, T0, &c);
        assert_eq!(s.core["lsass.exe"], (LSASS, born(900)));
    }

    #[test]
    fn without_the_windows_directory_lsass_is_still_reported() {
        let (mut s, c) = (sensor(), Counters::default());
        let lsass = Some(r"C:\Windows\System32\lsass.exe");
        s.baseline(vec![listed(LSASS, born(900), lsass)], T0 - SECOND, &c);
        let r = open(&mut s, &c, LSASS, 0x10, T0).unwrap();
        assert_eq!(r.role, Role::Named);
    }

    #[test]
    fn look_alikes_and_unknown_targets_cannot_hide_an_access_to_lsass() {
        for exe in [
            Some(r"C:\Users\a\Temp\lsass.exe"),
            Some(r"C:\Windows\System32\lsass.exe"),
            None,
        ] {
            let (mut s, c) = host();
            // Many callers, targets and masks.
            for i in 0..2000u32 {
                let target = 10_000 + i % 100;
                s.identify(target, born(5), exe.map(str::to_owned), &c);
                open_by(&mut s, &c, 20_000 + i, target, 0x10 | i << 8);
            }
            assert!(get(&c, "rate_limited") > 0);
            assert!(open(&mut s, &c, LSASS, 0x10, T0).is_some(), "{exe:?}");
        }
    }

    #[test]
    fn changing_the_mask_does_not_multiply_the_events() {
        let (mut s, c) = host();
        let mut told = 0;
        let mut events = 0;
        for i in 0..1000u32 {
            // Always VM read, with other bits this sensor does not look at.
            if let Some(r) = open(&mut s, &c, LSASS, 0x10 | i << 8 & 0x1_FF00, T0) {
                events += 1;
                told += 1 + r.repeats;
            }
        }
        assert!(events <= u32::from(MASKS_PER_PAIR) + 1, "{events}");
        // A right that was not reported yet is an event of its own.
        let r = open(&mut s, &c, LSASS, 0x50, T0).unwrap();
        assert_eq!(r.access.mask, Some(0x50));
        assert_eq!(get(&c, "rate_limited"), 0);
        assert!(get(&c, "masks_folded") > 0);
        for r in s.flush(T0 + FOLD_TICKS, true) {
            told += 1 + r.repeats;
        }
        assert_eq!(told, 1000);
    }

    #[test]
    fn one_caller_cannot_use_up_a_limit() {
        for (target, limit) in [(APP, 50), (LSASS, 100)] {
            let (mut s, c) = host();
            let mut sent = 0;
            // Each access is a new fold, as with a target that restarts.
            for _ in 0..500 {
                let r = open(&mut s, &Counters::default(), target, 0x1F_FFFF, T0);
                s.folds.folds.clear();
                s.folds.pairs.clear();
                sent += i32::from(r.is_some());
            }
            assert_eq!(sent, limit / 2);
            assert!(!open_by(&mut s, &c, TOOL, target, 0x1F_FFFF));
            assert_eq!((get(&c, "rate_limited"), get(&c, "caller_limited")), (1, 1));
            assert!(open_by(&mut s, &c, 4321, target, 0x1F_FFFF));
        }
    }

    #[test]
    fn budgets_and_pairs_stay_bounded() {
        let (mut s, c) = host();
        for i in 0..(FOLD_CAP as u32 * 2) {
            let at = T0 + i64::from(i) * SECOND;
            let p = open_process(LSASS, 0x10, 0);
            event(&mut s, &c, Source::AuditApiCalls, 5, 20_000 + i, at, &p);
        }
        assert!(s.folds.budgets.len() <= BUDGETS_CAP);
        assert!(s.folds.pairs.len() <= FOLD_CAP);
    }

    #[test]
    fn only_the_noise_of_a_flooding_caller_is_ignored() {
        let (mut s, c) = host();
        let flood = |s: &mut Sensor, caller, at| {
            let p = open_process(APP, 0x1000, 0);
            event(s, &c, Source::AuditApiCalls, 5, caller, at, &p);
        };
        for _ in 0..FLOOD_PER_SECOND + 10 {
            flood(&mut s, TOOL, T0);
        }
        assert_eq!(get(&c, "caller_flood"), 10);
        assert!(open(&mut s, &c, APP, 0x10, T0).is_none());
        assert_eq!(get(&c, "caller_flood"), 11);
        assert!(open(&mut s, &c, LSASS, 0x10, T0).is_some());
        assert!(remote(&mut s, &c, APP, 1, T0).is_some());
        // Others are not affected, and it is over with the second.
        flood(&mut s, 4321, T0);
        flood(&mut s, TOOL, T0 + SECOND);
        assert_eq!(get(&c, "caller_flood"), 11);
        // A late record does not start the count again.
        for i in 0..2 * FLOOD_PER_SECOND {
            flood(&mut s, 4322, T0 + 5 * SECOND - i64::from(i % 2) * SECOND);
        }
        assert!(get(&c, "caller_flood") >= u64::from(FLOOD_PER_SECOND));
    }

    #[test]
    fn a_flood_of_harmless_opens_hides_no_injection() {
        let flooded = || {
            let (mut s, c) = host();
            for _ in 0..FLOOD_PER_SECOND + 10 {
                open(&mut s, &c, APP, 0x1000, T0);
            }
            assert_eq!(get(&c, "caller_flood"), 10);
            (s, c)
        };
        for mask in [0x28, 0x2a, 0x0a, 0x1F_FFFF, MASK_GENERIC_WRITE] {
            let (mut s, c) = flooded();
            assert!(open(&mut s, &c, APP, mask, T0).is_some(), "{mask:#x}");
        }
        let (mut s, c) = flooded();
        let p = open_thread(APP, 5, 0x10);
        let m = event(&mut s, &c, Source::AuditApiCalls, 6, TOOL, T0, &p);
        assert!(m.unwrap().report.is_some(), "set the context of a thread");
        // Reading what is or could be the real lsass is not noise either.
        let real = r"C:\Windows\System32\lsass.exe";
        s.identify(50, born(5), Some(real.into()), &c);
        s.identify(51, born(5), None, &c);
        s.identify(52, born(5), Some(r"C:\Temp\lsass.exe".into()), &c);
        for (target, reported) in [(LSASS, true), (50, true), (51, true), (52, false)] {
            let r = open(&mut s, &c, target, 0x10, T0);
            assert_eq!(r.is_some(), reported, "{target}");
        }
        // The budget still bounds a flood of such opens.
        let sent = (0..5000)
            .filter(|i| open(&mut s, &c, 10_000 + i, 0x2a, T0).is_some())
            .count();
        assert!(sent <= 25, "{sent}");
        assert!(get(&c, "caller_limited") > 0);
    }

    #[test]
    fn a_system_file_started_by_a_user_is_not_protected() {
        let lsaiso = r"C:\Windows\System32\lsaiso.exe";
        for (system, session, role) in [
            (Some(true), Some(0), Role::Protected),
            // winlogon.exe and csrss.exe of a user's session.
            (Some(true), Some(1), Role::Protected),
            (Some(true), None, Role::Protected),
            (None, Some(0), Role::Protected),
            (Some(false), Some(1), Role::Named),
            // A service account or a remote command.
            (Some(false), Some(0), Role::Named),
            (None, Some(1), Role::Named),
            (None, None, Role::Named),
        ] {
            let (mut s, c) = host();
            let process = Listed {
                origin: Origin::of(system, session),
                ..listed(60, born(5), Some(lsaiso))
            };
            s.baseline(vec![process], T0 - SECOND, &c);
            // Reported in any case.
            let r = open(&mut s, &c, 60, 0x10, T0).unwrap();
            assert_eq!(r.role, role, "{system:?} {session:?}");
        }
    }

    #[test]
    fn the_best_proven_process_is_the_real_one() {
        let (mut s, c) = (sensor().system_root(r"C:\Windows"), Counters::default());
        let exe = Some(r"C:\Windows\System32\winlogon.exe");
        let with = |pid, ago, origin| Listed {
            origin,
            ..listed(pid, born(ago), exe)
        };
        let list = vec![
            with(1, 900, Origin::Unproven),
            with(2, 800, Origin::SessionZero),
            with(3, 700, Origin::System),
            with(5, 600, Origin::System),
        ];
        s.baseline(list, T0, &c);
        assert_eq!(s.core["winlogon.exe"], (3, born(700)));
    }

    #[test]
    fn the_loudest_caller_is_named_and_muted_for_a_while() {
        let (mut s, c) = host();
        assert_eq!(s.loudest(), None);
        for i in 0..100 {
            open(&mut s, &c, APP, 0x1000, T0 + i);
        }
        for _ in 0..20 {
            open_by(&mut s, &c, 4321, APP, 0x1000);
        }
        s.stopped(TOOL, T0 + 200);
        let loudest = s.loudest().unwrap();
        assert_eq!(
            loudest.to_string(),
            r"C:\Temp\tool.exe (pid 1234, 100 of 120 events)"
        );
        assert!(s.can_mute(&loudest));
        s.mute(&loudest);
        assert!(!s.can_mute(&loudest), "muted already");
        open(&mut s, &c, APP, 0x1000, T0 + 300);
        assert_eq!(get(&c, "caller_flood"), 1);
        assert!(open(&mut s, &c, APP, 0x2a, T0 + 300).is_some());
        assert!(open(&mut s, &c, LSASS, 0x10, T0 + 300).is_some());
        open(&mut s, &c, APP, 0x1000, T0 + 300 + MUTE_TICKS);
        assert_eq!(get(&c, "caller_flood"), 1);
        assert!(!s.is_muting());
        // The next process with that pid is not muted.
        s.mute(&loudest);
        s.stopped(TOOL, T0 + SECOND);
        assert!(!s.is_muting());
    }

    #[test]
    fn a_caller_without_most_events_or_filtered_anyway_is_not_muted() {
        let (mut s, c) = host();
        for caller in [10, 11, 12] {
            open_by(&mut s, &c, caller, APP, 0x1000);
        }
        let l = s.loudest().unwrap();
        assert_eq!((l.events, l.total), (1, 3));
        assert!(!s.can_mute(&l));
        open_by(&mut s, &c, SERVICES, APP, 0x1000);
        let l = s.loudest().unwrap();
        assert_eq!((l.pid, l.total), (SERVICES, 1));
        assert!(!s.can_mute(&l));
    }

    #[test]
    fn callers_are_counted_in_bounded_space_and_named_on_one_line() {
        let (mut s, c) = host();
        for caller in 10_000..12_000 {
            open_by(&mut s, &c, caller, APP, 0x1000);
        }
        assert!(s.loads.by_caller.len() <= LOAD_CAP);
        let long = Loudest {
            pid: 1,
            exe: Some(format!("a\nb{}", "x".repeat(5000)).into()),
            events: 1,
            total: 1,
            last: T0,
        };
        let text = long.to_string();
        assert!(!text.contains('\n') && text.len() < 400);
    }

    #[test]
    fn losing_events_mutes_first_then_sheds() {
        let s = std::time::Duration::from_secs;
        let mut p = LossPolicy::default();
        assert_eq!(p.check(5000, s(5), true), Relief::Nothing);
        assert_eq!(p.check(5001, s(10), true), Relief::Mute);
        assert_eq!(p.check(10_001, s(15), false), Relief::Nothing);
        assert_eq!(p.check(10_002, s(20), false), Relief::Shed);
        // A few lost events a minute never add up.
        let mut p = LossPolicy::default();
        for minute in 1..10_000 {
            assert_eq!(
                p.check(minute * 100, s(minute * 60), false),
                Relief::Nothing
            );
        }
    }

    #[test]
    fn the_pause_is_short_grows_and_starts_over() {
        let s = std::time::Duration::from_secs;
        let mut p = ShedPause::default();
        let pauses: Vec<u64> = (0..6).map(|_| p.next(s(10)).as_secs()).collect();
        assert_eq!(pauses, [30, 60, 120, 240, 240, 240]);
        assert_eq!(p.next(s(600)), s(30));
    }

    #[test]
    fn a_repeat_refused_by_the_limit_stays_counted() {
        let (mut s, c) = host();
        open(&mut s, &c, APP, 0x2a, T0).unwrap();
        open(&mut s, &c, APP, 0x2a, T0 + 1);
        let late = T0 + FOLD_TICKS;
        for i in 0..100 {
            s.identify(10_000 + i, born(5), Some(r"C:\Apps\b.exe".into()), &c);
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
        // Without a step a later start stays a later process.
        s.identify(APP + 1, (earlier + 120 * SECOND) as u64, None, &c);
        assert_eq!(s.party(APP + 1, earlier), Party::default());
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
        s.baseline(
            vec![listed(30, 100, Some("a")), listed(33, 350, None)],
            400,
            &c,
        );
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
        now: i64,
    }

    impl Fake {
        fn new(starts: &[Option<u64>]) -> Self {
            Self {
                starts: std::cell::RefCell::new(starts.iter().copied().collect()),
                remembered: None,
                now: i64::MAX,
            }
        }
    }

    impl Live for Fake {
        fn now(&self) -> i64 {
            self.now
        }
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
    fn a_report_completed_late_does_not_take_the_identity_of_a_successor() {
        let (mut s, c) = host();
        // Folded for minutes; the caller was never identified and is gone.
        let p = open_process(LSASS, 0x10, 0);
        for i in 0..2 {
            event(&mut s, &c, Source::AuditApiCalls, 5, 30, T0 + i, &p);
        }
        let mut report = s.flush(T0 + FOLD_TICKS, false).remove(0);
        assert_eq!(report.source, Party::default());
        for later in [1, 59, 61, 600] {
            let successor = Fake::new(&[Some((T0 + later * SECOND) as u64)]);
            complete(&mut report.source, 30, report.access.at, true, &successor);
            assert_eq!(report.source, Party::default(), "{later}");
        }
        // Nor from the table.
        s.identify(30, (T0 + 600 * SECOND) as u64, Some("next".into()), &c);
        assert_eq!(s.party(30, T0), Party::default());
        // Nor when the clock was set back in between, so that the successor
        // looks older than the access.
        let mut successor = Fake::new(&[Some((T0 - 3000 * SECOND) as u64)]);
        successor.now = T0 - 2990 * SECOND;
        complete(&mut report.source, 30, report.access.at, true, &successor);
        assert_eq!(report.source, Party::default());
    }

    #[test]
    fn a_clock_set_back_keeps_running_processes_and_only_those() {
        let (mut s, c) = host();
        s.stopped(TOOL, T0);
        let earlier = T0 - 3600 * SECOND;
        s.identify(77, (earlier + 5 * SECOND) as u64, None, &c);
        open_by(&mut s, &c, 4321, APP, 0x1000);
        s.stopped(9, earlier);
        assert_eq!(s.party(LSASS, earlier).start, Some(born(900)));
        assert_eq!(s.party(TOOL, earlier), Party::default());
        // The pid of a process from before the step is used again.
        s.stopped(APP, earlier + SECOND);
        let next = (earlier + 2 * SECOND) as u64;
        s.identify(APP, next, Some("next".into()), &c);
        assert_eq!(s.party(APP, earlier).start, Some(born(800)));
        assert_eq!(s.party(APP, earlier + 3 * SECOND).start, Some(next));
        // A sensor started after the step learns it from the list.
        let mut new = sensor();
        new.baseline(vec![listed(LSASS, born(900), None)], earlier, &c);
        assert_eq!(new.party(LSASS, earlier).start, Some(born(900)));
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

    /// Requests ever made; other tests only add to it.
    fn scan_requests() -> u64 {
        crate::collectors::win_scan_trigger::counters()
            .get("trigger_requests")
            .copied()
            .unwrap_or_default()
    }

    #[test]
    fn every_remote_thread_asks_for_a_scan_even_a_folded_one() {
        let (mut s, c) = host();
        let before = scan_requests();
        for tid in 1..=2 {
            let p = thread_start(APP, tid);
            event(&mut s, &c, Source::KernelProcess, 3, 777_001, T0, &p).unwrap();
        }
        assert!(scan_requests() >= before + 2);
    }

    #[test]
    fn a_target_without_a_proven_start_is_not_scanned() {
        let access = Access {
            kind: Kind::RemoteThread,
            caller: 5000,
            target: APP,
            thread: Some(1),
            mask: None,
            status: None,
            at: T0,
        };
        assert!(!scan_target(&access, None));
        let too_large = Access {
            target: u32::MAX,
            ..access
        };
        assert!(!scan_target(&too_large, Some(born(800))));
    }

    // ── Health ──────────────────────────────────────────────────────────

    #[test]
    fn the_sensor_counts_as_working_only_while_both_providers_deliver() {
        let (mut d, c) = (Delivery::default(), Counters::default());
        assert_eq!(d.check(&c, true), Health::Waiting);
        c.seen(Kind::OpenProcess);
        assert_eq!(d.check(&c, true), Health::Waiting, "no thread start yet");
        c.seen(Kind::RemoteThread);
        assert_eq!(d.check(&c, true), Health::Delivering);
        // One provider falls silent.
        for _ in 1..SILENT_CHECKS {
            c.seen(Kind::RemoteThread);
            assert_eq!(d.check(&c, true), Health::Delivering);
        }
        assert_eq!(d.check(&c, true), Health::Silent);
        let mut never = Delivery::default();
        let last = (0..SILENT_CHECKS)
            .map(|_| never.check(&Counters::default(), true))
            .last();
        assert_eq!(last, Some(Health::Silent));
        // Both providers deliver, but nothing is sent on.
        let mut d = Delivery::default();
        c.seen(Kind::OpenProcess);
        c.seen(Kind::RemoteThread);
        assert_eq!(d.check(&c, true), Health::Delivering);
        c.seen(Kind::OpenProcess);
        c.seen(Kind::RemoteThread);
        assert_eq!(d.check(&c, false), Health::WorkerGone);
    }
}
