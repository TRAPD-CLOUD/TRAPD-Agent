//! The persistent queue.
//!
//! Every event the pipeline accepts lands here and stays until the backend
//! acknowledges it. The queue is the reason an agent can answer "what happened
//! to event X" after a crash: it is a set of append-only, checksummed journal
//! segments that are replayed on startup, so an unacknowledged event survives an
//! agent restart, a backend outage and an unclean shutdown.
//!
//! ## Layout and memory
//!
//! Records live in `queue.d/seg-<id>.journal` (see [`super::segments`]), about
//! [`SEGMENT_TARGET_BYTES`] each, written with the framing of
//! [`super::journal`]. Memory holds only a compact index (one fixed-size
//! [`IndexEntry`] per queued event) plus a hot cache of recently pushed
//! payloads bounded by [`CACHE_MAX_BYTES`]; everything else is read back from
//! its segment when a batch is selected. The on-disk budget defaults to
//! [`SPOOL_MAX_BYTES`] (256 MiB, `TRAPD_SPOOL_MAX_BYTES`, at most 1 GiB) and is
//! further limited so the filesystem keeps a free floor of
//! `min(10 % of its size, 1 GiB)`; the queue evicts rather than eat into it.
//!
//! ## Delivery semantics
//!
//! **At-least-once.** Removals are recorded lazily in per-segment sidecars, so
//! a crash before the next tombstone flush replays a few already-delivered
//! events. That is the deliberate trade: duplicates are cheap for the backend
//! to discard because `event_id` is stable across retries and restarts.
//! Exactly-once would require distributed consensus for no operational gain.
//!
//! **Durability window.** A `write()` alone only lands in the kernel page
//! cache, so the open segment is fsynced every [`FSYNC_EVERY`] appends; an
//! unclean shutdown (power loss, kernel panic, `SIGKILL`) loses at most that
//! many accepted events. Segments are fsynced when they are closed.
//!
//! **Space reclamation.** A segment whose events are all gone is unlinked. A
//! closed segment that is mostly dead is rewritten (temp file, fsync, rename)
//! one at a time, so reclaiming space costs at most one segment of I/O.
//!
//! ## Overflow policy
//!
//! When the queue is full the **oldest** event is evicted (bulk telemetry
//! first), counted as [`DropReason::PersistentQueueFull`] and logged.
//! Newest-wins is the right direction for security telemetry during an
//! outage: an operator investigating a live incident needs the last few
//! minutes, and the alternative (refusing new events) would blind the agent for
//! the entire remainder of the outage.
//!
//! ## Failure handling
//!
//! A full disk or a read-only filesystem does not stop the agent. The spool is
//! marked *degraded*, new events are kept in memory (bounded), and the
//! condition is counted and logged — losing durability is bad, but stopping
//! collection is worse, and a silent switch to in-memory would be worst of
//! all. Events already on disk stay readable.
//!
//! ## Emergency disk reserve
//!
//! To ride out a *short* disk-full period without losing durability, the
//! durable spool pre-allocates a reserve file (`journal.reserve`, 64 MiB by
//! default, `TRAPD_SPOOL_RESERVE_MB`) next to the journal. The bytes are really
//! written, not a sparse `set_len`, because a sparse file frees nothing when it
//! is deleted. On a disk-full error the reserve is deleted and the failed write
//! is retried once; only if that also fails does the spool degrade as
//! described above. The reserve is re-created after a compaction (or every few
//! minutes) once free space allows it with headroom, and never at the cost of
//! filling the disk itself.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use tokio::sync::Notify;

use tracing::{info, warn};

use super::backoff;
use super::journal::{self, JournalRecord};
use super::segments::{self, SEGMENT_TARGET_BYTES};
use super::spool_seal;
use crate::schema::{AgentEvent, EventClass};
use crate::telemetry::limits::{MAX_BATCH_BYTES, MAX_EVENT_BYTES};
use crate::telemetry::metrics::ReserveState;
use crate::telemetry::{metrics::metrics, DropReason};

/// Default in-memory capacity (offline, or when the journal is unavailable).
pub const SPOOL_MAX_MEMORY: usize = 10_000;

/// Hard entry ceiling of a durable spool. Each queued event costs one
/// [`IndexEntry`] of RAM, so this bounds the index at about 19 MiB.
pub const SPOOL_MAX_DURABLE: usize = 400_000;

/// Entry and byte ceilings for payloads held in RAM: an in-memory spool, or
/// the events a degraded durable spool cannot write to disk.
const SPOOL_MEMORY_MAX_EVENTS: usize = 16_384;
const SPOOL_MEMORY_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Default on-disk byte budget of the durable queue.
pub const SPOOL_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Upper bound for `TRAPD_SPOOL_MAX_BYTES`.
const SPOOL_MAX_BYTES_LIMIT: u64 = 1024 * 1024 * 1024;

/// Upper bound for the free-space floor the queue leaves on its filesystem.
const DISK_FLOOR_MAX: u64 = 1024 * 1024 * 1024;

/// Payloads of recently pushed events kept in RAM, so the common case (the
/// backend keeps up) never reads a segment back.
const CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// A decoded `AgentEvent` occupies several times its serialized size on the
/// heap (measured ~3.6x by `alloc_tests`); the cache budget is charged with
/// this factor so [`CACHE_MAX_BYTES`] bounds real memory.
const CACHE_HEAP_FACTOR: u64 = 4;

/// Return freed heap to the OS after a backlog drained. glibc keeps memory
/// freed on tokio worker threads in their per-thread arenas, so a drained
/// spool otherwise leaves the process at its outage peak (field test: ~100
/// MB retained while live heap was < 1 MB). Runs only when the index
/// capacity shrank, i.e. a few times per drain at most.
fn release_freed_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only releases free memory; no pointers are touched.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Sidecars above this are folded into their segment by a rewrite.
const SIDECAR_REWRITE_MIN: u64 = 64 * 1024;

/// A sidecar that has outgrown its use: rewriting the segment stores the
/// current attempt counts in the records and drops it.
fn sidecar_oversized(s: &Segment) -> bool {
    s.sidecar_bytes > SIDECAR_REWRITE_MIN.max(s.file_bytes / 8)
}

fn cache_cost(serialized: u64) -> u64 {
    serialized.saturating_mul(CACHE_HEAP_FACTOR)
}

/// Collections below this capacity are not worth shrinking.
const SHRINK_MIN_CAPACITY: usize = 1024;

/// An empty map reporting at most this capacity is kept, so a cache that
/// empties after every small batch is not reallocated each time.
const EMPTY_MAP_KEEP_CAPACITY: usize = 64;

/// Run maintenance (flush tombstones, unlink and rewrite segments) after this
/// many appends or removals.
const COMPACT_EVERY: usize = 5_000;

/// Fsync the open segment after this many appends — see the module-level
/// durability note above.
const FSYNC_EVERY: usize = 50;

/// Persist buffered removals and retry counters once this many are pending.
const TOMBSTONE_FLUSH_EVERY: usize = 1024;

/// Re-read free disk space after this many appends.
const DISK_CHECK_EVERY: usize = 256;

/// Default size of the emergency disk reserve.
pub const SPOOL_RESERVE_DEFAULT_MB: u64 = 64;

/// Upper bound for `TRAPD_SPOOL_RESERVE_MB`: a reserve is dead weight on the
/// disk, so a typo must not claim gigabytes.
const SPOOL_RESERVE_MAX_MB: u64 = 1024;

/// File name of the reserve, always next to the journal.
const RESERVE_FILE_NAME: &str = "journal.reserve";

/// Allocation is written in chunks of this size.
const RESERVE_CHUNK: usize = 1024 * 1024;

/// Upper bound on how long allocating the reserve may take. A slow or hung
/// disk must delay startup by at most this, never indefinitely.
const RESERVE_ALLOC_BUDGET: Duration = Duration::from_secs(10);

/// Minimum spacing between attempts to re-create the reserve.
const RESERVE_REARM_INTERVAL: Duration = Duration::from_secs(300);

/// Free space required before re-creating the reserve, as a multiple of its
/// size, so re-arming itself cannot push the disk back to full.
const RESERVE_REARM_HEADROOM: u64 = 2;

/// Taking one entry out of the middle of the index moves all entries before or
/// behind it. Up to this distance from the front that is cheap; behind it
/// [`Spool::evict`] takes several at once ([`EVICTION_CHUNK`]).
const EVICTION_NEAR: usize = 1024;

/// Most entries evicted in one pass over the index, and the part of the queue
/// (one in so many) that may go at most.
const EVICTION_CHUNK: usize = 1024;
const EVICTION_PART: usize = 64;

/// A source that holds more than one in so many of the queued events is a
/// flood and pays for the room itself; below that the oldest event goes.
const FLOOD_PART: u64 = 4;

/// A queued event and its delivery state.
#[derive(Debug, Clone)]
pub struct SpoolEntry {
    /// Acknowledgement handle, unique within this spool.
    pub seq: u64,
    pub event: AgentEvent,
    /// Delivery attempts so far.
    #[cfg_attr(not(test), allow(dead_code))]
    pub attempts: u32,
    /// Serialized size, tracked so the byte cap does not require re-encoding.
    #[cfg_attr(not(test), allow(dead_code))]
    pub bytes: usize,
    /// Earliest time this entry may be retried; `None` means immediately.
    #[cfg_attr(not(test), allow(dead_code))]
    pub not_before: Option<Instant>,
}

/// Events the backend should see ahead of bulk telemetry: what the agent
/// itself concluded (detections) and what it did about it (prevention).
fn is_priority(event: &AgentEvent) -> bool {
    matches!(event.class, EventClass::Detection | EventClass::Prevention)
}

/// Sources whose re-sent events refer to an already queued one (checkpoint
/// retries), so a second push returns the first handle.
#[cfg(any(windows, test))]
fn dedups_by_event_id(event: &AgentEvent) -> bool {
    event
        .origin
        .as_ref()
        .and_then(|origin| origin.source.as_deref())
        .is_some_and(|source| {
            (matches!(event.class, EventClass::Log) && source.starts_with("windows_eventlog:"))
                || (matches!(event.class, EventClass::Registry)
                    && source == "windows_registry_snapshot")
        })
}

const F_PRIORITY: u8 = 1;
const F_BULK: u8 = 2;
const F_VALIDATION: u8 = 4;
#[cfg(any(windows, test))]
const F_RECEIPT: u8 = 8;

/// `IndexEntry::seg` of an entry whose payload exists only in memory.
const VOLATILE: u32 = u32::MAX;

/// Everything the queue keeps in RAM per event whose payload is on disk.
#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    seq: u64,
    /// Earliest retry as nanoseconds after `Spool::epoch`; `0` means now.
    not_before: u64,
    /// Event timestamp (ms since the epoch), for the oldest-age gauge.
    ts_ms: i64,
    seg: u32,
    offset: u32,
    /// Encoded record length including its newline.
    len: u32,
    attempts: u32,
    flags: u8,
    /// See [`super::fairness::source`]; set by [`Spool::index_event`].
    source: u8,
    /// Index into `Spool::provenances`, or [`NO_PROVENANCE`].
    prov: u16,
}

/// Records written before provenance existed carry none.
const NO_PROVENANCE: u16 = u16::MAX;

/// Distinct provenances one spool keeps. One per build and config revision
/// that left records behind; beyond this a record keeps none (logged).
const MAX_PROVENANCES: usize = 256;

impl IndexEntry {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

fn flags_for(event: &AgentEvent) -> u8 {
    let mut flags = 0;
    if is_priority(event) {
        flags |= F_PRIORITY;
    }
    if super::is_bulk(event) {
        flags |= F_BULK;
    }
    if event.validation.is_some() {
        flags |= F_VALIDATION;
    }
    flags
}

/// One segment file and what is still alive in it.
struct Segment {
    /// Read handle for positional reads; `None` if it could not be opened.
    reader: Option<File>,
    live: u32,
    live_bytes: u64,
    file_bytes: u64,
    /// Size of the `.acks` sidecar; counted against the byte budget.
    sidecar_bytes: u64,
    pending_removed: Vec<u64>,
    pending_attempts: Vec<(u64, u32)>,
    /// Intact records of a newer build this build cannot read (B-0027 D3),
    /// and their bytes. A segment holding any is never reaped, rewritten or
    /// appended to, so a later update reads them again. `held_bytes` is the
    /// whole file when the segment has a newer header.
    held: u64,
    held_bytes: u64,
}

impl Segment {
    fn new(reader: Option<File>, file_bytes: u64) -> Self {
        Self {
            reader,
            live: 0,
            live_bytes: 0,
            file_bytes,
            sidecar_bytes: 0,
            pending_removed: Vec::new(),
            pending_attempts: Vec::new(),
            held: 0,
            held_bytes: 0,
        }
    }
}

/// The segment currently appended to.
struct JournalFile {
    path: PathBuf,
    id: u32,
    handle: File,
    /// Length of the segment after the last fully written record, or `None`
    /// if it could not be determined. Used to cut a half-written record off
    /// the tail before a retry (see [`Spool::write_journal`]).
    len: Option<u64>,
}

/// Which entries [`Spool::evict`] takes.
#[derive(Clone, Copy)]
enum Victim {
    Bulk,
    Source(u8),
    Any,
}

impl Victim {
    fn is(self, entry: &IndexEntry) -> bool {
        match self {
            Self::Bulk => entry.has(F_BULK),
            Self::Source(source) => entry.source == source,
            Self::Any => true,
        }
    }
}

/// Where [`Spool::evict`] left off: no entry below the sequence number is of
/// the kind. Entries are only ever added at the end, so this stays true, and
/// no eviction walks the same entries twice.
struct Searched {
    bulk: u64,
    source: Box<[u64; super::fairness::BUCKETS]>,
}

impl Default for Searched {
    fn default() -> Self {
        Self {
            bulk: 0,
            source: Box::new([0; super::fairness::BUCKETS]),
        }
    }
}

/// Why an entry leaves the queue.
#[derive(Clone, Copy)]
enum Exit {
    Acked,
    Rejected(DropReason),
    Evicted,
    Corrupt,
}

/// The emergency reserve of a durable spool.
struct Reserve {
    path: PathBuf,
    size: u64,
    state: ReserveState,
    consumed_total: u64,
    /// Last allocation attempt after start-up, to throttle re-arming.
    last_attempt: Option<Instant>,
}

/// A bounded, durable FIFO of events awaiting delivery.
pub struct Spool {
    index: VecDeque<IndexEntry>,
    /// Hot payloads of disk-backed entries, at most [`CACHE_MAX_BYTES`].
    cache: HashMap<u64, AgentEvent>,
    /// Estimated heap of `cache` (see [`cache_cost`]).
    cache_bytes: u64,
    /// Payloads of entries that exist only in memory. They always form a
    /// suffix of `index`: nothing is appended to disk while any exist.
    volatile: HashMap<u64, AgentEvent>,
    volatile_bytes: u64,
    /// Event ids of validation-marked entries.
    validation: HashMap<u64, uuid::Uuid>,
    #[cfg(any(windows, test))]
    receipt_ids: HashMap<uuid::Uuid, u64>,
    #[cfg(any(windows, test))]
    receipt_by_seq: HashMap<u64, uuid::Uuid>,
    segments: BTreeMap<u32, Segment>,
    /// `queue.d` of a durable spool.
    seg_dir: Option<PathBuf>,
    pending_tombstones: usize,
    /// Entries a `&self` read found unreadable; dropped as corrupt by the
    /// next mutating call.
    unreadable: Mutex<Vec<u64>>,
    epoch: Instant,
    max_events: usize,
    /// RAM ceilings for volatile payloads of a durable spool.
    volatile_cap: Option<(usize, u64)>,
    /// Legacy journal path; `None` for in-memory spools and for spools that
    /// must never touch their storage again this run.
    recovery_path: Option<PathBuf>,
    last_storage_retry: Option<Instant>,
    max_bytes: u64,
    /// Size at which the active segment is closed; [`SEGMENT_TARGET_BYTES`]
    /// outside tests.
    segment_target: u64,
    /// Byte budget the free-space floor currently allows.
    disk_cap: u64,
    bytes: u64,
    /// Queued events and queued bulk events per source, see [`Victim`].
    shares: super::fairness::Shares,
    bulk_entries: usize,
    searched: Searched,
    /// Totals over `Segment::held`/`held_bytes`. Held bytes count against
    /// the byte budget and are evicted first.
    held_records: u64,
    held_bytes: u64,
    /// Interned capture-time provenances; index 0 is this build's.
    provenances: Vec<journal::Provenance>,
    next_seq: u64,
    file: Option<JournalFile>,
    /// Set when the journal became unusable (disk full, read-only mount) and
    /// the queue fell back to memory. Surfaced so the condition is visible
    /// rather than inferred from a missing file.
    degraded: bool,
    reserve: Option<Reserve>,
    dropped_total: u64,
    floor_evictions: u64,
    corrupt_records: u64,
    appends_since_compact: usize,
    appends_since_fsync: usize,
    appends_since_disk_check: usize,
    fsyncs_total: u64,
    /// Signalled when a priority event is enqueued, so the transport flushes
    /// within milliseconds instead of waiting for its next tick.
    priority_wake: Arc<Notify>,
    /// A clean-shutdown seal describes the segments as they are on disk; the
    /// next change must drop it first (see `spool_seal`).
    sealed: bool,
    /// Set at start-up when the segments no longer matched their seal.
    integrity_finding: Option<trapd_schema::DetectionData>,
    /// Test-only instrumentation: records which OS thread `push()` executed
    /// on, so a test can assert the blocking journal write happened off the
    /// async executor thread (i.e. inside `spawn_blocking`).
    #[cfg(test)]
    last_push_thread: Option<std::thread::ThreadId>,
    /// Test-only: number of upcoming journal writes to fail with disk-full,
    /// after writing half of the record (a torn write).
    #[cfg(test)]
    inject_write_disk_full: u32,
    /// Test-only: number of upcoming fsyncs to fail with disk-full.
    #[cfg(test)]
    inject_sync_disk_full: u32,
    /// Test-only: pretend this many bytes are free instead of asking the OS.
    #[cfg(test)]
    free_space_override: Option<u64>,
    /// Test-only: pretend the filesystem has this size.
    #[cfg(test)]
    total_space_override: Option<u64>,
}

impl Spool {
    /// In-memory only. Used offline, where the local NDJSON file is the system
    /// of record and durability is not this queue's job.
    pub fn in_memory(max_events: usize) -> Self {
        let spool = Self {
            index: VecDeque::with_capacity(max_events.min(1024)),
            cache: HashMap::new(),
            cache_bytes: 0,
            volatile: HashMap::new(),
            volatile_bytes: 0,
            validation: HashMap::new(),
            #[cfg(any(windows, test))]
            receipt_ids: HashMap::new(),
            #[cfg(any(windows, test))]
            receipt_by_seq: HashMap::new(),
            segments: BTreeMap::new(),
            seg_dir: None,
            pending_tombstones: 0,
            unreadable: Mutex::new(Vec::new()),
            epoch: Instant::now(),
            max_events: max_events.min(SPOOL_MEMORY_MAX_EVENTS),
            volatile_cap: None,
            recovery_path: None,
            last_storage_retry: None,
            max_bytes: SPOOL_MEMORY_MAX_BYTES,
            segment_target: SEGMENT_TARGET_BYTES,
            disk_cap: u64::MAX,
            bytes: 0,
            shares: super::fairness::Shares::default(),
            bulk_entries: 0,
            searched: Searched::default(),
            held_records: 0,
            held_bytes: 0,
            provenances: vec![journal::Provenance::current()],
            next_seq: 1,
            file: None,
            degraded: false,
            reserve: None,
            dropped_total: 0,
            floor_evictions: 0,
            corrupt_records: 0,
            appends_since_compact: 0,
            appends_since_fsync: 0,
            appends_since_disk_check: 0,
            fsyncs_total: 0,
            priority_wake: Arc::new(Notify::new()),
            sealed: false,
            integrity_finding: None,
            #[cfg(test)]
            last_push_thread: None,
            #[cfg(test)]
            inject_write_disk_full: 0,
            #[cfg(test)]
            inject_sync_disk_full: 0,
            #[cfg(test)]
            free_space_override: None,
            #[cfg(test)]
            total_space_override: None,
        };
        // Publish immediately: a capacity of zero in the diagnostics report
        // would make every utilization reading meaningless.
        spool.publish_capacity();
        spool.publish();
        spool
    }

    /// Disk-backed queue under `<state>/spool/`, replaying whatever a previous
    /// run left behind.
    pub fn durable(max_events: usize) -> Self {
        let path = crate::paths::state_dir()
            .join("spool")
            .join("queue.journal");
        Self::open_at(path, max_events, spool_max_bytes_from_env())
            .with_reserve_bytes(spool_reserve_bytes_from_env())
    }

    /// Byte ceiling override, for tests.
    #[cfg(test)]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.min(SPOOL_MAX_BYTES_LIMIT);
        if let Some((_, b)) = self.volatile_cap.as_mut() {
            *b = (*b).min(self.max_bytes);
        }
        self.enforce_caps();
        self.publish_capacity();
        self
    }

    /// Allocate the emergency disk reserve next to the journal (`0` disables
    /// it). A no-op for in-memory and degraded spools. Failing to allocate is
    /// logged and surfaced as `unavailable`, never an error: the spool then
    /// behaves exactly as it did before the reserve existed.
    pub(crate) fn with_reserve_bytes(mut self, bytes: u64) -> Self {
        if self.file.is_none() {
            return self;
        }
        let Some(journal_path) = self.recovery_path.clone() else {
            return self;
        };
        let path = journal_path.with_file_name(RESERVE_FILE_NAME);
        if bytes == 0 {
            // Turning the reserve off must give its disk space back.
            let _ = std::fs::remove_file(&path);
            self.reserve = Some(Reserve {
                path,
                size: 0,
                state: ReserveState::Disabled,
                consumed_total: 0,
                last_attempt: None,
            });
            self.publish();
            return self;
        }
        let state = match std::fs::metadata(&path) {
            // Left by a previous run: reuse it rather than rewriting 64 MiB on
            // every start.
            Ok(m) if m.is_file() && m.len() == bytes => ReserveState::Armed,
            _ => match allocate_reserve(&path, bytes, RESERVE_ALLOC_BUDGET) {
                Ok(()) => ReserveState::Armed,
                Err(e) => {
                    warn!(
                        error = %e,
                        path = %path.display(),
                        "spool: cannot allocate the disk-full reserve — journal runs without it"
                    );
                    ReserveState::Unavailable
                }
            },
        };
        self.reserve = Some(Reserve {
            path,
            size: bytes,
            state,
            consumed_total: 0,
            last_attempt: Some(Instant::now()),
        });
        self.publish();
        self
    }

    #[cfg(test)]
    pub(crate) fn durable_at(path: PathBuf, max_events: usize) -> Self {
        Self::open_at(path, max_events, SPOOL_MAX_BYTES)
    }

    pub(super) fn open_at(path: PathBuf, max_events: usize, max_bytes: u64) -> Self {
        let mut spool = Self::in_memory(max_events);
        spool.max_events = max_events.min(SPOOL_MAX_DURABLE);
        spool.max_bytes = max_bytes.min(SPOOL_MAX_BYTES_LIMIT);
        spool.volatile_cap = Some((
            spool.max_events.min(SPOOL_MEMORY_MAX_EVENTS),
            spool.max_bytes.min(SPOOL_MEMORY_MAX_BYTES),
        ));
        spool.publish_capacity();

        let dir = segments::segment_dir(&path);
        let dirs = match path.parent() {
            Some(parent) => create_private_dir(parent),
            None => Ok(()),
        }
        .and_then(|()| create_private_dir(&dir));
        if let Err(e) = dirs {
            warn!(
                error = %e,
                path = %dir.display(),
                "spool: cannot create journal directory — continuing in memory only"
            );
            spool.degraded = true;
            spool.publish();
            return spool;
        }
        spool.seg_dir = Some(dir.clone());

        // Measure before recovery truncates a torn tail. Only a seal left by
        // a clean shutdown makes a difference meaningful.
        let seal = spool_seal::take(&path);
        let observed = seal.as_ref().map(|_| spool_seal::measure_any(&path));
        if spool.load_segments(&dir).is_none() {
            // A partial read cannot establish which records are safe to touch.
            spool.degraded = true;
            spool.publish();
            return spool;
        }
        // A journal written by an agent before segments existed.
        let legacy = match spool.load_legacy(&path) {
            Ok(legacy) => legacy,
            Err(()) => {
                spool.degraded = true;
                spool.publish();
                return spool;
            }
        };
        // Verify only now, so records a legacy journal contributed count as
        // recovered: an upgrade from a sealed single-file journal is clean.
        let recovered = spool.index.len() as u64;
        match (seal, observed) {
            (Some(seal), Some(Ok(observed))) => {
                spool.integrity_finding = spool_seal::verify(&seal, observed.as_ref(), recovered);
                if spool.integrity_finding.is_some() {
                    warn!(
                        expected_bytes = seal.bytes,
                        found_bytes = observed.as_ref().map(|o| o.bytes),
                        expected_records = seal.records,
                        recovered,
                        "spool: journal changed while the agent was stopped — reporting tamper"
                    );
                }
            }
            (Some(_), Some(Err(e))) => {
                warn!(error = %e, "spool: cannot measure journal against its seal");
            }
            _ => {}
        }

        spool.enforce_caps();
        if let Some(legacy_layout) = legacy {
            if spool.dropped_total > 0 && legacy_layout {
                // Preserve the original when upgrading a larger historical
                // journal. A fixed name bounds disk use across restarts.
                let archive = path.with_extension("journal.pre-budget");
                match std::fs::hard_link(&path, &archive) {
                    Ok(()) => {
                        warn!(path = %archive.display(), "preserved pre-budget journal for operator recovery")
                    }
                    Err(e) => {
                        warn!(error = %e, "could not preserve pre-budget journal; leaving original intact");
                        spool.degraded = true;
                        spool.publish();
                        return spool;
                    }
                }
            }
        }
        spool.recovery_path = Some(path.clone());

        let opened = if spool.volatile.is_empty() {
            spool.open_active()
        } else {
            spool.persist_volatile()
        };
        match opened {
            Ok(()) => {
                if legacy.is_some() {
                    // Only now are its records durable in segments.
                    match std::fs::remove_file(&path) {
                        Ok(()) => {
                            if let Some(parent) = path.parent() {
                                segments::sync_dir(parent);
                            }
                            info!("spool: migrated the legacy journal into segments");
                        }
                        Err(e) => {
                            warn!(error = %e, "spool: cannot remove the migrated legacy journal")
                        }
                    }
                }
            }
            Err(e) => {
                warn!(
                    error = %e,
                    path = %dir.display(),
                    "spool: cannot open a journal segment — continuing in memory only"
                );
                spool.degraded = true;
                spool.last_storage_retry = Some(Instant::now());
                if legacy.is_some() {
                    // The legacy file stays the only durable copy.
                    spool.recovery_path = None;
                }
            }
        }
        if !spool.index.is_empty() {
            info!(
                events = spool.index.len(),
                corrupt = spool.corrupt_records,
                "spool: recovered persisted events from a previous run"
            );
        }
        spool.refresh_disk_cap();
        spool.enforce_caps();
        spool.publish();
        spool
    }

    // ── Recovery ─────────────────────────────────────────────────────────────

    /// Index every live record of every segment. Returns the number of
    /// records recovered, or `None` if a segment could not be read fully.
    fn load_segments(&mut self, dir: &Path) -> Option<usize> {
        let ids = match segments::list_segments(dir) {
            Ok(ids) => ids,
            Err(e) => {
                warn!(error = %e, path = %dir.display(), "spool: cannot list journal segments");
                return None;
            }
        };
        let now = Instant::now();
        let mut max_seq = 0u64;
        let (mut corrupt, mut torn) = (0u64, 0u64);
        let mut held = 0u64;
        let mut recovered = 0usize;
        for (pos, &id) in ids.iter().enumerate() {
            let is_last = pos + 1 == ids.len();
            let path = segments::segment_path(dir, id);
            let sidecar = segments::read_sidecar(&segments::sidecar_path(dir, id));
            let mut found: Vec<(IndexEntry, AgentEvent, Option<journal::Provenance>)> = Vec::new();
            let mut out_of_order = 0u64;
            let stats = segments::scan(&path, true, |item| {
                let rec = item.record;
                if rec.seq <= max_seq {
                    out_of_order += 1;
                    return;
                }
                max_seq = rec.seq;
                if sidecar.removed.contains(&rec.seq) {
                    return;
                }
                let attempts = sidecar
                    .attempts
                    .get(&rec.seq)
                    .copied()
                    .unwrap_or(rec.attempts);
                found.push((
                    IndexEntry {
                        seq: rec.seq,
                        not_before: 0,
                        ts_ms: rec.event.timestamp.timestamp_millis(),
                        seg: id,
                        offset: item.offset as u32,
                        len: item.len,
                        attempts,
                        flags: flags_for(&rec.event),
                        source: 0,
                        prov: NO_PROVENANCE,
                    },
                    rec.event,
                    rec.prov,
                ));
            });
            let stats = match stats {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    warn!(error = %e, path = %path.display(), "spool: cannot read journal segment");
                    return None;
                }
            };
            if stats.read_error {
                return None;
            }
            // Records of a newer build keep their place in the ordering, so a
            // later update reads them and this build's records in order.
            max_seq = max_seq.max(stats.incompatible_max_seq);
            if stats.newer_format.is_some() {
                let file_bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
                let mut seg = Segment::new(None, file_bytes);
                seg.held = 1;
                seg.held_bytes = file_bytes;
                seg.sidecar_bytes =
                    std::fs::metadata(segments::sidecar_path(dir, id)).map_or(0, |m| m.len());
                held += 1;
                self.held_records += 1;
                self.held_bytes += file_bytes;
                self.segments.insert(id, seg);
                continue;
            }
            corrupt += stats.corrupt + out_of_order;
            if is_last {
                torn += stats.torn;
            } else {
                // Only the segment being appended to can end mid-record.
                corrupt += stats.torn;
            }
            let file_bytes = std::fs::metadata(&path).map_or(stats.good_end, |m| m.len());
            let mut seg = Segment::new(segments::open_segment(&path).ok(), file_bytes);
            seg.sidecar_bytes =
                std::fs::metadata(segments::sidecar_path(dir, id)).map_or(0, |m| m.len());
            // Records the newer build already removed (acked) before the
            // rollback are listed in the sidecar: neither held nor budgeted.
            for &(seq, bytes) in &stats.incompatible_items {
                if seq.is_some_and(|s| sidecar.removed.contains(&s)) {
                    continue;
                }
                seg.held += 1;
                seg.held_bytes += bytes;
            }
            held += seg.held;
            self.held_records += seg.held;
            self.held_bytes += seg.held_bytes;
            for (mut entry, event, prov) in found {
                entry.prov = self.intern_provenance(prov);
                if entry.attempts > 0 {
                    // Records that already failed resume their backoff at the
                    // level they left off at, rather than stampeding the
                    // backend on every restart.
                    entry.not_before =
                        self.encode_instant(now + backoff::jittered_delay(entry.attempts));
                }
                seg.live += 1;
                seg.live_bytes += u64::from(entry.len);
                self.index_event(&mut entry, &event, false);
                self.bytes += u64::from(entry.len);
                self.index.push_back(entry);
                recovered += 1;
            }
            let holds = seg.held > 0;
            self.segments.insert(id, seg);
            if let Some(start) = stats.unterminated_from {
                // Only adds the newline after a fully decoded record of this
                // format, so it is safe even in a held file and keeps that
                // record deliverable.
                self.repair_terminator(&path, id, start);
            } else if holds {
                // Otherwise never modify a file that holds records this build
                // cannot read; it is not appended to either.
            } else if is_last && stats.torn > 0 {
                self.truncate_torn_tail(&path, id, stats.good_end);
            }
        }
        // Continue the sequence past anything recovered so a restart cannot
        // reissue a handle that is still in flight.
        self.next_seq = max_seq + 1;
        self.count_recovery(corrupt, torn, 0, recovered);
        if held > 0 {
            warn!(
                held,
                held_bytes = self.held_bytes,
                "spool: keeping journal records of a newer agent unread (rollback); \
                 they count against the spool budget and are delivered after the next update"
            );
        }
        Some(recovered)
    }

    /// Restore the newline of a complete final record whose append was cut
    /// short after the payload, so positional reads and later appends see a
    /// well-formed line. If that fails the record is cut off instead.
    fn repair_terminator(&mut self, path: &Path, id: u32, start: u64) {
        let repaired = OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut h| h.write_all(b"\n").and_then(|()| h.sync_all()));
        match repaired {
            Ok(()) => {
                if let Some(seg) = self.segments.get_mut(&id) {
                    seg.file_bytes += 1;
                }
            }
            Err(e) => {
                warn!(error = %e, "spool: cannot terminate the last record of a segment — dropping it");
                if let Some(pos) = self
                    .index
                    .iter()
                    .rposition(|e| e.seg == id && u64::from(e.offset) == start)
                {
                    let entry = self.index.remove(pos).expect("position in range");
                    self.release(entry, Exit::Corrupt);
                }
                self.truncate_torn_tail(path, id, start);
            }
        }
    }

    /// Cut a torn record off the last segment so appends continue cleanly.
    /// Failure only means the segment is not reused for appends.
    fn truncate_torn_tail(&mut self, path: &Path, id: u32, good_end: u64) {
        let cut = OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|h| h.set_len(good_end).and_then(|()| h.sync_all()));
        match cut {
            Ok(()) => {
                if let Some(seg) = self.segments.get_mut(&id) {
                    seg.file_bytes = good_end;
                }
            }
            Err(e) => warn!(error = %e, "spool: cannot trim a torn segment tail"),
        }
    }

    /// Read a journal left by an agent before segments into memory.
    /// `Ok(None)`: none exists. `Ok(Some(legacy_layout))`: its records are now
    /// volatile entries. `Err`: it exists but cannot be read, so it must stay
    /// untouched.
    fn load_legacy(&mut self, path: &Path) -> Result<Option<bool>, ()> {
        let disk_max = self.next_seq - 1;
        let mut max_seq = disk_max;
        let mut found: Vec<(IndexEntry, AgentEvent, Option<journal::Provenance>)> = Vec::new();
        let now = Instant::now();
        let stats = segments::scan(path, true, |item| {
            let rec = item.record;
            // Already migrated by a run that crashed before removing the file.
            if rec.seq <= max_seq {
                return;
            }
            max_seq = rec.seq;
            found.push((
                IndexEntry {
                    seq: rec.seq,
                    not_before: 0,
                    ts_ms: rec.event.timestamp.timestamp_millis(),
                    seg: VOLATILE,
                    offset: 0,
                    len: item.len,
                    attempts: rec.attempts,
                    flags: flags_for(&rec.event),
                    source: 0,
                    prov: NO_PROVENANCE,
                },
                rec.event,
                rec.prov,
            ));
        });
        let stats = match stats {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                warn!(error = %e, path = %path.display(), "spool: cannot read journal");
                return Err(());
            }
        };
        if stats.read_error {
            return Err(());
        }
        let recovered = found.len();
        for (mut entry, event, prov) in found {
            entry.prov = self.intern_provenance(prov);
            if entry.attempts > 0 {
                entry.not_before =
                    self.encode_instant(now + backoff::jittered_delay(entry.attempts));
            }
            self.index_event(&mut entry, &event, false);
            self.bytes += u64::from(entry.len);
            self.volatile_bytes += u64::from(entry.len);
            self.volatile.insert(entry.seq, event);
            self.index.push_back(entry);
        }
        self.next_seq = max_seq.max(stats.incompatible_max_seq) + 1;
        // The single-file journal predates segments and is removed once
        // migrated, so a newer record in it cannot be kept: counted as lost.
        self.count_recovery(stats.corrupt, stats.torn, stats.incompatible, recovered);
        Ok(Some(stats.legacy_layout))
    }

    fn count_recovery(&mut self, corrupt: u64, torn: u64, unsupported: u64, recovered: usize) {
        self.corrupt_records += corrupt;
        if corrupt > 0 {
            metrics().spool_corrupt_record(corrupt);
            metrics().events_dropped(DropReason::PersistentQueueCorrupt, corrupt);
            warn!(
                corrupt,
                "spool: journal records failed checksum validation — telemetry was lost to \
                 corruption; agent health is now recovery_required"
            );
        }
        if unsupported > 0 {
            metrics().events_dropped(DropReason::UnsupportedEventVersion, unsupported);
        }
        if torn > 0 {
            // Expected after an unclean stop: the last append never completed.
            metrics().spool_truncated_tail_record(torn);
            info!(
                records = torn,
                "spool: discarded torn tail record(s) from an interrupted append"
            );
        }
        if recovered > 0 {
            metrics().spool_recovered_records(recovered as u64);
        }
    }

    /// Index of `prov` in the provenance table, adding it if new.
    fn intern_provenance(&mut self, prov: Option<journal::Provenance>) -> u16 {
        let Some(prov) = prov else {
            return NO_PROVENANCE;
        };
        if let Some(i) = self.provenances.iter().position(|p| *p == prov) {
            return i as u16;
        }
        if self.provenances.len() >= MAX_PROVENANCES {
            warn!(
                build = %prov.build,
                "spool: too many distinct record provenances — this record keeps none"
            );
            return NO_PROVENANCE;
        }
        self.provenances.push(prov);
        (self.provenances.len() - 1) as u16
    }

    fn provenance_of(&self, e: &IndexEntry) -> Option<&journal::Provenance> {
        self.provenances.get(usize::from(e.prov))
    }

    /// Capture-time provenance of a queued record, if it has one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn provenance(&self, seq: u64) -> Option<&journal::Provenance> {
        let pos = self.index.binary_search_by_key(&seq, |e| e.seq).ok()?;
        self.provenance_of(&self.index[pos])
    }

    /// Record the side information of a new index entry.
    #[allow(unused_variables)]
    fn index_event(&mut self, entry: &mut IndexEntry, event: &AgentEvent, receipt: bool) {
        entry.source = super::fairness::source(event);
        self.shares.add(entry.source, 1);
        self.bulk_entries += usize::from(entry.has(F_BULK));
        if entry.has(F_VALIDATION) {
            self.validation.insert(entry.seq, event.event_id);
        }
        #[cfg(any(windows, test))]
        if receipt || dedups_by_event_id(event) {
            entry.flags |= F_RECEIPT;
            self.receipt_ids.insert(event.event_id, entry.seq);
            self.receipt_by_seq.insert(entry.seq, event.event_id);
        }
    }

    /// Reuse the last segment for appends if it is small and intact,
    /// otherwise start a new one.
    fn open_active(&mut self) -> std::io::Result<()> {
        let dir = self.seg_dir.clone().ok_or_else(no_dir)?;
        if let Some((&id, seg)) = self.segments.iter().next_back() {
            let header = segment_header().len() as u64;
            if seg.reader.is_some()
                && seg.held == 0
                && seg.file_bytes >= header
                && seg.file_bytes < self.segment_target
            {
                let path = segments::segment_path(&dir, id);
                let len = seg.file_bytes;
                if let Ok(handle) = open_private_append(&path) {
                    if handle.metadata().is_ok_and(|m| m.len() == len) {
                        self.file = Some(JournalFile {
                            path,
                            id,
                            handle,
                            len: Some(len),
                        });
                        return Ok(());
                    }
                }
            }
        }
        self.roll_segment()
    }

    // ── Producer side ────────────────────────────────────────────────────────

    /// Enqueue an event.
    ///
    /// Returns the acknowledgement handle, or the reason the event could not be
    /// accepted. An `Err` here is always counted — there is no path that
    /// discards an event without naming why.
    pub fn push(&mut self, event: AgentEvent) -> Result<u64, DropReason> {
        // Detection-validation events: remember what happened to each one, so
        // a run report can say where a scenario's telemetry went.
        let marked = event.validation.is_some().then_some(event.event_id);
        let result = self.push_unmarked(event);
        if let Some(id) = marked {
            match &result {
                Ok(seq) if self.contains_seq(*seq) => crate::validation::fate::queued(id),
                Ok(_) => {
                    crate::validation::fate::dropped(id, DropReason::PersistentQueueFull.as_str())
                }
                Err(reason) => crate::validation::fate::dropped(id, reason.as_str()),
            }
        }
        result
    }

    fn push_unmarked(&mut self, event: AgentEvent) -> Result<u64, DropReason> {
        self.drop_unreadable();
        #[cfg(any(windows, test))]
        let receipt_id = event.event_id;
        #[cfg(any(windows, test))]
        let wants_receipt = super::receipt::requested(receipt_id);
        // A checkpoint retry refers to the same accepted event. Keep its
        // delivery state and capacity slot rather than evicting other evidence.
        #[cfg(any(windows, test))]
        if wants_receipt || dedups_by_event_id(&event) {
            // An event first queued without a receipt is only found while its
            // payload is still in memory (hot cache or volatile), which is
            // where a prompt retry finds it.
            let known = self.receipt_ids.get(&receipt_id).copied().or_else(|| {
                if !wants_receipt {
                    return None;
                }
                self.cache
                    .iter()
                    .chain(self.volatile.iter())
                    .find(|(_, e)| e.event_id == receipt_id)
                    .map(|(&seq, _)| seq)
            });
            if let Some(seq) = known {
                if wants_receipt {
                    self.sync_for_checkpoint();
                    self.publish();
                    super::receipt::complete(receipt_id, self.is_durable());
                }
                return Ok(seq);
            }
        }
        #[cfg(test)]
        {
            self.last_push_thread = Some(std::thread::current().id());
        }
        let seq = self.next_seq;

        let record = JournalRecord {
            v: journal::RECORD_VERSION,
            seq,
            attempts: 0,
            event,
            prov: None,
        };

        let encoded = match journal::encode_with(&record, self.provenances.first()) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "spool: event could not be serialized");
                metrics().event_dropped(DropReason::SerializationFailed);
                #[cfg(any(windows, test))]
                if wants_receipt {
                    super::receipt::complete(receipt_id, false);
                }
                return Err(DropReason::SerializationFailed);
            }
        };

        // An event that cannot fit a batch would block the queue head forever,
        // so it is refused at the door rather than poisoning delivery.
        if encoded.len() > MAX_EVENT_BYTES {
            warn!(
                bytes = encoded.len(),
                limit = MAX_EVENT_BYTES,
                event_id = %record.event.event_id,
                "spool: event exceeds the size limit — dropping"
            );
            metrics().event_dropped(DropReason::EventTooLarge);
            #[cfg(any(windows, test))]
            if wants_receipt {
                super::receipt::complete(receipt_id, false);
            }
            return Err(DropReason::EventTooLarge);
        }

        let Some(next) = seq.checked_add(1) else {
            metrics().event_dropped(DropReason::InternalError);
            #[cfg(any(windows, test))]
            if wants_receipt {
                super::receipt::complete(receipt_id, false);
            }
            return Err(DropReason::InternalError);
        };
        self.next_seq = next;
        self.retry_storage();
        let location = self.append_to_journal(&encoded);
        // Tamper journal: every event, from the consumer and from the direct
        // stop/tamper alerts alike, passes here. Self-protection findings are
        // chained and signed (no-op until the journal is installed).
        crate::selfprotect::journal::observe(&record.event);

        // Checkpointing sources must not advance their durable baseline/cursor
        // until this particular record has reached stable journal storage.
        #[cfg(any(windows, test))]
        if wants_receipt {
            self.sync_for_checkpoint();
        }

        let len = encoded.len() as u32;
        let (seg, offset) = location.unwrap_or((VOLATILE, 0));
        let mut entry = IndexEntry {
            seq,
            not_before: 0,
            ts_ms: record.event.timestamp.timestamp_millis(),
            seg,
            offset,
            len,
            attempts: 0,
            flags: flags_for(&record.event),
            source: 0,
            prov: 0,
        };
        #[cfg(any(windows, test))]
        self.index_event(&mut entry, &record.event, wants_receipt);
        #[cfg(not(any(windows, test)))]
        self.index_event(&mut entry, &record.event, false);
        self.store_payload(&entry, record.event);
        self.bytes += u64::from(len);
        let priority = entry.has(F_PRIORITY);
        self.index.push_back(entry);
        metrics().spool_event_accepted();

        self.enforce_caps();

        if self.file.is_some() && self.appends_since_compact >= COMPACT_EVERY && self.retry_due() {
            self.compact();
        }
        self.maybe_rearm(false);
        self.publish();
        #[cfg(any(windows, test))]
        if wants_receipt {
            let retained = self.index.back().is_some_and(|entry| entry.seq == seq);
            super::receipt::complete(receipt_id, retained && self.is_durable());
        }
        if priority {
            // Stores one permit if the transport is not waiting yet, so a
            // wake-up between two flushes is never lost.
            self.priority_wake.notify_one();
        }
        Ok(seq)
    }

    /// Keep the payload of a new entry: volatile ones in memory, disk-backed
    /// ones in the hot cache while it has room.
    fn store_payload(&mut self, entry: &IndexEntry, event: AgentEvent) {
        let len = u64::from(entry.len);
        if entry.seg == VOLATILE {
            self.volatile_bytes += len;
            self.volatile.insert(entry.seq, event);
            return;
        }
        if let Some(seg) = self.segments.get_mut(&entry.seg) {
            seg.live += 1;
            seg.live_bytes += len;
        }
        if self.cache_bytes + cache_cost(len) <= CACHE_MAX_BYTES {
            self.cache_bytes += cache_cost(len);
            self.cache.insert(entry.seq, event);
        }
    }

    #[cfg(any(windows, test))]
    fn sync_for_checkpoint(&mut self) {
        if self.appends_since_fsync == 0 {
            return;
        }
        if self.file.is_some() {
            match self.sync_journal() {
                Ok(()) => {
                    self.fsyncs_total += 1;
                    self.appends_since_fsync = 0;
                }
                Err(error) => {
                    warn!(%error, "spool: checkpoint handoff sync failed — durability lost, continuing in memory");
                    self.lose_durability();
                }
            }
        }
    }

    /// Handle the transport waits on to learn that a priority event arrived.
    pub fn priority_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.priority_wake)
    }

    fn effective_max_bytes(&self) -> u64 {
        self.max_bytes.min(self.disk_cap)
    }

    fn over_volatile_cap(&self) -> bool {
        self.volatile_cap.is_some_and(|(events, bytes)| {
            self.volatile.len() > events || self.volatile_bytes > bytes
        })
    }

    /// Evict until every cap is satisfied.
    fn enforce_caps(&mut self) {
        let mut evicted = 0u64;
        let mut priority_evicted = 0u64;
        let mut security_evicted = 0u64;
        let mut floor_evicted = 0u64;
        // Records a newer build left behind go first, under their own reason
        // (B-0027 D3): this build cannot deliver them anyway.
        self.evict_held();
        loop {
            let byte_cap = self.effective_max_bytes();
            let over_total = self.index.len() > self.max_events || self.bytes > byte_cap;
            let over_volatile = !over_total && self.over_volatile_cap();
            if !over_total && !over_volatile {
                break;
            }
            let over_floor =
                over_total && self.index.len() <= self.max_events && byte_cap < self.max_bytes;
            // Volatile entries are a suffix of the index.
            let start = if over_total {
                0
            } else {
                self.index.len() - self.volatile.len()
            };
            let gone = self.evict(start);
            if gone.is_empty() {
                break;
            }
            if over_floor {
                floor_evicted += gone.len() as u64;
            }
            for old in gone {
                priority_evicted += u64::from(old.has(F_PRIORITY));
                security_evicted += u64::from(!old.has(F_BULK));
                evicted += 1;
                self.release(old, Exit::Evicted);
            }
        }
        if priority_evicted > 0 {
            metrics().spool_priority_evicted(priority_evicted);
        }
        if evicted > 0 {
            self.dropped_total += evicted;
            self.floor_evictions += floor_evicted;
            metrics().events_dropped(DropReason::PersistentQueueFull, evicted);
            metrics().security_events_dropped(security_evicted);
            // Log the first overflow and then every thousandth, so a sustained
            // outage does not itself become a log flood.
            if self.dropped_total - evicted == 0 || self.dropped_total % 1_000 < evicted {
                warn!(
                    dropped_total = self.dropped_total,
                    priority_evicted,
                    security_evicted,
                    floor_evictions = self.floor_evictions,
                    max_events = self.max_events,
                    max_bytes = self.max_bytes,
                    disk_cap = self.disk_cap,
                    "spool at capacity — evicting oldest bulk events first (backend unreachable, sender not keeping up, or disk nearly full)"
                );
            }
            self.after_removals();
        }
    }

    /// Take the next victims out of `index[start..]`: the oldest bulk event
    /// (see `pipeline::is_bulk`), so that noise evicts its own telemetry rather
    /// than the exec and persistence events hidden inside it. Without bulk
    /// events the oldest one of a source that floods the queue goes, and without
    /// a flood the oldest of all. Neither protects a kind of event for good: a
    /// storm of findings is a source like any other (ADR 0001).
    fn evict(&mut self, start: usize) -> Vec<IndexEntry> {
        let (largest, held) = self.shares.largest();
        let kinds = [
            (self.bulk_entries > 0).then_some(Victim::Bulk),
            (held * FLOOD_PART > self.index.len() as u64).then_some(Victim::Source(largest)),
            Some(Victim::Any),
        ];
        for victim in kinds.into_iter().flatten() {
            let searched = match victim {
                Victim::Bulk => self.searched.bulk,
                Victim::Source(source) => self.searched.source[usize::from(source)],
                Victim::Any => 0,
            };
            let from = self.index.partition_point(|e| e.seq < searched);
            let first = from.max(start);
            let found = self
                .index
                .range(first..)
                .position(|e| victim.is(e))
                .map(|at| first + at);
            // Everything before `found` was looked at, unless `start` skipped it.
            if from >= start {
                let next = found.map_or(self.next_seq, |at| self.index[at].seq);
                match victim {
                    Victim::Bulk => self.searched.bulk = next,
                    Victim::Source(source) => self.searched.source[usize::from(source)] = next,
                    Victim::Any => {}
                }
            }
            let Some(at) = found else { continue };
            if at < EVICTION_NEAR || self.index.len() - at < EVICTION_NEAR {
                return self.index.remove(at).into_iter().collect();
            }
            // A few more than needed, so that the pass pays for itself.
            let most = EVICTION_CHUNK.min(self.index.len() / EVICTION_PART).max(1);
            let first_seq = self.index[at].seq;
            let mut gone = Vec::with_capacity(most);
            self.index.retain(|e| {
                let take = gone.len() < most && e.seq >= first_seq && victim.is(e);
                if take {
                    gone.push(*e);
                }
                !take
            });
            return gone;
        }
        Vec::new()
    }

    /// Give up held records, oldest segment first, while the queue plus the
    /// held bytes exceed the byte budget. A segment without live records is
    /// unlinked; one with live records becomes rewritable, which drops them.
    fn evict_held(&mut self) {
        let mut lost = 0u64;
        while self.held_bytes > 0
            && self.bytes.saturating_add(self.held_bytes) > self.effective_max_bytes()
        {
            let Some((&id, seg)) = self.segments.iter_mut().find(|(_, s)| s.held > 0) else {
                break;
            };
            let (held, held_bytes, mixed) = (seg.held, seg.held_bytes, seg.live > 0);
            seg.held = 0;
            seg.held_bytes = 0;
            if mixed {
                // Readable records keep the file alive, so the held ones are
                // only gone once a rewrite has dropped them from disk.
                if let Err(e) = self.rewrite_segment(id) {
                    warn!(error = %e, segment = id, "spool: cannot evict records of a newer agent — keeping them");
                    if let Some(seg) = self.segments.get_mut(&id) {
                        seg.held = held;
                        seg.held_bytes = held_bytes;
                    }
                    self.last_storage_retry = Some(Instant::now());
                    break;
                }
            }
            lost += held;
            self.held_records = self.held_records.saturating_sub(held);
            self.held_bytes = self.held_bytes.saturating_sub(held_bytes);
        }
        if lost > 0 {
            self.dropped_total += lost;
            metrics().events_dropped(DropReason::UnsupportedEventVersion, lost);
            warn!(
                lost,
                "spool: evicted journal records of a newer agent to stay within the spool budget"
            );
            self.reap_dead_segments();
        }
    }

    /// Forget an entry that already left `index`.
    fn release(&mut self, e: IndexEntry, exit: Exit) {
        self.shares.remove(e.source, 1);
        self.bulk_entries -= usize::from(e.has(F_BULK));
        if e.has(F_VALIDATION) {
            if let Some(id) = self.validation.remove(&e.seq) {
                match exit {
                    Exit::Acked => crate::validation::fate::acked(id),
                    Exit::Rejected(reason) => crate::validation::fate::dropped(id, reason.as_str()),
                    Exit::Evicted => crate::validation::fate::dropped(
                        id,
                        DropReason::PersistentQueueFull.as_str(),
                    ),
                    Exit::Corrupt => crate::validation::fate::dropped(
                        id,
                        DropReason::PersistentQueueCorrupt.as_str(),
                    ),
                }
            }
        }
        #[cfg(any(windows, test))]
        if e.has(F_RECEIPT) {
            if let Some(id) = self.receipt_by_seq.remove(&e.seq) {
                self.receipt_ids.remove(&id);
            }
        }
        let len = u64::from(e.len);
        self.bytes = self.bytes.saturating_sub(len);
        if e.seg == VOLATILE {
            if self.volatile.remove(&e.seq).is_some() {
                self.volatile_bytes = self.volatile_bytes.saturating_sub(len);
            }
            return;
        }
        if self.cache.remove(&e.seq).is_some() {
            self.cache_bytes = self.cache_bytes.saturating_sub(cache_cost(len));
        }
        if let Some(seg) = self.segments.get_mut(&e.seg) {
            seg.live = seg.live.saturating_sub(1);
            seg.live_bytes = seg.live_bytes.saturating_sub(len);
            seg.pending_removed.push(e.seq);
            self.pending_tombstones += 1;
        }
    }

    /// Unlink dead segments and persist tombstones once enough are pending.
    fn after_removals(&mut self) {
        self.reap_dead_segments();
        if self.pending_tombstones >= TOMBSTONE_FLUSH_EVERY {
            self.flush_tombstones();
        }
        self.shrink_after_drain();
    }

    /// Hand memory back once a backlog has drained: `VecDeque` and `HashMap`
    /// keep their peak capacity otherwise, which after an outage is the
    /// index of a full disk budget held for the rest of the process.
    fn shrink_after_drain(&mut self) {
        fn wasteful(len: usize, cap: usize) -> bool {
            cap > SHRINK_MIN_CAPACITY && cap > len.saturating_mul(4)
        }
        let len = self.index.len();
        let large_drain = wasteful(len, self.index.capacity());
        if large_drain {
            self.index.shrink_to(len * 2);
        }
        // `HashMap::capacity` counts only free slots plus items: slots left
        // behind by removals are not in it, so a drained map can report a small
        // capacity while still holding its peak allocation. An empty map is
        // therefore released whenever it reports more than a few slots.
        macro_rules! shrink_map {
            ($m:expr) => {
                if $m.is_empty() && $m.capacity() > EMPTY_MAP_KEEP_CAPACITY {
                    $m.shrink_to(0);
                } else if wasteful($m.len(), $m.capacity()) {
                    let target = $m.len() * 2;
                    $m.shrink_to(target);
                }
            };
        }
        shrink_map!(self.cache);
        shrink_map!(self.volatile);
        shrink_map!(self.validation);
        #[cfg(any(windows, test))]
        {
            shrink_map!(self.receipt_ids);
            shrink_map!(self.receipt_by_seq);
        }
        if large_drain {
            release_freed_heap();
        }
    }

    fn retry_due(&self) -> bool {
        self.last_storage_retry
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(60))
    }

    /// Give a degraded spool its disk back: the in-memory events go into a
    /// fresh segment first, then appends resume.
    fn retry_storage(&mut self) {
        if self.file.is_some() || !self.degraded || !self.retry_due() {
            return;
        }
        if self.recovery_path.is_none() {
            return;
        }
        self.last_storage_retry = Some(Instant::now());
        if let Err(e) = self.persist_volatile() {
            warn!(error = %e, "spool: storage still unavailable — continuing in memory");
        }
    }

    /// Mark the open segment unusable for this run and continue in memory.
    fn lose_durability(&mut self) {
        self.file = None;
        self.last_storage_retry = Some(Instant::now());
        self.degraded = true;
    }

    /// Append one encoded record; returns where it landed, or `None` if the
    /// spool is (now) not durable and the entry must stay in memory.
    fn append_to_journal(&mut self, encoded: &[u8]) -> Option<(u32, u32)> {
        let header = segment_header().len() as u64;
        let target = self.segment_target;
        let full = self.file.as_ref().is_some_and(|f| {
            f.len.is_some_and(|len| {
                len > header && len.saturating_add(encoded.len() as u64) > target
            })
        });
        if full {
            if let Err(e) = self.roll_segment() {
                warn!(error = %e, "spool: cannot start a new journal segment — durability lost, continuing in memory");
                self.lose_durability();
                return None;
            }
            self.refresh_disk_cap();
            if self.retry_due() {
                self.maintain();
            }
        } else if self.appends_since_disk_check >= DISK_CHECK_EVERY {
            self.refresh_disk_cap();
        }
        let id = self.file.as_ref()?.id;
        let Some(offset) = self.file.as_ref()?.len else {
            self.lose_durability();
            return None;
        };
        self.unseal();
        let mut result = self.write_journal(encoded);
        if let Err(e) = &result {
            if is_disk_full(e) && self.release_reserve() {
                result = self.write_journal(encoded);
            }
        }
        if let Err(e) = result {
            // Disk full or a read-only remount. Keep collecting in memory and
            // make the loss of durability explicit.
            warn!(
                error = %e,
                "spool: journal append failed — durability lost, continuing in memory"
            );
            self.lose_durability();
            return None;
        }
        if let Some(seg) = self.segments.get_mut(&id) {
            seg.file_bytes += encoded.len() as u64;
        }
        self.appends_since_compact += 1;
        self.appends_since_fsync += 1;
        self.appends_since_disk_check += 1;

        // `write()` alone only reaches the page cache — fsync on a short,
        // fixed cadence (see the module-level durability note).
        if self.appends_since_fsync >= FSYNC_EVERY {
            if let Err(e) = self.sync_journal() {
                // The record is in the segment, just not known to be stable:
                // it keeps its place there rather than being written twice.
                warn!(error = %e, "spool: periodic journal fsync failed — durability lost, continuing in memory");
                self.lose_durability();
            } else {
                self.fsyncs_total += 1;
                self.appends_since_fsync = 0;
            }
        }
        Some((id, offset as u32))
    }

    /// Close the active segment (fsync) and start the next one.
    fn roll_segment(&mut self) -> std::io::Result<()> {
        let dir = self.seg_dir.clone().ok_or_else(no_dir)?;
        if self.file.is_some() {
            self.sync_journal()?;
            self.appends_since_fsync = 0;
        }
        self.unseal();
        let id = self.next_segment_id()?;
        let path = segments::segment_path(&dir, id);
        let header = segment_header();
        let mut handle = open_private_create_new(&path)?;
        let created = handle
            .write_all(header.as_bytes())
            .and_then(|()| handle.sync_all());
        if let Err(e) = created {
            drop(handle);
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        drop(handle);
        segments::sync_dir(&dir);
        let handle = open_private_append(&path)?;
        let reader = segments::open_segment(&path).ok();
        self.segments
            .insert(id, Segment::new(reader, header.len() as u64));
        self.file = Some(JournalFile {
            path,
            id,
            handle,
            len: Some(header.len() as u64),
        });
        self.reap_dead_segments();
        Ok(())
    }

    fn next_segment_id(&self) -> std::io::Result<u32> {
        match self.segments.keys().next_back() {
            None => Ok(1),
            Some(&last) if last < u32::MAX - 1 => Ok(last + 1),
            Some(_) => Err(std::io::Error::other("segment ids exhausted")),
        }
    }

    /// Write every volatile entry into a new segment (temp file, fsync,
    /// rename) and make it the active one.
    fn persist_volatile(&mut self) -> std::io::Result<()> {
        let dir = self.seg_dir.clone().ok_or_else(no_dir)?;
        create_private_dir(&dir)?;
        self.unseal();
        let id = self.next_segment_id()?;
        let path = segments::segment_path(&dir, id);
        let tmp = path.with_extension(format!("journal.tmp.{}", std::process::id()));
        let start = self.index.len() - self.volatile.len();
        let mut placed: Vec<(u32, u32)> = Vec::with_capacity(self.volatile.len());
        let written = (|| -> std::io::Result<u64> {
            let mut f = BufWriter::new(open_private_write(&tmp)?);
            let header = segment_header();
            f.write_all(header.as_bytes())?;
            let mut offset = header.len() as u64;
            for e in self.index.range(start..) {
                let Some(event) = self.volatile.get(&e.seq) else {
                    return Err(std::io::Error::other("volatile payload missing"));
                };
                let rec = JournalRecord {
                    v: journal::RECORD_VERSION,
                    seq: e.seq,
                    attempts: e.attempts,
                    event: event.clone(),
                    prov: None,
                };
                let encoded = journal::encode_with(&rec, self.provenance_of(e))?;
                f.write_all(&encoded)?;
                placed.push((offset as u32, encoded.len() as u32));
                offset += encoded.len() as u64;
            }
            f.flush()?;
            f.get_ref().sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &path)?;
            segments::sync_dir(&dir);
            Ok(offset)
        })();
        let total = match written {
            Ok(total) => total,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let handle = match open_private_append(&path) {
            Ok(h) => h,
            Err(e) => {
                // The records are durable; only appends cannot continue.
                let _ = std::fs::remove_file(&path);
                segments::sync_dir(&dir);
                return Err(e);
            }
        };
        let mut seg = Segment::new(segments::open_segment(&path).ok(), total);
        let volatile = std::mem::take(&mut self.volatile);
        self.volatile_bytes = 0;
        for (e, (offset, len)) in self.index.range_mut(start..).zip(placed) {
            self.bytes = self.bytes - u64::from(e.len) + u64::from(len);
            e.seg = id;
            e.offset = offset;
            e.len = len;
            seg.live += 1;
            seg.live_bytes += u64::from(len);
        }
        for e in self.index.range(start..) {
            if let Some(event) = volatile.get(&e.seq) {
                if self.cache_bytes + cache_cost(u64::from(e.len)) <= CACHE_MAX_BYTES {
                    self.cache_bytes += cache_cost(u64::from(e.len));
                    self.cache.insert(e.seq, event.clone());
                }
            }
        }
        self.segments.insert(id, seg);
        self.file = Some(JournalFile {
            path,
            id,
            handle,
            len: Some(total),
        });
        self.degraded = false;
        self.last_storage_retry = None;
        self.appends_since_fsync = 0;
        Ok(())
    }

    /// Append one encoded record to the open segment.
    ///
    /// Torn-write safety: the journal is line-oriented and the reader only
    /// tolerates a torn record at the very *end* of the file. A failed
    /// `write_all` may still have written a prefix of the record (no trailing
    /// newline). Appending the retry directly behind that prefix would glue
    /// both into one line that fails its checksum, destroying the retried
    /// record too. So on any failure the file is cut back to the length of the
    /// last complete record before the caller may retry. The shrink needs no
    /// free space. If the length is unknown or the shrink fails, the error is
    /// returned as a plain failure and the caller degrades instead of retrying.
    fn write_journal(&mut self, encoded: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        let injected = self.inject_write_disk_full > 0;
        #[cfg(test)]
        if injected {
            self.inject_write_disk_full -= 1;
        }
        let Some(f) = self.file.as_mut() else {
            return Ok(());
        };
        #[cfg(test)]
        let result = if injected {
            f.handle
                .write_all(&encoded[..encoded.len() / 2])
                .and_then(|()| Err(std::io::Error::from(std::io::ErrorKind::StorageFull)))
        } else {
            f.handle.write_all(encoded)
        };
        #[cfg(not(test))]
        let result = f.handle.write_all(encoded);

        match result {
            Ok(()) => {
                f.len = f.len.map(|l| l + encoded.len() as u64);
                Ok(())
            }
            Err(e) => {
                let Some(len) = f.len else {
                    return Err(std::io::Error::other(
                        "unknown journal end after partial append",
                    ));
                };
                // A separate write handle: the append handle may lack
                // `FILE_WRITE_DATA` (Windows), which truncation needs.
                let cut = OpenOptions::new()
                    .write(true)
                    .open(&f.path)
                    .and_then(|h| h.set_len(len));
                if let Err(cut_err) = cut {
                    warn!(error = %cut_err, "spool: cannot trim a partial journal record");
                    f.len = None;
                    return Err(std::io::Error::other(cut_err));
                }
                Err(e)
            }
        }
    }

    /// `fsync` the active segment. On a disk-full error (delayed allocation
    /// can surface ENOSPC only here) the reserve is released and the sync
    /// retried once. Caveat: after a failed `fsync` some kernels drop the
    /// dirty pages, so a successful retry is best-effort evidence, not proof;
    /// the journal's per-record checksums still catch whatever did not reach
    /// the disk.
    fn sync_journal(&mut self) -> std::io::Result<()> {
        let mut result = self.sync_once();
        if let Err(e) = &result {
            if is_disk_full(e) && self.release_reserve() {
                result = self.sync_once();
            }
        }
        result
    }

    fn sync_once(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.inject_sync_disk_full > 0 {
            self.inject_sync_disk_full -= 1;
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        match self.file.as_ref() {
            Some(f) => f.handle.sync_all(),
            None => Ok(()),
        }
    }

    // ── Disk budget ──────────────────────────────────────────────────────────

    /// Bytes the segment files occupy.
    fn disk_bytes(&self) -> u64 {
        self.segments
            .values()
            .map(|s| s.file_bytes + s.sidecar_bytes)
            .sum()
    }

    /// Recompute the byte budget the free-space floor allows: the queue may
    /// use what it already occupies plus the free space above
    /// `min(10 % of the filesystem, 1 GiB)`, minus space held by dead records.
    fn refresh_disk_cap(&mut self) {
        self.appends_since_disk_check = 0;
        let Some(dir) = self.seg_dir.clone() else {
            return;
        };
        let Some((free, total)) = self.disk_space(&dir.join("x")) else {
            self.disk_cap = u64::MAX;
            return;
        };
        let floor = (total / 10).min(DISK_FLOOR_MAX);
        let used = self.disk_bytes();
        // Held records are kept on disk as well; they are not reclaimable.
        let live: u64 = self
            .segments
            .values()
            .map(|s| s.live_bytes + s.held_bytes)
            .sum();
        let dead = used.saturating_sub(live);
        let cap = used
            .saturating_add(free)
            .saturating_sub(floor)
            .saturating_sub(dead);
        if cap < self.max_bytes && self.disk_cap >= self.max_bytes {
            warn!(
                free_bytes = free,
                floor_bytes = floor,
                budget_bytes = cap,
                "spool: disk nearly full — shrinking the queue to keep the free-space floor"
            );
        }
        self.disk_cap = cap;
    }

    fn disk_space(&self, path: &Path) -> Option<(u64, u64)> {
        #[cfg(test)]
        if let Some(free) = self.free_space_override {
            return Some((free, self.total_space_override.unwrap_or(0)));
        }
        disk_space_bytes(path)
    }

    fn free_space(&self, path: &Path) -> Option<u64> {
        self.disk_space(path).map(|(free, _)| free)
    }

    // ── Emergency reserve ────────────────────────────────────────────────────

    /// Delete the armed reserve to make room. Returns whether space was freed
    /// and the failed write is worth retrying; `false` means "behave as before".
    fn release_reserve(&mut self) -> bool {
        let Some(r) = self.reserve.as_mut() else {
            return false;
        };
        if r.state != ReserveState::Armed {
            return false;
        }
        match std::fs::remove_file(&r.path) {
            Ok(()) => {
                r.state = ReserveState::InUse;
                r.consumed_total += 1;
                warn!(
                    reserve_bytes = r.size,
                    consumed_total = r.consumed_total,
                    "spool: disk full — released the emergency reserve to keep the journal durable"
                );
                self.publish();
                true
            }
            Err(e) => {
                warn!(error = %e, "spool: cannot release the emergency reserve");
                r.state = ReserveState::Unavailable;
                self.publish();
                false
            }
        }
    }

    /// Re-create a consumed or missing reserve if the disk allows it.
    ///
    /// `after_compaction` skips the interval throttle once (compaction just
    /// freed space), but never the free-space check.
    fn maybe_rearm(&mut self, after_compaction: bool) {
        if self.file.is_none() {
            return;
        }
        let Some(r) = self.reserve.as_ref() else {
            return;
        };
        if !matches!(r.state, ReserveState::InUse | ReserveState::Unavailable) {
            return;
        }
        if !after_compaction
            && r.last_attempt
                .is_some_and(|t| t.elapsed() < RESERVE_REARM_INTERVAL)
        {
            return;
        }
        let (path, size) = (r.path.clone(), r.size);
        if let Some(r) = self.reserve.as_mut() {
            r.last_attempt = Some(Instant::now());
        }

        // Without a free-space API the allocation itself is the probe; it
        // deletes its partial file on failure.
        if let Some(free) = self.free_space(&path) {
            if free < size.saturating_mul(RESERVE_REARM_HEADROOM) {
                return;
            }
        }
        match allocate_reserve(&path, size, RESERVE_ALLOC_BUDGET) {
            Ok(()) => {
                if let Some(r) = self.reserve.as_mut() {
                    r.state = ReserveState::Armed;
                }
                info!(
                    reserve_bytes = size,
                    "spool: emergency disk reserve re-armed"
                );
                self.publish();
            }
            Err(e) => {
                warn!(error = %e, "spool: cannot re-arm the emergency reserve — will retry later");
            }
        }
    }

    // ── Consumer side ────────────────────────────────────────────────────────

    /// Up to `n` entries eligible for delivery, without removing them.
    ///
    /// Entries still inside their retry backoff are skipped, and the batch is
    /// additionally capped at [`MAX_BATCH_BYTES`] so one batch of large events
    /// cannot exceed what the backend will accept.
    pub fn peek_batch(&self, n: usize) -> Vec<SpoolEntry> {
        self.peek_batch_at(n, Instant::now())
    }

    pub(crate) fn peek_batch_at(&self, n: usize, now: Instant) -> Vec<SpoolEntry> {
        // Priority events go first, but never take more than three quarters of a
        // batch while bulk telemetry is waiting: a detection storm must delay
        // process/network events, not starve them. Slots a class cannot fill are
        // handed to the other, so a batch is only short when the queue is.
        let priority_cap = n - n / 4;
        // Selected entries by index position, kept sorted. Bounded by `n`, so
        // it stays small however large the backlog is.
        let mut chosen: Vec<(usize, SpoolEntry)> = Vec::with_capacity(n.min(self.index.len()));
        let mut count = 0usize;
        let mut bytes = 0usize;

        let mut take =
            |want_priority: bool, limit: usize, chosen: &mut Vec<(usize, SpoolEntry)>| {
                for (i, entry) in self.index.iter().enumerate() {
                    if count >= limit {
                        break;
                    }
                    if !self.is_eligible(entry, now) {
                        continue;
                    }
                    let Err(slot) = chosen.binary_search_by_key(&i, |(pos, _)| *pos) else {
                        continue;
                    };
                    if want_priority != entry.has(F_PRIORITY) {
                        continue;
                    }
                    if count > 0 && bytes + entry.len as usize > MAX_BATCH_BYTES {
                        break;
                    }
                    let Some(event) = self.load(entry) else {
                        continue;
                    };
                    bytes += entry.len as usize;
                    chosen.insert(
                        slot,
                        (
                            i,
                            SpoolEntry {
                                seq: entry.seq,
                                event,
                                attempts: entry.attempts,
                                bytes: entry.len as usize,
                                not_before: self.decode_instant(entry.not_before),
                            },
                        ),
                    );
                    count += 1;
                }
            };
        take(true, priority_cap, &mut chosen);
        take(false, n, &mut chosen);
        take(true, n, &mut chosen);

        chosen.into_iter().map(|(_, e)| e).collect()
    }

    fn is_eligible(&self, entry: &IndexEntry, now: Instant) -> bool {
        self.decode_instant(entry.not_before)
            .is_none_or(|t| now >= t)
    }

    fn encode_instant(&self, t: Instant) -> u64 {
        let nanos = t.saturating_duration_since(self.epoch).as_nanos();
        u64::try_from(nanos).unwrap_or(u64::MAX).max(1)
    }

    fn decode_instant(&self, v: u64) -> Option<Instant> {
        (v != 0).then(|| self.epoch + Duration::from_nanos(v))
    }

    /// The payload of an entry: memory first, else read back from its
    /// segment. A record that no longer reads back is queued for removal.
    fn load(&self, e: &IndexEntry) -> Option<AgentEvent> {
        if e.seg == VOLATILE {
            return self.volatile.get(&e.seq).cloned();
        }
        if let Some(event) = self.cache.get(&e.seq) {
            return Some(event.clone());
        }
        let read = self
            .segments
            .get(&e.seg)
            .and_then(|s| s.reader.as_ref())
            .ok_or_else(|| std::io::Error::other("segment not readable"))
            .and_then(|r| segments::read_record_at(r, u64::from(e.offset), e.len))
            .and_then(|rec| {
                if rec.seq == e.seq {
                    Ok(rec.event)
                } else {
                    Err(std::io::Error::other("record moved"))
                }
            });
        match read {
            Ok(event) => Some(event),
            Err(err) => {
                warn!(error = %err, seq = e.seq, segment = e.seg, "spool: queued record no longer reads back — dropping it as corrupt");
                if let Ok(mut bad) = self.unreadable.lock() {
                    bad.push(e.seq);
                }
                None
            }
        }
    }

    /// Remove entries a read found unreadable, counted as corruption.
    fn drop_unreadable(&mut self) {
        let bad = match self.unreadable.get_mut() {
            Ok(bad) if !bad.is_empty() => std::mem::take(bad),
            _ => return,
        };
        let mut dropped = 0u64;
        for seq in bad {
            if let Ok(pos) = self.index.binary_search_by_key(&seq, |e| e.seq) {
                if let Some(e) = self.index.remove(pos) {
                    self.release(e, Exit::Corrupt);
                    dropped += 1;
                }
            }
        }
        if dropped > 0 {
            self.corrupt_records += dropped;
            metrics().spool_corrupt_record(dropped);
            metrics().events_dropped(DropReason::PersistentQueueCorrupt, dropped);
            self.after_removals();
            self.publish();
        }
    }

    /// Whether the entry with this sequence number is still queued, i.e. not
    /// yet acknowledged, rejected or evicted.
    pub fn contains_seq(&self, seq: u64) -> bool {
        self.index.binary_search_by_key(&seq, |e| e.seq).is_ok()
    }

    /// Number of leading entries whose `seq` is at most the largest of `seqs`.
    /// `index` is in strictly ascending `seq` order (appends take the next
    /// sequence number; replay skips non-increasing ones), so every entry an
    /// ack or nack names lies in this prefix and the rest need not be visited.
    fn prefix_covering(&self, seqs: &[u64]) -> usize {
        let max = seqs.iter().copied().max().unwrap_or(0);
        self.index.partition_point(|e| e.seq <= max)
    }

    /// Remove acknowledged entries.
    ///
    /// Idempotent and order-independent: acknowledging a `seq` that is already
    /// gone is a no-op, so a duplicated or out-of-order acknowledgement from the
    /// backend cannot remove the wrong event. Returns how many entries this call
    /// actually removed.
    pub fn ack(&mut self, seqs: &[u64]) -> usize {
        self.remove(seqs, Exit::Acked)
    }

    /// Remove entries that will never be delivered (the backend refused them
    /// for good, or they cannot be put on the wire). Same semantics as
    /// [`Spool::ack`], but a validation-marked event among them is recorded as
    /// dropped with `reason`, not as acknowledged. The caller counts the loss.
    pub fn reject(&mut self, seqs: &[u64], reason: DropReason) -> usize {
        self.remove(seqs, Exit::Rejected(reason))
    }

    fn remove(&mut self, seqs: &[u64], exit: Exit) -> usize {
        self.drop_unreadable();
        if seqs.is_empty() {
            return 0;
        }
        let ackset: std::collections::HashSet<u64> = seqs.iter().copied().collect();
        // Only the prefix up to the highest named seq can match. An ack usually
        // names the head of the queue, so a large backlog behind it is neither
        // walked nor shifted.
        let end = self.prefix_covering(seqs);
        let prefix: Vec<IndexEntry> = self.index.drain(..end).collect();
        let mut removed = 0usize;
        let mut kept = Vec::with_capacity(prefix.len());
        for e in prefix {
            if ackset.contains(&e.seq) {
                self.release(e, exit);
                removed += 1;
            } else {
                kept.push(e);
            }
        }
        for entry in kept.into_iter().rev() {
            self.index.push_front(entry);
        }
        if removed > 0 {
            self.appends_since_compact += removed;
            self.after_removals();
        }
        self.publish();
        removed
    }

    /// Mark entries as failed: bump their attempt count and push their next
    /// eligible time out by a jittered exponential backoff.
    pub fn nack(&mut self, seqs: &[u64]) {
        self.nack_at(seqs, Instant::now());
    }

    pub(crate) fn nack_at(&mut self, seqs: &[u64], now: Instant) {
        self.drop_unreadable();
        if seqs.is_empty() {
            return;
        }
        let nackset: std::collections::HashSet<u64> = seqs.iter().copied().collect();
        let end = self.prefix_covering(seqs);
        let mut changed: Vec<(u32, u64, u32)> = Vec::new();
        let epoch = self.epoch;
        for entry in self.index.range_mut(..end) {
            if nackset.contains(&entry.seq) {
                entry.attempts = entry.attempts.saturating_add(1);
                let at = now + backoff::jittered_delay(entry.attempts);
                let nanos = at.saturating_duration_since(epoch).as_nanos();
                entry.not_before = u64::try_from(nanos).unwrap_or(u64::MAX).max(1);
                changed.push((entry.seg, entry.seq, entry.attempts));
            }
        }
        let retried = changed.len() as u64;
        for (seg, seq, attempts) in changed {
            if let Some(s) = self.segments.get_mut(&seg) {
                s.pending_attempts.push((seq, attempts));
                self.pending_tombstones += 1;
            }
        }
        if self.pending_tombstones >= TOMBSTONE_FLUSH_EVERY {
            self.flush_tombstones();
        }
        if retried > 0 {
            metrics().transport_events_retried(retried);
        }
    }

    /// Force an entry's next attempt time, for deterministic tests.
    #[cfg(test)]
    pub(crate) fn set_not_before(&mut self, seq: u64, when: Option<Instant>) {
        let encoded = when.map_or(0, |t| self.encode_instant(t));
        for e in self.index.iter_mut() {
            if e.seq == seq {
                e.not_before = encoded;
            }
        }
    }

    fn publish(&self) {
        metrics().set_spool_state(self.index.len() as u64, self.bytes);
        metrics().set_spool_durability_lost(self.degraded);
        let (reserve_state, reserve_consumed) = self
            .reserve
            .as_ref()
            .map_or((ReserveState::Disabled, 0), |r| (r.state, r.consumed_total));
        metrics().set_spool_reserve(reserve_state, reserve_consumed);
        let age = self.index.front().map_or(0, |entry| {
            chrono::Utc::now()
                .timestamp_millis()
                .saturating_sub(entry.ts_ms)
                .max(0) as u64
        });
        metrics().set_spool_oldest_age_ms(age);
    }

    fn publish_capacity(&self) {
        metrics().set_spool_capacity(self.max_events as u64, self.max_bytes);
    }

    // ── Maintenance ──────────────────────────────────────────────────────────

    /// Persist buffered removals and retry counters to the segment sidecars.
    fn flush_tombstones(&mut self) {
        if self.pending_tombstones == 0 {
            return;
        }
        self.pending_tombstones = 0;
        let Some(dir) = self.seg_dir.clone() else {
            return;
        };
        self.unseal();
        let active = self.file.as_ref().map(|f| f.id);
        for (&id, seg) in self.segments.iter_mut() {
            if seg.pending_removed.is_empty() && seg.pending_attempts.is_empty() {
                continue;
            }
            let removed = std::mem::take(&mut seg.pending_removed);
            let attempts = std::mem::take(&mut seg.pending_attempts);
            if seg.live == 0 && seg.held == 0 && Some(id) != active {
                // About to be unlinked; nothing to record. The active segment
                // is never reaped, so its removals must be persisted.
                continue;
            }
            let mut records = Vec::with_capacity(2);
            if !removed.is_empty() {
                records.push(segments::SidecarRecord::Removed(removed));
            }
            if !attempts.is_empty() {
                records.push(segments::SidecarRecord::Attempts(attempts));
            }
            match segments::append_sidecar(&segments::sidecar_path(&dir, id), &records) {
                Ok(n) => seg.sidecar_bytes += n,
                Err(e) => {
                    // Costs duplicates after a restart, never an event.
                    warn!(error = %e, segment = id, "spool: cannot record removals — entries may be redelivered after a restart");
                }
            }
        }
    }

    #[cfg(test)]
    fn flush_tombstones_now(&mut self) {
        self.pending_tombstones = self.pending_tombstones.max(1);
        self.flush_tombstones();
    }

    /// Unlink closed segments that hold no live entry.
    fn reap_dead_segments(&mut self) {
        let Some(dir) = self.seg_dir.clone() else {
            return;
        };
        let active = self.file.as_ref().map(|f| f.id);
        let dead: Vec<u32> = self
            .segments
            .iter()
            .filter(|(&id, s)| s.live == 0 && s.held == 0 && Some(id) != active)
            .map(|(&id, _)| id)
            .collect();
        if dead.is_empty() {
            return;
        }
        self.unseal();
        for id in dead {
            match std::fs::remove_file(segments::segment_path(&dir, id)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    warn!(error = %e, segment = id, "spool: cannot remove a drained segment");
                    continue;
                }
            }
            let _ = std::fs::remove_file(segments::sidecar_path(&dir, id));
            if let Some(seg) = self.segments.remove(&id) {
                self.pending_tombstones = self
                    .pending_tombstones
                    .saturating_sub(seg.pending_removed.len() + seg.pending_attempts.len());
            }
        }
        segments::sync_dir(&dir);
    }

    /// The closed segment most worth rewriting, if any: one that is mostly
    /// dead, or — while the files exceed 1.5 × the budget — the emptiest one.
    fn rewrite_candidate(&self) -> Option<u32> {
        let active = self.file.as_ref().map(|f| f.id);
        let over_budget = self.disk_bytes() > self.max_bytes.saturating_mul(3) / 2;
        self.segments
            .iter()
            .filter(|(&id, s)| Some(id) != active && s.live > 0 && s.held == 0)
            .filter(|(_, s)| {
                over_budget || s.live_bytes.saturating_mul(4) < s.file_bytes || sidecar_oversized(s)
            })
            .min_by_key(|(_, s)| s.live_bytes.saturating_mul(1000) / s.file_bytes.max(1))
            .map(|(&id, _)| id)
    }

    /// Rewrite one segment with only its live records (temp file, fsync,
    /// rename) and drop its sidecar.
    fn rewrite_segment(&mut self, id: u32) -> std::io::Result<()> {
        let dir = self.seg_dir.clone().ok_or_else(no_dir)?;
        let path = segments::segment_path(&dir, id);
        let tmp = path.with_extension(format!("journal.tmp.{}", std::process::id()));
        let positions: Vec<usize> = self
            .index
            .iter()
            .enumerate()
            .filter(|(_, e)| e.seg == id)
            .map(|(i, _)| i)
            .collect();
        self.unseal();
        let mut placed: Vec<Option<(u32, u32)>> = Vec::with_capacity(positions.len());
        let written = (|| -> std::io::Result<u64> {
            let mut f = BufWriter::new(open_private_write(&tmp)?);
            let header = segment_header();
            f.write_all(header.as_bytes())?;
            let mut offset = header.len() as u64;
            for &i in &positions {
                let e = self.index[i];
                let Some(event) = self.load(&e) else {
                    placed.push(None);
                    continue;
                };
                let rec = JournalRecord {
                    v: journal::RECORD_VERSION,
                    seq: e.seq,
                    attempts: e.attempts,
                    event,
                    prov: None,
                };
                // The capture-time provenance, not this build's.
                let encoded = journal::encode_with(&rec, self.provenance_of(&e))?;
                f.write_all(&encoded)?;
                placed.push(Some((offset as u32, encoded.len() as u32)));
                offset += encoded.len() as u64;
            }
            f.flush()?;
            f.get_ref().sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &path)?;
            Ok(offset)
        })();
        let total = match written {
            Ok(total) => total,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let _ = std::fs::remove_file(segments::sidecar_path(&dir, id));
        segments::sync_dir(&dir);
        let mut live_bytes = 0u64;
        for (&i, place) in positions.iter().zip(placed) {
            // Unreadable records were left out and are dropped by
            // `drop_unreadable`; their old offsets are never read again.
            if let Some((offset, len)) = place {
                let e = &mut self.index[i];
                self.bytes = self.bytes - u64::from(e.len) + u64::from(len);
                e.offset = offset;
                e.len = len;
                live_bytes += u64::from(len);
            }
        }
        let reader = segments::open_segment(&path).ok();
        if let Some(seg) = self.segments.get_mut(&id) {
            self.pending_tombstones = self
                .pending_tombstones
                .saturating_sub(seg.pending_removed.len() + seg.pending_attempts.len());
            seg.pending_removed.clear();
            seg.pending_attempts.clear();
            seg.reader = reader;
            seg.file_bytes = total;
            seg.sidecar_bytes = 0;
            seg.live_bytes = live_bytes;
        }
        Ok(())
    }

    /// Bounded maintenance: unlink drained segments and rewrite at most one.
    fn maintain(&mut self) {
        self.reap_dead_segments();
        // Retry counters of a long outage accumulate in the active segment's
        // sidecar; close it so the rewrite below can fold them in.
        let active_sidecar_oversized = self
            .file
            .as_ref()
            .and_then(|f| self.segments.get(&f.id))
            .is_some_and(|s| s.live > 0 && sidecar_oversized(s));
        if active_sidecar_oversized {
            if let Err(e) = self.roll_segment() {
                warn!(error = %e, "spool: cannot close a segment with a large retry log");
            }
        }
        if let Some(id) = self.rewrite_candidate() {
            if let Err(e) = self.rewrite_segment(id) {
                self.last_storage_retry = Some(Instant::now());
                warn!(error = %e, segment = id, "spool: segment rewrite failed — left as-is");
            }
        }
        self.drop_unreadable();
    }

    /// Persist removals, reclaim space (bounded: one segment rewrite at most)
    /// and re-arm the reserve. A degraded spool first tries to get its disk
    /// back. Returns whether the spool is durable afterwards.
    pub(crate) fn compact(&mut self) -> bool {
        if self.file.is_none() {
            if !self.degraded || self.recovery_path.is_none() {
                return false;
            }
            self.last_storage_retry = Some(Instant::now());
            if let Err(e) = self.persist_volatile() {
                warn!(error = %e, "spool: storage still unavailable — continuing in memory");
                return false;
            }
        }
        self.flush_tombstones();
        self.maintain();
        self.refresh_disk_cap();
        self.enforce_caps();
        self.appends_since_compact = 0;
        self.maybe_rearm(true);
        self.file.is_some()
    }

    /// Flush everything — called on a clean shutdown so the next start replays
    /// exactly the un-acknowledged set.
    pub fn checkpoint(&mut self) {
        self.drop_unreadable();
        if self.file.is_some() {
            if let Err(e) = self.sync_journal() {
                warn!(error = %e, "spool: final journal fsync failed — durability lost, continuing in memory");
                self.lose_durability();
                self.publish();
                return;
            }
            self.appends_since_fsync = 0;
        }
        if self.compact() {
            if let Some(path) = self.recovery_path.clone() {
                let records = (self.index.len() - self.volatile.len()) as u64;
                match spool_seal::write(&path, records) {
                    Ok(()) => self.sealed = true,
                    Err(e) => warn!(error = %e, "spool: cannot seal journal on shutdown"),
                }
            }
        }
        self.publish();
    }

    /// Drop the clean-shutdown seal before the segments change again, so a
    /// later crash is judged by the torn-tail rules, never against the seal.
    fn unseal(&mut self) {
        if self.sealed {
            if let Some(path) = &self.recovery_path {
                spool_seal::discard(path);
            }
            self.sealed = false;
        }
    }

    /// The tamper finding from start-up, if the journal did not match the seal
    /// the previous clean shutdown left. Returned once.
    pub fn take_integrity_finding(&mut self) -> Option<trapd_schema::DetectionData> {
        self.integrity_finding.take()
    }
}

/// Observability accessors.
///
/// The agent reads live queue state through the metric registry, which the
/// queue publishes to on every mutation; these exist so the queue's state is
/// assertable from tests without reaching into private fields, and so shutdown
/// can report what is still pending. Configured ceilings deliberately have no
/// accessor — they are published to the registry, which is the one place the
/// diagnostics command reads them from.
///
/// Several are read only from `#[cfg(test)]` code, hence the conditional allow:
/// they are assertions about queue behaviour, not production call sites.
#[cfg_attr(not(test), allow(dead_code))]
impl Spool {
    /// Events currently awaiting acknowledgement.
    /// Intact records of a newer build kept on disk unread (a segment with a
    /// newer header counts as one).
    pub fn held_records(&self) -> u64 {
        self.held_records
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Bytes currently held, matching what the live records occupy on disk.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Events evicted because the queue was at capacity.
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// Of those, evictions forced by the free-space floor.
    pub fn floor_evictions(&self) -> u64 {
        self.floor_evictions
    }

    /// Journal records that failed checksum validation during recovery.
    pub fn corrupt_records(&self) -> u64 {
        self.corrupt_records
    }

    /// Successful periodic journal fsyncs — proves durability does not wait
    /// for maintenance (see the module-level durability note and
    /// [`FSYNC_EVERY`]).
    pub fn fsyncs_total(&self) -> u64 {
        self.fsyncs_total
    }

    /// Thread the most recent `push()` executed on (test-only instrumentation
    /// for asserting blocking journal I/O runs off the async executor).
    #[cfg(test)]
    pub fn last_push_thread(&self) -> Option<std::thread::ThreadId> {
        self.last_push_thread
    }

    /// True when the queue lost its on-disk backing and is running in memory.
    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// State of the emergency disk reserve.
    pub fn reserve_state(&self) -> ReserveState {
        self.reserve
            .as_ref()
            .map_or(ReserveState::Disabled, |r| r.state)
    }

    /// True when the queue is durable — writes are reaching the journal.
    pub fn is_durable(&self) -> bool {
        self.file.is_some()
    }
}

/// Header and layout marker every segment starts with.
fn segment_header() -> String {
    format!("{}\n\n", journal::JOURNAL_HEADER)
}

/// Path of the first segment of a journal, for tests that edit it on disk.
#[cfg(test)]
pub(super) fn first_segment(journal: &Path) -> PathBuf {
    segments::segment_path(&segments::segment_dir(journal), 1)
}

fn no_dir() -> std::io::Error {
    std::io::Error::other("spool has no segment directory")
}
/// Create a directory only the agent user can enter (`0700`).
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    secure_windows_spool_dir(path)?;
    Ok(())
}

/// Owner SYSTEM, protected DACL (SYSTEM + Administrators only).
#[cfg(windows)]
const SPOOL_DIR_SDDL: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
#[cfg(windows)]
const SPOOL_FILE_SDDL: &str = "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Take ownership of the spool directory and everything already in it, and
/// replace their DACLs (finding F111). `create_dir_all` succeeds on a folder
/// a standard user pre-created with an inheritable ACE for themselves; the
/// journal, rewritten through a tmp file, would then inherit that ACE and the
/// user could read and edit the whole telemetry queue. Owner and DACL are both
/// replaced, so the previous owner keeps no implicit `WRITE_DAC`.
///
/// Skipped in a non-elevated console run (it could not apply and would lock
/// the caller out). An elevated run refuses the directory if it cannot secure
/// it, and the spool falls back to memory.
#[cfg(windows)]
fn secure_windows_spool_dir(path: &Path) -> std::io::Result<()> {
    if !crate::winacl::is_elevated() {
        return Ok(());
    }
    let refuse = |what: &Path, e: &dyn std::fmt::Display| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("cannot secure spool path {}: {e}", what.display()),
        )
    };
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(refuse(path, &"reparse point"));
    }
    crate::winacl::set_file_security(path, SPOOL_DIR_SDDL).map_err(|e| refuse(path, &e))?;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            // A planted link could redirect our writes; remove it.
            std::fs::remove_file(entry.path()).map_err(|e| refuse(&entry.path(), &e))?;
            continue;
        }
        let sddl = if entry.file_type()?.is_dir() {
            SPOOL_DIR_SDDL
        } else {
            SPOOL_FILE_SDDL
        };
        crate::winacl::set_file_security(&entry.path(), sddl)
            .map_err(|e| refuse(&entry.path(), &e))?;
    }
    Ok(())
}

/// Open the journal for appending, `0600`.
///
/// `create_new`-style private mode is set at open time rather than chmod-ed
/// afterwards: the journal holds full command lines and file paths, and a
/// world-readable window between creation and chmod would leak them on a
/// multi-user host.
pub(super) fn open_private_append(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    set_private_mode(&mut opts);
    opts.open(path)
}

/// Create a new file `0600`, failing if anything (including a symlink) is
/// already at `path` — `O_EXCL` does not follow a planted link.
fn open_private_create_new(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    set_private_mode(&mut opts);
    opts.open(path)
}

/// Really allocate `size` bytes at `path`: zeros are written and synced, a
/// sparse `set_len` would free nothing when the file is later deleted. Bounded
/// by `budget`; a partial file is removed on any failure.
fn allocate_reserve(path: &Path, size: u64, budget: Duration) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = open_private_create_new(path)?;
    let started = Instant::now();
    let result = (|| -> std::io::Result<()> {
        let chunk = vec![0u8; RESERVE_CHUNK];
        let mut left = size;
        while left > 0 {
            if started.elapsed() > budget {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "reserve allocation exceeded its time budget",
                ));
            }
            let n = left.min(RESERVE_CHUNK as u64) as usize;
            file.write_all(&chunk[..n])?;
            left -= n as u64;
        }
        file.sync_all()
    })();
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

/// True for "no space left" errors: `ErrorKind::StorageFull`, `ENOSPC` on
/// Unix, `ERROR_DISK_FULL` (112) / `ERROR_HANDLE_DISK_FULL` (39) on Windows.
pub(crate) fn is_disk_full(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    match e.raw_os_error() {
        #[cfg(unix)]
        Some(code) => code == libc::ENOSPC,
        #[cfg(windows)]
        Some(code) => code == 112 || code == 39,
        _ => false,
    }
}

/// Bytes available to the unprivileged agent and total size of the
/// filesystem holding `path`'s directory, or `None` if the platform query is
/// unavailable or fails.
#[cfg(unix)]
fn disk_space_bytes(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = path.parent()?;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c` is a valid NUL-terminated path and `st` is a properly sized
    // out-parameter that statvfs fully initialises on success.
    let st = unsafe {
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if libc::statvfs(c.as_ptr(), st.as_mut_ptr()) != 0 {
            return None;
        }
        st.assume_init()
    };
    let frsize = st.f_frsize as u64;
    Some((
        (st.f_bavail as u64).saturating_mul(frsize),
        (st.f_blocks as u64).saturating_mul(frsize),
    ))
}

#[cfg(windows)]
fn disk_space_bytes(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let dir = path.parent()?;
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0u64;
    let mut total = 0u64;
    // SAFETY: `wide` is NUL-terminated and `available`/`total` are valid
    // out-pointers; the last out-parameter is optional and passed as null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some((available, total))
}

#[cfg(not(any(unix, windows)))]
fn disk_space_bytes(_path: &Path) -> Option<(u64, u64)> {
    None
}

pub(super) fn open_private_write(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    set_private_mode(&mut opts);
    opts.open(path)
}

#[allow(unused_variables)]
fn set_private_mode(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
}

/// Resolve the durable event capacity, honouring `TRAPD_SPOOL_MAX`.
pub fn spool_max_from_env() -> usize {
    std::env::var("TRAPD_SPOOL_MAX")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(SPOOL_MAX_DURABLE)
        .min(SPOOL_MAX_DURABLE)
}

/// Resolve the durable byte capacity, honouring `TRAPD_SPOOL_MAX_BYTES`.
pub fn spool_max_bytes_from_env() -> u64 {
    std::env::var("TRAPD_SPOOL_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(SPOOL_MAX_BYTES)
        .min(SPOOL_MAX_BYTES_LIMIT)
}

/// Resolve the emergency reserve size in bytes, honouring
/// `TRAPD_SPOOL_RESERVE_MB` (`0` disables, clamped to a sane maximum).
pub fn spool_reserve_bytes_from_env() -> u64 {
    let mb = std::env::var("TRAPD_SPOOL_RESERVE_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(SPOOL_RESERVE_DEFAULT_MB)
        .min(SPOOL_RESERVE_MAX_MB);
    mb * 1024 * 1024
}

#[cfg(all(test, unix))]
mod sync_failure_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    #[tokio::test]
    async fn retry_sync_failure_keeps_one_record_without_confirming_durability() {
        let dir = std::env::temp_dir().join(format!("trapd-retry-sync-{}", uuid::Uuid::new_v4()));
        let mut spool = Spool::durable_at(dir.join("queue.journal"), 2);
        let event = AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Create,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        );
        let seq = spool.push(event.clone()).unwrap();
        spool.file.as_mut().unwrap().handle =
            OpenOptions::new().write(true).open("/dev/null").unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        for _ in 0..3 {
            let tx = tx.clone();
            let retry = event.clone();
            let sender =
                tokio::spawn(async move { super::super::receipt::send_durable(&tx, retry).await });
            assert_eq!(spool.push(rx.recv().await.unwrap()).unwrap(), seq);
            assert!(sender.await.unwrap().is_err());
            assert_eq!(spool.len(), 1);
            assert_eq!(spool.fsyncs_total(), 0);
            assert!(spool.is_degraded());
        }
        assert_eq!(spool.dropped_total(), 0);
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_shutdown_sync_marks_durability_lost() {
        let dir = std::env::temp_dir().join(format!("trapd-sync-{}", uuid::Uuid::new_v4()));
        let mut spool = Spool::durable_at(dir.join("queue.journal"), 100);
        spool.file.as_mut().unwrap().handle =
            OpenOptions::new().write(true).open("/dev/null").unwrap();
        spool.checkpoint();
        assert!(
            spool.is_degraded(),
            "checkpoint must surface a failed final sync"
        );
        assert!(!spool.is_durable());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_periodic_sync_is_not_successful_durability() {
        let dir = std::env::temp_dir().join(format!("trapd-sync-{}", uuid::Uuid::new_v4()));
        let mut spool = Spool::durable_at(dir.join("queue.journal"), 100);
        // A real OS handle accepts writes but rejects fsync. Unlike a read-only
        // file, this reproduces precisely the write-success/sync-failure path.
        spool.file.as_mut().unwrap().handle =
            OpenOptions::new().write(true).open("/dev/null").unwrap();
        for _ in 0..FSYNC_EVERY {
            spool
                .push(AgentEvent::new(
                    "test".into(),
                    "host".into(),
                    EventClass::Process,
                    EventAction::Exec,
                    Severity::Info,
                    EventData::ProcessExec(Box::default()),
                ))
                .unwrap();
        }
        assert_eq!(
            spool.fsyncs_total(),
            0,
            "failed sync must not count as success"
        );
        assert!(spool.is_degraded(), "durability failure must be visible");
        assert!(!spool.is_durable());
        assert_eq!(
            spool.len(),
            FSYNC_EVERY,
            "collection must continue in memory"
        );
        assert_eq!(
            spool.dropped_total(),
            0,
            "loss of durability is not confirmed event loss"
        );
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod reserve_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    const MIB: u64 = 1024 * 1024;

    fn event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        )
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("trapd-reserve-{}", uuid::Uuid::new_v4()))
    }

    fn reserve_path(dir: &Path) -> PathBuf {
        dir.join(RESERVE_FILE_NAME)
    }

    fn spool_with_reserve(dir: &Path, mb: u64) -> Spool {
        Spool::durable_at(dir.join("queue.journal"), 100).with_reserve_bytes(mb * MIB)
    }

    #[test]
    fn reserve_is_created_fully_allocated_with_configured_size() {
        let dir = temp_dir();
        let spool = spool_with_reserve(&dir, 2);
        assert_eq!(spool.reserve_state(), ReserveState::Armed);
        let meta = std::fs::metadata(reserve_path(&dir)).unwrap();
        assert_eq!(meta.len(), 2 * MIB);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            // Really allocated (not sparse) and private.
            assert!(meta.blocks() * 512 >= 2 * MIB);
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reserve_size_zero_disables_and_removes_a_stale_file() {
        let dir = temp_dir();
        drop(spool_with_reserve(&dir, 1));
        assert!(reserve_path(&dir).exists());
        let spool = spool_with_reserve(&dir, 0);
        assert_eq!(spool.reserve_state(), ReserveState::Disabled);
        assert!(!reserve_path(&dir).exists());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn in_memory_spool_never_creates_a_reserve() {
        let spool = Spool::in_memory(10).with_reserve_bytes(MIB);
        assert_eq!(spool.reserve_state(), ReserveState::Disabled);
        assert!(spool.reserve.is_none());
    }

    #[test]
    fn unallocatable_reserve_is_unavailable_and_leaves_no_file() {
        let dir = temp_dir();
        let mut spool = Spool::durable_at(dir.join("queue.journal"), 100);
        // A directory squatting on the path makes allocation fail.
        std::fs::create_dir(reserve_path(&dir)).unwrap();
        spool = spool.with_reserve_bytes(MIB);
        assert_eq!(spool.reserve_state(), ReserveState::Unavailable);
        assert!(spool.push(event()).is_ok());
        assert!(spool.is_durable());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn allocation_over_budget_is_aborted_and_cleaned_up() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = reserve_path(&dir);
        let err = allocate_reserve(&path, 4 * MIB, Duration::ZERO).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn env_size_defaults_clamps_and_disables() {
        // Single test owns the variable to avoid races with other tests.
        std::env::remove_var("TRAPD_SPOOL_RESERVE_MB");
        assert_eq!(spool_reserve_bytes_from_env(), 64 * MIB);
        std::env::set_var("TRAPD_SPOOL_RESERVE_MB", "0");
        assert_eq!(spool_reserve_bytes_from_env(), 0);
        std::env::set_var("TRAPD_SPOOL_RESERVE_MB", "999999");
        assert_eq!(spool_reserve_bytes_from_env(), 1024 * MIB);
        std::env::set_var("TRAPD_SPOOL_RESERVE_MB", "garbage");
        assert_eq!(spool_reserve_bytes_from_env(), 64 * MIB);
        std::env::remove_var("TRAPD_SPOOL_RESERVE_MB");
    }

    #[test]
    fn disk_full_classification() {
        use std::io::{Error, ErrorKind};
        assert!(is_disk_full(&Error::from(ErrorKind::StorageFull)));
        assert!(!is_disk_full(&Error::from(ErrorKind::PermissionDenied)));
        assert!(!is_disk_full(&Error::other("x")));
        #[cfg(unix)]
        {
            assert!(is_disk_full(&Error::from_raw_os_error(libc::ENOSPC)));
            assert!(!is_disk_full(&Error::from_raw_os_error(libc::EACCES)));
            assert!(!is_disk_full(&Error::from_raw_os_error(libc::EIO)));
        }
        #[cfg(windows)]
        {
            assert!(is_disk_full(&Error::from_raw_os_error(112)));
            assert!(is_disk_full(&Error::from_raw_os_error(39)));
            assert!(!is_disk_full(&Error::from_raw_os_error(5)));
        }
    }

    #[test]
    fn disk_full_append_consumes_reserve_and_stays_durable_without_corruption() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.push(event()).unwrap();
        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();
        spool.push(event()).unwrap();

        assert!(!spool.is_degraded());
        assert!(spool.is_durable());
        assert_eq!(spool.reserve_state(), ReserveState::InUse);
        assert_eq!(spool.reserve.as_ref().unwrap().consumed_total, 1);
        assert!(!reserve_path(&dir).exists());
        assert_eq!(spool.len(), 3);

        // The half-written first attempt must not have corrupted the journal:
        // all three records replay, none is corrupt.
        drop(spool);
        let replayed = Spool::durable_at(dir.join("queue.journal"), 100);
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed.corrupt_records(), 0);
        drop(replayed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovered_storage_rejournals_volatile_events_before_reporting_durable() {
        let dir = temp_dir();
        let path = dir.join("queue.journal");
        let mut spool = Spool::durable_at(path.clone(), 10);
        let first = event();
        let id = first.event_id;
        spool.inject_write_disk_full = 1;
        spool.push(first).unwrap();
        assert!(spool.is_degraded());
        spool.last_storage_retry = None;
        spool.push(event()).unwrap();
        assert!(spool.is_durable());
        assert!(!spool.is_degraded());
        drop(spool);
        let restored = Spool::durable_at(path, 10);
        assert_eq!(restored.len(), 2);
        assert!(restored
            .peek_batch(usize::MAX / 2)
            .iter()
            .any(|entry| entry.event.event_id == id));
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn second_disk_full_without_reserve_degrades_as_before() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();
        assert!(spool.is_durable());
        assert_eq!(spool.reserve_state(), ReserveState::InUse);

        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();
        assert!(spool.is_degraded());
        assert!(!spool.is_durable());
        assert_eq!(spool.len(), 2, "collection continues in memory");
        assert_eq!(spool.dropped_total(), 0);
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_retry_after_reserve_release_degrades() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.inject_write_disk_full = 2;
        spool.push(event()).unwrap();
        assert!(spool.is_degraded());
        assert_eq!(spool.reserve_state(), ReserveState::InUse);
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn non_disk_full_error_does_not_touch_the_reserve() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        // A read-only handle fails with EBADF / access denied, not disk-full.
        spool.file.as_mut().unwrap().handle =
            File::open(&spool.file.as_ref().unwrap().path).unwrap();
        spool.push(event()).unwrap();
        assert!(spool.is_degraded());
        assert_eq!(spool.reserve_state(), ReserveState::Armed);
        assert!(reserve_path(&dir).exists());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disk_full_fsync_consumes_reserve_and_retries_once() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        for _ in 0..FSYNC_EVERY - 1 {
            spool.push(event()).unwrap();
        }
        spool.inject_sync_disk_full = 1;
        spool.push(event()).unwrap();
        assert!(!spool.is_degraded());
        assert_eq!(spool.reserve_state(), ReserveState::InUse);
        assert_eq!(spool.fsyncs_total(), 1);

        // Reserve gone: the next disk-full fsync degrades.
        for _ in 0..FSYNC_EVERY - 1 {
            spool.push(event()).unwrap();
        }
        spool.inject_sync_disk_full = 1;
        spool.push(event()).unwrap();
        assert!(spool.is_degraded());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reserve_is_rearmed_after_compaction_when_space_allows() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();
        assert_eq!(spool.reserve_state(), ReserveState::InUse);

        spool.free_space_override = Some(2 * MIB);
        spool.compact();
        assert_eq!(spool.reserve_state(), ReserveState::Armed);
        assert_eq!(std::fs::metadata(reserve_path(&dir)).unwrap().len(), MIB);
        assert_eq!(
            spool.reserve.as_ref().unwrap().consumed_total,
            1,
            "history of consumption is kept"
        );
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rearm_is_skipped_below_twice_the_reserve_size() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();

        spool.free_space_override = Some(2 * MIB - 1);
        spool.compact();
        assert_eq!(spool.reserve_state(), ReserveState::InUse);
        assert!(!reserve_path(&dir).exists());
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn periodic_rearm_is_throttled() {
        let dir = temp_dir();
        let mut spool = spool_with_reserve(&dir, 1);
        spool.inject_write_disk_full = 1;
        spool.push(event()).unwrap();
        spool.free_space_override = Some(10 * MIB);

        // Just attempted: a plain push must not retry yet.
        spool.reserve.as_mut().unwrap().last_attempt = Some(Instant::now());
        spool.push(event()).unwrap();
        assert_eq!(spool.reserve_state(), ReserveState::InUse);

        // Long enough ago: the next push re-arms.
        spool.reserve.as_mut().unwrap().last_attempt =
            Instant::now().checked_sub(RESERVE_REARM_INTERVAL + Duration::from_secs(1));
        spool.push(event()).unwrap();
        assert_eq!(spool.reserve_state(), ReserveState::Armed);
        drop(spool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn free_space_query_reports_something_for_a_real_directory() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            disk_space_bytes(&dir.join("x")).is_some_and(|(free, total)| free > 0 && total >= free)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod seal_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    fn event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        )
    }

    fn journal() -> PathBuf {
        std::env::temp_dir()
            .join(format!("trapd_spool_seal_{}", uuid::Uuid::new_v4()))
            .join("queue.journal")
    }

    /// A clean run with `n` pending events, ended by the shutdown checkpoint.
    fn clean_run(path: &Path, n: usize) {
        let mut spool = Spool::durable_at(path.to_path_buf(), 100);
        for _ in 0..n {
            spool.push(event()).unwrap();
        }
        spool.checkpoint();
    }

    fn state(spool: &mut Spool) -> Option<String> {
        spool
            .take_integrity_finding()
            .map(|f| f.evidence["state"].as_str().unwrap().to_string())
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A single-file journal plus seal exactly as agents up to 0.8.4 left
    /// them on a clean shutdown (seal = length and SHA-256 of the file).
    fn legacy_clean_run(path: &Path, n: u64) {
        use sha2::{Digest as _, Sha256};
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut body = format!("{}\n", journal::JOURNAL_HEADER).into_bytes();
        for seq in 1..=n {
            body.extend_from_slice(&journal::encode(&JournalRecord::new(seq, event())).unwrap());
        }
        std::fs::write(path, &body).unwrap();
        let seal = serde_json::json!({
            "v": 1,
            "bytes": body.len() as u64,
            "records": n,
            "sha256": hex::encode(Sha256::digest(&body)),
        });
        std::fs::write(spool_seal::seal_path(path), seal.to_string()).unwrap();
    }

    #[test]
    fn clean_upgrade_from_a_sealed_legacy_journal_is_not_a_finding() {
        let path = journal();
        legacy_clean_run(&path, 216);
        let mut spool = Spool::durable_at(path.clone(), 1000);
        assert_eq!(spool.len(), 216, "events recovered");
        assert!(spool.take_integrity_finding().is_none());
        assert!(!path.exists(), "legacy journal migrated");
        assert!(!spool_seal::seal_path(&path).exists(), "seal consumed");
        cleanup(&path);
    }

    #[test]
    fn tampered_legacy_journal_is_still_reported_on_upgrade() {
        let path = journal();
        legacy_clean_run(&path, 6);
        let len = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len / 2)
            .unwrap();
        let mut spool = Spool::durable_at(path.clone(), 1000);
        let f = spool.take_integrity_finding().expect("tamper finding");
        assert_eq!(f.evidence["state"], "truncated");
        assert_eq!(f.evidence["expected_records"], 6);
        assert_eq!(f.evidence["recovered_records"], spool.len() as u64);
        assert!(spool.len() < 6);
        cleanup(&path);
    }

    #[test]
    fn untouched_journal_after_clean_shutdown_is_not_a_finding() {
        let path = journal();
        clean_run(&path, 3);
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert_eq!(spool.len(), 3);
        assert!(spool.take_integrity_finding().is_none());
        assert!(
            !spool_seal::seal_path(&path).exists(),
            "seal is consumed on start"
        );
        cleanup(&path);
    }

    #[test]
    fn truncation_while_stopped_is_reported_with_expected_and_found() {
        // The field case: `truncate -s 777 queue.journal` with the agent down.
        let path = journal();
        clean_run(&path, 5);
        let expected = std::fs::metadata(first_segment(&path)).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(first_segment(&path))
            .unwrap()
            .set_len(expected / 2)
            .unwrap();
        let mut spool = Spool::durable_at(path.clone(), 100);
        let f = spool.take_integrity_finding().expect("tamper finding");
        assert_eq!(f.rule_id, spool_seal::SPOOL_TAMPERED_RULE_ID);
        assert_eq!(f.evidence["state"], "truncated");
        assert_eq!(f.evidence["expected_bytes"], expected);
        assert_eq!(f.evidence["found_bytes"], expected / 2);
        assert_eq!(f.evidence["expected_records"], 5);
        assert_eq!(f.evidence["recovered_records"], spool.len() as u64);
        assert!(spool.take_integrity_finding().is_none(), "reported once");
        cleanup(&path);
    }

    #[test]
    fn deleted_and_rewritten_journals_are_reported() {
        let path = journal();
        clean_run(&path, 2);
        std::fs::remove_file(first_segment(&path)).unwrap();
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert_eq!(state(&mut spool).as_deref(), Some("deleted"));
        drop(spool);
        cleanup(&path);

        let path = journal();
        clean_run(&path, 2);
        let mut bytes = std::fs::read(first_segment(&path)).unwrap();
        let last = bytes.len() - 2;
        bytes[last] ^= 0x01;
        std::fs::write(first_segment(&path), bytes).unwrap();
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert_eq!(state(&mut spool).as_deref(), Some("modified"));
        cleanup(&path);
    }

    #[test]
    fn crash_with_torn_tail_and_no_seal_is_not_a_finding() {
        // Unclean end: no checkpoint, so no seal; a torn last record is normal.
        let path = journal();
        {
            let mut spool = Spool::durable_at(path.clone(), 100);
            for _ in 0..3 {
                spool.push(event()).unwrap();
            }
            spool.sync_journal().unwrap();
        }
        let len = std::fs::metadata(first_segment(&path)).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(first_segment(&path))
            .unwrap()
            .set_len(len - 5)
            .unwrap();
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert_eq!(spool.len(), 2);
        assert!(spool.take_integrity_finding().is_none());
        cleanup(&path);
    }

    #[test]
    fn append_after_checkpoint_drops_the_seal_so_a_later_crash_is_not_a_finding() {
        let path = journal();
        let mut spool = Spool::durable_at(path.clone(), 100);
        spool.push(event()).unwrap();
        spool.checkpoint();
        assert!(spool_seal::seal_path(&path).exists());
        // A producer still pushes after the checkpoint, then the process dies
        // mid-append of a further record.
        spool.push(event()).unwrap();
        assert!(!spool_seal::seal_path(&path).exists());
        spool.sync_journal().unwrap();
        drop(spool);
        let len = std::fs::metadata(first_segment(&path)).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(first_segment(&path))
            .unwrap()
            .set_len(len - 5)
            .unwrap();
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert!(spool.take_integrity_finding().is_none());
        cleanup(&path);
    }

    #[test]
    fn restart_cycles_keep_verifying() {
        let path = journal();
        clean_run(&path, 1);
        {
            let mut spool = Spool::durable_at(path.clone(), 100);
            assert!(spool.take_integrity_finding().is_none());
            spool.checkpoint();
        }
        let mut spool = Spool::durable_at(path.clone(), 100);
        assert!(spool.take_integrity_finding().is_none());
        assert_eq!(spool.len(), 1);
        cleanup(&path);
    }
}

#[cfg(test)]
mod perf_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    /// Rough throughput check for the queue's hot path: run with
    /// `cargo test -p trapd-agent --release --bin trapd-agent spool::perf_tests -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn enqueue_select_ack_100k() {
        const N: usize = 100_000;
        let mut spool = Spool::in_memory(N);
        spool.max_events = N;
        spool.max_bytes = u64::MAX;
        let event = AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        );
        let start = Instant::now();
        for _ in 0..N {
            spool.push(event.clone()).unwrap();
        }
        let pushed = start.elapsed();
        let start = Instant::now();
        let mut acked = 0;
        loop {
            let batch = spool.peek_batch(500);
            if batch.is_empty() {
                break;
            }
            let seqs: Vec<u64> = batch.iter().map(|e| e.seq).collect();
            // Fail one entry per batch so retries stay queued behind the head.
            spool.nack(&seqs[..1]);
            acked += spool.ack(&seqs[1..]);
        }
        assert_eq!(acked + spool.len(), N);
        eprintln!(
            "spool perf: push {N} = {pushed:?}, select+ack = {:?}",
            start.elapsed()
        );
    }
}

/// Reproducible durable-spool measurement (AP-0.11). Ignored by default; run:
/// `AP011_DIR=/some/empty/dir cargo test -p trapd-agent --release --bin trapd-agent
/// spool::ap011_bench -- --ignored --nocapture`.
/// Reports throughput (wall time, not CPU utilisation) and bytes written to disk
/// (`/proc/self/io`, Linux only) for an outage (no acks) and a steady state.
#[cfg(test)]
pub(crate) mod ap011_bench {
    use super::*;
    use crate::schema::{EventAction, EventData, ProcessCreateData, Severity};

    fn io_write_bytes() -> u64 {
        std::fs::read_to_string("/proc/self/io")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("write_bytes:"))
                    .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            })
            .unwrap_or(0)
    }

    /// A process record of about 1 kB in the spool. Its pid is `i`.
    pub(crate) fn event(i: usize) -> AgentEvent {
        let data = ProcessCreateData {
            pid: i32::try_from(i).unwrap_or(i32::MAX),
            ppid: 1,
            name: "cc".into(),
            exe: "/usr/bin/cc".into(),
            cmdline: format!(
                "/usr/bin/cc -O2 -c src/file_{i}.c -o build/obj/file_{i}.o -Iinclude {}",
                "x".repeat(300)
            ),
            uid: 1000,
            username: "build".into(),
            ..Default::default()
        };
        AgentEvent::new(
            "bench".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Create,
            Severity::Info,
            EventData::ProcessCreate(data),
        )
    }

    /// An empty spool in `dir`, which this benchmark owns (journal and segments).
    pub(crate) fn fresh(dir: &Path) -> Spool {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        Spool::open_at(
            dir.join("queue.journal"),
            SPOOL_MAX_DURABLE,
            SPOOL_MAX_BYTES,
        )
    }

    #[test]
    #[ignore]
    fn ap011_durable() {
        let dir = std::env::var("AP011_DIR").expect("set AP011_DIR to an empty directory");
        let dir = PathBuf::from(dir).join("ap011-bench");
        const N: usize = 50_000;

        let mut spool = fresh(&dir);
        let written = io_write_bytes();
        let start = Instant::now();
        for i in 0..N {
            let _ = spool.push(event(i));
        }
        let elapsed = start.elapsed();
        eprintln!(
            "AP011 outage push {N}: {elapsed:?} ({:.0} ev/s), retained {}, bytes {}, evicted {}, disk {} MiB",
            N as f64 / elapsed.as_secs_f64(),
            spool.len(),
            spool.bytes(),
            N - spool.len(),
            (io_write_bytes() - written) >> 20
        );

        drop(spool);
        let mut spool = fresh(&dir);
        let written = io_write_bytes();
        let start = Instant::now();
        for round in 0..N / 100 {
            for i in 0..100 {
                let _ = spool.push(event(round * 100 + i));
            }
            let seqs: Vec<u64> = spool.peek_batch(100).iter().map(|e| e.seq).collect();
            spool.ack(&seqs);
        }
        let elapsed = start.elapsed();
        eprintln!(
            "AP011 steady push+ack {N}: {elapsed:?} ({:.0} ev/s), disk {} MiB",
            N as f64 / elapsed.as_secs_f64(),
            (io_write_bytes() - written) >> 20
        );
        drop(spool);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod segment_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    fn event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        )
    }

    fn priority_event() -> AgentEvent {
        let mut e = event();
        e.class = EventClass::Detection;
        e
    }

    fn bulk_event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Fork,
            Severity::Info,
            EventData::Fork(crate::schema::ForkData {
                parent_pid: 1,
                child_pid: 2,
                parent_comm: "a".into(),
                child_comm: "b".into(),
                process_start_time: None,
                parent_start_time: None,
                thread: None,
                suppressed_repeats: None,
            }),
        )
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl Dir {
        fn new() -> Self {
            let d = std::env::temp_dir().join(format!("trapd-seg-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn journal(&self) -> PathBuf {
            self.0.join("queue.journal")
        }
        fn seg_dir(&self) -> PathBuf {
            segments::segment_dir(&self.journal())
        }
        fn segment_files(&self) -> Vec<u32> {
            segments::list_segments(&self.seg_dir()).unwrap()
        }
    }

    /// A durable spool that closes segments after a few records.
    fn small_segments(dir: &Dir, max: usize) -> Spool {
        let mut s = Spool::durable_at(dir.journal(), max);
        // A few records per segment, provenance included.
        s.segment_target = 3072;
        s
    }

    fn reopen(dir: &Dir, max: usize) -> Spool {
        let mut s = Spool::durable_at(dir.journal(), max);
        s.segment_target = 2048;
        s
    }

    /// Forget the hot cache so reads must come from the segments.
    fn cold(s: &mut Spool) {
        s.cache.clear();
        s.cache_bytes = 0;
    }

    fn all_seqs(s: &Spool) -> Vec<u64> {
        s.peek_batch(usize::MAX / 2).iter().map(|e| e.seq).collect()
    }

    #[test]
    fn index_entry_stays_compact() {
        assert!(std::mem::size_of::<IndexEntry>() <= 48);
    }

    #[test]
    fn records_roll_over_into_segments_and_replay_in_order() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        let ids: Vec<_> = (0..60)
            .map(|_| {
                let e = event();
                let id = e.event_id;
                s.push(e).unwrap();
                id
            })
            .collect();
        assert!(dir.segment_files().len() > 3, "expected several segments");
        cold(&mut s);
        let read: Vec<_> = s
            .peek_batch(1000)
            .into_iter()
            .map(|e| e.event.event_id)
            .collect();
        assert_eq!(read, ids, "cold reads come back from disk in order");
        s.checkpoint();
        drop(s);
        let s = reopen(&dir, 1000);
        assert_eq!(s.len(), 60);
        assert_eq!(s.corrupt_records(), 0);
        let read: Vec<_> = s
            .peek_batch(1000)
            .into_iter()
            .map(|e| e.event.event_id)
            .collect();
        assert_eq!(read, ids);
    }

    #[test]
    fn acknowledged_records_are_not_resurrected() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        let seqs: Vec<u64> = (0..60).map(|_| s.push(event()).unwrap()).collect();
        // Every third event, spread over all segments.
        let acked: Vec<u64> = seqs.iter().copied().step_by(3).collect();
        assert_eq!(s.ack(&acked), acked.len());
        // Retry state survives too.
        s.nack(&[seqs[1]]);
        s.checkpoint();
        drop(s);
        let s = reopen(&dir, 1000);
        let left: Vec<u64> = s.index.iter().map(|e| e.seq).collect();
        assert_eq!(left.len(), 60 - acked.len());
        assert!(left.iter().all(|q| !acked.contains(q)));
        let retried = s.index.iter().find(|e| e.seq == seqs[1]).unwrap();
        assert_eq!(retried.attempts, 1);
    }

    #[test]
    fn a_fully_acknowledged_segment_is_deleted() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        let seqs: Vec<u64> = (0..60).map(|_| s.push(event()).unwrap()).collect();
        let first = dir.segment_files()[0];
        let in_first: Vec<u64> = s
            .index
            .iter()
            .filter(|e| e.seg == first)
            .map(|e| e.seq)
            .collect();
        assert!(!in_first.is_empty());
        s.ack(&in_first);
        assert!(
            !dir.segment_files().contains(&first),
            "drained segment unlinked"
        );
        assert!(!segments::sidecar_path(&dir.seg_dir(), first).exists());
        s.ack(&seqs);
        assert_eq!(s.len(), 0);
        assert_eq!(
            dir.segment_files().len(),
            1,
            "only the active segment remains"
        );
    }

    #[test]
    fn a_mostly_dead_segment_is_compacted_and_stays_readable() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        for _ in 0..60 {
            s.push(event()).unwrap();
        }
        let first = dir.segment_files()[0];
        let in_first: Vec<u64> = s
            .index
            .iter()
            .filter(|e| e.seg == first)
            .map(|e| e.seq)
            .collect();
        assert!(in_first.len() >= 4);
        let keep = in_first[in_first.len() / 2];
        let gone: Vec<u64> = in_first.iter().copied().filter(|&q| q != keep).collect();
        s.ack(&gone);
        let path = segments::segment_path(&dir.seg_dir(), first);
        let before = std::fs::metadata(&path).unwrap().len();
        assert!(s.compact());
        let after = std::fs::metadata(&path).unwrap().len();
        assert!(after < before / 2, "rewritten: {before} -> {after}");
        assert!(!segments::sidecar_path(&dir.seg_dir(), first).exists());
        cold(&mut s);
        let seqs = all_seqs(&s);
        assert!(seqs.contains(&keep));
        assert_eq!(s.corrupt_records(), 0);
        s.checkpoint();
        drop(s);
        let s = reopen(&dir, 1000);
        assert_eq!(s.len(), 60 - gone.len());
        assert!(all_seqs(&s).contains(&keep));
        assert_eq!(s.corrupt_records(), 0);
    }

    #[test]
    fn a_torn_tail_in_the_active_segment_is_trimmed_not_corruption() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        for _ in 0..30 {
            s.push(event()).unwrap();
        }
        s.sync_journal().unwrap();
        drop(s);
        let last = *dir.segment_files().last().unwrap();
        let path = segments::segment_path(&dir.seg_dir(), last);
        let len = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 7)
            .unwrap();
        let mut s = reopen(&dir, 1000);
        assert_eq!(s.len(), 29);
        assert_eq!(s.corrupt_records(), 0);
        // Appends continue behind the trimmed tail.
        s.push(event()).unwrap();
        s.sync_journal().unwrap();
        drop(s);
        let s = reopen(&dir, 1000);
        assert_eq!(s.len(), 30);
        assert_eq!(s.corrupt_records(), 0);
    }

    #[test]
    fn a_checksum_error_in_a_middle_segment_loses_only_that_record() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        for _ in 0..60 {
            s.push(event()).unwrap();
        }
        s.sync_journal().unwrap();
        drop(s);
        let ids = dir.segment_files();
        assert!(ids.len() >= 3);
        let path = segments::segment_path(&dir.seg_dir(), ids[1]);
        let mut bytes = std::fs::read(&path).unwrap();
        // Flip a byte in the payload of the first record (after header + blank).
        let header = segment_header().len();
        bytes[header + 40] ^= 0x01;
        std::fs::write(&path, bytes).unwrap();
        let mut s = reopen(&dir, 1000);
        assert_eq!(s.corrupt_records(), 1);
        assert_eq!(s.len(), 59);
        cold(&mut s);
        assert_eq!(all_seqs(&s).len(), 59, "every other record reads back");
    }

    #[test]
    fn eviction_prefers_bulk_and_survives_a_restart() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 20);
        let mut keep = Vec::new();
        for i in 0..20 {
            if i % 2 == 0 {
                keep.push(s.push(event()).unwrap());
            } else {
                s.push(bulk_event()).unwrap();
            }
        }
        for _ in 0..10 {
            keep.push(s.push(event()).unwrap());
        }
        assert_eq!(s.len(), 20);
        assert_eq!(s.dropped_total(), 10);
        keep.sort_unstable();
        assert_eq!(all_seqs(&s), keep, "all bulk events went first");
        s.checkpoint();
        drop(s);
        let s = reopen(&dir, 20);
        assert_eq!(all_seqs(&s), keep);
    }

    #[test]
    fn the_byte_cap_bounds_the_queue() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 10_000).with_max_bytes(8 * 1024);
        for _ in 0..200 {
            s.push(event()).unwrap();
        }
        assert!(s.bytes() <= 8 * 1024);
        assert!(s.dropped_total() > 0);
        assert_eq!(s.floor_evictions(), 0);
        // Drained segments are reclaimed, so the files stay near the cap.
        assert!(s.disk_bytes() <= 8 * 1024 + 2 * 2048 + 1024);
    }

    #[test]
    fn the_disk_floor_shrinks_the_queue_and_counts_evictions() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 10_000);
        for _ in 0..50 {
            s.push(event()).unwrap();
        }
        let before = s.bytes();
        // 100 MB filesystem, floor 10 MB, and 4 KiB less than that free.
        s.free_space_override = Some(10_000_000 - 4096);
        s.total_space_override = Some(100_000_000);
        s.refresh_disk_cap();
        s.push(event()).unwrap();
        assert!(s.floor_evictions() > 0);
        assert!(s.bytes() + 4096 <= before + 1024);
        assert!(s.bytes() <= s.disk_cap);
    }

    #[test]
    fn degraded_spool_keeps_events_in_bounded_memory_and_persists_them_later() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 10_000).with_max_bytes(64 * 1024);
        s.push(event()).unwrap();
        s.inject_write_disk_full = 1;
        s.push(event()).unwrap();
        assert!(s.is_degraded());
        s.volatile_cap = Some((5, u64::MAX));
        for _ in 0..20 {
            s.push(event()).unwrap();
        }
        assert_eq!(s.volatile.len(), 5, "memory fallback is bounded");
        assert_eq!(s.len(), 6);
        s.last_storage_retry = None;
        assert!(s.compact(), "storage came back");
        assert!(!s.is_degraded());
        assert!(s.volatile.is_empty());
        s.checkpoint();
        drop(s);
        let s = reopen(&dir, 10_000);
        assert_eq!(s.len(), 6);
    }

    #[test]
    fn tampering_with_a_closed_segment_or_sidecar_is_reported() {
        for target in ["segment", "sidecar"] {
            let dir = Dir::new();
            let mut s = small_segments(&dir, 1000);
            let seqs: Vec<u64> = (0..40).map(|_| s.push(event()).unwrap()).collect();
            s.ack(&seqs[..1]);
            s.checkpoint();
            drop(s);
            let first = dir.segment_files()[0];
            let path = if target == "segment" {
                segments::segment_path(&dir.seg_dir(), first)
            } else {
                segments::sidecar_path(&dir.seg_dir(), first)
            };
            assert!(path.exists(), "{target} exists");
            let mut bytes = std::fs::read(&path).unwrap();
            let at = bytes.len() / 2;
            bytes[at] ^= 0x01;
            std::fs::write(&path, bytes).unwrap();
            let mut s = reopen(&dir, 1000);
            let finding = s.take_integrity_finding().expect(target);
            assert_eq!(finding.evidence["state"], "modified");
        }
    }

    #[test]
    fn a_complete_record_missing_its_newline_is_repaired_not_glued() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        for _ in 0..3 {
            s.push(event()).unwrap();
        }
        drop(s);
        let seg = first_segment(&dir.journal());
        let len = std::fs::metadata(&seg).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&seg)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 3, "the complete record is kept");
        assert_eq!(
            std::fs::metadata(&seg).unwrap().len(),
            len,
            "newline restored"
        );
        let batch = s.peek_batch(10);
        assert_eq!(batch.len(), 3, "every record readable at its offset");
        s.push(event()).unwrap();
        drop(s);
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 4, "the next append is not glued onto it");
        assert_eq!(s.corrupt_records(), 0);
    }

    #[test]
    fn a_fully_acked_active_segment_stays_acked_after_restart() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        let seqs: Vec<u64> = (0..3).map(|_| s.push(event()).unwrap()).collect();
        assert_eq!(s.ack(&seqs), 3);
        s.checkpoint();
        drop(s);
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(
            s.len(),
            0,
            "acked events of the active segment are not redelivered"
        );
    }

    #[test]
    fn retry_counters_are_counted_and_folded_back_into_the_segment() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        let seqs: Vec<u64> = (0..20).map(|_| s.push(event()).unwrap()).collect();
        let seg_id = *s.segments.keys().next().unwrap();
        let sidecar = segments::sidecar_path(&dir.seg_dir(), seg_id);
        // A long outage: every flush nacks the whole backlog.
        let mut peak = 0;
        for _ in 0..400 {
            s.nack(&seqs);
            s.flush_tombstones_now();
            let on_disk = std::fs::metadata(&sidecar).map_or(0, |m| m.len());
            assert_eq!(
                s.disk_bytes(),
                s.segments
                    .values()
                    .map(|g| g.file_bytes + g.sidecar_bytes)
                    .sum::<u64>()
            );
            assert!(
                s.disk_bytes() >= on_disk,
                "sidecar counted in the byte budget"
            );
            peak = peak.max(on_disk);
            s.compact();
        }
        let final_sidecars: u64 = s.segments.values().map(|g| g.sidecar_bytes).sum();
        assert!(
            final_sidecars <= SIDECAR_REWRITE_MIN + 64 * 1024,
            "retry log reclaimed (peak {peak} B, now {final_sidecars} B)"
        );
        let attempts = s.index.iter().map(|e| e.attempts).max().unwrap();
        drop(s);
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 20);
        assert_eq!(s.index.iter().map(|e| e.attempts).max().unwrap(), attempts);
    }

    #[test]
    fn a_legacy_journal_is_migrated_and_removed() {
        let dir = Dir::new();
        let mut body = format!("{}\n", journal::JOURNAL_HEADER).into_bytes();
        let mut ids = Vec::new();
        for seq in 1..=5u64 {
            let e = event();
            ids.push(e.event_id);
            let mut rec = JournalRecord::new(seq, e);
            rec.attempts = u32::from(seq == 2);
            body.extend_from_slice(&journal::encode(&rec).unwrap());
        }
        std::fs::write(dir.journal(), &body).unwrap();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 5);
        assert!(s.is_durable());
        assert!(
            !dir.journal().exists(),
            "legacy file removed after migration"
        );
        assert_eq!(dir.segment_files().len(), 1);
        let next = s.push(event()).unwrap();
        assert_eq!(next, 6, "sequence continues past migrated records");
        drop(s);
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 6);
        assert_eq!(s.index.iter().find(|e| e.seq == 2).unwrap().attempts, 1);
        let batch = s.peek_batch_at(10, Instant::now() + Duration::from_secs(3600));
        let retried = batch.iter().find(|e| e.seq == 2).unwrap();
        assert!(
            retried.not_before.is_some(),
            "backoff resumes after restart"
        );
        assert!(batch
            .iter()
            .all(|e| e.bytes > 0 && e.not_before.is_none() == (e.seq != 2)));
        let read: Vec<_> = s
            .peek_batch_at(10, Instant::now() + Duration::from_secs(3600))
            .into_iter()
            .take(5)
            .map(|e| e.event.event_id)
            .collect();
        assert_eq!(read, ids);
    }

    #[test]
    fn priority_events_on_disk_are_selected_first() {
        let dir = Dir::new();
        let mut s = small_segments(&dir, 1000);
        for _ in 0..30 {
            s.push(bulk_event()).unwrap();
        }
        let p = s.push(priority_event()).unwrap();
        cold(&mut s);
        // The batch is returned in queue order; the priority event made it in
        // although 30 bulk events were queued ahead of it.
        let batch = s.peek_batch(4);
        assert_eq!(batch.len(), 4);
        assert!(batch.iter().any(|e| e.seq == p));
    }
}

#[cfg(test)]
mod alloc_tests {
    //! Heap cost of queued entries, measured with a per-thread counting
    //! allocator so parallel tests do not disturb the numbers.
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct Counting;

    thread_local! {
        static LIVE: Cell<i64> = const { Cell::new(0) };
    }

    fn add(delta: i64) {
        let _ = LIVE.try_with(|c| c.set(c.get() + delta));
    }

    // SAFETY: forwards to the system allocator unchanged; only counts.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            add(l.size() as i64);
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            add(-(l.size() as i64));
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            add(l.size() as i64);
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            add(n as i64 - l.size() as i64);
            unsafe { System.realloc(p, l, n) }
        }
    }

    #[global_allocator]
    static ALLOC: Counting = Counting;

    fn live() -> i64 {
        LIVE.with(|c| c.get())
    }

    fn event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        )
    }

    #[test]
    fn queued_entries_heap_stays_bounded_and_is_returned_after_drain() {
        const N: usize = 50_000;
        let dir = std::env::temp_dir().join(format!("trapd_spool_alloc_{}", uuid::Uuid::new_v4()));
        let path = dir.join("queue.journal");
        let mut spool = Spool::durable_at(path, N * 2);
        spool.max_bytes = u64::MAX;
        spool.disk_cap = u64::MAX;
        let base = live();
        for _ in 0..N {
            spool.push(event()).unwrap();
        }
        assert_eq!(spool.len(), N);
        let full = live() - base;
        eprintln!(
            "index cap {} ({} B), cache {} entries / {} B est. heap, segments {}, receipt {} validation {}",
            spool.index.capacity(),
            spool.index.capacity() * std::mem::size_of::<IndexEntry>(),
            spool.cache.len(),
            spool.cache_bytes,
            spool.segments.len(),
            spool.receipt_ids.capacity(),
            spool.validation.capacity(),
        );
        let per_entry = full / N as i64;
        eprintln!("spool heap: {full} B for {N} entries, {per_entry} B/entry");
        // Index (48 B, VecDeque doubling) plus a cache bounded in heap terms.
        assert!(
            full <= (CACHE_MAX_BYTES as i64 * 3 / 2) + N as i64 * 96,
            "spool heap {full} B for {N} entries ({per_entry} B/entry)"
        );
        let mut peak = 0i64;
        let mut rounds = 0u32;
        while spool.len() > 0 {
            let later = Instant::now() + Duration::from_secs(30 * 24 * 3600);
            let batch = spool.peek_batch_at(500, later);
            let seqs: Vec<u64> = batch.iter().map(|e| e.seq).collect();
            peak = peak.max(live() - base);
            drop(batch);
            // Fail one per batch so drained segments keep stragglers and the
            // compaction path runs, as under a flaky backend.
            spool.nack(&seqs[..1]);
            spool.ack(&seqs[1..]);
            rounds += 1;
            if rounds.is_multiple_of(20) {
                spool.compact();
            }
            peak = peak.max(live() - base);
            if seqs.len() == 1 {
                spool.ack(&seqs);
            }
        }
        eprintln!("spool heap peak during drain: {peak} B");
        assert!(
            peak <= full + 4 * 1024 * 1024,
            "drain peak {peak} B exceeds the backlog footprint {full} B"
        );
        let after = live() - base;
        eprintln!("spool heap after drain: {after} B");
        assert!(
            after < 1024 * 1024,
            "drained spool still holds {after} B of heap"
        );
        drop(spool);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Spool format version and provenance across update and rollback
/// (B-0027 D3, TRAPD-Agent#411).
#[cfg(test)]
mod version_tests {
    use super::*;
    use crate::schema::{EventAction, EventData, Severity};

    fn event() -> AgentEvent {
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Process,
            EventAction::Exec,
            Severity::Info,
            EventData::ProcessExec(Box::default()),
        )
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl Dir {
        fn new() -> Self {
            let d = std::env::temp_dir().join(format!("trapd-ver-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn journal(&self) -> PathBuf {
            self.0.join("queue.journal")
        }
        fn seg_dir(&self) -> PathBuf {
            segments::segment_dir(&self.journal())
        }
    }

    /// The payload JSON of a framed record line.
    fn payload_of(line: &[u8]) -> serde_json::Value {
        match journal::decode_frame(line, true) {
            journal::FrameOutcome::Payload(p) => serde_json::from_slice(p).unwrap(),
            other => panic!("not a record: {other:?}"),
        }
    }

    /// A record line as a newer build would write it: same event, higher
    /// record version, and a provenance naming that build.
    fn newer_line(seq: u64) -> Vec<u8> {
        let mut rec = JournalRecord::new(seq, event());
        rec.prov = Some(journal::Provenance {
            build: "trapd-agent/99.0.0".into(),
            schema: "ocsf-9.9.9+ext2".into(),
            config: Some("cfg-7".into()),
        });
        let encoded = journal::encode(&rec).unwrap();
        let mut value = payload_of(&encoded[..encoded.len() - 1]);
        value["v"] = (journal::RECORD_VERSION + 1).into();
        journal::encode_frame(&serde_json::to_vec(&value).unwrap())
    }

    /// Write segment `id` as the newer build would, with records `seqs`.
    fn write_newer_segment(dir: &Dir, id: u32, seqs: std::ops::RangeInclusive<u64>) -> Vec<u8> {
        let mut bytes = segment_header().into_bytes();
        for seq in seqs {
            bytes.extend(newer_line(seq));
        }
        std::fs::write(segments::segment_path(&dir.seg_dir(), id), &bytes).unwrap();
        bytes
    }

    /// What a later build that reads every version finds on disk: the
    /// `(seq, v)` of every record not tombstoned in its sidecar, in file
    /// order. Panics on anything that is not an intact record.
    fn everything_on_disk(dir: &Dir) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for id in segments::list_segments(&dir.seg_dir()).unwrap() {
            let removed =
                segments::read_sidecar(&segments::sidecar_path(&dir.seg_dir(), id)).removed;
            let bytes = std::fs::read(segments::segment_path(&dir.seg_dir(), id)).unwrap();
            for line in bytes.split(|&b| b == b'\n') {
                if line.is_empty() || journal::header_version(line).is_some() {
                    continue;
                }
                let value = payload_of(line);
                let seq = value["seq"].as_u64().unwrap();
                if !removed.contains(&seq) {
                    out.push((seq, value["v"].as_u64().unwrap()));
                }
            }
        }
        out
    }

    #[test]
    fn update_rollback_update_with_a_full_spool_loses_no_event() {
        let dir = Dir::new();
        // This build fills the spool close to its budget.
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.segment_target = 2048;
        for _ in 0..40 {
            s.push(event()).unwrap();
        }
        let before = s.len();
        let last_old = s.next_seq - 1;
        drop(s);

        // Update: the newer build appends its own records in a new segment.
        let newest = *segments::list_segments(&dir.seg_dir())
            .unwrap()
            .last()
            .unwrap();
        let newer_seqs = last_old + 1..=last_old + 10;
        let newer_bytes = write_newer_segment(&dir, newest + 1, newer_seqs.clone());

        // Rollback: this build again. It keeps its own records, holds the
        // newer ones and counts them, without counting them as lost.
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.segment_target = 2048;
        assert_eq!(s.len(), before, "own records are all readable");
        assert_eq!(s.held_records(), 10, "newer records are counted as held");
        assert_eq!(s.dropped_total(), 0, "held is not lost");
        assert_eq!(s.corrupt_records(), 0, "held is not corruption");
        // New records continue after the newer build's sequence numbers.
        let first_new = s.push(event()).unwrap();
        assert!(
            first_new > *newer_seqs.end(),
            "{first_new} reuses a newer seq"
        );
        for _ in 0..19 {
            s.push(event()).unwrap();
        }
        // Delivering some of this build's records must not touch the held file.
        let delivered: Vec<u64> = s.peek_batch(15).iter().map(|e| e.seq).collect();
        assert_eq!(s.ack(&delivered), 15);
        assert!(s.compact());
        drop(s);
        assert_eq!(
            std::fs::read(segments::segment_path(&dir.seg_dir(), newest + 1)).unwrap(),
            newer_bytes,
            "the held segment is byte-identical"
        );

        // Update again: everything not delivered is still there, in order,
        // each sequence number exactly once.
        let found = everything_on_disk(&dir);
        let seqs: Vec<u64> = found.iter().map(|&(seq, _)| seq).collect();
        let mut sorted = seqs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), seqs.len(), "no duplicate sequence numbers");
        let expected: Vec<u64> = (1..=last_old + 10)
            .chain(first_new..first_new + 20)
            .filter(|seq| !delivered.contains(seq))
            .collect();
        assert_eq!(sorted, expected, "no event lost");
        let held: Vec<u64> = found
            .iter()
            .filter(|&&(_, v)| v > u64::from(journal::RECORD_VERSION))
            .map(|&(seq, _)| seq)
            .collect();
        assert_eq!(held, newer_seqs.collect::<Vec<_>>());

        // A second restart of the rolled-back build is stable.
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.held_records(), 10);
        assert_eq!(s.len(), before + 20 - 15);
    }

    #[test]
    fn a_segment_with_a_newer_header_is_kept_whole_and_unread() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        let path = segments::segment_path(&dir.seg_dir(), 9);
        // A layout this build does not know, possibly not even line-framed.
        let bytes = b"TRAPD-SPOOL v2\n\x00\x01binary\n".to_vec();
        std::fs::write(&path, &bytes).unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 1);
        assert_eq!(s.held_records(), 1);
        assert_eq!(s.corrupt_records(), 0, "a newer format is not corruption");
        let seq = s.push(event()).unwrap();
        let all: Vec<u64> = s.peek_batch(10).iter().map(|e| e.seq).collect();
        s.ack(&all);
        assert!(s.compact());
        drop(s);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "never appended to or rewritten"
        );
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.held_records(), 1);
        assert!(s.len() == 0 && seq > 1);
    }

    #[test]
    fn an_unknown_event_class_is_held_not_misread() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        let encoded = journal::encode(&JournalRecord::new(5, event())).unwrap();
        let mut value = payload_of(&encoded[..encoded.len() - 1]);
        value["data_kind"] = "FutureClass".into();
        let mut bytes = segment_header().into_bytes();
        bytes.extend(journal::encode_frame(&serde_json::to_vec(&value).unwrap()));
        std::fs::write(segments::segment_path(&dir.seg_dir(), 2), &bytes).unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 1, "not decoded as some other class");
        assert_eq!(s.held_records(), 1);
        assert_eq!(s.corrupt_records(), 0);
        assert!(s.push(event()).unwrap() > 5);
    }

    #[test]
    fn held_records_count_against_the_budget_and_are_evicted_first_counted() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        let newer = write_newer_segment(&dir, 2, 2..=40);
        let path = segments::segment_path(&dir.seg_dir(), 2);

        // Budget fits this build's record but not the held ones on top.
        let s = Spool::open_at(dir.journal(), 1000, newer.len() as u64 / 2);
        assert_eq!(s.held_records(), 0, "held records gave way first");
        assert_eq!(s.dropped_total(), 39, "and every one is counted");
        assert_eq!(s.len(), 1, "this build's record is kept");
        assert!(!path.exists(), "the evicted segment is reclaimed");

        // Within budget nothing is evicted.
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        write_newer_segment(&dir, 2, 2..=40);
        let s = Spool::open_at(dir.journal(), 1000, SPOOL_MAX_BYTES);
        assert_eq!((s.held_records(), s.dropped_total()), (39, 0));
    }

    #[test]
    fn a_mixed_segment_is_neither_rewritten_nor_reaped_while_it_holds_records() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        for _ in 0..3 {
            s.push(event()).unwrap();
        }
        drop(s);
        // The newer build appended to the same segment.
        let seg = first_segment(&dir.journal());
        let mut bytes = std::fs::read(&seg).unwrap();
        bytes.extend(newer_line(4));
        std::fs::write(&seg, &bytes).unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!((s.len(), s.held_records()), (3, 1));
        s.ack(&[1, 2, 3]);
        assert!(s.compact());
        drop(s);
        assert_eq!(std::fs::read(&seg).unwrap(), bytes);
        assert_eq!(everything_on_disk(&dir), vec![(4, 2)]);
    }

    #[test]
    fn evicting_held_records_of_a_mixed_segment_removes_them_from_disk() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        for _ in 0..3 {
            s.push(event()).unwrap();
        }
        drop(s);
        let seg = first_segment(&dir.journal());
        let mut bytes = std::fs::read(&seg).unwrap();
        for seq in 4..=40 {
            bytes.extend(newer_line(seq));
        }
        std::fs::write(&seg, &bytes).unwrap();

        let s = Spool::open_at(dir.journal(), 1000, bytes.len() as u64 / 2);
        assert_eq!((s.len(), s.held_records(), s.dropped_total()), (3, 0, 37));
        drop(s);
        let on_disk = everything_on_disk(&dir);
        assert_eq!(
            on_disk,
            vec![(1, 1), (2, 1), (3, 1)],
            "held records are gone"
        );
        // Not counted again on the next start.
        let s = Spool::open_at(dir.journal(), 1000, bytes.len() as u64 / 2);
        assert_eq!((s.len(), s.held_records(), s.dropped_total()), (3, 0, 0));
    }

    #[test]
    fn held_records_the_newer_build_already_acked_are_not_held() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        write_newer_segment(&dir, 2, 2..=5);
        segments::append_sidecar(
            &segments::sidecar_path(&dir.seg_dir(), 2),
            &[segments::SidecarRecord::Removed(vec![2, 3])],
        )
        .unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.held_records(), 2, "only seqs 4 and 5 are pending");
        assert!(s.push(event()).unwrap() > 5, "acked seqs stay reserved");
    }

    #[test]
    fn sequence_numbers_in_a_newer_format_segment_are_reserved() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        let bytes = b"TRAPD-SPOOL v2\n{\"seq\":70,\"x\":1}\n\x00\x01\n{\"seq\":90}".to_vec();
        std::fs::write(segments::segment_path(&dir.seg_dir(), 9), &bytes).unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.held_records(), 1);
        assert!(
            s.push(event()).unwrap() > 90,
            "never reuses a newer build's seq"
        );
    }

    #[test]
    fn a_readable_unterminated_tail_in_a_held_segment_stays_deliverable() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        // Newer record, then a readable one cut off before its newline.
        let mut bytes = segment_header().into_bytes();
        bytes.extend(newer_line(2));
        let tail = journal::encode(&JournalRecord::new(3, event())).unwrap();
        bytes.extend(&tail[..tail.len() - 1]);
        let path = segments::segment_path(&dir.seg_dir(), 2);
        std::fs::write(&path, &bytes).unwrap();

        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!((s.len(), s.held_records()), (2, 1));
        let batch: Vec<u64> = s.peek_batch(10).iter().map(|e| e.seq).collect();
        assert_eq!(batch, vec![1, 3], "the tail record is readable");
        assert_eq!(s.corrupt_records(), 0);
        let mut expected = bytes.clone();
        expected.push(b'\n');
        assert_eq!(
            std::fs::read(&path).unwrap(),
            expected,
            "only the newline was added"
        );
    }

    #[test]
    fn the_disk_floor_does_not_treat_held_bytes_as_reclaimable() {
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.push(event()).unwrap();
        drop(s);
        write_newer_segment(&dir, 2, 2..=40);
        let mut s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.held_records(), 39);
        // Free space exactly at the floor: the queue may keep what it has.
        s.free_space_override = Some(10_000_000);
        s.total_space_override = Some(100_000_000);
        s.refresh_disk_cap();
        assert!(s.disk_cap >= s.bytes() + s.held_bytes);
        s.evict_held();
        assert_eq!(s.held_records(), 39, "nothing held was evicted");
        assert_eq!(s.dropped_total(), 0);
    }

    #[test]
    fn provenance_is_captured_and_survives_restart_and_rewrite() {
        let dir = Dir::new();
        // A record of a build before provenance existed.
        let mut bytes = segment_header().into_bytes();
        bytes.extend(journal::encode(&JournalRecord::new(1, event())).unwrap());
        create_private_dir(&dir.seg_dir()).unwrap();
        std::fs::write(segments::segment_path(&dir.seg_dir(), 1), &bytes).unwrap();
        // And one of an older build that had it.
        let mut older = JournalRecord::new(2, event());
        let old_prov = journal::Provenance {
            build: "trapd-agent/0.8.4".into(),
            schema: "ocsf-1.9.0+ext1".into(),
            config: Some("rev-3".into()),
        };
        older.prov = Some(old_prov.clone());
        let mut bytes = segment_header().into_bytes();
        bytes.extend(journal::encode(&older).unwrap());
        std::fs::write(segments::segment_path(&dir.seg_dir(), 2), &bytes).unwrap();

        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.segment_target = 2048;
        let own = s.push(event()).unwrap();
        assert_eq!(s.provenance(1), None, "none is invented");
        assert_eq!(s.provenance(2), Some(&old_prov));
        assert_eq!(s.provenance(own), Some(&journal::Provenance::current()));
        drop(s);

        // Rewrite every segment: provenance is the capture-time one, never
        // the rewriting build's.
        let mut s = Spool::durable_at(dir.journal(), 1000);
        for id in s.segments.keys().copied().collect::<Vec<_>>() {
            if Some(id) != s.file.as_ref().map(|f| f.id) {
                s.rewrite_segment(id).unwrap();
            }
        }
        drop(s);
        let s = Spool::durable_at(dir.journal(), 1000);
        assert_eq!(s.len(), 3);
        assert_eq!(s.provenance(1), None);
        assert_eq!(s.provenance(2), Some(&old_prov));
        assert_eq!(s.provenance(own), Some(&journal::Provenance::current()));
    }

    #[test]
    fn the_wire_event_does_not_carry_spool_provenance() {
        // Provenance stays local until the backend contract carries it
        // (B-0027 compat gate); the delivered event is unchanged.
        let dir = Dir::new();
        let mut s = Spool::durable_at(dir.journal(), 1000);
        let e = event();
        let expected = serde_json::to_vec(&e).unwrap();
        s.push(e).unwrap();
        drop(s);
        let mut s = Spool::durable_at(dir.journal(), 1000);
        s.cache.clear();
        let batch = s.peek_batch(1);
        assert_eq!(serde_json::to_vec(&batch[0].event).unwrap(), expected);
    }
}
