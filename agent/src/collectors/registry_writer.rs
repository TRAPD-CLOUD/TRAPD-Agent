//! Registry writer attribution and short-lived changes: the pure core.
//!
//! `registry_watch.rs` finds changes by snapshot and diff. That cannot name
//! the process that wrote a value, and it never sees a value that is set and
//! removed between two snapshots. A user-mode ETW session on
//! `Microsoft-Windows-Kernel-Registry` (`windows/regwriter.rs`) closes both
//! gaps. This module holds everything that does not need Windows:
//!
//! * [`parse_key_open`], [`parse_value_set`], [`parse_value_delete`] read the
//!   raw event payloads, so the hot path never pays for TDH decoding;
//! * [`Tracker`] follows key objects to their names, keeps only keys on the
//!   way to or inside the watch table, and turns a value write on a watched
//!   value into a [`WriteOp`] with the writer's process identity;
//! * [`WriterHub`] is the bounded, rate-limited queue between the ETW thread
//!   and the snapshot poll;
//! * [`plan_with_writers`] reconciles the queue with the snapshot diff: the
//!   diff event of a change gains the writer, and writes the diff cannot see
//!   become events of their own. One event per change.
//!
//! # What is verified and what is not
//!
//! Checked against the published provider manifest (Windows 10 builds 10240,
//! 17134 and 18990, identical for this provider): the provider GUID, the
//! keyword masks, the event ids and the field order of the templates used
//! here. Windows 11 and Server manifests were not compared.
//!
//! Not field-verified on a Windows host (a wrong assumption costs the
//! attribution or the short-lived event, the snapshot diff still reports the
//! change):
//!
//! * `EVENT_HEADER.ProcessId` of events 5 and 6 is the process that issued
//!   the write;
//! * `KeyObject` is stable from the open that returned it until the handle is
//!   closed, and every successful open or create of a key is logged as event
//!   1 or 2, so a reused address is always seen again before it is used;
//! * `RelativeName` is the name the caller passed: absolute
//!   (`\REGISTRY\...`) when `BaseObject` is null, otherwise relative to the
//!   key behind `BaseObject`; it may name a symbolic link
//!   (`CurrentControlSet`, `Software\Classes`) instead of its target;
//! * whether `BaseName` (events 1, 2) and `KeyName` (events 5, 6) are filled.
//!   Both are used when they hold an absolute name and ignored otherwise;
//! * `Status` is an `NTSTATUS` and `0` means success;
//! * `CapturedData` holds the first `CapturedDataSize` bytes of the value.
//! * pointer fields are 4 bytes when the header carries
//!   `EVENT_HEADER_FLAG_32_BIT_HEADER` and 8 bytes otherwise;
//! * `ControlTrace(EVENT_TRACE_CONTROL_FLUSH)` on the real-time session
//!   delivers its buffered events within the settle time the poll waits;
//!   if not, writes arrive up to the session's one-second flush timer late
//!   and their change is reported without a writer (never twice);
//! * Kernel-Process events 1 and 2 arrive on this second session with the
//!   same `ProcessID` / `CreateTime` fields the main session decodes;
//! * the event volume and CPU cost of the open/create keywords on a busy
//!   host. This is the reason for the loss shed and the config switch.
//!
//! Known gap by design: a key opened before the session started has no name
//! here. A process that kept such a handle (a shell that was already running
//! with its `HKCU` open) writes through a base the tracker cannot resolve;
//! those opens are counted as `unresolved_base` and the write falls back to
//! the snapshot diff without a writer. The manifest has no rundown event for
//! open keys.

// Consumed only by the Windows collector; tests cover it on every platform.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use super::etw_map::RateGate;
use super::registry_watch::{
    category_for_path, diff, escaped_value_name, render_value, snapshot_value_name, storm_event,
    truncate_value, valid_sid, Change, Comparable, EntryKey, Scope, Shape, Snapshot, Spec,
    StormGate, Unread,
};
use crate::schema::{EventAction, RegistryEventData};

/// Target of the reconciliation's debug lines: `RUST_LOG=info,trapd::registry_writer=debug`
/// shows why each write did or did not become an event. They name keys,
/// values and writers, never the written data.
const LOG: &str = "trapd::registry_writer";

/// Microsoft-Windows-Kernel-Registry.
pub const KERNEL_REGISTRY: u128 = 0x70eb4f03_c1de_4f73_a051_33d13d5413bd;
/// `SetValueKey` (0x100), `DeleteValueKey` (0x200), `CreateKey` (0x1000) and
/// `OpenKey` (0x2000), from the provider manifest. `CloseKey` is left out on
/// purpose: it would double the event volume, and a reused key object is
/// corrected by the open that returns it (see the module notes). Not
/// field-verified on a Windows host: a wrong mask yields no events and the
/// sensor reports no writers, never wrong ones.
pub const KERNEL_REGISTRY_KEYWORDS: u64 = 0x100 | 0x200 | 0x1000 | 0x2000;
/// Kernel-Process `WINEVENT_KEYWORD_PROCESS`: starts and stops only, so the
/// writer of a value can be named after it has exited.
pub const PROCESS_LIFETIME_KEYWORDS: u64 = 0x10;

pub const EVENT_CREATE_KEY: u16 = 1;
pub const EVENT_OPEN_KEY: u16 = 2;
pub const EVENT_SET_VALUE: u16 = 5;
pub const EVENT_DELETE_VALUE: u16 = 6;

/// Key objects followed at once. Cleared when full: attribution through
/// handles opened before the clear is lost until they are opened again.
pub const MAX_KEY_OBJECTS: usize = 8192;
/// Addresses of keys known to be irrelevant. Eight bytes each.
const MAX_OUTSIDE_OBJECTS: usize = 65_536;
/// Recent process generations kept to name writers that already exited.
pub const MAX_GENERATIONS: usize = 4096;
/// Writes waiting for the next snapshot poll.
pub const MAX_PENDING_OPS: usize = 2048;
/// Entries whose reported state is ahead of the snapshot.
pub const MAX_SHADOW: usize = 1024;
/// Longest key name followed, in UTF-16 units. Watched keys are far shorter.
const MAX_KEY_UNITS: usize = 1024;
/// Registry value names are at most 16,383 UTF-16 units.
const MAX_VALUE_NAME_UNITS: usize = 16_383;
/// Values larger than this are named by size only, like the snapshot reader.
const MAX_RENDERED_VALUE_BYTES: u32 = 256 * 1024;
/// Sustained writes per second admitted to the queue, and the burst.
const OPS_PER_SEC: u32 = 20;
const OPS_BURST: u32 = 200;

const FILETIME_TICKS_PER_MS: i64 = 10_000;
/// 1601-01-01 to 1970-01-01 in 100 ns ticks.
const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// The current time as FILETIME ticks, the clock the ETW session stamps with.
pub fn filetime_now() -> i64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(unix.as_nanos() / 100)
        .unwrap_or(i64::MAX)
        .saturating_add(FILETIME_UNIX_EPOCH)
}

// ── Raw payloads ────────────────────────────────────────────────────────────

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(len)?;
        self.data = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn pointer(&mut self, size: usize) -> Option<u64> {
        match size {
            4 => self.u32().map(u64::from),
            8 => Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            _ => None,
        }
    }

    /// A NUL-terminated UTF-16LE string, returned without its terminator. A
    /// string that runs to the end of the payload is accepted as it stands.
    fn wide(&mut self) -> Option<&'a [u8]> {
        let mut len = 0;
        while len + 1 < self.data.len() {
            if self.data[len] == 0 && self.data[len + 1] == 0 {
                let text = &self.data[..len];
                self.data = &self.data[len + 2..];
                return Some(text);
            }
            len += 2;
        }
        let text = &self.data[..len];
        self.data = &self.data[len..];
        Some(text)
    }
}

/// Events 1 (CreateKey) and 2 (OpenKey), template `CreateKeyArgs`.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyOpen<'a> {
    pub base_object: u64,
    pub key_object: u64,
    pub status: u32,
    pub base_name: &'a [u8],
    pub relative_name: &'a [u8],
}

pub fn parse_key_open(payload: &[u8], pointer_size: usize) -> Option<KeyOpen<'_>> {
    let mut at = Cursor { data: payload };
    let base_object = at.pointer(pointer_size)?;
    let key_object = at.pointer(pointer_size)?;
    let status = at.u32()?;
    let _disposition = at.u32()?;
    Some(KeyOpen {
        base_object,
        key_object,
        status,
        base_name: at.wide()?,
        relative_name: at.wide()?,
    })
}

/// Event 5 (SetValueKey), template `SetValueKeyArgs`, up to the captured data.
#[derive(Debug, PartialEq, Eq)]
pub struct ValueSet<'a> {
    pub key_object: u64,
    pub status: u32,
    pub kind: u32,
    pub data_size: u32,
    pub key_name: &'a [u8],
    pub value_name: &'a [u8],
    /// At most `data_size` bytes; shorter when the kernel cut the capture.
    pub captured: &'a [u8],
}

pub fn parse_value_set(payload: &[u8], pointer_size: usize) -> Option<ValueSet<'_>> {
    let mut at = Cursor { data: payload };
    let key_object = at.pointer(pointer_size)?;
    let status = at.u32()?;
    let kind = at.u32()?;
    let data_size = at.u32()?;
    let key_name = at.wide()?;
    let value_name = at.wide()?;
    let captured_size = usize::from(at.u16()?);
    Some(ValueSet {
        key_object,
        status,
        kind,
        data_size,
        key_name,
        value_name,
        captured: at.take(captured_size)?,
    })
}

/// Event 6 (DeleteValueKey), template `DeleteValueKeyArgs`.
#[derive(Debug, PartialEq, Eq)]
pub struct ValueDelete<'a> {
    pub key_object: u64,
    pub status: u32,
    pub key_name: &'a [u8],
    pub value_name: &'a [u8],
}

pub fn parse_value_delete(payload: &[u8], pointer_size: usize) -> Option<ValueDelete<'_>> {
    let mut at = Cursor { data: payload };
    Some(ValueDelete {
        key_object: at.pointer(pointer_size)?,
        status: at.u32()?,
        key_name: at.wide()?,
        value_name: at.wide()?,
    })
}

fn units(wide: &[u8]) -> impl Iterator<Item = u16> + '_ {
    // Index steps rather than `chunks_exact(2)`, like the TDH decoder: clippy
    // asks for `as_chunks` there, which the toolchain floor does not have.
    (0..wide.len() / 2).map(|i| u16::from_le_bytes([wide[2 * i], wide[2 * i + 1]]))
}

fn key_text(wide: &[u8]) -> Option<String> {
    (wide.len() / 2 <= MAX_KEY_UNITS)
        .then(|| String::from_utf16_lossy(&units(wide).collect::<Vec<_>>()))
}

/// The value name as the snapshot spells it (`(Default)`, escaped forms).
fn value_name_text(wide: &[u8]) -> Option<String> {
    (wide.len() / 2 <= MAX_VALUE_NAME_UNITS)
        .then(|| snapshot_value_name(escaped_value_name(&units(wide).collect::<Vec<_>>())))
}

/// The written data as the snapshot would render it, or `None` when the
/// capture is too short to know: a guessed value would be reported as a
/// change that never happened.
fn rendered_value(set: &ValueSet<'_>) -> Option<String> {
    if set.data_size > MAX_RENDERED_VALUE_BYTES {
        return Some(format!("<value too large: {} bytes>", set.data_size));
    }
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const REG_MULTI_SZ: u32 = 7;
    const REG_QWORD: u32 = 11;
    let complete = set.captured.len() == set.data_size as usize;
    // Binary data is shown by its first 64 bytes only.
    let prefix_is_enough = !matches!(
        set.kind,
        REG_SZ | REG_EXPAND_SZ | REG_DWORD | REG_MULTI_SZ | REG_QWORD
    ) && set.captured.len() >= 64;
    (complete || prefix_is_enough).then(|| truncate_value(&render_value(set.kind, set.captured)))
}

// ── Paths ───────────────────────────────────────────────────────────────────

fn strip_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let head = path.get(..root.len())?;
    if !head.eq_ignore_ascii_case(root) {
        return None;
    }
    match path.as_bytes().get(root.len()) {
        None => Some(""),
        Some(b'\\') => Some(&path[root.len() + 1..]),
        Some(_) => None,
    }
}

fn numbered_control_set(component: &str) -> Option<u32> {
    let digits = component
        .get(..10)
        .filter(|head| head.eq_ignore_ascii_case("ControlSet"))
        .and_then(|_| component.get(10..))?;
    (digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// Neither a watched key nor on the way to one.
    Outside,
    /// A parent of watched keys: other keys are opened relative to it.
    Ancestor,
    /// A key the watch table covers.
    Inside,
}

/// A `Children` spec, lower-cased: watched keys sit `depth` levels below it.
struct Subtree {
    prefix: String,
    child: Option<String>,
}

/// Which keys matter, derived from the watch table.
pub struct PathRules {
    /// `SYSTEM\Select\Current`; `None` when it could not be read.
    current_control_set: Option<u32>,
    machine_exact: BTreeMap<String, &'static str>,
    user_exact: BTreeMap<String, &'static str>,
    classes_exact: BTreeMap<String, &'static str>,
    machine_ancestors: BTreeSet<String>,
    user_ancestors: BTreeSet<String>,
    classes_ancestors: BTreeSet<String>,
    machine_subtrees: Vec<Subtree>,
    user_subtrees: Vec<Subtree>,
    classes_subtrees: Vec<Subtree>,
}

impl PathRules {
    pub fn new(specs: &[Spec], current_control_set: Option<u32>) -> Self {
        let mut rules = Self {
            current_control_set,
            machine_exact: BTreeMap::new(),
            user_exact: BTreeMap::new(),
            classes_exact: BTreeMap::new(),
            machine_ancestors: BTreeSet::new(),
            user_ancestors: BTreeSet::new(),
            classes_ancestors: BTreeSet::new(),
            machine_subtrees: Vec::new(),
            user_subtrees: Vec::new(),
            classes_subtrees: Vec::new(),
        };
        for spec in specs {
            let (exact, ancestors, subtrees) = match spec.scope {
                Scope::Machine => (
                    &mut rules.machine_exact,
                    &mut rules.machine_ancestors,
                    &mut rules.machine_subtrees,
                ),
                Scope::User => (
                    &mut rules.user_exact,
                    &mut rules.user_ancestors,
                    &mut rules.user_subtrees,
                ),
                Scope::UserClasses => (
                    &mut rules.classes_exact,
                    &mut rules.classes_ancestors,
                    &mut rules.classes_subtrees,
                ),
            };
            let lower = spec.path.to_ascii_lowercase();
            let mut parent = lower.as_str();
            while let Some((head, _)) = parent.rsplit_once('\\') {
                ancestors.insert(head.to_string());
                parent = head;
            }
            exact.insert(lower.clone(), spec.path);
            if let Shape::Children { child, .. } = spec.shape {
                subtrees.push(Subtree {
                    prefix: format!("{lower}\\"),
                    child: child.map(str::to_ascii_lowercase),
                });
            }
        }
        rules
    }

    /// `\REGISTRY\MACHINE\...` or `HKLM\...` to the spelling the snapshot
    /// uses: `HKLM\` / `HKU\` roots, the current control set by its
    /// `CurrentControlSet` alias, a per-user `Software\Classes` by its
    /// `<sid>_Classes` hive and a watched location in the table's spelling.
    /// `None` for anything that cannot be a watched key or one of its parents.
    pub fn canonical(&self, raw: &str) -> Option<String> {
        let raw = raw.strip_suffix('\\').unwrap_or(raw);
        let (machine, tail) = if let Some(tail) =
            strip_root(raw, r"\REGISTRY\MACHINE").or_else(|| strip_root(raw, "HKLM"))
        {
            (true, tail)
        } else {
            (
                false,
                strip_root(raw, r"\REGISTRY\USER").or_else(|| strip_root(raw, "HKU"))?,
            )
        };
        if tail.is_empty() {
            return Some(if machine { "HKLM" } else { "HKU" }.into());
        }
        let mut parts: Vec<&str> = tail.split('\\').collect();
        if parts.iter().any(|part| part.is_empty()) {
            return None;
        }
        if machine {
            let mut relative = parts.join("\\");
            if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("SYSTEM") {
                if let Some(set) = numbered_control_set(parts[1]) {
                    // Another control set is a different key; the snapshot
                    // does not read it, so there is nothing to reconcile with.
                    if self.current_control_set != Some(set) {
                        return None;
                    }
                    parts[1] = "CurrentControlSet";
                    relative = parts.join("\\");
                }
            }
            return Some(format!("HKLM\\{}", respell(&relative, &self.machine_exact)));
        }
        let hive = parts.remove(0);
        let (sid, mut classes) = match hive.strip_suffix("_Classes") {
            Some(sid) => (sid, true),
            None => (hive, false),
        };
        if !valid_sid(sid) {
            return None;
        }
        if !classes
            && parts.len() >= 2
            && parts[0].eq_ignore_ascii_case("Software")
            && parts[1].eq_ignore_ascii_case("Classes")
        {
            classes = true;
            parts.drain(..2);
        }
        let hive = if classes {
            format!("{sid}_Classes")
        } else {
            sid.to_string()
        };
        if parts.is_empty() {
            return Some(format!("HKU\\{hive}"));
        }
        let relative = parts.join("\\");
        let exact = if classes {
            &self.classes_exact
        } else {
            &self.user_exact
        };
        Some(format!("HKU\\{hive}\\{}", respell(&relative, exact)))
    }

    /// Where a canonical path stands relative to the watch table.
    pub fn relation(&self, canonical: &str) -> Relation {
        let Some((root, tail)) = canonical.split_once('\\') else {
            return Relation::Ancestor; // `HKLM` or `HKU`
        };
        let (exact, ancestors, subtrees, relative) = if root == "HKLM" {
            (
                &self.machine_exact,
                &self.machine_ancestors,
                &self.machine_subtrees,
                tail,
            )
        } else {
            let Some((hive, relative)) = tail.split_once('\\') else {
                return Relation::Ancestor; // a user hive root
            };
            if hive.ends_with("_Classes") {
                (
                    &self.classes_exact,
                    &self.classes_ancestors,
                    &self.classes_subtrees,
                    relative,
                )
            } else {
                (
                    &self.user_exact,
                    &self.user_ancestors,
                    &self.user_subtrees,
                    relative,
                )
            }
        };
        let lower = relative.to_ascii_lowercase();
        if exact.contains_key(&lower) {
            return Relation::Inside;
        }
        if ancestors.contains(&lower) {
            return Relation::Ancestor;
        }
        let inside = subtrees.iter().any(|subtree| {
            let Some(rest) = lower.strip_prefix(&subtree.prefix) else {
                return false;
            };
            match (rest.split_once('\\'), &subtree.child) {
                (None, _) => !rest.is_empty(),
                (Some((sub, tail)), Some(child)) => !sub.is_empty() && tail == child,
                (Some(_), None) => false,
            }
        });
        if inside {
            Relation::Inside
        } else {
            Relation::Outside
        }
    }
}

/// Spell the watched prefix of `relative` as the table does, so an event
/// about a key the snapshot never held still reads like the snapshot's.
fn respell(relative: &str, exact: &BTreeMap<String, &'static str>) -> String {
    let lower = relative.to_ascii_lowercase();
    let mut prefix = lower.as_str();
    loop {
        if let Some(spelling) = exact.get(prefix) {
            return format!("{spelling}{}", &relative[prefix.len()..]);
        }
        let Some((head, _)) = prefix.rsplit_once('\\') else {
            return relative.to_string();
        };
        prefix = head;
    }
}

// ── Process generations ─────────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Generation {
    start: u64,
    stopped_at: Option<i64>,
}

/// Start times of recent processes by pid, so a writer that exited before its
/// write was delivered (`reg.exe`) still gets its generation.
#[derive(Default)]
struct Generations {
    by_pid: HashMap<i32, Generation>,
}

impl Generations {
    fn started(&mut self, pid: i32, start: u64) -> bool {
        let reset = self.by_pid.len() >= MAX_GENERATIONS && !self.by_pid.contains_key(&pid);
        if reset {
            self.by_pid.clear();
        }
        self.by_pid.insert(
            pid,
            Generation {
                start,
                stopped_at: None,
            },
        );
        reset
    }

    fn stopped(&mut self, pid: i32, at: i64) {
        if let Some(generation) = self.by_pid.get_mut(&pid) {
            if at >= 0 && at as u64 >= generation.start {
                generation.stopped_at = Some(at);
            }
        }
    }

    /// The generation of `pid` that was alive at `at`, only when that is
    /// proven: a start seen at or before `at` with no stop before it, or a
    /// process still alive now that was created at or before `at` (it has
    /// held the pid ever since). Anything else stays unknown.
    fn at(&self, pid: i32, at: i64, live: &dyn Fn(i32) -> Option<u64>) -> Option<u64> {
        let at_ticks = u64::try_from(at).ok()?;
        if let Some(generation) = self.by_pid.get(&pid) {
            if generation.start > 0
                && generation.start <= at_ticks
                && generation.stopped_at.is_none_or(|stop| stop >= at)
            {
                return Some(generation.start);
            }
        }
        live(pid).filter(|start| *start > 0 && *start <= at_ticks)
    }
}

// ── Tracker ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// The rendered data, `None` when the capture was too short to know it.
    Set(Option<String>),
    Delete,
}

impl OpKind {
    /// For logs: what kind of write, without its data.
    pub fn label(&self) -> &'static str {
        match self {
            OpKind::Set(Some(_)) => "set",
            OpKind::Set(None) => "set_uncaptured",
            OpKind::Delete => "delete",
        }
    }
}

/// One successful write to a watched value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteOp {
    /// `EVENT_HEADER.TimeStamp`, FILETIME ticks.
    pub at: i64,
    pub key: EntryKey,
    pub kind: OpKind,
    pub pid: i32,
    pub process_start_time: Option<u64>,
}

enum Opened {
    /// A watched key or a parent of one, by canonical path.
    Followed(String),
    Outside,
    /// The name could not be built (unknown base, oversized).
    Unknown,
}

/// Follows key objects to names and turns value writes into [`WriteOp`]s.
/// Owned by the ETW thread.
pub struct Tracker {
    rules: PathRules,
    /// Followed keys: watched ones and their parents, by canonical path.
    objects: HashMap<u64, Box<str>>,
    /// Keys seen opened that lead nowhere watched. Kept only to tell "not
    /// interesting" from "never seen" when one is used as a base.
    outside: HashSet<u64>,
    generations: Generations,
}

impl Tracker {
    pub fn new(rules: PathRules) -> Self {
        Self {
            rules,
            objects: HashMap::new(),
            outside: HashSet::new(),
            generations: Generations::default(),
        }
    }

    /// Events 1 and 2.
    pub fn key_opened(&mut self, open: &KeyOpen<'_>, counters: &Counters) {
        if open.status != 0 || open.key_object == 0 {
            return;
        }
        match self.opened_path(open, counters) {
            Opened::Followed(path) => {
                if self.objects.len() >= MAX_KEY_OBJECTS
                    && !self.objects.contains_key(&open.key_object)
                {
                    self.objects.clear();
                    counters.object_table_resets.fetch_add(1, Ordering::Relaxed);
                }
                self.outside.remove(&open.key_object);
                self.objects.insert(open.key_object, path.into());
            }
            // The address now names another key: forget what it used to be.
            Opened::Outside => {
                self.objects.remove(&open.key_object);
                if self.outside.len() >= MAX_OUTSIDE_OBJECTS {
                    self.outside.clear();
                }
                self.outside.insert(open.key_object);
            }
            Opened::Unknown => {
                self.objects.remove(&open.key_object);
                self.outside.remove(&open.key_object);
            }
        }
    }

    fn opened_path(&self, open: &KeyOpen<'_>, counters: &Counters) -> Opened {
        let followed = |raw: &str| match self.rules.canonical(raw) {
            Some(path) if self.rules.relation(&path) != Relation::Outside => Opened::Followed(path),
            _ => Opened::Outside,
        };
        let Some(relative) = key_text(open.relative_name) else {
            counters.oversized.fetch_add(1, Ordering::Relaxed);
            return Opened::Unknown;
        };
        if relative.starts_with('\\') {
            return followed(&relative);
        }
        let base = match self.objects.get(&open.base_object) {
            Some(base) => base.to_string(),
            // Nothing below a key that leads nowhere watched is watched.
            None if self.outside.contains(&open.base_object) => return Opened::Outside,
            None => match key_text(open.base_name).filter(|name| name.starts_with('\\')) {
                Some(named) => named,
                None => {
                    counters.unresolved_base.fetch_add(1, Ordering::Relaxed);
                    return Opened::Unknown;
                }
            },
        };
        if relative.is_empty() {
            followed(&base)
        } else {
            followed(&format!("{base}\\{relative}"))
        }
    }

    /// Kernel-Process event 1.
    pub fn process_started(&mut self, pid: i32, start: u64, counters: &Counters) {
        if pid > 0 && start > 0 && self.generations.started(pid, start) {
            counters
                .generation_table_resets
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Kernel-Process event 2.
    pub fn process_stopped(&mut self, pid: i32, at: i64) {
        self.generations.stopped(pid, at);
    }

    /// The session lost events: a missed open could leave a reused address
    /// under its old name, so every name is dropped. A missed process stop
    /// and start could leave a reused pid under its old generation, so those
    /// go too; a writer then needs a verified live creation time.
    pub fn events_lost(&mut self) {
        self.objects.clear();
        self.outside.clear();
        self.generations.by_pid.clear();
    }

    /// Event 5. `live` reads the creation time of a running process.
    pub fn value_set(
        &self,
        set: &ValueSet<'_>,
        pid: u32,
        at: i64,
        live: &dyn Fn(i32) -> Option<u64>,
    ) -> Option<WriteOp> {
        if set.status != 0 {
            return None;
        }
        let key = self.entry(set.key_object, set.key_name, set.value_name)?;
        Some(self.op(key, OpKind::Set(rendered_value(set)), pid, at, live))
    }

    /// Event 6.
    pub fn value_deleted(
        &self,
        delete: &ValueDelete<'_>,
        pid: u32,
        at: i64,
        live: &dyn Fn(i32) -> Option<u64>,
    ) -> Option<WriteOp> {
        if delete.status != 0 {
            return None;
        }
        let key = self.entry(delete.key_object, delete.key_name, delete.value_name)?;
        Some(self.op(key, OpKind::Delete, pid, at, live))
    }

    fn entry(&self, key_object: u64, key_name: &[u8], value_name: &[u8]) -> Option<EntryKey> {
        // An absolute name in the event itself wins over the followed object.
        let named = key_text(key_name)
            .filter(|name| name.starts_with('\\'))
            .and_then(|name| self.rules.canonical(&name));
        let key_path = match named {
            Some(path) => path,
            None => self.objects.get(&key_object)?.to_string(),
        };
        let value_name = value_name_text(value_name)?;
        let category = category_for_path(&key_path, &value_name)?;
        let user_sid = key_path
            .strip_prefix("HKU\\")
            .and_then(|tail| tail.split('\\').next())
            .map(|hive| hive.strip_suffix("_Classes").unwrap_or(hive).to_string());
        Some(EntryKey {
            category,
            user_sid,
            key_path,
            value_name,
        })
    }

    fn op(
        &self,
        key: EntryKey,
        kind: OpKind,
        pid: u32,
        at: i64,
        live: &dyn Fn(i32) -> Option<u64>,
    ) -> WriteOp {
        let pid = i32::try_from(pid).unwrap_or(0);
        WriteOp {
            at,
            key,
            kind,
            pid,
            process_start_time: (pid > 0)
                .then(|| self.generations.at(pid, at, live))
                .flatten(),
        }
    }
}

// ── Hub ─────────────────────────────────────────────────────────────────────

/// Counters of everything the sensor drops, suppresses or cannot resolve.
/// Published through `telemetry::coverage` by the Windows collector.
#[derive(Default)]
pub struct Counters {
    /// Kernel-Registry events delivered to the callback.
    pub events_seen: AtomicU64,
    /// Events the session dropped before delivery.
    pub events_lost: AtomicU64,
    /// Payloads that did not match the manifest layout.
    pub malformed: AtomicU64,
    /// Key names longer than the bound.
    pub oversized: AtomicU64,
    /// Opens relative to a key whose name is not known.
    pub unresolved_base: AtomicU64,
    pub object_table_resets: AtomicU64,
    pub generation_table_resets: AtomicU64,
    /// Writes to watched values accepted into the queue.
    pub writes_recorded: AtomicU64,
    /// The same write by the same process again, folded into the first.
    pub repeats_folded: AtomicU64,
    pub rate_limited: AtomicU64,
    pub queue_full: AtomicU64,
    /// Writes to a hive the snapshot does not compare right now.
    pub not_comparable: AtomicU64,
    /// Writes that left the value as the snapshot already knew it.
    pub unchanged_writes: AtomicU64,
    /// A reported state the next snapshot neither confirmed nor explained.
    pub unreconciled: AtomicU64,
    /// Snapshot changes dropped because the write was reported already.
    pub already_reported: AtomicU64,
    pub shadow_overflow: AtomicU64,
    /// Polls planned again because a snapshot change had no writer yet.
    pub attribution_retries: AtomicU64,
    /// Snapshot changes that gained their writer on such a repeated poll:
    /// without it they would have gone out unattributed.
    pub late_attributed: AtomicU64,
    /// Snapshot changes reported without a writer while the sensor ran.
    pub unattributed_changes: AtomicU64,
    /// Events built from ETW alone, for states no snapshot saw.
    pub short_lived_events: AtomicU64,
    /// Snapshot changes reverted while their poll waited for a writer;
    /// reported from the first snapshot.
    pub retry_reverted: AtomicU64,
    /// Held states in an unreadable scope dropped because too many waited
    /// for their scope already.
    pub unread_overflow: AtomicU64,
}

impl Counters {
    fn labelled(&self) -> [(&'static str, &AtomicU64); 22] {
        [
            ("events_seen", &self.events_seen),
            ("events_lost", &self.events_lost),
            ("malformed", &self.malformed),
            ("oversized", &self.oversized),
            ("unresolved_base", &self.unresolved_base),
            ("object_table_resets", &self.object_table_resets),
            ("generation_table_resets", &self.generation_table_resets),
            ("writes_recorded", &self.writes_recorded),
            ("repeats_folded", &self.repeats_folded),
            ("rate_limited", &self.rate_limited),
            ("queue_full", &self.queue_full),
            ("not_comparable", &self.not_comparable),
            ("unchanged_writes", &self.unchanged_writes),
            ("unreconciled", &self.unreconciled),
            ("already_reported", &self.already_reported),
            ("shadow_overflow", &self.shadow_overflow),
            ("attribution_retries", &self.attribution_retries),
            ("late_attributed", &self.late_attributed),
            ("unattributed_changes", &self.unattributed_changes),
            ("short_lived_events", &self.short_lived_events),
            ("retry_reverted", &self.retry_reverted),
            ("unread_overflow", &self.unread_overflow),
        ]
    }

    /// Non-zero counters by their stable label.
    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        self.labelled()
            .into_iter()
            .map(|(label, counter)| (label.to_string(), counter.load(Ordering::Relaxed)))
            .filter(|(_, count)| *count > 0)
            .collect()
    }

    /// Add `other` to these counters. A poll plans with scratch counters and
    /// adds them once it is final, so a repeated plan is not counted twice.
    pub fn add(&self, other: &Counters) {
        for ((_, mine), (_, theirs)) in self.labelled().into_iter().zip(other.labelled()) {
            mine.fetch_add(theirs.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

struct Queue {
    ops: VecDeque<WriteOp>,
    gate: RateGate,
}

/// The bounded queue between the ETW thread and the snapshot poll.
pub struct WriterHub {
    queue: Mutex<Queue>,
    active: AtomicBool,
    pub counters: Counters,
}

impl Default for WriterHub {
    fn default() -> Self {
        Self {
            queue: Mutex::new(Queue {
                ops: VecDeque::new(),
                gate: RateGate::new(OPS_PER_SEC, OPS_BURST),
            }),
            active: AtomicBool::new(false),
            counters: Counters::default(),
        }
    }
}

impl WriterHub {
    /// Whether a session is delivering right now.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Release);
    }

    /// Queue a write. Returns `false` when it was folded, rate limited or the
    /// queue is full; each is counted.
    pub fn record(&self, op: WriteOp) -> bool {
        let Ok(mut queue) = self.queue.lock() else {
            return false;
        };
        // A process rewriting one value in a loop is one write, not a storm.
        if queue.ops.back().is_some_and(|last| {
            last.key == op.key
                && last.kind == op.kind
                && last.pid == op.pid
                && last.process_start_time == op.process_start_time
        }) {
            self.counters.repeats_folded.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let now_ms = u64::try_from(op.at / FILETIME_TICKS_PER_MS).unwrap_or(0);
        if !queue.gate.allow(now_ms) {
            self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if queue.ops.len() >= MAX_PENDING_OPS {
            self.counters.queue_full.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        queue.ops.push_back(op);
        self.counters
            .writes_recorded
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Take the writes stamped at or before `cutoff`, oldest first. Later
    /// ones stay for the next poll: the snapshot may not hold their effect.
    ///
    /// The session delivers per-CPU buffers, so the queue is not in time
    /// order: a delete can arrive before the set it undoes. Every write up to
    /// the cutoff is taken, wherever it sits, and sorted by its stamp.
    pub fn drain_until(&self, cutoff: i64) -> Vec<WriteOp> {
        let Ok(mut queue) = self.queue.lock() else {
            return Vec::new();
        };
        let (out, later): (VecDeque<WriteOp>, VecDeque<WriteOp>) =
            queue.ops.drain(..).partition(|op| op.at <= cutoff);
        queue.ops = later;
        let mut out = Vec::from(out);
        // Stable: writes with one stamp keep their delivery order.
        out.sort_by_key(|op| op.at);
        out
    }

    /// Put drained writes back for a poll that is planned again. They were
    /// accepted once, so neither the rate limit nor the queue bound refuses
    /// them; the queue holds at most twice its bound for that while.
    pub fn requeue(&self, ops: Vec<WriteOp>) {
        if ops.is_empty() {
            return;
        }
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        queue.ops.extend(ops);
        queue.ops.make_contiguous().sort_by_key(|op| op.at);
    }
}

/// The process-wide hub: written by the Kernel-Registry session, drained by
/// the registry watcher.
pub fn hub() -> &'static WriterHub {
    static HUB: OnceLock<WriterHub> = OnceLock::new();
    HUB.get_or_init(WriterHub::default)
}

// ── Reconciliation with the snapshot diff ───────────────────────────────────

/// The process that wrote a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer {
    pub pid: i32,
    pub process_start_time: Option<u64>,
}

/// One event to emit. `data` never carries the writer: the stable id of a
/// snapshot event is computed over it and must not depend on attribution.
#[derive(Clone, Debug)]
pub struct Planned {
    pub action: EventAction,
    pub data: RegistryEventData,
    pub writer: Option<Writer>,
    /// `Some` for a write only ETW saw (FILETIME ticks); `None` for a
    /// snapshot change.
    pub observed_at: Option<i64>,
    /// For a snapshot change that was gone again before its poll was
    /// committed: the cutoff (FILETIME ticks) of the snapshot that saw it.
    /// The committed baseline does not change for such a change, so this
    /// is what tells one occurrence from the next.
    pub reverted_at: Option<i64>,
}

/// What the event stream has said about values whose snapshot state differs:
/// a write was reported, the snapshot did not show it (yet).
pub type Shadow = BTreeMap<EntryKey, Reported>;

/// The state an event reported for a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reported {
    /// This data, or absent.
    Value(Option<String>),
    /// Created, but its data was not captured.
    Created,
}

impl Reported {
    /// The snapshot state is the one reported: nothing new to say about it.
    fn explains(&self, snapshot: Option<&String>) -> bool {
        match self {
            Reported::Value(value) => value.as_ref() == snapshot,
            Reported::Created => snapshot.is_some(),
        }
    }
}

/// The states a committed poll reported from a held-back plan although its
/// snapshot no longer showed them. Their writes may still arrive: a write
/// stamped up to that snapshot that leads to such a state is not reported
/// again. Later writes are a new occurrence.
#[derive(Debug, Default)]
pub struct Reverted {
    states: HashMap<ValueKey, Vec<Option<String>>>,
    until: i64,
}

impl Reverted {
    /// `until`: when the snapshot of the committed poll finished reading.
    pub fn of(planned: &[Planned], until: i64) -> Self {
        let mut states: HashMap<ValueKey, Vec<Option<String>>> = HashMap::new();
        for p in planned.iter().filter(|p| p.reverted_at.is_some()) {
            let (key, state) = observed_state(&p.data);
            states.entry(key).or_default().push(state);
        }
        Self { states, until }
    }

    /// The state `op` leads to, when it is one of `open`, which then loses
    /// it: each was reported once and stands for one write.
    fn take(&self, open: &mut Vec<Option<String>>, op: &WriteOp) -> Option<Option<String>> {
        if op.at > self.until {
            return None;
        }
        let index = open.iter().position(|state| match &op.kind {
            OpKind::Set(Some(value)) => state.as_ref() == Some(value),
            OpKind::Set(None) => state.is_some(),
            OpKind::Delete => state.is_none(),
        })?;
        Some(open.remove(index))
    }
}

#[derive(Clone, PartialEq, Eq)]
enum State {
    Known(Option<String>),
    Unknown,
}

struct Candidate {
    action: EventAction,
    old: Option<String>,
    new: Option<String>,
    at: i64,
    writer: Writer,
}

/// A watched value, case-folded the way the registry compares names.
pub type ValueKey = (String, String);

/// `(Default)` exactly is the unnamed value (`snapshot_value_name`); a
/// literal name in any other case, like `(default)`, is a different value
/// and must not fold onto it.
fn folded(key: &EntryKey) -> ValueKey {
    fold(&key.key_path, &key.value_name)
}

fn fold(key_path: &str, value_name: &str) -> ValueKey {
    let name = if value_name == "(Default)" {
        "\0".to_string()
    } else {
        value_name.to_ascii_lowercase()
    };
    (key_path.to_ascii_lowercase(), name)
}

/// The value an event is about, folded like [`changed_values`].
pub fn value_key(data: &RegistryEventData) -> ValueKey {
    fold(&data.key_path, &data.value_name)
}

/// The watch category as the storm gate keys it. Every regwatch event
/// carries one of [`SPECS`](super::registry_watch::SPECS); anything else
/// shares one bucket so it is still rate limited.
fn watched_category(name: &str) -> &'static str {
    super::registry_watch::SPECS
        .iter()
        .map(|spec| spec.category)
        .find(|category| *category == name)
        .unwrap_or("other")
}

/// Whether an event says what a value holds afterwards: a delete, or a
/// write whose data is known. A write ETW saw without data does not.
fn known_state(p: &Planned) -> bool {
    p.data.category != "storm"
        && (matches!(p.action, EventAction::Delete) || p.data.new_value.is_some())
}

/// A value and the data an event leaves it with (`None` once deleted).
fn observed_state(data: &RegistryEventData) -> (ValueKey, Option<String>) {
    (value_key(data), data.new_value.clone())
}

/// The values whose state differs between two snapshots: what a poll
/// reports as snapshot changes.
pub fn changed_values(old: &Snapshot, new: &Snapshot) -> HashSet<ValueKey> {
    let index = |snapshot: &Snapshot| -> HashMap<ValueKey, String> {
        snapshot
            .entries
            .iter()
            .map(|(key, value)| (folded(key), value.clone()))
            .collect()
    };
    let (before, after) = (index(old), index(new));
    before
        .keys()
        .chain(after.keys())
        .filter(|key| before.get(*key) != after.get(*key))
        .cloned()
        .collect()
}

/// Drops writes that the previous snapshot already shows. A write stamped
/// before that snapshot finished reading may be in it (it was read after
/// the cutoff) or arrive only now (ETW delivered it late). Per value, the
/// writes up to `represented_until` that end where the previous snapshot
/// stands are taken as already reported: replayed from that state they would
/// invent a transition away from it. Writes that end elsewhere, or whose last
/// data was not captured, stay and are reconciled as usual.
pub fn drop_represented(
    ops: Vec<WriteOp>,
    old: &Snapshot,
    reported: &HashSet<ValueKey>,
    represented_until: i64,
    counters: &Counters,
) -> Vec<WriteOp> {
    let stored: HashMap<(String, String), &String> = old
        .entries
        .iter()
        .map(|(key, value)| (folded(key), value))
        .collect();
    // End state of each value's early writes; `None` when not known.
    let mut early_end: HashMap<(String, String), Option<Option<String>>> = HashMap::new();
    for op in ops.iter().filter(|op| op.at <= represented_until) {
        let end = match &op.kind {
            OpKind::Set(Some(value)) => Some(Some(value.clone())),
            OpKind::Set(None) => None,
            OpKind::Delete => Some(None),
        };
        early_end.insert(folded(&op.key), end);
    }
    let represented: HashSet<(String, String)> = early_end
        .into_iter()
        // Only a change the previous poll reported stands for these writes:
        // a cycle that ends where it began (set then deleted) left the
        // snapshot untouched and was never reported.
        .filter(|(key, end)| {
            let now = stored.get(key).map(|value| (*value).clone());
            reported.contains(key) && end.as_ref() == Some(&now)
        })
        .map(|(key, _)| key)
        .collect();
    let before = ops.len();
    let kept: Vec<WriteOp> = ops
        .into_iter()
        .filter(|op| {
            let drop = op.at <= represented_until && represented.contains(&folded(&op.key));
            if drop {
                tracing::debug!(
                    target: LOG,
                    key = %op.key.key_path,
                    value = %op.key.value_name,
                    op = op.kind.label(),
                    pid = op.pid,
                    at = op.at,
                    represented_until,
                    "write dropped: the previous snapshot already reported it"
                );
            }
            !drop
        })
        .collect();
    counters
        .already_reported
        .fetch_add((before - kept.len()) as u64, Ordering::Relaxed);
    kept
}

/// One poll with writer evidence: the snapshot diff, the writes ETW saw up
/// to the snapshot and the storm budget. Returns the events and the next
/// [`Shadow`]; the caller commits the shadow together with the baseline.
///
/// * A snapshot change whose last write was seen gains that writer.
/// * Writes the diff does not show (set then deleted, changed and changed
///   back, an intermediate value) become events of their own.
/// * A write is never reported twice: one that only repeats the known state
///   is dropped, a snapshot change that an earlier write event already
///   reported is dropped, and so is the late write of a [`Reverted`] state.
///
/// Snapshot changes are admitted to the storm budget first, in diff order, so
/// writer evidence never changes which of them are emitted.
#[allow(clippy::too_many_arguments)]
pub fn plan_with_writers(
    old: &Snapshot,
    new: &Snapshot,
    gate: &mut StormGate,
    now: Instant,
    ops: Vec<WriteOp>,
    shadow: &Shadow,
    reverted: &Reverted,
    counters: &Counters,
) -> (Vec<Planned>, Shadow) {
    let mut out: Vec<Planned> = gate
        .flush(now)
        .into_iter()
        .map(|(category, suppressed)| Planned {
            action: EventAction::Modify,
            data: storm_event(category, suppressed),
            writer: None,
            observed_at: None,
            reverted_at: None,
        })
        .collect();
    let changes = diff(old, new);
    let mut writers: Vec<Option<Writer>> = vec![None; changes.len()];
    let mut reported_already = vec![false; changes.len()];
    let mut transients: Vec<(EntryKey, Candidate)> = Vec::new();
    let mut next_shadow = Shadow::new();

    if !ops.is_empty() || !shadow.is_empty() {
        let comparable = Comparable::new(old, new);
        let change_at: BTreeMap<&EntryKey, usize> = changes
            .iter()
            .enumerate()
            .map(|(index, change)| (&change.key, index))
            .collect();
        // The caller of the registry API chooses the case of a key name; the
        // snapshot holds the stored one. A value no snapshot knows takes the
        // spelling of its first write, so `Payload` and `payload` stay one.
        let mut known: HashMap<ValueKey, EntryKey> = old
            .entries
            .keys()
            .chain(new.entries.keys())
            .chain(shadow.keys())
            .map(|key| (folded(key), key.clone()))
            .collect();
        let mut by_entry: BTreeMap<EntryKey, Vec<WriteOp>> = BTreeMap::new();
        for op in ops {
            let key = known
                .entry(folded(&op.key))
                .or_insert_with(|| op.key.clone())
                .clone();
            if !comparable.check(&key) {
                counters.not_comparable.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    target: LOG,
                    key = %key.key_path,
                    value = %key.value_name,
                    op = op.kind.label(),
                    pid = op.pid,
                    "write ignored: its hive is not compared by this snapshot"
                );
                continue;
            }
            by_entry.entry(key).or_default().push(op);
        }
        for key in shadow.keys() {
            by_entry.entry(key.clone()).or_default();
        }
        for (key, ops) in by_entry {
            let snapshot_now = new.entries.get(&key).cloned();
            let change = change_at.get(&key).copied();
            let shadowed = shadow.get(&key);
            if ops.is_empty() {
                // A reported state with no follow-up write.
                match (change, shadowed) {
                    (Some(index), Some(reported))
                        if reported.explains(changes[index].new.as_ref()) =>
                    {
                        reported_already[index] = true;
                        counters.already_reported.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            target: LOG,
                            key = %key.key_path,
                            value = %key.value_name,
                            "snapshot change dropped: an earlier write event reported it"
                        );
                    }
                    (None, Some(reported)) if !reported.explains(snapshot_now.as_ref()) => {
                        counters.unreconciled.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            target: LOG,
                            key = %key.key_path,
                            value = %key.value_name,
                            "reported state neither confirmed nor explained by the snapshot"
                        );
                    }
                    _ => {}
                }
                continue;
            }
            let mut state = match shadowed {
                Some(Reported::Value(value)) => State::Known(value.clone()),
                Some(Reported::Created) => State::Unknown,
                None => State::Known(old.entries.get(&key).cloned()),
            };
            let mut candidates: Vec<Candidate> = Vec::new();
            // The candidate a create with uncaptured data opened, while no
            // later write has followed it.
            let mut uncaptured_create: Option<usize> = None;
            let mut open = reverted
                .states
                .get(&folded(&key))
                .cloned()
                .unwrap_or_default();
            // The last write led to a reverted state: it says nothing about
            // what the snapshot shows now.
            let mut ends_reverted = false;
            let mut before_snapshot = !open.is_empty();
            for op in &ops {
                if before_snapshot && op.at > reverted.until {
                    // The committed snapshot read the value after all earlier
                    // writes, also those whose record is missing.
                    before_snapshot = false;
                    state = State::Known(old.entries.get(&key).cloned());
                }
                tracing::debug!(
                    target: LOG,
                    key = %key.key_path,
                    value = %key.value_name,
                    op = op.kind.label(),
                    pid = op.pid,
                    at = op.at,
                    known = matches!(state, State::Known(Some(_))),
                    absent = state == State::Known(None),
                    in_diff = change.is_some(),
                    in_snapshot = snapshot_now.is_some(),
                    "reconciling write"
                );
                let writer = Writer {
                    pid: op.pid,
                    process_start_time: op.process_start_time,
                };
                let known_old = match &state {
                    State::Known(value) => value.clone(),
                    State::Unknown => None,
                };
                // The previous write, by this same process, created the value
                // without its data. A write by another process is its own
                // change: it does not complete someone else's create.
                let after_uncaptured = uncaptured_create.take().is_some_and(|at| {
                    at + 1 == candidates.len() && candidates[at].writer == writer
                });
                let late = reverted.take(&mut open, op);
                ends_reverted = late.is_some();
                if let Some(value) = late {
                    counters.already_reported.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(target: LOG, key = %key.key_path, value = %key.value_name, "late write of a state reported as gone again");
                    state = State::Known(value);
                    continue;
                }
                match &op.kind {
                    OpKind::Set(Some(value)) if state == State::Known(Some(value.clone())) => {
                        counters.unchanged_writes.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(target: LOG, key = %key.key_path, value = %key.value_name, "write repeats the known data");
                    }
                    OpKind::Set(Some(value)) => {
                        // Data written right after an uncaptured create is
                        // that create's data: one create, not two.
                        let created = after_uncaptured && candidates.pop().is_some();
                        candidates.push(Candidate {
                            action: if created || state == State::Known(None) {
                                EventAction::Create
                            } else {
                                EventAction::Modify
                            },
                            old: known_old,
                            new: Some(value.clone()),
                            at: op.at,
                            writer,
                        });
                        state = State::Known(Some(value.clone()));
                    }
                    // A value that did not exist was created: that much is
                    // known without the data. The event carries no data.
                    OpKind::Set(None) if state == State::Known(None) => {
                        uncaptured_create = Some(candidates.len());
                        candidates.push(Candidate {
                            action: EventAction::Create,
                            old: None,
                            new: None,
                            at: op.at,
                            writer,
                        });
                        state = State::Unknown;
                    }
                    // Otherwise data that was not captured in full cannot be
                    // told from a rewrite of the same data: it can explain a
                    // snapshot change but is no event by itself.
                    OpKind::Set(None) => {
                        if after_uncaptured {
                            // Still nothing known beyond the create.
                            uncaptured_create = Some(candidates.len() - 1);
                        }
                        state = State::Unknown;
                    }
                    OpKind::Delete if state == State::Known(None) => {
                        counters.unchanged_writes.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(target: LOG, key = %key.key_path, value = %key.value_name, "delete of a value already known absent");
                    }
                    OpKind::Delete => {
                        candidates.push(Candidate {
                            action: EventAction::Delete,
                            old: known_old,
                            new: None,
                            at: op.at,
                            writer,
                        });
                        state = State::Known(None);
                    }
                }
            }
            if let Some(index) = change {
                let change: &Change = &changes[index];
                if ends_reverted {
                    // That state was gone before this change: the change is
                    // new and its own write has not arrived.
                } else if state == State::Known(change.new.clone()) {
                    // The writes end where the snapshot does. The write that
                    // got there is this change: it carries the writer, and
                    // the snapshot event stands for both.
                    match candidates.pop() {
                        Some(last) => writers[index] = Some(last.writer),
                        // Reported by an earlier poll already.
                        None => {
                            reported_already[index] = true;
                            counters.already_reported.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(
                                target: LOG,
                                key = %key.key_path,
                                value = %key.value_name,
                                "snapshot change dropped: an earlier write event reported it"
                            );
                        }
                    }
                } else if let (State::Unknown, Some(last), true) =
                    (&state, ops.last(), change.new.is_some())
                {
                    if last.kind == OpKind::Set(None) {
                        writers[index] = Some(Writer {
                            pid: last.pid,
                            process_start_time: last.process_start_time,
                        });
                        // The snapshot change is that create, with its data.
                        if uncaptured_create.is_some_and(|at| at + 1 == candidates.len()) {
                            candidates.pop();
                        }
                    }
                }
                tracing::debug!(
                    target: LOG,
                    key = %key.key_path,
                    value = %key.value_name,
                    writer = writers[index].map(|writer| writer.pid),
                    "snapshot change reconciled"
                );
            }
            // What the event stream now says about this value. A snapshot
            // change, when there is one, has the last word.
            let reported = if change.is_some() || ends_reverted {
                State::Known(snapshot_now.clone())
            } else {
                state
            };
            // `Unknown` only follows a write without captured data, so the
            // value exists: a create reported without data still dedups a
            // later snapshot create of the same value.
            let reported = match reported {
                State::Known(value) => Reported::Value(value),
                State::Unknown => Reported::Created,
            };
            if !reported.explains(snapshot_now.as_ref()) {
                if next_shadow.len() < MAX_SHADOW {
                    next_shadow.insert(key.clone(), reported);
                } else {
                    counters.shadow_overflow.fetch_add(1, Ordering::Relaxed);
                }
            }
            for candidate in &candidates {
                tracing::debug!(
                    target: LOG,
                    key = %key.key_path,
                    value = %key.value_name,
                    action = ?candidate.action,
                    pid = candidate.writer.pid,
                    at = candidate.at,
                    "state no snapshot saw: reported from the write itself"
                );
            }
            transients.extend(candidates.into_iter().map(|c| (key.clone(), c)));
        }
    }

    let mut from_diff = Vec::new();
    for (index, change) in changes.iter().enumerate() {
        if reported_already[index] {
            continue;
        }
        if gate.admit(change.key.category, now) {
            from_diff.push(Planned {
                action: change.action(),
                data: RegistryEventData::from(change),
                writer: writers[index],
                observed_at: None,
                reverted_at: None,
            });
        }
    }
    transients.sort_by_key(|(_, candidate)| candidate.at);
    for (key, candidate) in transients {
        if gate.admit(key.category, now) {
            counters.short_lived_events.fetch_add(1, Ordering::Relaxed);
            out.push(Planned {
                action: candidate.action,
                data: RegistryEventData {
                    key_path: key.key_path,
                    value_name: key.value_name,
                    category: key.category.to_string(),
                    user_sid: key.user_sid,
                    old_value: candidate.old,
                    new_value: candidate.new,
                    rename_from: None,
                    suppressed: None,
                    pid: None,
                    process_start_time: None,
                    short_lived: Some(true),
                },
                writer: Some(candidate.writer),
                observed_at: Some(candidate.at),
                reverted_at: None,
            });
        }
    }
    out.extend(from_diff);
    (out, next_shadow)
}

/// How often one poll is planned again while a snapshot change has no
/// writer. Bounds the delay such a change sees to about two seconds.
pub const ATTRIBUTION_RETRIES: u32 = 2;
/// Wait before a poll is planned again. The poll then flushes the session
/// and settles once more, so a write is waited for about a second in all.
pub const ATTRIBUTION_RETRY_AFTER: std::time::Duration = std::time::Duration::from_millis(750);
/// More unattributed changes than this are a bulk change (an installer, a
/// policy refresh): holding them back would delay much for little.
pub const ATTRIBUTION_RETRY_MAX_CHANGES: usize = 16;

/// What a planned poll does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Attempt {
    /// Discard the plan, put the writes back and plan again later.
    Retry,
    /// Hand the plan off.
    Commit,
}

/// What the poll a [`AttributionRetry`] may commit holds besides its plan:
/// the storm gate it commits, its time, and what its scan could not read.
pub struct Commit<'a> {
    pub gate: &'a mut StormGate,
    pub now: Instant,
    pub unread: &'a Unread,
}

/// A snapshot change can be read before ETW delivers the write that made it:
/// the write lands after the poll flushed the session, or the delivery of a
/// buffer lags. Such a write must not be lost (it is the only evidence of the
/// writer) and must not produce a second event for the change. So a poll
/// whose changes lack a writer is not handed off: its writes go back to the
/// queue, and the poll is planned again from the same committed state, with
/// a fresh snapshot. Nothing of a discarded plan was emitted or committed, so
/// the repeated plan cannot report anything twice.
#[derive(Debug, Default)]
pub struct AttributionRetry {
    attempts: u32,
    /// The values without a writer on the first plan.
    first: HashSet<ValueKey>,
    /// The states held-back plans showed, one entry per value and data: a
    /// snapshot or a write saw them, so they are reported even when the
    /// value is back or overwritten before the last attempt.
    held: Vec<Planned>,
    /// Held states whose scope the committing scan could not read. They
    /// outlive the poll until a scan reads the scope again: a value still
    /// there is reported by the snapshot diff, one gone is reported from
    /// here.
    unread: Vec<Planned>,
}

/// The most held states that wait for an unreadable scope.
const MAX_UNREAD_HELD: usize = 64;

impl AttributionRetry {
    /// Decide after a poll was planned. `counters` are the poll's scratch
    /// counters; on commit they also receive the retry outcome.
    ///
    /// On commit a state a held-back plan showed that the final plan no
    /// longer leaves (the value went back or was overwritten while the poll
    /// waited) is added to `planned`, marked short-lived.
    pub fn decide(
        &mut self,
        planned: &mut Vec<Planned>,
        cutoff: i64,
        commit: Commit<'_>,
        sensor_active: bool,
        counters: &Counters,
    ) -> Attempt {
        let unattributed = |p: &Planned| {
            p.observed_at.is_none() && p.writer.is_none() && p.data.category != "storm"
        };
        let missing: HashSet<ValueKey> = planned
            .iter()
            .filter(|p| unattributed(p))
            .map(|p| value_key(&p.data))
            .collect();
        if sensor_active
            && !missing.is_empty()
            && missing.len() <= ATTRIBUTION_RETRY_MAX_CHANGES
            && self.attempts < ATTRIBUTION_RETRIES
        {
            if self.attempts == 0 {
                self.first = missing.clone();
            }
            // Every state a plan showed is kept, not only the first and not
            // only the unattributed: a value overwritten while the poll
            // waits had both, and a value deleted meanwhile is replanned
            // from writes that may not carry its data.
            for p in planned.iter().filter(|p| known_state(p)) {
                let state = observed_state(&p.data);
                if !self.held.iter().any(|h| observed_state(&h.data) == state) {
                    let mut p = p.clone();
                    p.reverted_at = Some(cutoff);
                    self.held.push(p);
                }
            }
            self.attempts += 1;
            for (key_path, value_name) in &missing {
                tracing::debug!(
                    target: LOG,
                    key = %key_path,
                    value = %value_name,
                    attempt = self.attempts,
                    "snapshot change has no writer yet; planning the poll again"
                );
            }
            return Attempt::Retry;
        }
        if self.attempts > 0 || !self.unread.is_empty() {
            counters
                .attribution_retries
                .fetch_add(u64::from(self.attempts), Ordering::Relaxed);
            let late = planned
                .iter()
                .filter(|p| {
                    p.observed_at.is_none()
                        && p.writer.is_some()
                        && self.first.contains(&value_key(&p.data))
                })
                .count();
            counters
                .late_attributed
                .fetch_add(late as u64, Ordering::Relaxed);
            let present: HashSet<(ValueKey, Option<String>)> = planned
                .iter()
                .filter(|p| known_state(p))
                .map(|p| observed_state(&p.data))
                .collect();
            let mut gone_states = Vec::new();
            // One state, one report: a state still waiting for its scope
            // may be held again by a poll that read the scope in between.
            // The older entry keeps its identity.
            let mut pending = std::mem::take(&mut self.unread);
            for held in std::mem::take(&mut self.held) {
                let state = observed_state(&held.data);
                if !pending.iter().any(|p| observed_state(&p.data) == state) {
                    pending.push(held);
                }
            }
            for held in pending
                .into_iter()
                .filter(|p| !present.contains(&observed_state(&p.data)))
            {
                // The last write before the snapshot that saw the value is
                // that state when ETW missed its data: it gets the data
                // instead of a second event for the same occurrence. A
                // delete or a write with other data in between means the
                // value was written again after it, by a write ETW missed.
                let seen_at = held.reverted_at.unwrap_or(i64::MAX);
                let key = value_key(&held.data);
                let last = planned
                    .iter_mut()
                    .filter(|p| {
                        p.observed_at.is_some_and(|at| at <= seen_at) && value_key(&p.data) == key
                    })
                    .max_by_key(|p| p.observed_at)
                    .filter(|p| {
                        held.data.new_value.is_some()
                            && matches!(p.action, EventAction::Create | EventAction::Modify)
                            && p.data.new_value.is_none()
                    });
                match last {
                    Some(write) => write.data.new_value = held.data.new_value.clone(),
                    None => gone_states.push(held),
                }
            }
            for mut gone in gone_states {
                // A value the last scan could not read is not gone: the
                // retained baseline stands in for it. It waits for a scan
                // that reads the scope again.
                if commit
                    .unread
                    .covers(&gone.data.key_path, gone.data.user_sid.as_deref())
                {
                    if self.unread.len() < MAX_UNREAD_HELD {
                        tracing::debug!(
                            target: LOG,
                            key = %gone.data.key_path,
                            value = %gone.data.value_name,
                            "held snapshot change in an unreadable scope; kept for the next readable poll"
                        );
                        self.unread.push(gone);
                    } else {
                        counters.unread_overflow.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                // The scratch gate that admitted it on the held-back plan
                // was discarded: the committed one is charged now.
                if !commit
                    .gate
                    .admit(watched_category(&gone.data.category), commit.now)
                {
                    continue;
                }
                tracing::debug!(
                    target: LOG,
                    key = %gone.data.key_path,
                    value = %gone.data.value_name,
                    "snapshot change gone again while waiting for its writer; reported as seen"
                );
                counters.short_lived_events.fetch_add(1, Ordering::Relaxed);
                counters.retry_reverted.fetch_add(1, Ordering::Relaxed);
                gone.data.short_lived = Some(true);
                planned.push(gone);
            }
        }
        if sensor_active {
            counters
                .unattributed_changes
                .fetch_add(missing.len() as u64, Ordering::Relaxed);
            for (key_path, value_name) in &missing {
                tracing::debug!(
                    target: LOG,
                    key = %key_path,
                    value = %value_name,
                    attempts = self.attempts,
                    "snapshot change reported without writer"
                );
            }
        }
        *self = Self {
            unread: std::mem::take(&mut self.unread),
            ..Self::default()
        };
        Attempt::Commit
    }
}

/// Identity of an event only ETW saw. Deterministic over what was observed,
/// so a retried handoff repeats the id and the backend stores it once.
/// The id of a snapshot change reported after it was gone again: one id per
/// occurrence, stable while the batch is handed over again.
pub fn reverted_event_id(
    reverted_at: i64,
    action: &EventAction,
    data: &RegistryEventData,
) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"trapd/registry-reverted-event/v1\0");
    hasher.update(reverted_at.to_le_bytes());
    hasher.update(serde_json::to_vec(&(action, data)).unwrap_or_default());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

pub fn writer_event_id(
    observed_at: i64,
    writer: Writer,
    action: &EventAction,
    data: &RegistryEventData,
) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"trapd/registry-writer-event/v1\0");
    hasher.update(observed_at.to_le_bytes());
    hasher.update(writer.pid.to_le_bytes());
    hasher.update(writer.process_start_time.unwrap_or(0).to_le_bytes());
    hasher.update(serde_json::to_vec(&(action, data)).unwrap_or_default());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::registry_watch::tests::FakeReg;
    use crate::collectors::registry_watch::{
        category_for_key_path, plan_events, snapshot, stable_event_id, RegRoot, SPECS,
        STORM_MAX_PER_WINDOW,
    };

    const SID: &str = "S-1-5-21-1-2-3-1001";
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const T0: i64 = 134_000_000_000_000_000;
    const SECOND: i64 = 10_000_000;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn open_payload(base: u64, key: u64, status: u32, base_name: &str, relative: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(base.to_le_bytes());
        out.extend(key.to_le_bytes());
        out.extend(status.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(wide(base_name));
        out.extend(wide(relative));
        out
    }

    fn set_payload(
        key: u64,
        status: u32,
        kind: u32,
        data_size: u32,
        key_name: &str,
        value: &str,
        captured: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(key.to_le_bytes());
        out.extend(status.to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(data_size.to_le_bytes());
        out.extend(wide(key_name));
        out.extend(wide(value));
        out.extend((captured.len() as u16).to_le_bytes());
        out.extend(captured);
        // Previous data: type, size, captured size, no bytes.
        out.extend(0u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    fn delete_payload(key: u64, status: u32, key_name: &str, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(key.to_le_bytes());
        out.extend(status.to_le_bytes());
        out.extend(wide(key_name));
        out.extend(wide(value));
        out
    }

    fn rules() -> PathRules {
        PathRules::new(SPECS, Some(1))
    }

    fn no_live(_: i32) -> Option<u64> {
        None
    }

    fn open(tracker: &mut Tracker, counters: &Counters, base: u64, key: u64, relative: &str) {
        let payload = open_payload(base, key, 0, "", relative);
        tracker.key_opened(&parse_key_open(&payload, 8).unwrap(), counters);
    }

    fn set_sz(
        tracker: &Tracker,
        key: u64,
        value: &str,
        data: &str,
        pid: u32,
        at: i64,
    ) -> Option<WriteOp> {
        let data = wide(data);
        let payload = set_payload(key, 0, 1, data.len() as u32, "", value, &data);
        tracker.value_set(&parse_value_set(&payload, 8).unwrap(), pid, at, &no_live)
    }

    fn delete(tracker: &Tracker, key: u64, value: &str, pid: u32, at: i64) -> Option<WriteOp> {
        let payload = delete_payload(key, 0, "", value);
        tracker.value_deleted(&parse_value_delete(&payload, 8).unwrap(), pid, at, &no_live)
    }

    // ── payloads ────────────────────────────────────────────────────────────

    #[test]
    fn payloads_parse_with_both_pointer_sizes_and_reject_short_input() {
        let payload = open_payload(0x11, 0x22, 0, "", r"\REGISTRY\MACHINE\SOFTWARE");
        let open = parse_key_open(&payload, 8).unwrap();
        assert_eq!(
            (open.base_object, open.key_object, open.status),
            (0x11, 0x22, 0)
        );
        assert_eq!(
            key_text(open.relative_name).unwrap(),
            r"\REGISTRY\MACHINE\SOFTWARE"
        );
        assert!(open.base_name.is_empty());

        let mut narrow = Vec::new();
        narrow.extend(0x11u32.to_le_bytes());
        narrow.extend(0x22u32.to_le_bytes());
        narrow.extend(0u32.to_le_bytes());
        narrow.extend(2u32.to_le_bytes());
        narrow.extend(wide("Base"));
        narrow.extend(wide("Rel"));
        let open = parse_key_open(&narrow, 4).unwrap();
        assert_eq!((open.base_object, open.key_object), (0x11, 0x22));
        assert_eq!(key_text(open.base_name).unwrap(), "Base");
        assert_eq!(key_text(open.relative_name).unwrap(), "Rel");

        let data = wide("calc.exe");
        let payload = set_payload(0x22, 0, 1, data.len() as u32, "", "x", &data);
        let set = parse_value_set(&payload, 8).unwrap();
        assert_eq!(set.captured, &data[..]);
        assert_eq!(value_name_text(set.value_name).unwrap(), "x");

        // Every truncation is refused or parsed, never a panic.
        for payload in [
            open_payload(1, 2, 0, "a", "b"),
            set_payload(2, 0, 1, 4, "k", "v", &[1, 2, 3, 4]),
            delete_payload(2, 0, "k", "v"),
        ] {
            for cut in 0..payload.len() {
                let _ = parse_key_open(&payload[..cut], 8);
                let _ = parse_value_set(&payload[..cut], 8);
                let _ = parse_value_delete(&payload[..cut], 8);
                let _ = parse_key_open(&payload[..cut], 4);
            }
        }
        assert!(parse_key_open(&[0; 19], 8).is_none());
        assert!(parse_key_open(&[0; 64], 2).is_none());
        // A capture length beyond the payload is refused.
        let mut lying = set_payload(2, 0, 1, 4, "", "v", &[]);
        let at = lying.len() - 12;
        lying[at..at + 2].copy_from_slice(&500u16.to_le_bytes());
        assert!(parse_value_set(&lying, 8).is_none());
    }

    #[test]
    fn values_render_like_the_snapshot_or_stay_unknown() {
        let text = wide("calc.exe");
        let payload = set_payload(1, 0, 1, text.len() as u32, "", "v", &text);
        assert_eq!(
            rendered_value(&parse_value_set(&payload, 8).unwrap()).as_deref(),
            Some("calc.exe")
        );
        // A cut text capture is not a value.
        let payload = set_payload(1, 0, 1, text.len() as u32 + 40, "", "v", &text);
        assert_eq!(rendered_value(&parse_value_set(&payload, 8).unwrap()), None);
        let payload = set_payload(1, 0, 4, 4, "", "v", &7u32.to_le_bytes());
        assert_eq!(
            rendered_value(&parse_value_set(&payload, 8).unwrap()).as_deref(),
            Some("7")
        );
        // Binary data is shown by its first 64 bytes, so a longer value is
        // known from a 64-byte capture and unknown from a shorter one.
        let blob = [0xabu8; 64];
        let payload = set_payload(1, 0, 3, 4096, "", "v", &blob);
        assert_eq!(
            rendered_value(&parse_value_set(&payload, 8).unwrap()),
            Some("ab".repeat(64))
        );
        let payload = set_payload(1, 0, 3, 4096, "", "v", &blob[..63]);
        assert_eq!(rendered_value(&parse_value_set(&payload, 8).unwrap()), None);
        let payload = set_payload(1, 0, 3, 300_000, "", "v", &blob);
        assert_eq!(
            rendered_value(&parse_value_set(&payload, 8).unwrap()).as_deref(),
            Some("<value too large: 300000 bytes>")
        );
    }

    // ── paths ───────────────────────────────────────────────────────────────

    #[test]
    fn kernel_names_become_snapshot_paths() {
        let rules = rules();
        assert_eq!(
            rules
                .canonical(r"\REGISTRY\MACHINE\software\microsoft\windows\currentversion\run")
                .as_deref(),
            Some(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        );
        assert_eq!(
            rules
                .canonical(&format!(r"\Registry\User\{SID}\{}\", RUN.to_uppercase()))
                .as_deref(),
            Some(format!(r"HKU\{SID}\{RUN}").as_str())
        );
        // The per-user classes link and its target are one key.
        let via_link = rules
            .canonical(&format!(
                r"\REGISTRY\USER\{SID}\Software\Classes\ms-settings\shell\open\command"
            ))
            .unwrap();
        assert_eq!(
            via_link,
            format!(r"HKU\{SID}_Classes\ms-settings\Shell\Open\command")
        );
        assert_eq!(
            rules.canonical(&format!(
                r"\REGISTRY\USER\{SID}_Classes\MS-SETTINGS\Shell\Open\Command"
            )),
            Some(via_link)
        );
        // Only the current control set is the one the snapshot reads.
        assert_eq!(
            rules
                .canonical(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\demo")
                .as_deref(),
            Some(r"HKLM\SYSTEM\CurrentControlSet\Services\demo")
        );
        assert_eq!(
            rules.canonical(r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Services\demo"),
            None
        );
        assert_eq!(
            PathRules::new(SPECS, None)
                .canonical(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\demo"),
            None
        );
        assert_eq!(
            rules
                .canonical(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\demo")
                .as_deref(),
            Some(r"HKLM\SYSTEM\CurrentControlSet\Services\demo")
        );
        for refused in [
            r"\REGISTRY\A\{app-hive}\Software",
            r"\REGISTRY\USER\.DEFAULT\Software",
            r"\REGISTRY\USER\S-1-5-18\Software",
            r"\REGISTRY\MACHINEX\SOFTWARE",
            r"\REGISTRY\MACHINE\SOFTWARE\\Microsoft",
            r"C:\Windows",
            "",
        ] {
            assert_eq!(rules.canonical(refused), None, "{refused}");
        }
        assert_eq!(
            rules.canonical(r"\REGISTRY\MACHINE").as_deref(),
            Some("HKLM")
        );
        assert_eq!(rules.canonical(r"\REGISTRY\USER\").as_deref(), Some("HKU"));
    }

    #[test]
    fn relation_agrees_with_the_watch_table() {
        let rules = rules();
        let classes = format!(r"HKU\{SID}_Classes");
        let user = format!(r"HKU\{SID}");
        let inside = [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Services".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Services\demo".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Parameters".to_string(),
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe"
                .to_string(),
            format!(r"{user}\{RUN}"),
            format!(r"{user}\Environment"),
            format!(r"{classes}\CLSID"),
            format!(r"{classes}\CLSID\{{1}}"),
            format!(r"{classes}\CLSID\{{1}}\InprocServer32"),
            format!(r"{classes}\ms-settings\Shell\Open\command"),
            format!(r"{classes}\Folder\shell\open\command"),
        ];
        let ancestors = [
            "HKLM".to_string(),
            "HKU".to_string(),
            r"HKLM\SOFTWARE".to_string(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet".to_string(),
            user.clone(),
            classes.clone(),
            format!(r"{user}\Software\Microsoft"),
            format!(r"{classes}\ms-settings"),
            format!(r"{classes}\ms-settings\Shell\Open"),
        ];
        let outside = [
            r"HKLM\SOFTWARE\Classes\CLSID\{1}".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Other".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Parameters\Deeper".to_string(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunX".to_string(),
            format!(r"{user}\Software\Vendor"),
            format!(r"{classes}\CLSID\{{1}}\Other"),
            format!(r"{classes}\ms-settings\Shell\Open\command\deeper"),
            format!(r"{classes}\.txt"),
        ];
        for path in &inside {
            assert_eq!(rules.relation(path), Relation::Inside, "{path}");
            assert!(category_for_key_path(path).is_some(), "{path}");
        }
        for path in ancestors.iter().chain(&outside) {
            assert!(category_for_key_path(path).is_none(), "{path}");
        }
        for path in &ancestors {
            assert_eq!(rules.relation(path), Relation::Ancestor, "{path}");
        }
        for path in &outside {
            assert_eq!(rules.relation(path), Relation::Outside, "{path}");
        }
        // Every table entry is reachable: the key itself is inside and each
        // parent is an ancestor, for all three scopes.
        for spec in SPECS {
            let root = match spec.scope {
                Scope::Machine => "HKLM".to_string(),
                Scope::User => user.clone(),
                Scope::UserClasses => classes.clone(),
            };
            let full = format!(r"{root}\{}", spec.path);
            assert_eq!(rules.relation(&full), Relation::Inside, "{full}");
            let mut parent = full.as_str();
            while let Some((head, _)) = parent.rsplit_once('\\') {
                assert_ne!(rules.relation(head), Relation::Outside, "{head}");
                parent = head;
            }
        }
    }

    // ── tracker ─────────────────────────────────────────────────────────────

    #[test]
    fn a_run_value_written_through_a_relative_open_names_the_writer() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        tracker.process_started(4242, (T0 - SECOND) as u64, &counters);
        // reg.exe: HKCU, then the Run key relative to it, in the caller's case.
        open(
            &mut tracker,
            &counters,
            0,
            0xa0,
            &format!(r"\REGISTRY\USER\{SID}"),
        );
        open(&mut tracker, &counters, 0xa0, 0xa1, &RUN.to_lowercase());
        let op = set_sz(&tracker, 0xa1, "x", "calc.exe", 4242, T0).unwrap();
        assert_eq!(op.key.category, "run_key");
        assert_eq!(op.key.key_path, format!(r"HKU\{SID}\{RUN}"));
        assert_eq!(op.key.value_name, "x");
        assert_eq!(op.key.user_sid.as_deref(), Some(SID));
        assert_eq!(op.kind, OpKind::Set(Some("calc.exe".into())));
        assert_eq!(
            (op.pid, op.process_start_time),
            (4242, Some((T0 - SECOND) as u64))
        );
        let gone = delete(&tracker, 0xa1, "x", 4242, T0 + 1).unwrap();
        assert_eq!(gone.kind, OpKind::Delete);
        assert_eq!(gone.key, op.key);
    }

    #[test]
    fn the_fodhelper_key_is_followed_through_every_level() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        open(
            &mut tracker,
            &counters,
            0,
            1,
            &format!(r"\REGISTRY\USER\{SID}"),
        );
        open(&mut tracker, &counters, 1, 2, r"Software\Classes");
        open(&mut tracker, &counters, 2, 3, "ms-settings");
        open(&mut tracker, &counters, 3, 4, r"Shell\Open\command");
        let handler = set_sz(&tracker, 4, "", r"C:\Users\Public\p.exe", 9, T0).unwrap();
        assert_eq!(handler.key.category, "uac_hijack");
        assert_eq!(handler.key.value_name, "(Default)");
        assert_eq!(
            handler.key.key_path,
            format!(r"HKU\{SID}_Classes\ms-settings\Shell\Open\command")
        );
        assert!(set_sz(&tracker, 4, "DelegateExecute", "", 9, T0).is_some());
        // Other values of a watched key are not telemetry.
        assert!(set_sz(&tracker, 4, "Unrelated", "x", 9, T0).is_none());
        assert_eq!(counters.unresolved_base.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn unrelated_and_failed_operations_produce_nothing() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        open(
            &mut tracker,
            &counters,
            0,
            1,
            r"\REGISTRY\MACHINE\SOFTWARE\Vendor\App",
        );
        assert!(set_sz(&tracker, 1, "x", "y", 5, T0).is_none());
        // A failed open leaves no name behind; a failed write is no write.
        let failed = open_payload(
            0,
            2,
            0xC000_0034,
            "",
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        );
        tracker.key_opened(&parse_key_open(&failed, 8).unwrap(), &counters);
        assert!(set_sz(&tracker, 2, "x", "y", 5, T0).is_none());
        open(
            &mut tracker,
            &counters,
            0,
            3,
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        );
        let data = wide("y");
        let denied = set_payload(3, 0xC000_0022, 1, data.len() as u32, "", "x", &data);
        assert!(tracker
            .value_set(&parse_value_set(&denied, 8).unwrap(), 5, T0, &no_live)
            .is_none());
        let denied = delete_payload(3, 0xC000_0022, "", "x");
        assert!(tracker
            .value_deleted(&parse_value_delete(&denied, 8).unwrap(), 5, T0, &no_live)
            .is_none());
        // A key below an irrelevant one is irrelevant without being unknown.
        open(&mut tracker, &counters, 1, 4, "Sub");
        assert_eq!(counters.unresolved_base.load(Ordering::Relaxed), 0);
        assert!(tracker.objects.len() == 1);
    }

    #[test]
    fn a_reused_key_object_never_keeps_its_old_name() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        let run = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        open(&mut tracker, &counters, 0, 7, run);
        assert!(set_sz(&tracker, 7, "x", "y", 5, T0).is_some());
        // Closed and handed out again for an unwatched key.
        open(
            &mut tracker,
            &counters,
            0,
            7,
            r"\REGISTRY\MACHINE\SOFTWARE\Vendor",
        );
        assert!(set_sz(&tracker, 7, "x", "y", 5, T0).is_none());
        // ... or for a key whose name cannot be built.
        open(&mut tracker, &counters, 0, 7, run);
        open(&mut tracker, &counters, 0xdead, 7, "Whatever");
        assert!(set_sz(&tracker, 7, "x", "y", 5, T0).is_none());
        assert_eq!(counters.unresolved_base.load(Ordering::Relaxed), 1);
        // Lost events drop every name.
        open(&mut tracker, &counters, 0, 7, run);
        tracker.events_lost();
        assert!(set_sz(&tracker, 7, "x", "y", 5, T0).is_none());
    }

    #[test]
    fn names_carried_by_the_event_are_used_when_present() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        // KeyName on the write itself, no open seen.
        let data = wide("y");
        let payload = set_payload(
            0x99,
            0,
            1,
            data.len() as u32,
            &format!(r"\REGISTRY\USER\{SID}\{RUN}"),
            "x",
            &data,
        );
        let op = tracker
            .value_set(&parse_value_set(&payload, 8).unwrap(), 5, T0, &no_live)
            .unwrap();
        assert_eq!(op.key.key_path, format!(r"HKU\{SID}\{RUN}"));
        // BaseName on an open whose base object was never seen.
        let payload = open_payload(0x50, 0x51, 0, &format!(r"\REGISTRY\USER\{SID}"), RUN);
        tracker.key_opened(&parse_key_open(&payload, 8).unwrap(), &counters);
        assert!(set_sz(&tracker, 0x51, "x", "y", 5, T0).is_some());
        // A relative KeyName is not trusted as a path.
        let payload = set_payload(0x98, 0, 1, data.len() as u32, RUN, "x", &data);
        assert!(tracker
            .value_set(&parse_value_set(&payload, 8).unwrap(), 5, T0, &no_live)
            .is_none());
    }

    #[test]
    fn tables_are_bounded() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        for n in 0..(MAX_KEY_OBJECTS as u64 + 10) {
            open(
                &mut tracker,
                &counters,
                0,
                1000 + n,
                &format!(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\svc{n}"),
            );
            assert!(tracker.objects.len() <= MAX_KEY_OBJECTS);
        }
        assert_eq!(counters.object_table_resets.load(Ordering::Relaxed), 1);
        for n in 0..(MAX_OUTSIDE_OBJECTS as u64 + 10) {
            open(
                &mut tracker,
                &counters,
                0,
                1_000_000 + n,
                r"\REGISTRY\MACHINE\SOFTWARE\Vendor",
            );
            assert!(tracker.outside.len() <= MAX_OUTSIDE_OBJECTS);
        }
        for pid in 1..=(MAX_GENERATIONS as i32 + 10) {
            tracker.process_started(pid, 1, &counters);
            assert!(tracker.generations.by_pid.len() <= MAX_GENERATIONS);
        }
        assert_eq!(counters.generation_table_resets.load(Ordering::Relaxed), 1);
        // An oversized key name is counted, not followed.
        let long = format!(r"\REGISTRY\MACHINE\{}", "a".repeat(MAX_KEY_UNITS + 1));
        open(&mut tracker, &counters, 0, 5, &long);
        assert_eq!(counters.oversized.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_writer_generation_is_only_reported_when_proven() {
        let mut generations = Generations::default();
        let start = (T0 - 10 * SECOND) as u64;
        generations.started(100, start);
        assert_eq!(generations.at(100, T0, &no_live), Some(start));
        // A write stamped before the start belongs to an earlier process.
        assert_eq!(generations.at(100, T0 - 20 * SECOND, &no_live), None);
        // Stopped before the write: a later process reused the pid unseen.
        generations.stopped(100, T0 - SECOND);
        assert_eq!(generations.at(100, T0, &no_live), None);
        // Stopped after the write (the usual `reg.exe`): still the writer.
        assert_eq!(generations.at(100, T0 - 2 * SECOND, &no_live), Some(start));
        // A stop stamped before the start is about the previous generation.
        generations.started(101, start);
        generations.stopped(101, T0 - 60 * SECOND);
        assert_eq!(generations.at(101, T0, &no_live), Some(start));
        // Never seen starting: the live process counts only when it is older
        // than the write.
        let older = |_: i32| Some((T0 - 5 * SECOND) as u64);
        let younger = |_: i32| Some((T0 + 5 * SECOND) as u64);
        assert_eq!(
            generations.at(7, T0, &older),
            Some((T0 - 5 * SECOND) as u64)
        );
        assert_eq!(generations.at(7, T0, &younger), None);
        assert_eq!(generations.at(7, T0, &|_| Some(0)), None);
        assert_eq!(generations.at(7, -1, &older), None);
    }

    #[test]
    fn late_writes_the_previous_snapshot_shows_are_not_replayed() {
        let counters = Counters::default();
        let mut world = World::new();
        world.write("x", "final.exe");
        // The snapshot saw the change before ETW delivered its writes.
        let first = describe(&world.poll(Vec::new()));
        assert_eq!(first.len(), 1);
        let late = vec![
            op("x", OpKind::Set(Some("intermediate.exe".into())), 100, T0),
            op("x", OpKind::Set(Some("final.exe".into())), 100, T0 + 1),
        ];
        let reported = changed_values(&Snapshot::default(), &world.old);
        let kept = drop_represented(late.clone(), &world.old, &reported, T0 + 1, &counters);
        assert!(kept.is_empty());
        assert!(world.poll(kept).is_empty());
        // Writes after the previous snapshot are new and stay.
        assert_eq!(
            drop_represented(late.clone(), &world.old, &reported, T0 - 1, &counters).len(),
            2
        );
        // Early writes that end elsewhere are not what the snapshot shows.
        let other = vec![op("x", OpKind::Set(Some("other.exe".into())), 100, T0)];
        assert_eq!(
            drop_represented(other, &world.old, &reported, T0 + 1, &counters).len(),
            1
        );
    }

    #[test]
    fn a_literal_default_name_is_not_the_unnamed_value() {
        let mut unnamed = op("x", OpKind::Delete, 100, T0);
        unnamed.key.value_name = "(Default)".into();
        let mut literal = unnamed.clone();
        literal.key.value_name = "(default)".into();
        assert_ne!(folded(&unnamed.key), folded(&literal.key));
        let mut upper = literal.clone();
        upper.key.value_name = "(DEFAULT)".into();
        assert_eq!(folded(&literal.key), folded(&upper.key));
    }

    #[test]
    fn a_cycle_spelled_in_two_cases_is_one_value() {
        let mut world = World::new();
        let mut delete = op("x", OpKind::Delete, 100, T0 + 1);
        delete.key.value_name = delete.key.value_name.to_ascii_uppercase();
        let cycle = vec![
            op("x", OpKind::Set(Some("evil.exe".into())), 100, T0),
            delete,
        ];
        let events = describe(&world.poll(cycle));
        assert_eq!(events.len(), 2, "{events:?}");
    }

    #[test]
    fn an_unreported_cycle_before_the_snapshot_is_kept() {
        let counters = Counters::default();
        let mut world = World::new();
        // Nothing changed in the snapshot: the value was set and deleted
        // between the cutoff and the end of the read.
        assert!(world.poll(Vec::new()).is_empty());
        let reported = changed_values(&world.old, &world.old);
        let cycle = vec![
            op("x", OpKind::Set(Some("evil.exe".into())), 100, T0),
            op("x", OpKind::Delete, 100, T0 + 1),
        ];
        let kept = drop_represented(cycle, &world.old, &reported, T0 + 1, &counters);
        assert_eq!(kept.len(), 2);
        assert!(!world.poll(kept).is_empty());
    }

    #[test]
    fn lost_events_drop_cached_generations() {
        let counters = Counters::default();
        let mut tracker = Tracker::new(rules());
        let start = (T0 - 10 * SECOND) as u64;
        tracker.process_started(100, start, &counters);
        assert_eq!(tracker.generations.at(100, T0, &no_live), Some(start));
        // Stop and restart of pid 100 may have been among the lost events.
        tracker.events_lost();
        assert_eq!(tracker.generations.at(100, T0, &no_live), None);
    }

    // ── hub ─────────────────────────────────────────────────────────────────

    fn op(name: &str, kind: OpKind, pid: i32, at: i64) -> WriteOp {
        WriteOp {
            at,
            key: EntryKey {
                category: "run_key",
                user_sid: Some(SID.into()),
                key_path: format!(r"HKU\{SID}\{RUN}"),
                value_name: name.into(),
            },
            kind,
            pid,
            process_start_time: Some(1),
        }
    }

    fn set(name: &str, value: &str, pid: i32, at: i64) -> WriteOp {
        op(name, OpKind::Set(Some(value.into())), pid, at)
    }

    #[test]
    fn the_queue_folds_repeats_limits_the_rate_and_is_bounded() {
        let hub = WriterHub::default();
        assert!(hub.record(set("x", "a", 1, T0)));
        assert!(!hub.record(set("x", "a", 1, T0 + 1)), "same write again");
        assert!(hub.record(set("x", "a", 2, T0 + 2)), "another process");
        assert_eq!(hub.counters.repeats_folded.load(Ordering::Relaxed), 1);
        // A burst of distinct writes in one instant: the burst passes, the
        // rest is refused and counted.
        let mut accepted = 0;
        for n in 0..(OPS_BURST * 3) {
            accepted += u32::from(hub.record(set(&format!("v{n}"), "a", 1, T0 + 3)));
        }
        assert!(accepted <= OPS_BURST);
        assert_eq!(
            hub.counters.rate_limited.load(Ordering::Relaxed),
            u64::from(OPS_BURST * 3 - accepted)
        );
        // Sustained over a long time the queue itself is the bound.
        let hub = WriterHub::default();
        for n in 0..(MAX_PENDING_OPS as i64 + 50) {
            hub.record(set(&format!("v{n}"), "a", 1, T0 + n * SECOND));
        }
        assert_eq!(hub.counters.queue_full.load(Ordering::Relaxed), 50);
        assert_eq!(hub.drain_until(i64::MAX).len(), MAX_PENDING_OPS);
        let labels = hub.counters.snapshot();
        assert_eq!(labels["queue_full"], 50);
        assert!(
            !labels.contains_key("rate_limited"),
            "zero counters are omitted"
        );
    }

    #[test]
    fn draining_stops_at_the_cutoff() {
        let hub = WriterHub::default();
        hub.record(set("a", "1", 1, T0));
        hub.record(set("b", "1", 1, T0 + SECOND));
        hub.record(set("c", "1", 1, T0 + 2 * SECOND));
        let first = hub.drain_until(T0 + SECOND);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].key.value_name, "a");
        assert!(hub.drain_until(T0 + SECOND).is_empty());
        assert_eq!(hub.drain_until(T0 + 2 * SECOND).len(), 1);
    }

    // ── reconciliation ──────────────────────────────────────────────────────

    struct World {
        reg: FakeReg,
        old: Snapshot,
        gate: StormGate,
        shadow: Shadow,
        counters: Counters,
    }

    impl World {
        fn new() -> Self {
            let mut reg = FakeReg::default();
            reg.keys
                .entry((RegRoot::Users, String::new()))
                .or_default()
                .push(SID.to_string());
            reg.set(
                RegRoot::Users,
                &format!(r"{SID}\{RUN}"),
                "existing",
                "old.exe",
            );
            let old = snapshot(&reg, SPECS);
            Self {
                reg,
                old,
                gate: StormGate::default(),
                shadow: Shadow::new(),
                counters: Counters::default(),
            }
        }

        fn write(&mut self, name: &str, data: &str) {
            self.reg
                .set(RegRoot::Users, &format!(r"{SID}\{RUN}"), name, data);
        }

        fn remove(&mut self, name: &str) {
            self.reg
                .remove(RegRoot::Users, &format!(r"{SID}\{RUN}"), name);
        }

        /// One poll: snapshot, reconcile, commit like the collector does.
        fn poll(&mut self, ops: Vec<WriteOp>) -> Vec<Planned> {
            let new = snapshot(&self.reg, SPECS);
            let (planned, shadow) = plan_with_writers(
                &self.old,
                &new,
                &mut self.gate,
                Instant::now(),
                ops,
                &self.shadow,
                &Reverted::default(),
                &self.counters,
            );
            self.old = new;
            self.shadow = shadow;
            planned
        }
    }

    fn describe(planned: &[Planned]) -> Vec<String> {
        planned
            .iter()
            .map(|p| {
                format!(
                    "{}:{}:{}:{}->{}:{}",
                    if p.observed_at.is_some() {
                        "etw"
                    } else {
                        "snapshot"
                    },
                    match p.action {
                        EventAction::Create => "create",
                        EventAction::Modify => "modify",
                        EventAction::Delete => "delete",
                        _ => "other",
                    },
                    p.data.value_name,
                    p.data.old_value.as_deref().unwrap_or("-"),
                    p.data.new_value.as_deref().unwrap_or("-"),
                    p.writer.map_or("-".to_string(), |w| w.pid.to_string()),
                )
            })
            .collect()
    }

    #[test]
    fn without_writer_evidence_the_plan_is_the_snapshot_plan() {
        let mut world = World::new();
        world.write("new", "a.exe");
        world.write("existing", "changed.exe");
        let new = snapshot(&world.reg, SPECS);
        let expected = plan_events(&world.old, &new, &mut StormGate::default(), Instant::now());
        let planned = world.poll(Vec::new());
        assert_eq!(planned.len(), expected.len());
        for (planned, (action, data)) in planned.iter().zip(&expected) {
            assert!(planned.writer.is_none() && planned.observed_at.is_none());
            assert_eq!(
                serde_json::to_value((&planned.action, &planned.data)).unwrap(),
                serde_json::to_value((action, data)).unwrap()
            );
        }
        assert!(world.shadow.is_empty());
    }

    #[test]
    fn a_snapshot_change_gains_its_writer_and_keeps_its_event_id() {
        let mut world = World::new();
        world.write("x", "calc.exe");
        let new = snapshot(&world.reg, SPECS);
        let unattributed = plan_events(&world.old, &new, &mut StormGate::default(), Instant::now());
        let planned = world.poll(vec![set("x", "calc.exe", 4242, T0)]);
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:4242"]);
        // The id is computed over the data without the writer, so it is the
        // id the same change has when ETW is off.
        let baseline = b"baseline";
        assert_eq!(
            stable_event_id(baseline, planned[0].action.clone(), &planned[0].data),
            stable_event_id(baseline, unattributed[0].0.clone(), &unattributed[0].1)
        );
        assert!(planned[0].data.pid.is_none());
        assert!(world.shadow.is_empty());

        // Modify and delete likewise.
        world.write("x", "other.exe");
        let planned = world.poll(vec![set("x", "other.exe", 7, T0 + SECOND)]);
        assert_eq!(
            describe(&planned),
            ["snapshot:modify:x:calc.exe->other.exe:7"]
        );
        world.remove("x");
        let planned = world.poll(vec![op("x", OpKind::Delete, 8, T0 + 2 * SECOND)]);
        assert_eq!(describe(&planned), ["snapshot:delete:x:other.exe->-:8"]);
    }

    #[test]
    fn a_value_set_and_deleted_between_two_snapshots_is_reported() {
        // The lab case: `reg add ...\Run /v x` then `reg delete`, under a second.
        let mut world = World::new();
        let planned = world.poll(vec![
            set("x", "calc.exe", 100, T0),
            op("x", OpKind::Delete, 101, T0 + SECOND / 2),
        ]);
        assert_eq!(
            describe(&planned),
            [
                "etw:create:x:-->calc.exe:100",
                "etw:delete:x:calc.exe->-:101"
            ]
        );
        assert_eq!(planned[0].data.category, "run_key");
        assert_eq!(planned[0].data.user_sid.as_deref(), Some(SID));
        assert_eq!(planned[0].observed_at, Some(T0));
        assert!(world.shadow.is_empty());
        // Nothing is repeated by later polls.
        assert!(world.poll(Vec::new()).is_empty());
    }

    #[test]
    fn a_value_changed_and_changed_back_is_reported() {
        let mut world = World::new();
        let planned = world.poll(vec![
            set("existing", "evil.exe", 100, T0),
            set("existing", "old.exe", 100, T0 + 1),
        ]);
        assert_eq!(
            describe(&planned),
            [
                "etw:modify:existing:old.exe->evil.exe:100",
                "etw:modify:existing:evil.exe->old.exe:100"
            ]
        );
    }

    #[test]
    fn an_intermediate_value_is_reported_before_the_snapshot_change() {
        let mut world = World::new();
        world.write("x", "final.exe");
        let planned = world.poll(vec![
            set("x", "first.exe", 100, T0),
            set("x", "final.exe", 200, T0 + 1),
        ]);
        assert_eq!(
            describe(&planned),
            [
                "etw:create:x:-->first.exe:100",
                "snapshot:create:x:-->final.exe:200"
            ]
        );
    }

    #[test]
    fn rewriting_the_same_data_is_not_an_event() {
        let mut world = World::new();
        let planned = world.poll(vec![
            set("existing", "old.exe", 100, T0),
            op("missing", OpKind::Delete, 100, T0 + 1),
        ]);
        assert!(planned.is_empty());
        assert_eq!(world.counters.unchanged_writes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_write_delivered_after_its_snapshot_change_is_not_reported_again() {
        let mut world = World::new();
        // Poll 1 sees the value; ETW has not delivered the write yet.
        world.write("x", "calc.exe");
        assert_eq!(
            describe(&world.poll(Vec::new())),
            ["snapshot:create:x:-->calc.exe:-"]
        );
        // Poll 2 gets the write: the value is already known as it is.
        assert!(world.poll(vec![set("x", "calc.exe", 100, T0)]).is_empty());
        // Same for a late delete.
        world.remove("x");
        assert_eq!(
            describe(&world.poll(Vec::new())),
            ["snapshot:delete:x:calc.exe->-:-"]
        );
        assert!(world
            .poll(vec![op("x", OpKind::Delete, 100, T0 + 1)])
            .is_empty());
    }

    #[test]
    fn a_write_whose_undo_arrives_one_poll_later_is_reported_once_each() {
        // Set before the snapshot, deleted while it ran: the snapshot shows
        // nothing, the delete is delivered for the next poll.
        let mut world = World::new();
        let planned = world.poll(vec![set("x", "calc.exe", 100, T0)]);
        assert_eq!(describe(&planned), ["etw:create:x:-->calc.exe:100"]);
        assert_eq!(world.shadow.len(), 1);
        let planned = world.poll(vec![op("x", OpKind::Delete, 100, T0 + SECOND)]);
        assert_eq!(describe(&planned), ["etw:delete:x:calc.exe->-:100"]);
        assert!(world.shadow.is_empty());
    }

    #[test]
    fn a_reported_write_that_the_next_snapshot_shows_is_not_reported_twice() {
        // The write was reported from ETW while the snapshot did not show it
        // (a transaction not yet committed). The next snapshot shows it.
        let mut world = World::new();
        let planned = world.poll(vec![set("x", "calc.exe", 100, T0)]);
        assert_eq!(describe(&planned), ["etw:create:x:-->calc.exe:100"]);
        world.write("x", "calc.exe");
        assert!(world.poll(Vec::new()).is_empty());
        assert_eq!(world.counters.already_reported.load(Ordering::Relaxed), 1);
        assert!(world.shadow.is_empty());
        // The same with the write repeated in the second poll.
        let mut world = World::new();
        world.poll(vec![set("x", "calc.exe", 100, T0)]);
        world.write("x", "calc.exe");
        assert!(world
            .poll(vec![set("x", "calc.exe", 100, T0 + 1)])
            .is_empty());
        // A different value in the snapshot is a change of its own.
        let mut world = World::new();
        world.poll(vec![set("x", "calc.exe", 100, T0)]);
        world.write("x", "other.exe");
        assert_eq!(
            describe(&world.poll(Vec::new())),
            ["snapshot:create:x:-->other.exe:-"]
        );
        // A reported write nothing ever confirms is dropped and counted.
        let mut world = World::new();
        world.poll(vec![set("x", "calc.exe", 100, T0)]);
        assert!(world.poll(Vec::new()).is_empty());
        assert_eq!(world.counters.unreconciled.load(Ordering::Relaxed), 1);
        assert!(world.shadow.is_empty());
    }

    #[test]
    fn data_that_was_not_captured_explains_a_change_but_is_no_event() {
        let mut world = World::new();
        // Alone: could be a rewrite of the same data.
        assert!(world
            .poll(vec![op("existing", OpKind::Set(None), 100, T0)])
            .is_empty());
        // With a snapshot change: that is the writer.
        world.write("existing", "long.exe");
        let planned = world.poll(vec![op("existing", OpKind::Set(None), 100, T0 + 1)]);
        assert_eq!(
            describe(&planned),
            ["snapshot:modify:existing:old.exe->long.exe:100"]
        );
        // It never explains a delete.
        world.remove("existing");
        let planned = world.poll(vec![op("existing", OpKind::Set(None), 100, T0 + 2)]);
        assert_eq!(
            describe(&planned),
            ["snapshot:delete:existing:long.exe->-:-"]
        );
    }

    #[test]
    fn a_write_that_contradicts_the_snapshot_does_not_lend_its_writer() {
        let mut world = World::new();
        // ETW saw a set, the snapshot shows a delete: a write was missed.
        world.remove("existing");
        let planned = world.poll(vec![set("existing", "evil.exe", 100, T0)]);
        assert_eq!(
            describe(&planned),
            [
                "etw:modify:existing:old.exe->evil.exe:100",
                "snapshot:delete:existing:old.exe->-:-"
            ]
        );
        assert!(world.shadow.is_empty(), "the snapshot has the last word");
    }

    #[test]
    fn the_callers_spelling_of_a_key_matches_the_stored_one() {
        let mut world = World::new();
        world.write("x", "calc.exe");
        let mut write = set("X", "calc.exe", 100, T0);
        write.key.key_path = write.key.key_path.to_uppercase();
        let planned = world.poll(vec![write]);
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:100"]);
    }

    #[test]
    fn writes_to_a_hive_the_snapshot_does_not_compare_are_dropped() {
        let mut world = World::new();
        let mut write = set("x", "calc.exe", 100, T0);
        write.key.user_sid = Some("S-1-5-21-9-9-9-9".into());
        write.key.key_path = format!(r"HKU\S-1-5-21-9-9-9-9\{RUN}");
        assert!(world.poll(vec![write]).is_empty());
        assert_eq!(world.counters.not_comparable.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn writer_evidence_never_costs_a_snapshot_change_its_budget() {
        let mut world = World::new();
        // More short-lived writes than the category budget, plus one real change.
        let mut ops = Vec::new();
        for n in 0..(STORM_MAX_PER_WINDOW as i64 + 20) {
            ops.push(set(&format!("t{n}"), "a.exe", 100, T0 + 2 * n));
            ops.push(op(&format!("t{n}"), OpKind::Delete, 100, T0 + 2 * n + 1));
        }
        world.write("real", "kept.exe");
        let planned = world.poll(ops);
        assert_eq!(planned.len(), STORM_MAX_PER_WINDOW as usize);
        assert!(describe(&planned).contains(&"snapshot:create:real:-->kept.exe:-".to_string()));
        // The rest is summarised by the existing storm event.
        let later = Instant::now() + crate::collectors::registry_watch::STORM_WINDOW;
        let (planned, _) = plan_with_writers(
            &world.old,
            &world.old,
            &mut world.gate,
            later,
            Vec::new(),
            &Shadow::new(),
            &Reverted::default(),
            &world.counters,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].data.category, "storm");
        assert_eq!(planned[0].data.suppressed, Some(2 * 20 + 41));
    }

    #[test]
    fn the_shadow_is_bounded() {
        let mut world = World::new();
        let ops = (0..(MAX_SHADOW as i64 + 5))
            .map(|n| set(&format!("v{n}"), "a.exe", 100, T0 + n))
            .collect();
        world.poll(ops);
        assert_eq!(world.shadow.len(), MAX_SHADOW);
        assert_eq!(world.counters.shadow_overflow.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn writer_event_ids_are_deterministic_and_distinct() {
        let mut world = World::new();
        let planned = world.poll(vec![
            set("x", "calc.exe", 100, T0),
            op("x", OpKind::Delete, 100, T0 + 1),
        ]);
        let id = |p: &Planned| {
            writer_event_id(
                p.observed_at.unwrap(),
                p.writer.unwrap(),
                &p.action,
                &p.data,
            )
        };
        assert_eq!(id(&planned[0]), id(&planned[0]));
        assert_ne!(id(&planned[0]), id(&planned[1]));
        let mut later = planned[0].clone();
        later.observed_at = Some(T0 + 5);
        assert_ne!(id(&planned[0]), id(&later));
    }

    #[test]
    fn filetime_now_is_on_the_filetime_clock() {
        let now = filetime_now();
        let unix = crate::collectors::etw_map::filetime_timestamp(now).unwrap();
        assert!((chrono::Utc::now() - unix).num_seconds().abs() < 5);
    }

    #[test]
    fn draining_takes_out_of_order_writes_and_sorts_them() {
        let hub = WriterHub::default();
        // Per-CPU buffers: the delete is delivered before the set it undoes,
        // and a later write sits in between.
        hub.record(op("x", OpKind::Delete, 100, T0 + 3));
        hub.record(set("later", "a", 100, T0 + 5 * SECOND));
        hub.record(set("x", "p.exe", 100, T0));
        let drained = hub.drain_until(T0 + SECOND);
        assert_eq!(
            drained.iter().map(|op| op.at).collect::<Vec<_>>(),
            [T0, T0 + 3]
        );
        // Put back, they merge in time order with what stayed.
        hub.record(set("y", "b", 100, T0 + 2 * SECOND));
        hub.requeue(drained);
        let all = hub.drain_until(i64::MAX);
        assert_eq!(
            all.iter().map(|op| op.at).collect::<Vec<_>>(),
            [T0, T0 + 3, T0 + 2 * SECOND, T0 + 5 * SECOND]
        );
    }

    #[test]
    fn requeued_writes_bypass_the_rate_limit_and_the_bound() {
        let hub = WriterHub::default();
        let ops: Vec<WriteOp> = (0..(MAX_PENDING_OPS as i64 + 10))
            .map(|n| set(&format!("v{n}"), "a", 1, T0 + n))
            .collect();
        hub.requeue(ops);
        assert_eq!(hub.drain_until(i64::MAX).len(), MAX_PENDING_OPS + 10);
        assert_eq!(hub.counters.rate_limited.load(Ordering::Relaxed), 0);
        assert_eq!(hub.counters.queue_full.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_value_that_lived_between_two_snapshots_is_reported_from_its_writes() {
        // `New-ItemProperty`, 300 ms, `Remove-ItemProperty`: no snapshot
        // ever sees the value. The delete is delivered first.
        let hub = WriterHub::default();
        hub.record(op("f300", OpKind::Delete, 100, T0 + 3));
        hub.record(set("f300", "p.exe", 100, T0));
        let mut world = World::new();
        let planned = world.poll(hub.drain_until(T0 + SECOND));
        assert_eq!(
            describe(&planned),
            [
                "etw:create:f300:-->p.exe:100",
                "etw:delete:f300:p.exe->-:100"
            ]
        );
        assert!(planned.iter().all(|p| p.data.short_lived == Some(true)));
        assert_eq!(world.counters.short_lived_events.load(Ordering::Relaxed), 2);
        assert_eq!(world.counters.unchanged_writes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_short_lived_value_whose_data_was_not_captured_is_still_reported() {
        let mut world = World::new();
        let planned = world.poll(vec![
            op("f300", OpKind::Set(None), 100, T0),
            op("f300", OpKind::Delete, 100, T0 + 3),
        ]);
        assert_eq!(
            describe(&planned),
            ["etw:create:f300:-->-:100", "etw:delete:f300:-->-:100"]
        );
        assert!(planned.iter().all(|p| p.data.short_lived == Some(true)));
    }

    #[test]
    fn an_uncaptured_create_the_snapshot_shows_is_one_create() {
        let mut world = World::new();
        world.write("x", "long.exe");
        let planned = world.poll(vec![op("x", OpKind::Set(None), 100, T0)]);
        assert_eq!(describe(&planned), ["snapshot:create:x:-->long.exe:100"]);
        assert_eq!(planned[0].data.short_lived, None);
        // Data written right after the create belongs to it.
        world.write("y", "b.exe");
        let planned = world.poll(vec![
            op("y", OpKind::Set(None), 100, T0 + 1),
            op("y", OpKind::Set(None), 100, T0 + 2),
            set("y", "b.exe", 100, T0 + 3),
        ]);
        assert_eq!(describe(&planned), ["snapshot:create:y:-->b.exe:100"]);
        // And with a delete after it, one create and one delete.
        let planned = world.poll(vec![
            op("z", OpKind::Set(None), 100, T0 + 4),
            set("z", "c.exe", 100, T0 + 5),
            op("z", OpKind::Delete, 100, T0 + 6),
        ]);
        assert_eq!(
            describe(&planned),
            ["etw:create:z:-->c.exe:100", "etw:delete:z:c.exe->-:100"]
        );
    }

    /// The collector's poll: drain, plan with scratch counters, retry or
    /// commit, exactly like `regwatch`.
    struct Collector {
        world: World,
        hub: WriterHub,
        reported: HashSet<ValueKey>,
        reverted: Reverted,
        represented_until: i64,
        retry: AttributionRetry,
        active: bool,
        unread: Unread,
    }

    impl Collector {
        fn new() -> Self {
            Self {
                world: World::new(),
                hub: WriterHub::default(),
                reported: HashSet::new(),
                reverted: Reverted::default(),
                represented_until: T0 - SECOND,
                retry: AttributionRetry::default(),
                active: true,
                unread: Unread::default(),
            }
        }

        /// `None` when the poll is planned again.
        fn poll(&mut self, cutoff: i64, snapshot_done: i64) -> Option<Vec<Planned>> {
            let new = snapshot(&self.world.reg, SPECS);
            let scratch = Counters::default();
            let drained = self.hub.drain_until(cutoff);
            let seen = drop_represented(
                drained.clone(),
                &self.world.old,
                &self.reported,
                self.represented_until,
                &scratch,
            );
            let mut gate = self.world.gate.clone();
            let (mut planned, shadow) = plan_with_writers(
                &self.world.old,
                &new,
                &mut gate,
                Instant::now(),
                seen,
                &self.world.shadow,
                &self.reverted,
                &scratch,
            );
            if self.retry.decide(
                &mut planned,
                cutoff,
                Commit {
                    gate: &mut gate,
                    now: Instant::now(),
                    unread: &self.unread,
                },
                self.active,
                &scratch,
            ) == Attempt::Retry
            {
                self.hub.requeue(drained);
                return None;
            }
            self.hub.counters.add(&scratch);
            self.reported = changed_values(&self.world.old, &new);
            self.reverted = Reverted::of(&planned, snapshot_done);
            self.represented_until = snapshot_done;
            self.world.old = new;
            self.world.shadow = shadow;
            self.world.gate = gate;
            Some(planned)
        }

        fn count(&self, label: &str) -> u64 {
            self.hub
                .counters
                .snapshot()
                .get(label)
                .copied()
                .unwrap_or(0)
        }
    }

    #[test]
    fn a_write_delivered_after_its_snapshot_gets_its_writer_on_the_retry() {
        // `reg add` lands after the flush: the snapshot shows the value, the
        // write is delivered a moment later, stamped after the cutoff.
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        collector.hub.record(set("x", "calc.exe", 100, T0 + 10));
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:100"]);
        assert_eq!(collector.count("attribution_retries"), 1);
        assert_eq!(collector.count("late_attributed"), 1);
        assert_eq!(collector.count("unattributed_changes"), 0);
        assert_eq!(collector.count("already_reported"), 0);
        // Nothing is reported twice, also when the write is delivered again.
        collector.hub.record(set("x", "calc.exe", 100, T0 + 10));
        let planned = collector.poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20);
        assert_eq!(planned.map(|p| p.len()), Some(0));
    }

    #[test]
    fn an_etw_event_after_the_snapshot_and_after_the_retries_is_dropped_once() {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        assert!(collector.poll(T0 + SECOND, T0 + SECOND + 20).is_none());
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
        assert_eq!(collector.count("attribution_retries"), 2);
        assert_eq!(collector.count("unattributed_changes"), 1);
        assert_eq!(collector.count("late_attributed"), 0);
        // Too late to lend its writer: dropped, not a second create.
        collector.hub.record(set("x", "calc.exe", 100, T0 + 10));
        let planned = collector.poll(T0 + 3 * SECOND, T0 + 3 * SECOND + 20);
        assert_eq!(planned.map(|p| p.len()), Some(0));
        assert_eq!(collector.count("already_reported"), 1);
    }

    #[test]
    fn a_retry_keeps_the_writes_it_had_and_reports_a_transient_once() {
        let mut collector = Collector::new();
        // A transient that ETW saw in full, plus a change still lacking
        // its write.
        collector.hub.record(set("t", "p.exe", 100, T0 - 5));
        collector.hub.record(op("t", OpKind::Delete, 100, T0 - 4));
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        collector.hub.record(set("x", "calc.exe", 200, T0 + 10));
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(
            describe(&planned),
            [
                "etw:create:t:-->p.exe:100",
                "etw:delete:t:p.exe->-:100",
                "snapshot:create:x:-->calc.exe:200"
            ]
        );
        assert_eq!(collector.count("short_lived_events"), 2, "counted once");
    }

    #[test]
    fn no_retry_without_the_sensor_or_for_a_bulk_change() {
        let mut collector = Collector::new();
        collector.active = false;
        collector.world.write("x", "calc.exe");
        let planned = collector.poll(T0, T0 + 20).unwrap();
        assert_eq!(planned.len(), 1);
        assert_eq!(collector.count("attribution_retries"), 0);
        assert_eq!(collector.count("unattributed_changes"), 0);

        let mut collector = Collector::new();
        for n in 0..=ATTRIBUTION_RETRY_MAX_CHANGES {
            collector.world.write(&format!("bulk{n}"), "a.exe");
        }
        let planned = collector.poll(T0, T0 + 20).unwrap();
        assert!(!planned.is_empty());
        assert_eq!(collector.count("attribution_retries"), 0);
    }

    #[test]
    fn counters_add_up_and_name_the_new_labels() {
        let total = Counters::default();
        let one = Counters::default();
        one.late_attributed.fetch_add(2, Ordering::Relaxed);
        one.short_lived_events.fetch_add(1, Ordering::Relaxed);
        total.add(&one);
        total.add(&one);
        let labels = total.snapshot();
        assert_eq!(labels["late_attributed"], 4);
        assert_eq!(labels["short_lived_events"], 2);
        assert_eq!(labels.len(), 2);
    }

    #[test]
    fn a_change_reverted_while_waiting_for_its_writer_is_still_reported() {
        // The snapshot sees a value without a writer; before the retry the
        // value is gone again and no write event ever arrives.
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        collector.world.remove("x");
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
        assert_eq!(planned[0].data.short_lived, Some(true));
        assert_eq!(collector.count("retry_reverted"), 1);
        assert_eq!(collector.count("short_lived_events"), 1);
        assert_eq!(collector.count("attribution_retries"), 1);
        // The value stays gone: nothing more to say about it.
        let planned = collector.poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20);
        assert_eq!(planned.map(|p| p.len()), Some(0));
    }

    #[test]
    fn a_change_still_there_after_the_retry_is_reported_once() {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        assert!(collector.poll(T0 + SECOND, T0 + SECOND + 20).is_none());
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
        assert_eq!(planned[0].data.short_lived, None);
        assert_eq!(collector.count("retry_reverted"), 0);
        assert_eq!(collector.count("unattributed_changes"), 1);
    }

    #[test]
    fn an_uncaptured_create_a_later_snapshot_shows_is_not_reported_twice() {
        // The create's event is planned before the snapshot sees the value.
        let mut world = World::new();
        let planned = world.poll(vec![op("x", OpKind::Set(None), 100, T0)]);
        assert_eq!(describe(&planned), ["etw:create:x:-->-:100"]);
        assert_eq!(world.shadow.len(), 1);
        world.write("x", "late.exe");
        let planned = world.poll(Vec::new());
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        assert_eq!(world.counters.already_reported.load(Ordering::Relaxed), 1);
        assert!(world.shadow.is_empty());
        // A real change after that is reported again.
        world.write("x", "other.exe");
        let planned = world.poll(Vec::new());
        assert_eq!(
            describe(&planned),
            ["snapshot:modify:x:late.exe->other.exe:-"]
        );
    }

    #[test]
    fn an_uncaptured_create_followed_by_its_delete_in_a_later_poll_is_a_delete() {
        let mut world = World::new();
        world.poll(vec![op("x", OpKind::Set(None), 100, T0)]);
        let planned = world.poll(vec![op("x", OpKind::Delete, 100, T0 + SECOND)]);
        assert_eq!(describe(&planned), ["etw:delete:x:-->-:100"]);
        assert!(world.shadow.is_empty());
    }

    #[test]
    fn another_process_writing_after_an_uncaptured_create_keeps_the_creator() {
        let mut world = World::new();
        world.write("x", "b.exe");
        let planned = world.poll(vec![
            op("x", OpKind::Set(None), 100, T0),
            set("x", "b.exe", 200, T0 + 1),
        ]);
        assert_eq!(
            describe(&planned),
            ["etw:create:x:-->-:100", "snapshot:create:x:-->b.exe:200"]
        );
        // The same with a value no snapshot saw.
        let planned = world.poll(vec![
            op("y", OpKind::Set(None), 100, T0 + 2),
            set("y", "c.exe", 200, T0 + 3),
            op("y", OpKind::Delete, 200, T0 + 4),
        ]);
        assert_eq!(
            describe(&planned),
            [
                "etw:create:y:-->-:100",
                "etw:modify:y:-->c.exe:200",
                "etw:delete:y:c.exe->-:200"
            ]
        );
    }

    #[test]
    fn each_reverted_occurrence_gets_its_own_id() {
        let mut collector = Collector::new();
        let mut ids = Vec::new();
        for round in 0..2 {
            let at = T0 + round * 10 * SECOND;
            collector.world.write("x", "calc.exe");
            assert!(collector.poll(at, at + 20).is_none());
            collector.world.remove("x");
            let planned = collector.poll(at + SECOND, at + SECOND + 20).unwrap();
            assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
            assert_eq!(
                planned[0].reverted_at,
                Some(at),
                "the first snapshot's cutoff"
            );
            ids.push(reverted_event_id(
                planned[0].reverted_at.unwrap(),
                &planned[0].action,
                &planned[0].data,
            ));
        }
        assert_ne!(ids[0], ids[1], "a second occurrence is no duplicate");
        assert_eq!(collector.count("retry_reverted"), 2);
    }

    /// A value seen once at T0 and gone at the retry, reported at T0 + 1 s.
    fn reverted_create() -> Collector {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        collector.world.remove("x");
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
        collector
    }

    #[test]
    fn late_writes_of_a_reverted_create_do_not_create_it_again() {
        // Agent#383: both records arrive after the commit. The create was
        // reported; the delete was not, and it names the process.
        for kind in [OpKind::Set(Some("calc.exe".into())), OpKind::Set(None)] {
            let mut collector = reverted_create();
            collector.hub.record(op("x", kind, 100, T0 - 10));
            collector.hub.record(op("x", OpKind::Delete, 100, T0 + 500));
            let planned = collector
                .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
                .unwrap();
            assert_eq!(describe(&planned), ["etw:delete:x:calc.exe->-:100"]);
            assert_eq!(collector.count("already_reported"), 1);
            assert!(collector.world.shadow.is_empty());
        }
    }

    #[test]
    fn a_new_create_after_a_reverted_one_is_reported() {
        // Written again after the commit, with or without the late record
        // of the first write.
        for late in [false, true] {
            let mut collector = reverted_create();
            if late {
                collector.hub.record(set("x", "calc.exe", 100, T0 - 10));
            }
            let again = T0 + 2 * SECOND;
            collector.hub.record(set("x", "calc.exe", 200, again - 10));
            collector
                .hub
                .record(op("x", OpKind::Delete, 200, again - 5));
            let planned = collector.poll(again, again + 20).unwrap();
            let all = describe(&planned);
            assert!(
                all.contains(&"etw:delete:x:calc.exe->-:200".to_string()),
                "{all:?}"
            );
            assert!(
                all.contains(&"etw:create:x:-->calc.exe:200".to_string()),
                "late {late}: {all:?}"
            );
        }
    }

    #[test]
    fn a_late_write_does_not_hide_that_the_value_is_back() {
        // The value is there again, its own write has not arrived, and the
        // record of the first write has the same data.
        let mut collector = reverted_create();
        collector.hub.record(set("x", "calc.exe", 100, T0 - 10));
        collector.world.write("x", "calc.exe");
        let mut planned = None;
        for round in 2..5 {
            let at = T0 + round * SECOND;
            planned = collector.poll(at, at + 20);
            if planned.is_some() {
                break;
            }
        }
        assert_eq!(
            describe(&planned.unwrap()),
            ["snapshot:create:x:-->calc.exe:-"]
        );
    }

    #[test]
    fn a_new_create_counts_also_when_the_delete_record_is_missing() {
        let mut collector = reverted_create();
        let again = T0 + 2 * SECOND;
        collector.hub.record(set("x", "calc.exe", 100, T0 - 10));
        collector.hub.record(set("x", "calc.exe", 200, again - 10));
        collector.world.write("x", "calc.exe");
        let planned = collector.poll(again, again + 20).unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:200"]);
    }

    #[test]
    fn late_writes_of_a_reverted_change_report_only_the_way_back() {
        let mut collector = Collector::new();
        collector.world.write("x", "good.exe");
        collector.active = false;
        collector.poll(T0 - 5 * SECOND, T0 - 5 * SECOND + 20);
        collector.active = true;
        collector.world.write("x", "bad.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        collector.world.write("x", "good.exe");
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(
            describe(&planned),
            ["snapshot:modify:x:good.exe->bad.exe:-"]
        );
        collector.hub.record(set("x", "bad.exe", 100, T0 - 10));
        collector.hub.record(set("x", "good.exe", 100, T0 + 500));
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert_eq!(describe(&planned), ["etw:modify:x:bad.exe->good.exe:100"]);
    }

    #[test]
    fn a_change_overwritten_while_waiting_for_its_writer_keeps_both_states() {
        let mut collector = Collector::new();
        collector.world.write("x", "malicious.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        collector.world.write("x", "benign.exe");
        assert!(collector.poll(T0 + SECOND, T0 + SECOND + 20).is_none());
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert_eq!(
            describe(&planned),
            [
                "snapshot:create:x:-->benign.exe:-",
                "snapshot:create:x:-->malicious.exe:-"
            ]
        );
        assert_eq!(planned[0].data.short_lived, None);
        assert_eq!(planned[1].data.short_lived, Some(true));
        assert_eq!(collector.count("retry_reverted"), 1);
    }

    #[test]
    fn a_state_seen_only_on_a_later_attempt_is_kept_too() {
        let mut collector = Collector::new();
        collector.world.write("x", "a.exe");
        assert!(collector.poll(T0, T0 + 20).is_none());
        collector.world.write("x", "b.exe");
        assert!(collector.poll(T0 + SECOND, T0 + SECOND + 20).is_none());
        collector.world.remove("x");
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert_eq!(
            describe(&planned),
            [
                "snapshot:create:x:-->a.exe:-",
                "snapshot:create:x:-->b.exe:-"
            ]
        );
        assert_eq!(collector.count("retry_reverted"), 2);
    }

    #[test]
    fn a_late_write_without_data_takes_the_data_the_held_snapshot_saw() {
        let mut collector = Collector::new();
        collector.world.write("x", "malicious.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        // Its write arrives late and without data, and so does the delete.
        collector
            .hub
            .record(op("x", OpKind::Set(None), 100, T0 - 5));
        collector.hub.record(op("x", OpKind::Delete, 100, T0 + 500));
        collector.world.remove("x");
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(
            describe(&planned),
            ["etw:create:x:-->malicious.exe:100", "etw:delete:x:-->-:100"],
            "one create, with the data, and its delete"
        );
        assert_eq!(collector.count("retry_reverted"), 0);
    }

    #[test]
    fn an_attributed_value_deleted_during_another_values_retry_keeps_its_data() {
        let mut collector = Collector::new();
        collector.world.write("x", "a.exe");
        collector.world.write("y", "b.exe");
        collector
            .hub
            .record(op("y", OpKind::Set(None), 100, T0 - 5));
        assert!(collector.poll(T0, T0 + 20).is_none(), "x has no writer");
        collector.world.remove("y");
        collector.hub.record(op("y", OpKind::Delete, 100, T0 + 500));
        assert!(collector.poll(T0 + SECOND, T0 + SECOND + 20).is_none());
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        let y: Vec<_> = describe(&planned)
            .into_iter()
            .filter(|d| d.contains(":y:"))
            .collect();
        assert_eq!(
            y,
            ["etw:create:y:-->b.exe:100", "etw:delete:y:-->-:100"],
            "the data the first snapshot saw is kept"
        );
    }

    #[test]
    fn reverted_changes_are_charged_to_the_storm_budget() {
        // One event of budget left: without charging the committed gate,
        // every round of create-and-remove would be reported.
        let mut collector = Collector::new();
        let now = Instant::now();
        for _ in 0..STORM_MAX_PER_WINDOW - 1 {
            assert!(collector.world.gate.admit("run_key", now));
        }
        let mut reported = 0;
        for round in 0..3 {
            let at = T0 + round * 10 * SECOND;
            let name = format!("x{round}");
            collector.world.write(&name, "calc.exe");
            if collector.poll(at, at + 20).is_some() {
                continue;
            }
            collector.world.remove(&name);
            reported += collector.poll(at + SECOND, at + SECOND + 20).unwrap().len();
        }
        assert_eq!(reported, 1);
        assert_eq!(collector.count("retry_reverted"), 1);
    }

    #[test]
    fn a_write_deleted_before_the_snapshot_does_not_take_its_data() {
        let mut collector = Collector::new();
        collector.world.write("x", "malicious.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        // Late: a create and delete both before the snapshot, so the value
        // it saw was written again by a write ETW never delivered.
        collector
            .hub
            .record(op("x", OpKind::Set(None), 100, T0 - 20));
        collector.hub.record(op("x", OpKind::Delete, 100, T0 - 10));
        collector.world.remove("x");
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert_eq!(
            describe(&planned),
            [
                "etw:create:x:-->-:100",
                "etw:delete:x:-->-:100",
                "snapshot:create:x:-->malicious.exe:-"
            ]
        );
        assert_eq!(planned[2].data.short_lived, Some(true));
    }

    #[test]
    fn a_held_change_in_a_scope_unreadable_on_retry_is_not_reverted() {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        // The scope fails to read: the retained baseline has no value.
        collector.world.remove("x");
        collector.unread = Unread::scopes([r"HKU"], &[]);
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        assert_eq!(collector.count("retry_reverted"), 0);
        // Readable again with the value unchanged: one create.
        collector.unread = Unread::default();
        collector.world.write("x", "calc.exe");
        let planned = collector.poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20);
        let planned = match planned {
            Some(planned) => planned,
            None => collector
                .poll(T0 + 3 * SECOND, T0 + 3 * SECOND + 20)
                .or_else(|| collector.poll(T0 + 4 * SECOND, T0 + 4 * SECOND + 20))
                .unwrap(),
        };
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
    }

    #[test]
    fn a_held_change_gone_while_its_scope_was_unreadable_is_reported_once_readable() {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        collector.world.remove("x");
        collector.unread = Unread::scopes([r"HKU"], &[]);
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        // Still unreadable: the change keeps waiting.
        let planned = collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .unwrap();
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        // Readable again, the value is gone: the seen change is reported.
        collector.unread = Unread::default();
        let planned = collector
            .poll(T0 + 3 * SECOND, T0 + 3 * SECOND + 20)
            .unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
        assert_eq!(planned[0].data.short_lived, Some(true));
        assert_eq!(collector.count("retry_reverted"), 1);
        let planned = collector
            .poll(T0 + 4 * SECOND, T0 + 4 * SECOND + 20)
            .unwrap();
        assert!(
            planned.is_empty(),
            "reported once: {:?}",
            describe(&planned)
        );
    }

    #[test]
    fn a_change_held_again_while_waiting_for_its_scope_is_reported_once() {
        let mut collector = Collector::new();
        collector.world.write("x", "calc.exe");
        assert!(collector.poll(T0, T0 + 20).is_none(), "held back");
        collector.world.remove("x");
        collector.unread = Unread::scopes([r"HKU"], &[]);
        let planned = collector.poll(T0 + SECOND, T0 + SECOND + 20).unwrap();
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        // Readable for one scan, the value unchanged: held again.
        collector.unread = Unread::default();
        collector.world.write("x", "calc.exe");
        assert!(collector
            .poll(T0 + 2 * SECOND, T0 + 2 * SECOND + 20)
            .is_none());
        // Unreadable on the retry again.
        collector.world.remove("x");
        collector.unread = Unread::scopes([r"HKU"], &[]);
        let planned = collector
            .poll(T0 + 3 * SECOND, T0 + 3 * SECOND + 20)
            .unwrap();
        assert!(planned.is_empty(), "{:?}", describe(&planned));
        assert_eq!(collector.retry.unread.len(), 1);
        // Readable, the value gone: one report.
        collector.unread = Unread::default();
        let planned = collector
            .poll(T0 + 4 * SECOND, T0 + 4 * SECOND + 20)
            .unwrap();
        assert_eq!(describe(&planned), ["snapshot:create:x:-->calc.exe:-"]);
    }

    #[test]
    fn held_changes_waiting_for_an_unreadable_scope_are_bounded() {
        let mut collector = Collector::new();
        let mut at = T0;
        for round in 0..5 {
            collector.unread = Unread::default();
            for i in 0..ATTRIBUTION_RETRY_MAX_CHANGES {
                collector.world.write(&format!("v{round}-{i}"), "calc.exe");
            }
            assert!(collector.poll(at, at + 20).is_none(), "held back");
            for i in 0..ATTRIBUTION_RETRY_MAX_CHANGES {
                collector.world.remove(&format!("v{round}-{i}"));
            }
            collector.unread = Unread::scopes([r"HKU"], &[]);
            at += SECOND;
            let planned = collector.poll(at, at + 20).unwrap();
            assert!(planned.is_empty(), "{:?}", describe(&planned));
            at += SECOND;
        }
        assert_eq!(collector.retry.unread.len(), MAX_UNREAD_HELD);
        assert_eq!(
            collector.count("unread_overflow"),
            (5 * ATTRIBUTION_RETRY_MAX_CHANGES - MAX_UNREAD_HELD) as u64
        );
    }

    #[test]
    fn unread_covers_failed_scopes_and_unseen_users() {
        let unread = Unread::scopes([r"HKLM\Software\A"], &["S-1-5-21-1"]);
        assert!(unread.covers(r"hklm\software\a\b", None));
        assert!(!unread.covers(r"HKLM\Software\AB", None));
        assert!(unread.covers(r"HKU\S-1-5-21-2\x", Some("S-1-5-21-2")));
        assert!(!unread.covers(r"HKU\S-1-5-21-1\x", Some("S-1-5-21-1")));
        assert!(!Unread::default().covers(r"HKU\S\x", Some("S")));
    }
}
