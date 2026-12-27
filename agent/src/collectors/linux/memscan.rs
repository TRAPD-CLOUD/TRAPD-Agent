//! Process-memory scanner — periodic `/proc/<pid>/maps` + `environ` analysis.
//!
//! The eBPF syscall tracer already flags *mmap-time* RWX/anon-exec allocations,
//! but a process can be born malicious (injected before the agent started) or
//! mutate its mappings between the agent's view. This collector closes that gap
//! with a cheap, periodic sweep of every process's memory map, raising a
//! first-class [`crate::schema::DetectionData`] for the classic fileless /
//! code-injection footprints:
//!
//!   * **anonymous executable memory** (`anon + x`, worse if `rwx`) — shellcode,
//!     unbacked JIT, reflective loaders (MITRE T1055 / T1620);
//!   * **memfd-backed execution** (`/memfd:… (deleted)` mapped executable) —
//!     fileless payloads (T1620);
//!   * **deleted-binary execution** (`… (deleted)` exec mapping) — a process
//!     running an image unlinked from disk (T1036 / T1620);
//!   * **`LD_PRELOAD` / `LD_AUDIT` injection** observed at runtime via `/proc/<pid>/environ`
//!     pointing outside the standard library paths (T1574.006).
//!
//! The sweep reads `maps` and `environ`, so it is cheap and safe to run on the
//! whole process table. With `--features yara` and rules in `<config>/rules`,
//! the regions it flags (and only those) are also read from
//! `/proc/<pid>/mem`, bounded per region and per process, and scanned with
//! YARA (`yara_mem.<rule>` findings). The full memory *dump* stays behind a
//! signed RTR command. Findings carry the offending pid in `evidence`, so the
//! automated-response engine can act on them.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::RwLock;

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration};
use tracing::info;

use crate::config::AgentConfig;
use crate::schema::{AgentEvent, DetectionData, EventAction, EventClass, EventData, Severity};

use super::super::mem_finding::{finding_to_detection, MemFinding};
use super::super::Collector;

/// One line of `/proc/<pid>/maps`, parsed into the fields we classify on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRegion {
    pub start: u64,
    pub end: u64,
    /// Raw permission string, e.g. `r-xp`, `rwxp`.
    pub perms: String,
    /// Pathname column: empty for anonymous, `[heap]`/`[stack]`/`[vdso]` for
    /// special regions, a path (optionally suffixed ` (deleted)`) otherwise.
    pub path: String,
}

impl MapRegion {
    fn is_exec(&self) -> bool {
        self.perms.contains('x')
    }
    fn is_write(&self) -> bool {
        self.perms.contains('w')
    }
    /// Anonymous: no backing path, or a bracketed region that is still plain
    /// process memory (`[heap]`, `[stack]`, `[stack:<tid>]`, named anonymous
    /// `[anon:<name>]` / `[anon_shmem:<name>]`). Only the kernel pseudo-regions
    /// `[vdso]`, `[vsyscall]`, `[vvar]` (and `[uprobes]`) are not anonymous.
    fn is_anon(&self) -> bool {
        let p = self.path.as_str();
        p.is_empty()
            || p == "[heap]"
            || p == "[stack]"
            || p.starts_with("[stack:")
            || p.starts_with("[anon:")
            || p.starts_with("[anon_shmem:")
    }
    fn is_deleted(&self) -> bool {
        self.path.ends_with(" (deleted)")
    }
    fn is_memfd(&self) -> bool {
        self.path.starts_with("/memfd:")
    }
}

/// Bytes of `/proc/<pid>/maps` read per process.
const MAX_MAPS_BYTES: usize = 2 * 1024 * 1024;
/// Longest `LD_PRELOAD` value carried in a detection (the dedup key holds a
/// digest, never the value).
const MAX_PRELOAD_EVIDENCE: usize = 512;
/// Dedup-set capacity.
const SEEN_CAP: usize = 8192;

/// Parse raw maps bytes. Each line is decoded lossily; when `truncated`, the
/// last (possibly cut) line is dropped and the overflow is counted.
pub fn parse_maps_bytes(bytes: &[u8], truncated: bool) -> Vec<MapRegion> {
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if truncated {
        lines.pop();
        crate::telemetry::metrics::metrics().state_capacity_dropped(1);
    }
    lines
        .into_iter()
        .filter_map(|l| parse_maps_line(&String::from_utf8_lossy(l)))
        .collect()
}

/// Parse `/proc/<pid>/maps` content into regions. Malformed lines are skipped.
pub fn parse_maps(content: &str) -> Vec<MapRegion> {
    content.lines().filter_map(parse_maps_line).collect()
}

/// Parse a single maps line: `start-end perms offset dev inode  pathname`.
pub fn parse_maps_line(line: &str) -> Option<MapRegion> {
    let mut cols = line.split_whitespace();
    let range = cols.next()?;
    let perms = cols.next()?;
    let (start_hex, end_hex) = range.split_once('-')?;
    let start = u64::from_str_radix(start_hex, 16).ok()?;
    let end = u64::from_str_radix(end_hex, 16).ok()?;
    if end <= start {
        return None;
    }
    // Skip offset, dev, inode; the remainder (may contain spaces) is the path.
    let _offset = cols.next()?;
    let _dev = cols.next()?;
    let _inode = cols.next()?;
    let path = cols.collect::<Vec<_>>().join(" ");
    Some(MapRegion {
        start,
        end,
        perms: perms.to_string(),
        path,
    })
}

/// Classify one region. Returns `None` for benign regions and the kernel
/// pseudo-mappings (`[vdso]`, `[vsyscall]`, `[vvar]`) which are legitimately
/// executable.
pub fn classify_region(r: &MapRegion) -> Option<MemFinding> {
    if !r.is_exec() {
        return None;
    }

    if r.is_memfd() {
        return Some(MemFinding {
            rule_id: "memory.memfd_exec",
            title: "Execution from anonymous memfd image",
            technique: "T1620",
            confidence: 90,
            severity: Severity::Critical,
            region: format!("{:#x}-{:#x} {} {}", r.start, r.end, r.perms, r.path),
        });
    }

    if r.is_anon() {
        // Anonymous executable memory. RWX is the strongest single-region
        // injection signal; plain anon r-x is still abnormal for most code.
        // Plain anon r-x is what every JIT leaves behind after sealing a
        // code page, so it is correlation context (confidence < 50 makes it a
        // non-alerting signal); RWX outside a known JIT is the alert.
        let (confidence, severity) = if r.is_write() {
            (88, Severity::High)
        } else {
            (45, Severity::Low)
        };
        return Some(MemFinding {
            rule_id: "memory.anon_exec",
            title: if r.is_write() {
                "Writable+executable anonymous memory (RWX)"
            } else {
                "Executable anonymous memory"
            },
            technique: "T1055",
            confidence,
            severity,
            region: format!("{:#x}-{:#x} {} <anonymous>", r.start, r.end, r.perms),
        });
    }

    if r.is_deleted() {
        // A running image unlinked from disk. Common-ish after a package
        // upgrade for long-lived daemons, so kept at medium severity to avoid
        // auto-response false positives — but still surfaced.
        return Some(MemFinding {
            rule_id: "memory.deleted_exec",
            title: "Execution from a deleted on-disk image",
            technique: "T1620",
            confidence: 60,
            severity: Severity::Medium,
            region: format!("{:#x}-{:#x} {} {}", r.start, r.end, r.perms, r.path),
        });
    }

    None
}

/// Standard library roots a legitimate `LD_PRELOAD` is expected to live under.
const TRUSTED_LIB_PREFIXES: &[&str] = &[
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/local/lib/",
];

/// Extract `LD_PRELOAD` from raw `/proc/<pid>/environ` (NUL-separated).
pub fn ld_preload_from_environ(environ: &[u8]) -> Option<String> {
    loader_var_from_environ(environ, "LD_PRELOAD=")
}

/// Extract `LD_AUDIT` from raw `/proc/<pid>/environ` (NUL-separated). The
/// dynamic loader loads every listed audit library into the process before
/// `main`, exactly like `LD_PRELOAD` (T1574.006).
pub fn ld_audit_from_environ(environ: &[u8]) -> Option<String> {
    loader_var_from_environ(environ, "LD_AUDIT=")
}

fn loader_var_from_environ(environ: &[u8], prefix: &str) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .filter_map(|kv| std::str::from_utf8(kv).ok())
        .find_map(|kv| kv.strip_prefix(prefix))
        .map(str::to_string)
        .filter(|v| !v.is_empty())
}

/// An `LD_PRELOAD` value is suspicious when any of its entries resolves outside
/// the trusted system library roots (e.g. `/tmp`, `/dev/shm`, a home dir).
pub fn is_suspicious_preload(value: &str) -> bool {
    value
        .split([' ', ':'])
        .filter(|s| !s.is_empty())
        .any(|lib| lib.starts_with('/') && !TRUSTED_LIB_PREFIXES.iter().any(|p| lib.starts_with(p)))
}

/// Runtimes that legitimately map writable+executable anonymous memory (JIT
/// compilers). Matched against the exe basename (prefix for versioned names).
const JIT_RUNTIMES: &[&str] = &[
    "java",
    "node",
    "nodejs",
    "deno",
    "bun",
    "chrome",
    "chromium",
    "chromium-browse",
    "firefox",
    "firefox-bin",
    "electron",
    "code",
    "slack",
    "discord",
    "teams",
    "spotify",
    "dotnet",
    "pwsh",
    "mono",
    "luajit",
    "qemu-",
    "wine",
    "wine64",
    "gnome-shell",
    "gjs",
    // `/usr/bin/gjs` is a symlink to `gjs-console` on Debian/Ubuntu, and
    // `/proc/<pid>/exe` resolves it.
    "gjs-console",
    "plasmashell",
    "kwin_x11",
    "kwin_wayland",
    "Xorg",
    "Xwayland",
    "php-fpm",
    "php",
    "python3",
    "pypy",
    "ruby",
    "julia",
    "erl",
    "beam.smp",
    "qemu-system-x86_64",
    "steam",
    "webkit",
    "WebKitWebProcess",
    "thunderbird",
    "libreoffice",
    "soffice.bin",
];

/// True when `exe` is a JIT runtime whose anonymous executable memory is
/// expected (`/proc/<pid>/exe` basename, or the `comm` as a fallback).
pub fn is_jit_runtime(exe: &str) -> bool {
    let base = exe
        .rsplit('/')
        .next()
        .unwrap_or(exe)
        .trim_end_matches(" (deleted)");
    JIT_RUNTIMES.iter().any(|j| {
        base == *j
            || (j.ends_with('-') && base.starts_with(j))
            || base.starts_with(&format!("{j}."))
    }) || exe.contains("/jvm/")
        || exe.contains("/electron")
}

/// The .NET runtime's own executable memfd.
///
/// With W^X enabled (the default since .NET 7) the runtime backs all JIT code
/// with one memfd named `doublemapper` and maps it twice, once writable and
/// once executable. Every `dotnet` and `pwsh` process therefore shows
/// `r-xs /memfd:doublemapper (deleted)`, which is otherwise the footprint of a
/// fileless payload. The caller exempts it only for a trusted runtime image
/// (see [`is_trusted_jit_image`]); the name alone, which any process can choose,
/// exempts nothing. Other memfd names in the same process still alert.
pub fn is_dotnet_doublemapper(exe: &str, region: &MapRegion) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    matches!(base, "dotnet" | "pwsh")
        && region.path.trim_end_matches(" (deleted)") == "/memfd:doublemapper"
}

/// Roots under which a JIT runtime image may be allowlisted. Anything else
/// (`/tmp`, `/home`, `/dev/shm`, `/var/tmp`, …) is never trusted by name.
const TRUSTED_IMAGE_ROOTS: &[&str] = &[
    "/usr/", "/opt/", "/snap/", "/bin/", "/sbin/", "/lib/", "/lib64/",
];

/// `(uid, mode)` of a path, as the trust check needs it.
type StatFn<'a> = &'a dyn Fn(&std::path::Path) -> Option<(u32, u32)>;

/// Real-filesystem `stat` (follows symlinks) for [`is_root_owned_system_path`].
fn fs_stat(path: &std::path::Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path).ok()?;
    Some((m.uid(), m.mode()))
}

/// True when `path` is an absolute path under a system root whose file and
/// every ancestor directory is owned by root and not group/world writable, so
/// an unprivileged user cannot have planted or swapped the binary. Fails closed
/// on any `stat` error, `..` component or ` (deleted)` image.
pub fn is_root_owned_system_path(path: &str, stat: StatFn<'_>) -> bool {
    use std::path::{Component, Path};
    if !TRUSTED_IMAGE_ROOTS.iter().any(|r| path.starts_with(r)) || path.ends_with(" (deleted)") {
        return false;
    }
    let p = Path::new(path);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    p.ancestors()
        .filter(|a| !a.as_os_str().is_empty())
        .all(|a| matches!(stat(a), Some((0, mode)) if mode & 0o022 == 0))
}

/// A JIT runtime is allowlisted only when its name matches *and* the image sits
/// on a root-owned, non-writable system path. The name alone proves nothing: an
/// attacker can call a binary `java` or drop it into a `/tmp/jvm/` directory.
pub fn is_trusted_jit_image(exe: &str, stat: StatFn<'_>) -> bool {
    exe.starts_with('/') && is_jit_runtime(exe) && is_root_owned_system_path(exe, stat)
}

pub use crate::collectors::mem_finding::anon_exec_dedup_key;

/// True when a ` (deleted)` mapping's path holds a file again that only root
/// could have put there: a regular file on a root-owned, non-writable system
/// path. That is what a package upgrade leaves behind in every process that
/// still runs the old library or binary. A payload that was run and unlinked
/// has no file at its path, and one under `/tmp` or a home directory is not on
/// a system path. `stat` sees the filesystem of the process (its mount
/// namespace root), so a container is judged by its own files.
pub fn is_replaced_system_file(region_path: &str, stat: StatFn<'_>) -> bool {
    let Some(path) = region_path.strip_suffix(" (deleted)") else {
        return false;
    };
    let regular = matches!(
        stat(std::path::Path::new(path)),
        Some((_, mode)) if mode & libc::S_IFMT == libc::S_IFREG
    );
    regular && is_root_owned_system_path(path, stat)
}

/// What a replaced-on-disk mapping is reported as: context, not an alert.
/// Every long-lived process shows dozens of them after an upgrade.
fn replaced_image_finding(region: &MapRegion) -> MemFinding {
    MemFinding {
        rule_id: "memory.deleted_exec",
        title: "Running code was replaced on disk (restart pending)",
        technique: "T1620",
        confidence: 30,
        severity: Severity::Low,
        region: format!(
            "{:#x}-{:#x} {} {}",
            region.start, region.end, region.perms, region.path
        ),
    }
}

/// Backend fold key for replaced-on-disk findings: one per program, so an
/// upgrade yields one context signal per program that needs a restart instead
/// of one per process and library. The path is the identity here: the hash of
/// the image changes with the very upgrade that causes the finding.
pub fn replaced_image_dedup_key(image: Option<&str>, comm: &str) -> String {
    deleted_exec_dedup_key("replaced", image, comm)
}

/// Backend fold key for a genuinely deleted-on-disk execution (the on-disk file
/// is gone, not an upgrade-replaced system binary): one per image, so a burst
/// of short-lived processes that all exec the same deleted file (a dropper that
/// unlinks itself, a test harness) folds into one signal instead of one per
/// pid. Kept distinct from the `replaced` key so an upgrade's restart-pending
/// context never merges with a real fileless execution.
pub fn deleted_image_dedup_key(image: Option<&str>, comm: &str) -> String {
    deleted_exec_dedup_key("deleted", image, comm)
}

fn deleted_exec_dedup_key(kind: &str, image: Option<&str>, comm: &str) -> String {
    let identity = match image {
        Some(path) => format!("path:{}", path.trim_end_matches(" (deleted)")),
        None => format!("comm:{comm}"),
    };
    let mut key = format!("memory.deleted_exec:{kind}:{identity}");
    // Paths and comm are process-influenced: bound the key.
    if key.len() > 256 {
        key.truncate(key.floor_char_boundary(255));
        key.push('…');
    }
    key
}

/// How the backend folds a finding.
#[derive(Clone, Copy)]
enum Fold {
    /// No fold key: one signal per process and region.
    None,
    /// Anonymous executable memory, per image and mapping kind.
    AnonExec { writable: bool },
    /// Code replaced on disk by an upgrade, per program.
    ReplacedImage,
    /// Execution from a genuinely deleted on-disk image, per image.
    DeletedImage,
}

// ── Collector ────────────────────────────────────────────────────────────────

/// How soon a change of the config takes effect.
const CONFIG_POLL: Duration = Duration::from_secs(1);

pub struct MemScanCollector {
    cfg: Arc<RwLock<AgentConfig>>,
    /// Already-reported `pid:start:rule:region` keys, so standing conditions
    /// are emitted once per generation, pruned as generations disappear.
    /// YARA-scanned regions are remembered here too (`pid:start:yara:region`),
    /// so a region is read once per process generation, not every sweep.
    seen: HashSet<String>,
    /// Where the next sweep starts in the sorted process list.
    cursor: usize,
    #[cfg(feature = "yara")]
    yara: Arc<crate::detection::yara_scanner::YaraScanner>,
}

impl MemScanCollector {
    pub fn new(cfg: Arc<RwLock<AgentConfig>>) -> Self {
        Self {
            cfg,
            seen: HashSet::new(),
            cursor: 0,
            #[cfg(feature = "yara")]
            yara: Arc::new(crate::detection::yara_scanner::YaraScanner::load_from(
                &crate::paths::config_dir().join("rules"),
            )),
        }
    }
}

/// YARA reads at most this much of one region…
#[cfg(feature = "yara")]
const YARA_REGION_MAX: u64 = 16 << 20;
/// …and at most this much of one process per sweep, so a process with a huge
/// suspicious mapping cannot stall the sweep or inflate the agent's memory.
#[cfg(feature = "yara")]
const YARA_PROCESS_MAX: u64 = 64 << 20;

/// Read `len` bytes at `start` of `pid`'s address space. `None` when the
/// region is unreadable or vanished (the process unmapped it, or exited).
#[cfg(feature = "yara")]
fn read_region(pid: i32, start: u64, len: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt as _;
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut buf = vec![0u8; usize::try_from(len).ok()?];
    let mut done = 0usize;
    while done < buf.len() {
        match mem.read_at(&mut buf[done..], start + done as u64) {
            Ok(0) | Err(_) => break,
            Ok(n) => done += n,
        }
    }
    (done > 0).then(|| {
        buf.truncate(done);
        buf
    })
}

/// YARA-scan the given regions of `pid`, within the per-process budget.
/// Returns `(region, rule, severity)` for each matching region and the
/// regions that were read (matching or not).
#[cfg(feature = "yara")]
fn yara_scan_regions<'a>(
    scanner: &crate::detection::yara_scanner::YaraScanner,
    pid: i32,
    regions: &[&'a MapRegion],
) -> (Vec<(&'a MapRegion, String, Severity)>, Vec<&'a MapRegion>) {
    let mut hits = Vec::new();
    let mut scanned = Vec::new();
    let mut budget = YARA_PROCESS_MAX;
    for region in regions {
        if budget == 0 {
            break;
        }
        if !region.perms.starts_with('r') {
            continue;
        }
        let len = (region.end - region.start).min(YARA_REGION_MAX).min(budget);
        budget -= len;
        let Some(bytes) = read_region(pid, region.start, len) else {
            continue;
        };
        scanned.push(*region);
        if let Some((rule, severity)) = scanner.scan_bytes(&bytes) {
            hits.push((*region, rule, severity));
        }
    }
    (hits, scanned)
}

#[cfg(feature = "yara")]
fn yara_detection(
    pid: i32,
    comm: &str,
    region: &MapRegion,
    rule: &str,
    severity: Severity,
) -> DetectionData {
    let path = if region.path.is_empty() {
        "<anonymous>"
    } else {
        region.path.as_str()
    };
    DetectionData {
        rule_id: format!("yara_mem.{rule}"),
        title: format!("YARA rule '{rule}' matched process memory"),
        category: "memory".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1055".into()),
        confidence: crate::detection::yara_scanner::confidence_for(&severity),
        subject: format!("pid {pid} ({comm})"),
        detail: format!(
            "PID {pid} ({comm}): {} region {:#x}-{:#x} {path} matched YARA rule {rule}",
            region.perms, region.start, region.end
        ),
        evidence: serde_json::json!({
            "pid": pid,
            "comm": comm,
            "matched_rule": rule,
            "region_start": region.start,
            "region_end": region.end,
            "perms": region.perms,
            "mapping": path,
        }),
        ..Default::default()
    }
}

#[async_trait]
impl Collector for MemScanCollector {
    fn name(&self) -> &'static str {
        "memscan"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        // The loop stays while scanning is off, so that the signed config can
        // switch it on again.
        let mut ticker = interval(CONFIG_POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut active: Option<bool> = None;
        let mut last_sweep: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticker.tick() => {}
            }
            let (enabled, interval_secs) = {
                let c = self.cfg.read().unwrap_or_else(|e| e.into_inner());
                (c.memory_scan_enabled, c.memory_scan_interval_secs)
            };
            if active != Some(enabled) {
                active = Some(enabled);
                info!(enabled, "memscan: switched by config");
                crate::telemetry::detectors::set_policy_enabled("memscan", enabled);
            }
            if !enabled {
                last_sweep = None;
                continue;
            }
            let every = Duration::from_secs(interval_secs.clamp(30, 365 * 24 * 3600));
            if last_sweep.is_some_and(|at| at.elapsed() < every) {
                continue;
            }
            last_sweep = Some(tokio::time::Instant::now());

            let tx = tx.clone();
            let aid = agent_id.clone();
            let host = hostname.clone();
            self.on_blocking_pool(move |worker| worker.sweep(&tx, &aid, &host))
                .await?;
        }
    }
}

impl MemScanCollector {
    /// Run `work` with this collector's state on the blocking pool. The state
    /// comes back even if `work` panics: without it a restart would report
    /// every finding again, and start at the process it failed on.
    async fn on_blocking_pool(
        &mut self,
        work: impl FnOnce(&mut Self) + Send + 'static,
    ) -> Result<()> {
        let mut worker = Self {
            cfg: Arc::clone(&self.cfg),
            seen: std::mem::take(&mut self.seen),
            cursor: self.cursor,
            #[cfg(feature = "yara")]
            yara: Arc::clone(&self.yara),
        };
        let (worker, panicked) = tokio::task::spawn_blocking(move || {
            let work = std::panic::AssertUnwindSafe(|| work(&mut worker));
            let panicked = std::panic::catch_unwind(work).is_err();
            (worker, panicked)
        })
        .await?;
        self.seen = worker.seen;
        self.cursor = worker.cursor;
        anyhow::ensure!(!panicked, "the memory sweep panicked");
        Ok(())
    }

    /// Scan the processes from the cursor on, for at most 250 ms.
    fn sweep(&mut self, tx: &Sender<AgentEvent>, agent_id: &str, hostname: &str) {
        let own_pid = std::process::id() as i32;
        let mut pids = live_pids();
        pids.sort_unstable();
        let live: HashSet<_> = pids.iter().copied().collect();
        // Keys are `pid:start_time:...`; a recycled pid must not keep its
        // previous occupant's keys. One start-time read per tracked pid.
        let mut generation: std::collections::HashMap<i32, Option<u64>> =
            std::collections::HashMap::new();
        self.seen.retain(|k| {
            let mut fields = k.split(':');
            let (Some(pid), Some(start)) = (
                fields.next().and_then(|p| p.parse::<i32>().ok()),
                fields.next().and_then(|s| s.parse::<u64>().ok()),
            ) else {
                return false;
            };
            live.contains(&pid)
                && *generation
                    .entry(pid)
                    .or_insert_with(|| crate::telemetry::identity::process_start_time(pid))
                    == Some(start)
        });
        let began = std::time::Instant::now();
        let n = pids.len();
        let start = if n == 0 { 0 } else { self.cursor % n };
        self.cursor = start;
        for pid in pids.iter().cycle().skip(start).take(n) {
            if tx.is_closed() || began.elapsed() >= Duration::from_millis(250) {
                break;
            }
            self.cursor += 1;
            if *pid == own_pid {
                continue;
            }
            for (key, severity, det) in self.scan_pid(*pid) {
                let event = AgentEvent::new(
                    agent_id.to_string(),
                    hostname.to_string(),
                    EventClass::Detection,
                    EventAction::Detected,
                    severity,
                    EventData::Detection(Box::new(det)),
                );
                emit_or_forget(&mut self.seen, tx, key, event);
            }
        }
    }

    /// Scan one pid's maps + environ, returning *new* detections (deduped).
    /// Returns each new finding with its dedup key, already marked seen; see
    /// [`emit_or_forget`] for undoing the mark when the event is not queued.
    fn scan_pid(&mut self, pid: i32) -> Vec<(String, Severity, DetectionData)> {
        let Some(start) = crate::telemetry::identity::process_start_time(pid) else {
            return Vec::new();
        };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| comm.clone());
        // `comm` is attacker-controlled (prctl), so only the resolved image path
        // counts, and only from a root-owned non-writable system location.
        // The path is namespace-relative: a containerised process at
        // `/usr/bin/python3` must not borrow the host file's trust, so the
        // running inode has to be the very file that was checked.
        let jit = is_trusted_jit_image(&exe, &fs_stat) && runs_image_at(pid, &exe);
        let mut out = Vec::new();
        #[cfg(feature = "yara")]
        let mut yara_scanned: Vec<String> = Vec::new();

        // Bytes, decoded per line lossily: mapped file and memfd names are
        // process-chosen and may be invalid UTF-8; an oversized maps file still
        // yields its readable prefix (the cut line is dropped) instead of
        // skipping the whole process.
        if let Ok((maps, overflowed)) =
            crate::collectors::read_prefix(format!("/proc/{pid}/maps"), MAX_MAPS_BYTES)
        {
            let regions = parse_maps_bytes(&maps, overflowed);
            #[cfg(feature = "yara")]
            let mut suspicious: Vec<&MapRegion> = Vec::new();
            // Budget counts only findings not reported before, so already-seen
            // mappings can never hide later ones on the next sweep.
            let mut pending: HashSet<String> = HashSet::new();
            let in_process_root = |path: &std::path::Path| {
                let relative = path.strip_prefix("/").ok()?;
                fs_stat(&std::path::Path::new(&format!("/proc/{pid}/root")).join(relative))
            };
            // Many regions map the same file; judge each path once per scan.
            let mut replaced_paths: HashMap<&str, bool> = HashMap::new();
            for region in &regions {
                if let Some(mut f) = classify_region(region) {
                    if jit
                        && (f.rule_id == "memory.anon_exec" || is_dotnet_doublemapper(&exe, region))
                    {
                        continue;
                    }
                    let replaced = f.rule_id == "memory.deleted_exec"
                        && *replaced_paths
                            .entry(region.path.as_str())
                            .or_insert_with(|| {
                                is_replaced_system_file(&region.path, &in_process_root)
                            });
                    if replaced {
                        f = replaced_image_finding(region);
                    }
                    #[cfg(feature = "yara")]
                    if !self
                        .seen
                        .contains(&format!("{pid}:{start}:yara:{:#x}", region.start))
                    {
                        suspicious.push(region);
                    }
                    // Anonymous executable memory is reported once per process
                    // (a JIT-like allocator keeps creating fresh regions), and
                    // so is code replaced on disk (an upgrade replaces dozens
                    // of libraries at once); other file-backed findings stay
                    // per region.
                    let key = if f.rule_id == "memory.anon_exec" {
                        format!("{pid}:{start}:{}:{}", f.rule_id, region.is_write())
                    } else if replaced {
                        format!("{pid}:{start}:{}:replaced", f.rule_id)
                    } else {
                        format!("{pid}:{start}:{}:{:#x}", f.rule_id, region.start)
                    };
                    if self.seen.contains(&key) || pending.contains(&key) {
                        continue;
                    }
                    if out.len() >= 128 {
                        crate::telemetry::metrics::metrics().state_capacity_dropped(1);
                        break;
                    }
                    pending.insert(key.clone());
                    let fold = if f.rule_id == "memory.anon_exec" {
                        Fold::AnonExec {
                            writable: region.is_write(),
                        }
                    } else if replaced {
                        Fold::ReplacedImage
                    } else if f.rule_id == "memory.deleted_exec" {
                        Fold::DeletedImage
                    } else {
                        Fold::None
                    };
                    out.push((key, f.severity, finding_to_detection(pid, &comm, &f), fold));
                }
            }
            #[cfg(feature = "yara")]
            if self.yara.is_active() && !suspicious.is_empty() {
                let (hits, scanned) = yara_scan_regions(&self.yara, pid, &suspicious);
                yara_scanned.extend(
                    scanned
                        .iter()
                        .map(|r| format!("{pid}:{start}:yara:{:#x}", r.start)),
                );
                for (region, rule, severity) in hits {
                    let key = format!("{pid}:{start}:yara_hit:{:#x}:{rule}", region.start);
                    out.push((
                        key,
                        severity,
                        yara_detection(pid, &comm, region, &rule, severity),
                        Fold::None,
                    ));
                }
            }
        }

        if let Ok(environ) =
            crate::collectors::read_capped(format!("/proc/{pid}/environ"), 128 * 1024)
        {
            // LD_AUDIT parity with LD_PRELOAD: same loader injection, same
            // trusted-path test, same bounded evidence and digest key.
            let loader_vars: [(&str, &str, Option<String>); 2] = [
                (
                    "LD_PRELOAD",
                    "ld_preload",
                    ld_preload_from_environ(&environ),
                ),
                ("LD_AUDIT", "ld_audit", ld_audit_from_environ(&environ)),
            ];
            for (var, tag, val) in loader_vars {
                let Some(val) = val.filter(|v| is_suspicious_preload(v)) else {
                    continue;
                };
                // Key on a digest and bound the evidence: the value is
                // process-controlled and may be up to the environ cap.
                let key = format!("{pid}:{start}:{tag}:{}", preload_digest(&val));
                let val = crate::telemetry::limits::truncate_str(&val, MAX_PRELOAD_EVIDENCE).0;
                out.push((
                    key,
                    Severity::High,
                    DetectionData {
                        rule_id: format!("injection.{tag}_runtime"),
                        title: format!("{var} injection from a non-standard path"),
                        category: "memory".into(),
                        mitre_tactic: Some("TA0005 Defense Evasion".into()),
                        mitre_technique: Some("T1574.006".into()),
                        confidence: 80,
                        subject: format!("pid {pid} ({comm})"),
                        detail: format!("PID {pid} ({comm}) runs with {var}={val}"),
                        evidence: serde_json::json!({ "pid": pid, "comm": comm, (tag): val }),
                        ..Default::default()
                    },
                    Fold::None,
                ));
            }
        }

        // Reuse during maps/environ reads invalidates the complete scan. Do
        // not publish or commit dedup state until the same generation is known.
        if crate::telemetry::identity::process_start_time(pid) != Some(start) {
            return Vec::new();
        }
        // Carry the image path and hash so suppressions can match the binary
        // (hashed once per process, only when a finding is new; the hash is
        // cached and size-capped by `exehash`).
        let image = exe.starts_with('/').then_some(exe.as_str());
        let mut image_hash: Option<Option<String>> = None;
        let findings: Vec<_> = out
            .into_iter()
            .filter_map(|(key, severity, mut finding, fold)| {
                if self.seen.len() >= SEEN_CAP && !self.seen.contains(&key) {
                    // Never drop a new finding for capacity: evict the process
                    // holding the most keys (the one flooding the set) instead.
                    crate::telemetry::metrics::metrics().state_capacity_dropped(1);
                    evict_largest_pid(&mut self.seen);
                }
                if !self.seen.insert(key.clone()) {
                    return None;
                }
                finding.evidence["process_start_time"] = serde_json::json!(start);
                if let Some(path) = image {
                    let hash = image_hash.get_or_insert_with(|| {
                        super::exehash::hash_process_image(pid as u32, Some(start), 0)
                    });
                    finding.correlation = Some(trapd_schema::CorrelationKeys {
                        pid: Some(pid),
                        exe: Some(path.to_string()),
                        exe_sha256: hash.clone(),
                        ..Default::default()
                    });
                }
                // Without a dedup key the backend never folds these: subject and
                // detail carry the pid, so every process became its own signal.
                match fold {
                    Fold::AnonExec { writable } => {
                        let sha = finding
                            .correlation
                            .as_ref()
                            .and_then(|c| c.exe_sha256.as_deref());
                        finding.dedup_key = Some(anon_exec_dedup_key(image, sha, &comm, writable));
                    }
                    Fold::ReplacedImage => {
                        finding.dedup_key = Some(replaced_image_dedup_key(image, &comm));
                    }
                    Fold::DeletedImage => {
                        finding.dedup_key = Some(deleted_image_dedup_key(image, &comm));
                    }
                    Fold::None => {}
                }
                Some((key, severity, finding))
            })
            .collect();
        // Scan markers only save rescans; admit them after the detections so
        // they never take the last capacity a positive hit needs.
        #[cfg(feature = "yara")]
        {
            let room = SEEN_CAP.saturating_sub(self.seen.len());
            crate::telemetry::metrics::metrics()
                .state_capacity_dropped(yara_scanned.len().saturating_sub(room) as u64);
            self.seen.extend(yara_scanned.into_iter().take(room));
        }
        findings
    }
}

/// Queue a finding; when the pipeline is full, forget it was seen so the next
/// sweep reports it again. Without this a drop at a busy moment (agent start)
/// hid the finding for the whole life of the process.
fn emit_or_forget(
    seen: &mut HashSet<String>,
    tx: &tokio::sync::mpsc::Sender<AgentEvent>,
    key: String,
    event: AgentEvent,
) -> bool {
    let queued = crate::pipeline::try_emit(tx, event, "memscan");
    if !queued {
        seen.remove(&key);
    }
    queued
}

/// Short stable digest of an `LD_PRELOAD` value for the dedup key.
fn preload_digest(val: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(val.as_bytes())[..16])
}

/// Remove every key of the pid that holds the most entries in `seen`.
fn evict_largest_pid(seen: &mut HashSet<String>) {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for k in seen.iter() {
        *counts.entry(k.split(':').next().unwrap_or("")).or_default() += 1;
    }
    let Some(victim) = counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(pid, _)| format!("{pid}:"))
    else {
        return;
    };
    seen.retain(|k| !k.starts_with(&victim));
}

/// Whether `/proc/<pid>/exe` (the running inode) is the file at `path` in the
/// agent's mount namespace.
fn runs_image_at(pid: i32, path: &str) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (
        std::fs::metadata(format!("/proc/{pid}/exe")),
        std::fs::metadata(path),
    ) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Upper bound on enumerated pids (the kernel's `PID_MAX_LIMIT`). The sweep
/// itself is bounded by its time budget and rotating cursor.
const MAX_ENUMERATED_PIDS: usize = 1 << 22;

/// Enumerate numeric `/proc/<pid>` entries.
fn live_pids() -> Vec<i32> {
    let mut pids = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for entry in rd.flatten() {
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            {
                if pids.len() >= MAX_ENUMERATED_PIDS {
                    crate::telemetry::metrics::metrics().state_capacity_dropped(1);
                    break;
                }
                pids.push(pid);
            }
        }
    }
    pids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f90_executable_heap_stack_and_named_anon_are_anonymous() {
        for p in [
            "[heap]",
            "[stack]",
            "[stack:123]",
            "[anon:jit]",
            "[anon_shmem:x]",
        ] {
            let r = parse_maps_line(&format!("1000-2000 rwxp 0 00:00 0 {p}")).unwrap();
            assert_eq!(
                classify_region(&r).map(|f| f.rule_id),
                Some("memory.anon_exec"),
                "{p}"
            );
        }
        for p in ["[vdso]", "[vsyscall]", "[vvar]"] {
            let r = parse_maps_line(&format!("1000-2000 r-xp 0 00:00 0 {p}")).unwrap();
            assert!(classify_region(&r).is_none(), "{p}");
        }
    }

    #[test]
    fn f84_maps_with_invalid_utf8_or_overflow_still_parse() {
        let mut b = b"1000-2000 r-xp 0 00:00 0 /tmp/\xff/evil.so\n".to_vec();
        b.extend_from_slice(b"3000-4000 rwxp 0 00:00 0 \n4000-5000 r-x");
        let regions = parse_maps_bytes(&b, true);
        assert_eq!(regions.len(), 2);
        assert!(regions[0].path.starts_with("/tmp/"));
        assert!(classify_region(&regions[1]).is_some());
    }

    #[test]
    fn a_finding_dropped_on_a_full_pipeline_is_reported_on_the_next_sweep() {
        let event = || {
            AgentEvent::new(
                "agent".into(),
                "host".into(),
                EventClass::Detection,
                EventAction::Detected,
                Severity::High,
                EventData::Detection(Box::default()),
            )
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(event()).unwrap();
        let mut seen: HashSet<String> = ["7:1:r:0".to_string()].into();
        assert!(!emit_or_forget(&mut seen, &tx, "7:1:r:0".into(), event()));
        assert!(!seen.contains("7:1:r:0"));
        rx.try_recv().unwrap();
        seen.insert("7:1:r:0".into());
        assert!(emit_or_forget(&mut seen, &tx, "7:1:r:0".into(), event()));
        assert!(seen.contains("7:1:r:0"));
    }

    #[test]
    fn f27_f103_full_dedup_set_evicts_the_flooding_pid() {
        let mut seen: HashSet<String> = (0..10).map(|i| format!("7:1:r:{i}")).collect();
        seen.insert("8:1:r:0".into());
        evict_largest_pid(&mut seen);
        assert_eq!(seen.len(), 1);
        assert!(seen.contains("8:1:r:0"));
        let long = "/tmp/".to_string() + &"A".repeat(100_000);
        assert_eq!(preload_digest(&long).len(), 32);
    }

    #[test]
    fn f92_jit_trust_requires_the_running_inode() {
        let me = std::process::id() as i32;
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        assert!(runs_image_at(me, exe.to_str().unwrap()));
        assert!(!runs_image_at(me, "/usr/bin/env"));
    }

    #[test]
    fn gjs_console_is_a_jit_runtime_only_on_a_trusted_root_owned_path() {
        // Ubuntu resolves `/usr/bin/gjs` to `gjs-console` in `/proc/<pid>/exe`.
        assert!(is_jit_runtime("/usr/bin/gjs-console"));
        assert!(!is_jit_runtime("/usr/bin/gjs-consolex"));
        let root_ro = |_: &std::path::Path| Some((0, 0o755));
        assert!(is_trusted_jit_image("/usr/bin/gjs-console", &root_ro));
        // The name alone never earns trust: user-writable or non-system paths fail.
        assert!(!is_trusted_jit_image("/tmp/gjs-console", &root_ro));
        assert!(!is_trusted_jit_image("/home/u/gjs-console", &root_ro));
        let user_owned = |_: &std::path::Path| Some((1000, 0o755));
        assert!(!is_trusted_jit_image("/usr/bin/gjs-console", &user_owned));
        let world_writable = |_: &std::path::Path| Some((0, 0o777));
        assert!(!is_trusted_jit_image(
            "/usr/bin/gjs-console",
            &world_writable
        ));
        assert!(!is_trusted_jit_image(
            "/usr/bin/gjs-console (deleted)",
            &root_ro
        ));
    }

    #[test]
    fn rejects_reversed_region_bounds() {
        assert!(parse_maps_line("5000-4000 rwxp 0000 00:00 0").is_none());
    }

    #[cfg(feature = "yara")]
    #[test]
    fn yara_finds_a_marker_in_anonymous_executable_memory() {
        const MARKER: &[u8] = b"TRAPD-YARA-MEM-TEST-7f3a";
        let scanner = crate::detection::yara_scanner::YaraScanner::from_source(
            r#"rule injected_marker { meta: severity = "critical"
               strings: $m = "TRAPD-YARA-MEM-TEST-7f3a" condition: $m }"#,
        )
        .unwrap();
        // An anonymous RWX page in this test process, as injected code would be.
        // SAFETY: a fresh private anonymous mapping, written only within bounds
        // and unmapped before returning.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        unsafe {
            std::ptr::copy_nonoverlapping(
                MARKER.as_ptr(),
                (page as *mut u8).add(128),
                MARKER.len(),
            );
        }
        let addr = page as u64;
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let regions = parse_maps(&maps);
        let region = regions
            .iter()
            .find(|r| r.start <= addr && addr < r.end)
            .unwrap();
        assert!(
            classify_region(region).is_some(),
            "the page must be flagged first"
        );
        let pid = std::process::id() as i32;
        let (hits, scanned) = yara_scan_regions(&scanner, pid, &[region]);
        assert_eq!(scanned.len(), 1);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, "injected_marker");
        let d = yara_detection(pid, "test", hits[0].0, &hits[0].1, hits[0].2);
        assert_eq!(d.rule_id, "yara_mem.injected_marker");
        assert_eq!(d.evidence["pid"], pid);
        // A clean page is read but does not match.
        unsafe { std::ptr::write_bytes(page as *mut u8, 0, 4096) };
        let (hits, _) = yara_scan_regions(&scanner, pid, &[region]);
        assert!(hits.is_empty());
        unsafe { libc::munmap(page, 4096) };
    }

    #[test]
    fn parses_a_normal_maps_line() {
        let r =
            parse_maps_line("55a1b2c00000-55a1b2c21000 r-xp 00001000 08:01 1311056 /usr/bin/bash")
                .unwrap();
        assert_eq!(r.start, 0x55a1b2c00000);
        assert_eq!(r.end, 0x55a1b2c21000);
        assert_eq!(r.perms, "r-xp");
        assert_eq!(r.path, "/usr/bin/bash");
        assert!(
            classify_region(&r).is_none(),
            "a file-backed r-x text segment is benign"
        );
    }

    #[tokio::test]
    async fn scanning_can_be_switched_on_and_off_while_the_agent_runs() {
        let cfg = Arc::new(RwLock::new(AgentConfig {
            memory_scan_enabled: false,
            ..AgentConfig::default()
        }));
        // A process with a finding, so that a sweep is visible.
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .env("LD_PRELOAD", "/tmp/trapd-test-switched-preload.so")
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let mut collector = MemScanCollector::new(Arc::clone(&cfg));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        let task = tokio::spawn(async move { collector.run(tx, "a".into(), "h".into()).await });
        let quiet = tokio::time::timeout(Duration::from_millis(1500), rx.recv()).await;
        assert!(quiet.is_err(), "scanned while switched off, or ended");
        assert!(!task.is_finished());

        // One sweep covers 250 ms of processes and the next is at least 30 s
        // away; switching off and on starts one at once, from the cursor.
        let mut found = false;
        for _ in 0..10 {
            cfg.write().unwrap().memory_scan_enabled = true;
            let until = tokio::time::Instant::now() + Duration::from_millis(1600);
            while let Ok(Some(event)) = tokio::time::timeout_at(until, rx.recv()).await {
                if let EventData::Detection(d) = &event.data {
                    found |= d.evidence["pid"] == pid;
                }
            }
            if found {
                break;
            }
            cfg.write().unwrap().memory_scan_enabled = false;
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(found, "no sweep after switching on");
        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("did not end with the pipeline")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_panicking_sweep_keeps_what_was_reported_and_its_place() {
        let mut collector = MemScanCollector::new(Arc::new(RwLock::new(AgentConfig::default())));
        collector.seen.insert("1:2:old".into());
        let result = collector
            .on_blocking_pool(|worker| {
                worker.cursor = 7;
                worker.seen.insert("3:4:new".into());
                panic!("simulated scan failure");
            })
            .await;
        assert!(result.is_err());
        assert_eq!(collector.cursor, 7);
        assert!(collector.seen.contains("1:2:old") && collector.seen.contains("3:4:new"));
    }

    #[test]
    fn native_scan_carries_the_observed_process_generation() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .env("LD_PRELOAD", "/tmp/trapd-test-missing-preload.so")
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let start = crate::telemetry::identity::process_start_time(pid).unwrap();
        // The loader needs a moment to exec the child and install environ.
        let mut findings = Vec::new();
        let cfg = Arc::new(RwLock::new(AgentConfig::default()));
        let mut collector = MemScanCollector::new(cfg);
        for _ in 0..100 {
            findings = collector.scan_pid(pid);
            if findings
                .iter()
                .any(|(_, _, d)| d.rule_id == "injection.ld_preload_runtime")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        let (_, _, finding) = findings
            .into_iter()
            .find(|(_, _, d)| d.rule_id == "injection.ld_preload_runtime")
            .unwrap();
        assert_eq!(finding.evidence["pid"], pid);
        assert_eq!(finding.evidence["process_start_time"], start);
    }

    #[test]
    fn native_scan_flags_ld_audit_like_ld_preload() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .env("LD_AUDIT", "/tmp/trapd-test-missing-audit.so")
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let cfg = Arc::new(RwLock::new(AgentConfig::default()));
        let mut collector = MemScanCollector::new(cfg);
        let mut found = None;
        for _ in 0..100 {
            found = collector
                .scan_pid(pid)
                .into_iter()
                .find(|(_, _, d)| d.rule_id == "injection.ld_audit_runtime");
            if found.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        let (_, severity, finding) = found.unwrap();
        assert_eq!(severity, Severity::High);
        assert_eq!(finding.evidence["pid"], pid);
        assert_eq!(
            finding.evidence["ld_audit"],
            "/tmp/trapd-test-missing-audit.so"
        );
        assert_eq!(finding.mitre_technique.as_deref(), Some("T1574.006"));
    }

    #[test]
    fn flags_rwx_anonymous_memory() {
        let r = parse_maps_line("7f0000000000-7f0000001000 rwxp 00000000 00:00 0 ").unwrap();
        assert!(r.is_anon());
        let f = classify_region(&r).unwrap();
        assert_eq!(f.rule_id, "memory.anon_exec");
        assert_eq!(f.severity, Severity::High);
        assert!(f.confidence >= 85);
    }

    #[test]
    fn jit_runtimes_are_recognised() {
        assert!(is_jit_runtime(
            "/usr/lib/jvm/java-17-openjdk-amd64/bin/java"
        ));
        assert!(is_jit_runtime("/usr/bin/node"));
        assert!(is_jit_runtime("/usr/bin/qemu-system-aarch64"));
        assert!(is_jit_runtime("/opt/google/chrome/chrome"));
        assert!(!is_jit_runtime("/tmp/payload"));
        assert!(!is_jit_runtime("/usr/sbin/sshd"));
    }

    /// Fake filesystem: path -> (uid, mode).
    fn fake_stat(
        entries: &'static [(&'static str, u32, u32)],
    ) -> impl Fn(&std::path::Path) -> Option<(u32, u32)> {
        move |p: &std::path::Path| {
            entries
                .iter()
                .find(|(path, _, _)| std::path::Path::new(path) == p)
                .map(|(_, uid, mode)| (*uid, *mode))
        }
    }

    const SYSTEM_FS: &[(&str, u32, u32)] = &[
        ("/", 0, 0o40755),
        ("/usr", 0, 0o40755),
        ("/usr/bin", 0, 0o40755),
        ("/usr/bin/node", 0, 0o100755),
        ("/usr/bin/java", 1000, 0o100755),
        ("/tmp", 0, 0o41777),
        ("/tmp/java", 1000, 0o100755),
        ("/tmp/jvm", 1000, 0o40755),
        ("/tmp/jvm/x", 1000, 0o100755),
        ("/opt", 0, 0o40755),
        ("/opt/app", 0, 0o40775),
        ("/opt/app/node", 0, 0o100755),
    ];

    #[test]
    fn root_owned_system_jit_is_allowlisted() {
        let stat = fake_stat(SYSTEM_FS);
        assert!(is_trusted_jit_image("/usr/bin/node", &stat));
    }

    #[test]
    fn same_name_binary_outside_system_paths_is_not_allowlisted() {
        let stat = fake_stat(SYSTEM_FS);
        // Name matches a JIT runtime, but the image is user-writable / in /tmp.
        assert!(!is_trusted_jit_image("/tmp/java", &stat));
        // The old `/jvm/` substring shortcut must not bypass the path check.
        assert!(!is_trusted_jit_image("/tmp/jvm/x", &stat));
        // Right directory, wrong owner.
        assert!(!is_trusted_jit_image("/usr/bin/java", &stat));
        // Group-writable parent directory.
        assert!(!is_trusted_jit_image("/opt/app/node", &stat));
        // Relative / traversal / deleted / unknown (stat fails) all fail closed.
        assert!(!is_trusted_jit_image("node", &stat));
        assert!(!is_trusted_jit_image("/usr/bin/../../tmp/java", &stat));
        assert!(!is_trusted_jit_image("/usr/bin/node (deleted)", &stat));
        assert!(!is_trusted_jit_image("/usr/bin/missing-node", &stat));
    }

    #[test]
    fn non_jit_system_binary_is_not_allowlisted() {
        let stat = fake_stat(SYSTEM_FS);
        assert!(!is_trusted_jit_image("/usr/bin/bash", &stat));
    }

    #[test]
    fn anon_exec_dedup_key_is_stable_per_image_and_kind() {
        let a = anon_exec_dedup_key(Some("/usr/bin/x"), Some("sha256:ab"), "x", true);
        // Same identity regardless of pid/comm/path spelling of the hash.
        assert_eq!(
            a,
            anon_exec_dedup_key(Some("/other/x"), Some("ab"), "renamed", true)
        );
        assert_eq!(a, "memory.anon_exec:sha256:ab:rwx");
        // Mapping kind and image identity both split the key.
        assert_ne!(
            a,
            anon_exec_dedup_key(Some("/usr/bin/x"), Some("ab"), "x", false)
        );
        assert_ne!(
            a,
            anon_exec_dedup_key(Some("/usr/bin/x"), Some("cd"), "x", true)
        );
        // Without a hash the path, then comm, identify the image.
        assert_eq!(
            anon_exec_dedup_key(Some("/tmp/p"), None, "p", false),
            "memory.anon_exec:path:/tmp/p:rx"
        );
        assert_eq!(
            anon_exec_dedup_key(None, None, "p", false),
            "memory.anon_exec:comm:p:rx"
        );
    }

    #[test]
    fn anon_exec_dedup_key_is_bounded_and_char_safe() {
        let long = "é".repeat(400);
        let k = anon_exec_dedup_key(Some(&long), None, "c", true);
        assert!(k.len() <= 270, "{}", k.len());
        assert!(k.ends_with(":rwx"));
    }

    #[test]
    fn flags_anon_exec_without_write_too() {
        let r = parse_maps_line("7f0000000000-7f0000001000 r-xp 00000000 00:00 0 ").unwrap();
        let f = classify_region(&r).unwrap();
        assert_eq!(f.rule_id, "memory.anon_exec");
    }

    #[test]
    fn flags_memfd_execution() {
        let r = parse_maps_line(
            "7f0000000000-7f0000005000 r-xp 00000000 00:00 1234 /memfd:payload (deleted)",
        )
        .unwrap();
        let f = classify_region(&r).unwrap();
        assert_eq!(f.rule_id, "memory.memfd_exec");
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn a_deleted_mapping_is_replaced_only_when_a_root_owned_system_file_took_its_place() {
        const FILE: u32 = libc::S_IFREG | 0o644;
        const DIR: u32 = libc::S_IFDIR | 0o755;
        // After an upgrade: the library path holds the new root-owned file.
        let upgraded = |p: &std::path::Path| match p.to_str()? {
            "/usr/lib/x86_64-linux-gnu/libc.so.6" | "/usr/bin/python3.10" => Some((0, FILE)),
            "/" | "/usr" | "/usr/lib" | "/usr/lib/x86_64-linux-gnu" | "/usr/bin" => Some((0, DIR)),
            // A world-writable directory and a user's file below a system root.
            "/usr/share" => Some((0, DIR)),
            "/usr/share/games" => Some((0, libc::S_IFDIR | 0o777)),
            "/usr/share/games/x" => Some((0, FILE)),
            "/usr/lib/user-owned.so" => Some((1000, FILE)),
            "/usr/lib/dir.so" => Some((0, DIR)),
            "/tmp" => Some((0, libc::S_IFDIR | 0o1777)),
            "/tmp/x" => Some((0, FILE)),
            _ => None,
        };
        for replaced in [
            "/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)",
            "/usr/bin/python3.10 (deleted)",
        ] {
            assert!(is_replaced_system_file(replaced, &upgraded), "{replaced}");
        }
        for suspicious in [
            // Run and unlinked: nothing at the path.
            "/usr/lib/x86_64-linux-gnu/libgone.so (deleted)",
            // A file is there again, but not on a system path.
            "/tmp/x (deleted)",
            // Not root-owned, below a writable directory, not a regular file.
            "/usr/lib/user-owned.so (deleted)",
            "/usr/share/games/x (deleted)",
            "/usr/lib/dir.so (deleted)",
            // memfd images are deleted by nature and never replaced.
            "/memfd:payload (deleted)",
            // Not deleted at all.
            "/usr/bin/python3.10",
            "/usr/lib/../../tmp/x (deleted)",
        ] {
            assert!(
                !is_replaced_system_file(suspicious, &upgraded),
                "{suspicious}"
            );
        }
    }

    #[test]
    fn a_replaced_image_is_context_and_folds_per_program() {
        let region = parse_maps_line(
            "7f0000000000-7f0000005000 r-xp 00000000 08:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)",
        )
        .unwrap();
        let alert = classify_region(&region).unwrap();
        let context = replaced_image_finding(&region);
        assert_eq!(context.rule_id, alert.rule_id);
        assert!(context.confidence < 50, "must stay a non-alerting signal");
        assert!(alert.confidence >= 50);
        assert_eq!(context.severity, Severity::Low);

        // One key per program, whatever library was replaced and whether or
        // not the program's own image is the deleted one.
        assert_eq!(
            replaced_image_dedup_key(Some("/usr/sbin/cupsd"), "cupsd"),
            "memory.deleted_exec:replaced:path:/usr/sbin/cupsd"
        );
        assert_eq!(
            replaced_image_dedup_key(Some("/usr/bin/python3.10 (deleted)"), "python3"),
            "memory.deleted_exec:replaced:path:/usr/bin/python3.10"
        );
        assert_eq!(
            replaced_image_dedup_key(None, "kworker"),
            "memory.deleted_exec:replaced:comm:kworker"
        );
        let long = format!("/usr/{}", "é".repeat(300));
        assert!(replaced_image_dedup_key(Some(&long), "x").len() <= 260);

        // A genuinely deleted image folds per image too, but never shares a key
        // with the upgrade-replaced context: the prefixes differ.
        assert_eq!(
            deleted_image_dedup_key(Some("/tmp/dropper (deleted)"), "dropper"),
            "memory.deleted_exec:deleted:path:/tmp/dropper"
        );
        assert_ne!(
            deleted_image_dedup_key(Some("/usr/sbin/cupsd"), "cupsd"),
            replaced_image_dedup_key(Some("/usr/sbin/cupsd"), "cupsd")
        );
    }

    #[test]
    fn the_dotnet_jit_memfd_is_recognised_only_for_a_dotnet_host() {
        let region = |name: &str| {
            parse_maps_line(&format!(
                "7f0000000000-7f0000005000 r-xs 00000000 00:01 1234 /memfd:{name} (deleted)"
            ))
            .unwrap()
        };
        let jit = region("doublemapper");
        // Still a memfd finding by itself: the exemption is the caller's, and
        // it also requires a trusted runtime image.
        assert_eq!(classify_region(&jit).unwrap().rule_id, "memory.memfd_exec");

        assert!(is_dotnet_doublemapper("/usr/bin/pwsh", &jit));
        assert!(is_dotnet_doublemapper("/usr/share/dotnet/dotnet", &jit));
        // Another memfd in the same runtime is a payload, not the JIT.
        assert!(!is_dotnet_doublemapper("/usr/bin/pwsh", &region("payload")));
        assert!(!is_dotnet_doublemapper(
            "/usr/bin/pwsh",
            &region("doublemapper2")
        ));
        // The name does not help a process that is not the .NET host.
        assert!(!is_dotnet_doublemapper("/usr/bin/node", &jit));
        assert!(!is_dotnet_doublemapper("/tmp/payload", &jit));
        assert!(!is_dotnet_doublemapper("/usr/bin/pwsh-preview", &jit));
    }

    #[test]
    fn flags_deleted_binary_execution_at_medium() {
        let r =
            parse_maps_line("55a000000000-55a000021000 r-xp 00000000 08:01 99 /tmp/x (deleted)")
                .unwrap();
        let f = classify_region(&r).unwrap();
        assert_eq!(f.rule_id, "memory.deleted_exec");
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn ignores_kernel_pseudo_regions_and_non_exec() {
        let vdso =
            parse_maps_line("7fffabc00000-7fffabc01000 r-xp 00000000 00:00 0 [vdso]").unwrap();
        assert!(
            classify_region(&vdso).is_none(),
            "[vdso] is legitimately executable"
        );
        let heap =
            parse_maps_line("55a000000000-55a000021000 rw-p 00000000 00:00 0 [heap]").unwrap();
        assert!(classify_region(&heap).is_none(), "non-exec heap is fine");
    }

    #[test]
    fn extracts_and_scores_ld_preload() {
        let environ = b"PATH=/usr/bin\0LD_PRELOAD=/tmp/evil.so\0HOME=/root\0";
        let v = ld_preload_from_environ(environ).unwrap();
        assert_eq!(v, "/tmp/evil.so");
        assert!(is_suspicious_preload(&v));

        // A legit preload under a system lib path is not flagged.
        assert!(!is_suspicious_preload(
            "/usr/lib/x86_64-linux-gnu/libfoo.so"
        ));
        // Missing var → None.
        assert!(ld_preload_from_environ(b"PATH=/usr/bin\0").is_none());
    }

    #[test]
    fn extracts_and_scores_ld_audit() {
        let environ = b"PATH=/usr/bin\0LD_AUDIT=/tmp/a.so\0LD_PRELOAD=/usr/lib/libx.so\0";
        let v = ld_audit_from_environ(environ).unwrap();
        assert_eq!(v, "/tmp/a.so");
        assert!(is_suspicious_preload(&v));
        assert_eq!(
            ld_preload_from_environ(environ).as_deref(),
            Some("/usr/lib/libx.so")
        );
        assert!(ld_audit_from_environ(b"PATH=/usr/bin\0LD_AUDIT=\0").is_none());
        assert!(ld_audit_from_environ(b"XLD_AUDIT=/tmp/a.so\0").is_none());
    }

    #[test]
    fn parse_maps_skips_garbage_lines() {
        let content = "not-a-line\n7f0000000000-7f0000001000 rwxp 0 00:00 0 \n";
        let regions = parse_maps(content);
        assert_eq!(regions.len(), 1);
    }
}
