//! File-activity heuristics shared by the Linux (inotify) and Windows
//! (`ReadDirectoryChangesW`) filesystem collectors: ransomware indicators,
//! event coalescing and agent-tamper timing.
//!
//! Everything here is platform-neutral and pure, so the rules that decide *what
//! counts as ransomware-like behaviour* are identical on both platforms and are
//! unit-tested on every CI host. The collectors own only the I/O: how events are
//! obtained and how paths are normalised before they are passed in.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trapd_schema::{
    AgentEvent, EventAction, EventClass, EventData, RansomwareIndicatorData, Severity,
};

// ── Thresholds ────────────────────────────────────────────────────────────────

/// Shannon entropy above this value (bits/byte) is treated as likely encrypted.
pub const ENTROPY_THRESHOLD: f64 = 7.2;

/// Maximum file size read for entropy analysis (8 MiB).
pub const MAX_ENTROPY_BYTES: u64 = 8 * 1024 * 1024;

/// A "high_write_rate" indicator fires after this many *distinct* paths were
/// modified within [`MASS_MOD_WINDOW`].
pub const MASS_MOD_THRESHOLD: usize = 50;
pub const MASS_MOD_WINDOW: Duration = Duration::from_secs(10);

/// A burst of files appearing under ransomware extensions (typically renames
/// of the victim's documents) is reported once it reaches this many distinct
/// paths within [`RENAME_BURST_WINDOW`], and again at each higher tier of
/// [`burst_severity`]. One such file alone is only weak evidence (an archive
/// someone named `.locked`), thirty in seconds is an encryption run.
pub const RENAME_BURST_MIN: usize = 10;
pub const RENAME_BURST_CRITICAL: usize = 30;
pub const RENAME_BURST_WINDOW: Duration = Duration::from_secs(10);
/// Distinct modified files at which `high_write_rate` is critical, not high.
pub const MASS_MOD_CRITICAL: usize = 200;

/// Identical generic notifications inside this window collapse into one.
pub const GENERIC_COALESCE_WINDOW: Duration = Duration::from_secs(2);

/// Ransomware-associated file extension suffixes (lower-case).
pub const RANSOM_EXTENSIONS: &[&str] = &[
    ".locked",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".crypto",
    ".enc",
    ".locky",
    ".wannacry",
    ".ryuk",
    ".maze",
    ".sodinokibi",
    ".revil",
    ".darkside",
    ".conti",
    ".lockbit",
    ".babuk",
    ".blackcat",
    ".hive",
    ".alphv",
];

/// Formats that are high-entropy by construction. A rewrite of a `.zip`, `.jpg`
/// or `.docx` says nothing about encryption — and encrypting one cannot raise
/// its entropy further — so entropy is never evaluated for them. (Ransomware
/// that renames them is caught by the extension rule instead.)
const COMPRESSED_BY_NATURE: &[&str] = &[
    ".zip", ".7z", ".rar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".cab", ".jar", ".apk", ".docx",
    ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".heic", ".mp3", ".mp4", ".m4a", ".mkv", ".mov", ".avi", ".webm", ".flac", ".ogg", ".msi",
    ".nupkg", ".whl",
];

// ── Pure helpers ──────────────────────────────────────────────────────────────

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as u64)
}

fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    let len = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Entropy of the file at `path`, or `None` when it is empty, too large or
/// unreadable, or of a format that is compressed by nature.
pub fn file_entropy(path: &str) -> Option<f64> {
    if is_compressed_by_nature(path) {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ENTROPY_BYTES {
        return None;
    }
    bounded_entropy(file, MAX_ENTROPY_BYTES)
}

fn bounded_entropy(input: impl Read, limit: u64) -> Option<f64> {
    let mut reader = input.take(limit.saturating_add(1));
    let mut counts = [0u64; 256];
    let mut total = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n = match reader.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => other.ok()?,
        };
        if n == 0 {
            return (total > 0).then(|| entropy_from_counts(&counts, total));
        }
        total += n as u64;
        if total > limit {
            return None;
        }
        for &byte in &buf[..n] {
            counts[usize::from(byte)] += 1;
        }
    }
}

/// ASCII case-insensitive `ends_with` for a lower-case `suffix`, without
/// lower-casing (and allocating) the whole path on every file event.
fn ends_with_ignore_ascii_case(path: &str, suffix: &str) -> bool {
    let (p, s) = (path.as_bytes(), suffix.as_bytes());
    p.len() >= s.len() && p[p.len() - s.len()..].eq_ignore_ascii_case(s)
}

pub fn is_compressed_by_nature(path: &str) -> bool {
    COMPRESSED_BY_NATURE
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(path, ext))
}

pub fn has_ransom_extension(path: &str) -> bool {
    RANSOM_EXTENSIONS
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(path, ext))
}

/// Sliding window of *distinct* modified paths. Editors and sync clients touch
/// one file many times per write; counting notifications instead of files would
/// turn a single large save into a "mass modification".
#[derive(Default)]
pub struct MassModification {
    seen: HashMap<String, Instant>,
    reported_tier: u8,
}

impl MassModification {
    /// Report once at the high tier and again at the critical tier. Retain
    /// the window between tiers; rearm when it falls below the high threshold.
    pub fn record(&mut self, path: &str, now: Instant) -> Option<usize> {
        self.seen
            .retain(|_, last| now.duration_since(*last) <= MASS_MOD_WINDOW);
        // Check before inserting so a new path cannot hide an expired burst.
        if self.seen.len() < MASS_MOD_THRESHOLD {
            self.reported_tier = 0;
        }
        self.seen.insert(path.to_string(), now);
        // Only the most recent critical-threshold paths are needed to decide
        // either tier. Bound memory even during a sustained modification storm.
        if self.seen.len() > MASS_MOD_CRITICAL {
            let oldest = self
                .seen
                .iter()
                .min_by_key(|(_, last)| **last)
                .map(|(path, _)| path.clone());
            if let Some(oldest) = oldest {
                self.seen.remove(&oldest);
            }
        }
        let n = self.seen.len();
        let tier = if n >= MASS_MOD_CRITICAL {
            2
        } else if n >= MASS_MOD_THRESHOLD {
            1
        } else {
            0
        };
        if tier > self.reported_tier {
            self.reported_tier = tier;
            Some(n)
        } else {
            None
        }
    }
}

/// Severity of a burst of `count` distinct files in one window: from the size
/// of the burst, not from any single file name.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn burst_severity(count: usize) -> Severity {
    if count >= RENAME_BURST_CRITICAL {
        Severity::Critical
    } else if count >= RENAME_BURST_MIN {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Counts distinct files that appeared under a ransomware extension and
/// reports when the burst first crosses [`RENAME_BURST_MIN`] and again when it
/// crosses [`RENAME_BURST_CRITICAL`] (each tier at most once per burst).
#[derive(Default)]
pub struct RenameBurst {
    seen: VecDeque<(String, Instant)>,
    reported_tier: u8,
}

impl RenameBurst {
    /// Returns the tier reached by the distinct paths in the current window.
    pub fn record(&mut self, path: &str, now: Instant) -> Option<usize> {
        while self
            .seen
            .front()
            .is_some_and(|(_, last)| now.saturating_duration_since(*last) > RENAME_BURST_WINDOW)
        {
            self.seen.pop_front();
        }
        if self.seen.len() < RENAME_BURST_MIN {
            self.reported_tier = 0;
        }
        if let Some(i) = self.seen.iter().position(|(p, _)| p == path) {
            self.seen.remove(i);
        } else if self.seen.len() == RENAME_BURST_CRITICAL {
            self.seen.pop_front();
            trapd_schema::runtime::runtime().state_capacity_dropped(1);
        }
        self.seen.push_back((path.to_owned(), now));
        let n = self.seen.len();
        let tier = if n >= RENAME_BURST_CRITICAL {
            2
        } else if n >= RENAME_BURST_MIN {
            1
        } else {
            0
        };
        if tier == 0 {
            // The burst is over: a later one reports again.
            self.reported_tier = 0;
            return None;
        }
        if tier > self.reported_tier {
            self.reported_tier = tier;
            return Some(n);
        }
        None
    }
}

type CoalescingKey = (Arc<str>, &'static str);

/// Why the coalescer withheld a generic file event. Every withheld event is
/// reported so the loss is measurable (TRAPD-Agent#399); all fields are
/// static, so the counter key space stays bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FsFiltered {
    /// `noisy` (path class filter) or `coalesced` (repeat inside the window).
    pub reason: &'static str,
    /// Noisy path class, or `generic` for a coalesced repeat.
    pub class: &'static str,
    pub action: &'static str,
}

/// Collapses repeated identical notifications. Security-critical paths bypass
/// both the noise filter and the coalescing, so a persistence or credential
/// change is never swallowed.
#[derive(Default)]
pub struct Coalescer {
    /// path -> actions seen in the window; keyed by path so a lookup borrows
    /// `&str` instead of allocating an `Arc<str>` for every event.
    recent: HashMap<Arc<str>, Vec<&'static str>>,
    order: VecDeque<(Instant, CoalescingKey)>,
    path_bytes: usize,
}

impl Coalescer {
    /// `Some` when this event should be dropped; the caller counts it.
    /// `noisy` is the path's noise class, if any.
    pub fn suppress(
        &mut self,
        path: &str,
        action: &'static str,
        critical: bool,
        noisy: Option<&'static str>,
        now: Instant,
    ) -> Option<FsFiltered> {
        if critical {
            return None;
        }
        if let Some(class) = noisy {
            return Some(FsFiltered {
                reason: "noisy",
                class,
                action,
            });
        }
        const MAX_KEYS: usize = 4096;
        const MAX_PATH_BYTES: usize = 4 * 1024 * 1024;
        while self
            .order
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) >= GENERIC_COALESCE_WINDOW)
        {
            self.remove_oldest();
        }
        if path.len() > MAX_PATH_BYTES {
            trapd_schema::runtime::runtime().state_capacity_dropped(1);
            return None;
        }
        if self
            .recent
            .get(path)
            .is_some_and(|actions| actions.contains(&action))
        {
            return Some(FsFiltered {
                reason: "coalesced",
                class: "generic",
                action,
            });
        }
        let mut evicted = 0;
        while self.order.len() == MAX_KEYS || self.path_bytes > MAX_PATH_BYTES - path.len() {
            self.remove_oldest();
            evicted += 1;
        }
        if evicted != 0 {
            trapd_schema::runtime::runtime().state_capacity_dropped(evicted);
        }
        self.path_bytes += path.len();
        let path: Arc<str> = match self.recent.get_key_value(path) {
            Some((existing, _)) => existing.clone(),
            None => Arc::from(path),
        };
        self.recent.entry(path.clone()).or_default().push(action);
        self.order.push_back((now, (path, action)));
        None
    }

    fn remove_oldest(&mut self) {
        if let Some((_, key)) = self.order.pop_front() {
            self.path_bytes -= key.0.len();
            if let Some(actions) = self.recent.get_mut(&key.0) {
                if let Some(i) = actions.iter().position(|a| *a == key.1) {
                    actions.swap_remove(i);
                }
                if actions.is_empty() {
                    self.recent.remove(&key.0);
                }
            }
        }
    }
}

/// Rate-limits an expensive per-path check (reading a file for entropy): once
/// per path per `interval`, and at most `burst` checks per second overall.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct CheckThrottle {
    interval: Duration,
    burst: usize,
    per_path: HashMap<String, Instant>,
    window_start: Instant,
    in_window: usize,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl CheckThrottle {
    pub fn new(interval: Duration, burst: usize, now: Instant) -> Self {
        Self {
            interval,
            burst,
            per_path: HashMap::new(),
            window_start: now,
            in_window: 0,
        }
    }

    pub fn allow(&mut self, path: &str, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.in_window = 0;
        }
        if self.in_window >= self.burst {
            return false;
        }
        if self
            .per_path
            .get(path)
            .is_some_and(|last| now.duration_since(*last) < self.interval)
        {
            return false;
        }
        self.per_path.insert(path.to_string(), now);
        self.in_window += 1;
        if self.per_path.len() > 8192 {
            let interval = self.interval;
            self.per_path
                .retain(|_, seen| now.duration_since(*seen) < interval);
        }
        true
    }
}

// ── Event construction ────────────────────────────────────────────────────────

pub fn indicator_event(
    agent_id: &str,
    hostname: &str,
    indicator_type: &str,
    path: Option<String>,
    entropy: Option<f64>,
    write_rate: Option<u64>,
    details: String,
) -> AgentEvent {
    indicator_event_with(
        agent_id,
        hostname,
        Severity::High,
        indicator_type,
        path,
        entropy,
        write_rate,
        details,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn indicator_event_with(
    agent_id: &str,
    hostname: &str,
    severity: Severity,
    indicator_type: &str,
    path: Option<String>,
    entropy: Option<f64>,
    write_rate: Option<u64>,
    details: String,
) -> AgentEvent {
    AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Filesystem,
        EventAction::RansomwareIndicator,
        severity,
        EventData::RansomwareIndicator(RansomwareIndicatorData {
            process_start_time: None,
            indicator_type: indicator_type.to_string(),
            path,
            pid: None,
            comm: None,
            entropy,
            write_rate,
            details,
        }),
    )
}

pub fn high_entropy_event(agent_id: &str, hostname: &str, path: &str, entropy: f64) -> AgentEvent {
    indicator_event(
        agent_id,
        hostname,
        "high_entropy",
        Some(path.to_string()),
        Some(entropy),
        None,
        format!("Shannon entropy {entropy:.2} bits/byte (threshold {ENTROPY_THRESHOLD})"),
    )
}

pub fn high_write_rate_event(agent_id: &str, hostname: &str, rate: u64) -> AgentEvent {
    indicator_event_with(
        agent_id,
        hostname,
        if rate as usize >= MASS_MOD_CRITICAL {
            Severity::Critical
        } else {
            Severity::High
        },
        "high_write_rate",
        None,
        None,
        Some(rate),
        format!(
            "{rate} file modifications in {}s (threshold {MASS_MOD_THRESHOLD})",
            MASS_MOD_WINDOW.as_secs()
        ),
    )
}

/// One file under a ransomware extension is weak evidence on its own, so a
/// single event is medium; the burst indicator ([`rename_burst_event`]) carries
/// the severity of an actual encryption run.
pub fn suspicious_extension_event(agent_id: &str, hostname: &str, path: &str) -> AgentEvent {
    indicator_event_with(
        agent_id,
        hostname,
        Severity::Medium,
        "suspicious_extension",
        Some(path.to_string()),
        None,
        None,
        format!("File appeared with ransomware-associated extension: {path}"),
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn rename_burst_event(agent_id: &str, hostname: &str, count: usize) -> AgentEvent {
    indicator_event_with(
        agent_id,
        hostname,
        burst_severity(count),
        "rename_burst",
        None,
        None,
        Some(count as u64),
        format!(
            "{count} distinct files appeared under ransomware extensions in {}s",
            RENAME_BURST_WINDOW.as_secs()
        ),
    )
}

pub fn backup_deletion_event(agent_id: &str, hostname: &str, path: &str) -> AgentEvent {
    indicator_event(
        agent_id,
        hostname,
        "backup_deletion",
        Some(path.to_string()),
        None,
        None,
        format!("Backup path deleted or moved: {path}"),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn extension_checks_match_lowercased_reference() {
        let reference = |list: &[&str], p: &str| {
            let lower = p.to_ascii_lowercase();
            list.iter().any(|e| lower.ends_with(e))
        };
        for p in [
            "",
            ".",
            "a.LOCKED",
            "x.Docx",
            "/tmp/f.zip.enc",
            "f.jpgx",
            "ÄÖ.ZIP",
            "日本.Pdf",
            "enc",
            ".enc",
            "plain.txt",
            "C:\\Users\\a\\b.WannaCry",
            "z.é",
        ] {
            assert_eq!(
                has_ransom_extension(p),
                reference(RANSOM_EXTENSIONS, p),
                "{p}"
            );
            assert_eq!(
                is_compressed_by_nature(p),
                reference(COMPRESSED_BY_NATURE, p),
                "{p}"
            );
        }
    }

    #[test]
    fn coalescer_tracks_actions_per_path_independently() {
        let t0 = Instant::now();
        let mut c = Coalescer::default();
        assert!(c.suppress("/a", "write", false, None, t0).is_none());
        assert!(c.suppress("/a", "unlink", false, None, t0).is_none());
        assert!(c.suppress("/a", "write", false, None, t0).is_some());
        assert!(c.suppress("/a", "unlink", false, None, t0).is_some());
        assert!(c.suppress("/b", "write", false, None, t0).is_none());
        let later = t0 + GENERIC_COALESCE_WINDOW;
        assert!(c.suppress("/a", "unlink", false, None, later).is_none());
        assert!(c.suppress("/a", "unlink", false, None, later).is_some());
        assert!(c.suppress("/a", "write", false, None, later).is_none());
        assert_eq!(c.recent.len(), 1);
        assert_eq!(c.order.len(), 2);
        assert_eq!(c.path_bytes, 4);
    }

    /// `cargo test -p trapd-detection --release -- --ignored per_event_cost --nocapture`
    #[test]
    #[ignore]
    fn per_event_cost() {
        let paths: Vec<String> = (0..64)
            .map(|i| format!("/home/user/Documents/project-{i}/Report Final {i}.DOCX"))
            .collect();
        let now = Instant::now();
        let mut c = Coalescer::default();
        let n = 2_000_000usize;
        let t = Instant::now();
        let mut hits = 0usize;
        for i in 0..n {
            let p = &paths[i % paths.len()];
            hits += usize::from(has_ransom_extension(p));
            hits += usize::from(is_compressed_by_nature(p));
            hits += usize::from(c.suppress(p, "write", false, None, now).is_some());
        }
        let ns = t.elapsed().as_nanos() as f64 / n as f64;
        println!("fs_heuristics per event: {ns:.1} ns ({hits})");
    }

    use super::*;

    #[test]
    fn entropy_reader_stops_after_one_excess_byte() {
        let mut source = std::io::Cursor::new([42u8; 100]);
        assert_eq!(bounded_entropy(&mut source, 16), None);
        assert_eq!(source.position(), 17);
        assert_eq!(bounded_entropy(&[0, 1][..], 2), Some(1.0));
        assert_eq!(bounded_entropy(&[][..], 2), None);
    }

    #[test]
    fn bursts_cannot_exceed_tracking_capacity() {
        let now = Instant::now();
        let mut coalescer = Coalescer::default();
        let mut renames = RenameBurst::default();
        for i in 0..4100 {
            let path = i.to_string();
            assert!(coalescer
                .suppress(&path, "write", false, None, now)
                .is_none());
            renames.record(&path, now);
        }
        assert_eq!(renames.seen.len(), RENAME_BURST_CRITICAL);
        assert_eq!(coalescer.recent.len(), 4096);
        assert_eq!(coalescer.order.len(), 4096);
        assert!(coalescer
            .suppress("4099", "write", false, None, now)
            .is_some());
        assert!(coalescer.suppress("0", "write", false, None, now).is_none());
    }

    #[test]
    fn coalescing_long_paths_uses_a_byte_budget_and_forwards_displaced_paths() {
        let now = Instant::now();
        let mut recent = Coalescer::default();
        let suffix = "x".repeat(64 * 1024);
        for n in 0..70 {
            assert!(recent
                .suppress(&format!("{n}{suffix}"), "write", false, None, now)
                .is_none());
        }
        assert!(recent.path_bytes <= 4 * 1024 * 1024);
        assert!(recent
            .suppress(&format!("69{suffix}"), "write", false, None, now)
            .is_some());
        assert!(recent
            .suppress(&format!("0{suffix}"), "write", false, None, now)
            .is_none());
        assert!(recent
            .suppress("fresh", "write", false, None, now + GENERIC_COALESCE_WINDOW)
            .is_none());
        assert_eq!(recent.path_bytes, "fresh".len());
    }

    #[test]
    fn entropy_separates_text_from_random_bytes() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert!(shannon_entropy(b"aaaaaaaaaaaaaaaa") < 0.01);
        // A uniform byte distribution is the maximum: 8 bits/byte.
        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
        assert!(shannon_entropy(&uniform) >= ENTROPY_THRESHOLD);
        assert!(
            shannon_entropy(b"the quick brown fox jumps over the lazy dog") < ENTROPY_THRESHOLD
        );
    }

    #[test]
    fn natively_compressed_formats_are_exempt_from_entropy() {
        assert!(is_compressed_by_nature("C:\\Users\\a\\Pictures\\IMG_1.JPG"));
        assert!(is_compressed_by_nature("/home/a/report.docx"));
        assert!(!is_compressed_by_nature("/home/a/report.txt"));
        assert!(!is_compressed_by_nature("/home/a/report.docx.locked"));
        // A file we cannot judge is `None`, never a guess.
        assert!(file_entropy("/definitely/not/there.bin").is_none());
        assert!(file_entropy("/home/a/photo.png").is_none());
    }

    #[test]
    fn ransom_extensions_match_case_insensitively_at_the_end_only() {
        assert!(has_ransom_extension(
            "C:\\Users\\a\\Documents\\budget.xlsx.LOCKED"
        ));
        assert!(has_ransom_extension("/home/a/x.lockbit"));
        assert!(!has_ransom_extension("/home/a/locked-notes.txt"));
        assert!(!has_ransom_extension("/home/a/x.docx"));
    }

    #[test]
    fn mass_modification_counts_distinct_files_not_notifications() {
        let t0 = Instant::now();
        let mut m = MassModification::default();
        // One file saved a thousand times is not a mass modification.
        for i in 0..1000 {
            assert!(m
                .record("/home/a/big.db", t0 + Duration::from_millis(i))
                .is_none());
        }
        // Fifty distinct files within the window is.
        let mut m = MassModification::default();
        let mut fired = None;
        for i in 0..MASS_MOD_THRESHOLD {
            fired = m.record(
                &format!("/home/a/f{i}.txt"),
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert_eq!(fired, Some(MASS_MOD_THRESHOLD));
        // Repeated notifications do not report the same tier again.
        assert!(m
            .record("/home/a/f0.txt", t0 + Duration::from_millis(100))
            .is_none());
    }

    #[test]
    fn mass_modification_escalates_once_per_tier_and_rearms_after_expiry() {
        let now = Instant::now();
        let mut m = MassModification::default();
        let mut alarms = Vec::new();
        for i in 0..250 {
            if let Some(count) = m.record(&format!("/doc{i}.txt"), now) {
                alarms.push((
                    count,
                    high_write_rate_event("agent", "host", count as u64).severity,
                ));
            }
        }
        assert_eq!(
            alarms,
            vec![(50, Severity::High), (200, Severity::Critical)]
        );
        for i in 0..250 {
            assert_eq!(m.record(&format!("/doc{i}.txt"), now), None);
        }
        let later = now + Duration::from_secs(11);
        let mut alarms = Vec::new();
        for i in 0..200 {
            if let Some(count) = m.record(&format!("/doc{i}.txt"), later) {
                alarms.push(count);
            }
        }
        assert_eq!(alarms, vec![50, 200]);
    }

    #[test]
    fn mass_modification_retains_recent_paths_with_bounded_memory() {
        let now = Instant::now();
        let mut m = MassModification::default();
        for i in 0..1000 {
            m.record(&format!("/old{i}"), now + Duration::from_millis(i));
            assert!(m.seen.len() <= MASS_MOD_CRITICAL);
        }
        // Refresh the most recent files just before the original window ends.
        for i in 800..1000 {
            assert_eq!(
                m.record(&format!("/old{i}"), now + Duration::from_secs(10)),
                None
            );
        }
        assert_eq!(m.record("/new", now + Duration::from_secs(11)), None);
        assert_eq!(m.seen.len(), 200);
        // Once enough files expire, the next burst can report high again.
        for i in 0..50 {
            let report = m.record(&format!("/later{i}"), now + Duration::from_secs(22));
            assert_eq!(report, (i == 49).then_some(50));
        }
    }

    #[test]
    fn modifications_outside_the_window_do_not_accumulate() {
        let t0 = Instant::now();
        let mut m = MassModification::default();
        for i in 0..MASS_MOD_THRESHOLD {
            // One new file every 5 s: never 50 inside 10 s.
            assert!(m
                .record(&format!("/f{i}"), t0 + Duration::from_secs(5 * i as u64))
                .is_none());
        }
    }

    #[test]
    fn repeated_modifications_keep_one_timestamp_and_refresh_the_window() {
        let now = Instant::now();
        let mut m = MassModification::default();
        for i in 0..2_000 {
            assert_eq!(m.record("/one.db", now + Duration::from_micros(i)), None);
        }
        assert_eq!(
            m.seen.len(),
            1,
            "notification history must stay bounded by paths"
        );
        m.record("/one.db", now + Duration::from_secs(9));
        let mut fired = None;
        for i in 0..MASS_MOD_THRESHOLD - 1 {
            fired = m.record(&format!("/{i}"), now + Duration::from_secs(11));
        }
        assert_eq!(
            fired,
            Some(MASS_MOD_THRESHOLD),
            "the last modification is still in the window"
        );
    }

    #[test]
    fn coalescer_drops_repeats_but_never_critical_paths() {
        let now = Instant::now();
        let mut c = Coalescer::default();
        assert!(c.suppress("/tmp/x", "modify", false, None, now).is_none());
        assert_eq!(
            c.suppress(
                "/tmp/x",
                "modify",
                false,
                None,
                now + Duration::from_millis(10)
            ),
            Some(FsFiltered {
                reason: "coalesced",
                class: "generic",
                action: "modify"
            })
        );
        assert!(
            c.suppress("/tmp/x", "create", false, None, now).is_none(),
            "other action"
        );
        assert!(c
            .suppress(
                "/tmp/x",
                "modify",
                false,
                None,
                now + GENERIC_COALESCE_WINDOW
            )
            .is_none());
        assert_eq!(
            c.suppress("/tmp/a.swp", "modify", false, Some("swap"), now),
            Some(FsFiltered {
                reason: "noisy",
                class: "swap",
                action: "modify"
            }),
            "noise"
        );
        for _ in 0..3 {
            assert!(
                c.suppress("/etc/shadow", "modify", true, Some("tmp"), now)
                    .is_none(),
                "critical"
            );
        }
    }

    #[test]
    fn throttle_limits_per_path_and_overall_rate() {
        let t0 = Instant::now();
        let mut t = CheckThrottle::new(Duration::from_secs(5), 3, t0);
        assert!(t.allow("a", t0));
        assert!(
            !t.allow("a", t0 + Duration::from_millis(100)),
            "same path too soon"
        );
        assert!(t.allow("b", t0 + Duration::from_millis(200)));
        assert!(t.allow("c", t0 + Duration::from_millis(300)));
        assert!(
            !t.allow("d", t0 + Duration::from_millis(400)),
            "burst of 3 per second exhausted"
        );
        assert!(t.allow("d", t0 + Duration::from_millis(1100)), "new second");
        assert!(
            t.allow("a", t0 + Duration::from_secs(6)),
            "interval elapsed"
        );
    }

    #[test]
    fn indicator_events_carry_the_documented_fields() {
        let e = high_write_rate_event("a", "h", 77);
        match e.data {
            EventData::RansomwareIndicator(d) => {
                assert_eq!(d.indicator_type, "high_write_rate");
                assert_eq!(d.write_rate, Some(77));
            }
            other => panic!("unexpected {other:?}"),
        }
        let e = high_entropy_event("a", "h", "/x", 7.9);
        assert!(matches!(e.data, EventData::RansomwareIndicator(d) if d.entropy == Some(7.9)));
    }

    #[test]
    fn burst_severity_scales_with_size() {
        assert_eq!(burst_severity(1), Severity::Medium);
        assert_eq!(burst_severity(9), Severity::Medium);
        assert_eq!(burst_severity(10), Severity::High);
        assert_eq!(burst_severity(29), Severity::High);
        assert_eq!(burst_severity(30), Severity::Critical);
    }

    #[test]
    fn thirty_renames_in_seconds_report_high_then_critical_once_each() {
        let t = Instant::now();
        let mut b = RenameBurst::default();
        let mut reports = Vec::new();
        for i in 0..40 {
            if let Some(n) = b.record(
                &format!("f{i}.docx.locked"),
                t + Duration::from_millis(i * 50),
            ) {
                reports.push(n);
            }
        }
        assert_eq!(reports, vec![RENAME_BURST_MIN, RENAME_BURST_CRITICAL]);
    }

    #[test]
    fn a_few_or_slow_renames_never_report_a_burst() {
        let t = Instant::now();
        let mut b = RenameBurst::default();
        for i in 0..9 {
            assert!(b.record(&format!("f{i}.locked"), t).is_none());
        }
        // One file every 3 s never accumulates 10 inside the window.
        let mut b = RenameBurst::default();
        for i in 0..50 {
            assert!(b
                .record(&format!("g{i}.locked"), t + Duration::from_secs(3 * i))
                .is_none());
        }
        // The same file renamed repeatedly is one file.
        let mut b = RenameBurst::default();
        for _ in 0..100 {
            assert!(b.record("same.locked", t).is_none());
        }
    }

    #[test]
    fn a_new_burst_after_a_quiet_period_reports_again() {
        let t = Instant::now();
        let mut b = RenameBurst::default();
        for i in 0..12 {
            b.record(&format!("a{i}"), t);
        }
        let later = t + Duration::from_secs(60);
        assert!(b.record("b0", later).is_none());
        let mut got = None;
        for i in 1..12 {
            got = got.or(b.record(&format!("b{i}"), later));
        }
        assert_eq!(got, Some(RENAME_BURST_MIN));
    }

    #[test]
    fn single_events_stay_medium_and_big_write_bursts_go_critical() {
        let e = suspicious_extension_event("a", "h", "C:\\x.locked");
        assert_eq!(e.severity, Severity::Medium);
        assert_eq!(high_write_rate_event("a", "h", 60).severity, Severity::High);
        assert_eq!(
            high_write_rate_event("a", "h", 250).severity,
            Severity::Critical
        );
        let e = rename_burst_event("a", "h", 30);
        assert_eq!(e.severity, Severity::Critical);
        assert!(matches!(
            e.data,
            EventData::RansomwareIndicator(d)
                if d.indicator_type == "rename_burst" && d.write_rate == Some(30)
        ));
    }
}
