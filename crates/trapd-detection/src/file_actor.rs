//! Kernel-evidenced "who wrote this file" cache.
//!
//! `ReadDirectoryChangesW` and inotify report that a path changed, never who
//! changed it. The kernel sensors do see the process: on Windows a dedicated
//! ETW session on Microsoft-Windows-Kernel-File, on Linux the eBPF syscall
//! tracepoints for write opens, unlink and rename. They feed this cache with
//! `(path, process)` stamps; the filesystem collectors look the changed path
//! up here (on Windows before falling back to the command-line inference in
//! [`crate::accessor_correlation`]).
//!
//! Windows keeps the newest stamp per path ([`find`](FileActors::find)).
//! Linux stamps are taken at syscall entry, before the kernel decides whether
//! the call succeeds, so [`attribute`](FileActors::attribute) is stricter: it
//! only names a writer whose operation matches the change, whose stamp is
//! fresh relative to the notification, and which is the only such stamp. A
//! failed attempt next to a real change therefore makes the change ambiguous
//! (no actor) instead of attributing it to the wrong process. The same holds
//! for a writer whose path could not be placed (relative, or of another mount
//! view): [`record_unplaced`](FileActors::record_unplaced) keeps its file name,
//! and a change of a file of that name stays without an actor. So does an open
//! that the kernel refused.
//!
//! Stamps of one process are one candidate when its start time is known; a
//! repeated stamp then extends the newest one instead of using up a slot.
//!
//! Bounds: at most [`MAX_PATHS`] paths with [`MAX_STAMPS_PER_PATH`] stamps
//! each, every stamp valid for [`WINDOW`]; the earliest stamped path is evicted
//! first. Only path, pid and process identity are
//! kept, never file content. Nothing is persisted.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use trapd_schema::ProcessLineage;

/// How long a write stamp stays eligible: the directory notification arrives
/// within milliseconds, the slack covers a busy collector.
pub const WINDOW: Duration = Duration::from_secs(30);
pub const MAX_PATHS: usize = 4096;
/// Recent stamps kept per path, so concurrent writers stay visible.
pub const MAX_STAMPS_PER_PATH: usize = 4;
/// Longest path kept as a key; longer ones are not stamped (counted).
const MAX_PATH_BYTES: usize = 1024;

/// The kernel operation behind a Linux stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOp {
    /// An open for writing, creating or truncating.
    Open,
    Unlink,
    Rename,
}

/// Stamps of one path, oldest first.
struct PathStamps {
    stamps: VecDeque<Stamp>,
    /// When the newest stamp dropped to stay within
    /// [`MAX_STAMPS_PER_PATH`] was taken: an attribution window reaching
    /// back past it may have lost a candidate, so it stays undecided.
    truncated: Option<Instant>,
}

struct Stamp {
    /// First and last time the actor was seen doing `op`, with nobody else in
    /// between. Different only for a proven process generation.
    first: Instant,
    seen: Instant,
    op: Option<WriteOp>,
    actor: Arc<ProcessLineage>,
}

/// When writers without a known place touched a file of one name, per
/// [`WriteOp`]: first and last time, restarted after [`WINDOW`] of silence.
type UnplacedTimes = [Option<(Instant, Instant)>; 3];

/// Whether two lineages are one process beyond doubt.
fn same_process(a: &ProcessLineage, b: &ProcessLineage) -> bool {
    a.process_start_time.is_some()
        && a.pid == b.pid
        && a.process_start_time == b.process_start_time
        && (a.uid, a.gid, &a.comm) == (b.uid, b.gid, &b.comm)
}

pub struct FileActors {
    /// Windows paths compare case-insensitively with either separator;
    /// POSIX paths compare byte for byte.
    windows_paths: bool,
    /// Oldest stamp first.
    by_path: HashMap<String, PathStamps>,
    order: VecDeque<String>,
    /// Stamps refused because the path exceeded [`MAX_PATH_BYTES`].
    pub rejected_long: u64,
    /// Stamps evicted to stay within [`MAX_PATHS`].
    pub evicted: u64,
    /// Newest stamp time among evicted paths: a window reaching back past it
    /// may have lost a candidate for any path, so it stays undecided.
    evicted_until: Option<Instant>,
    /// File name -> writers whose full path is unknown; at most [`MAX_PATHS`].
    unplaced: HashMap<String, UnplacedTimes>,
    /// When a name was last forgotten to stay within that bound.
    unplaced_lost: Option<Instant>,
}

impl Default for FileActors {
    fn default() -> Self {
        Self::new(cfg!(windows))
    }
}

/// Case-insensitive, single-separator, verbatim-prefix-free comparison key.
pub fn windows_path_key(path: &str) -> String {
    let p = path.strip_prefix("\\\\?\\").unwrap_or(path);
    p.chars()
        .map(|c| {
            if c == '/' {
                '\\'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

impl FileActors {
    pub fn new(windows_paths: bool) -> Self {
        Self {
            windows_paths,
            by_path: HashMap::new(),
            order: VecDeque::new(),
            rejected_long: 0,
            evicted: 0,
            evicted_until: None,
            unplaced: HashMap::new(),
            unplaced_lost: None,
        }
    }

    fn key(&self, path: &str) -> String {
        if self.windows_paths {
            windows_path_key(path)
        } else {
            path.to_string()
        }
    }

    pub fn record(&mut self, path: &str, actor: Arc<ProcessLineage>, now: Instant) {
        self.record_op(path, None, actor, now);
    }

    pub fn record_op(
        &mut self,
        path: &str,
        op: Option<WriteOp>,
        actor: Arc<ProcessLineage>,
        now: Instant,
    ) {
        if path.len() > MAX_PATH_BYTES {
            self.rejected_long += 1;
            return;
        }
        self.expire(now);
        let key = self.key(path);
        let stamp = Stamp {
            first: now,
            seen: now,
            op,
            actor,
        };
        match self.by_path.get_mut(&key) {
            Some(entry) => {
                if let Some(newest) = entry.stamps.back_mut() {
                    if op.is_some()
                        && newest.op == op
                        && now.saturating_duration_since(newest.seen) <= WINDOW
                        && same_process(&newest.actor, &stamp.actor)
                    {
                        newest.seen = now;
                        return;
                    }
                }
                entry.stamps.push_back(stamp);
                if entry.stamps.len() > MAX_STAMPS_PER_PATH {
                    if let Some(dropped) = entry.stamps.pop_front() {
                        entry.truncated = Some(dropped.seen);
                    }
                }
                // The path keeps its place in the eviction order (first
                // stamped, first evicted): reordering would cost O(MAX_PATHS)
                // per write-open.
            }
            None => {
                self.by_path.insert(
                    key.clone(),
                    PathStamps {
                        stamps: VecDeque::from([stamp]),
                        truncated: None,
                    },
                );
                self.order.push_back(key);
            }
        }
        while self.by_path.len() > MAX_PATHS {
            if let Some(old) = self.order.pop_front() {
                if let Some(gone) = self.by_path.remove(&old) {
                    self.evicted += 1;
                    if let Some(newest) = gone.stamps.back() {
                        self.evicted_until = Some(
                            self.evicted_until
                                .map_or(newest.seen, |t| t.max(newest.seen)),
                        );
                    }
                }
            } else {
                break;
            }
        }
    }

    /// A writer did `op` on a file called `name`, but which file that is could
    /// not be told. Until it is forgotten nobody else is named for a file of
    /// that name.
    pub fn record_unplaced(&mut self, name: &str, op: WriteOp, now: Instant) {
        if !self.unplaced.contains_key(name) && self.unplaced.len() >= MAX_PATHS {
            self.unplaced.retain(|_, times| {
                times
                    .iter()
                    .flatten()
                    .any(|(_, last)| now.saturating_duration_since(*last) <= WINDOW)
            });
            if self.unplaced.len() >= MAX_PATHS {
                self.unplaced.clear();
                self.unplaced_lost = Some(now);
            }
        }
        let time = &mut self.unplaced.entry(name.to_string()).or_default()[op as usize];
        *time = match *time {
            Some((first, last)) if now.saturating_duration_since(last) <= WINDOW => {
                Some((first, now))
            }
            _ => Some((now, now)),
        };
    }

    /// Whether a writer without a known place may have done one of `ops` on
    /// `path` between `from` and `until`.
    fn maybe_unplaced(&self, path: &str, ops: &[WriteOp], from: Instant, until: Instant) -> bool {
        if self.unplaced_lost.is_some_and(|t| t >= from) {
            return true;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        self.unplaced.get(name).is_some_and(|times| {
            ops.iter()
                .filter_map(|op| times[*op as usize])
                .any(|(first, last)| last >= from && first <= until)
        })
    }

    fn expire(&mut self, now: Instant) {
        while let Some(front) = self.order.front() {
            match self.by_path.get(front) {
                None => {
                    self.order.pop_front();
                }
                Some(s)
                    if s.stamps
                        .back()
                        .is_none_or(|n| now.saturating_duration_since(n.seen) > WINDOW) =>
                {
                    let key = self.order.pop_front().unwrap_or_default();
                    self.by_path.remove(&key);
                }
                Some(_) => break,
            }
        }
    }

    /// Newest writer of `path` within [`WINDOW`] (Windows kernel stamps).
    pub fn find(&self, path: &str, now: Instant) -> Option<ProcessLineage> {
        let s = self.by_path.get(&self.key(path))?.stamps.back()?;
        (now.saturating_duration_since(s.seen) <= WINDOW).then(|| (*s.actor).clone())
    }

    /// The one process stamped on `path` with one of `ops` between `from`
    /// and `until`. `None` when there is no such stamp or more than one
    /// process qualifies, when a stamp inside the window was dropped, or when a
    /// writer without a known place touched a file of that name.
    ///
    /// `entry` is a second key of the same file: writers that used a relative
    /// path are stamped by directory and name. Both keys count together.
    pub fn attribute(
        &self,
        path: &str,
        entry: Option<&str>,
        ops: &[WriteOp],
        from: Instant,
        until: Instant,
    ) -> Option<ProcessLineage> {
        if self.evicted_until.is_some_and(|t| t >= from)
            || self.maybe_unplaced(path, ops, from, until)
        {
            return None;
        }
        let known = || {
            [Some(path), entry]
                .into_iter()
                .flatten()
                .filter_map(|key| self.by_path.get(&self.key(key)))
        };
        if known().any(|stamps| stamps.truncated.is_some_and(|t| t >= from)) {
            return None;
        }
        let mut found: Option<&ProcessLineage> = None;
        for s in known().flat_map(|stamps| &stamps.stamps) {
            if s.seen < from || s.first > until || !s.op.is_some_and(|op| ops.contains(&op)) {
                continue;
            }
            // Active before and after the window: whether also inside is lost.
            if s.first < from && s.seen > until {
                return None;
            }
            // Two stamps are one writer only with a verified process
            // generation: a recycled pid with the same uid and comm would
            // otherwise look like the same writer.
            if found
                .replace(&s.actor)
                .is_some_and(|earlier| !same_process(earlier, &s.actor))
            {
                return None;
            }
        }
        found.cloned()
    }

    pub fn len(&self) -> usize {
        self.by_path.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }
}

fn global() -> &'static Mutex<FileActors> {
    static G: OnceLock<Mutex<FileActors>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(FileActors::default()))
}

/// Feed one kernel-observed write/create of `path` by `actor`.
pub fn record(path: &str, actor: Arc<ProcessLineage>) {
    if let Ok(mut g) = global().lock() {
        g.record(path, actor, Instant::now());
    }
}

/// Linux: stamp `path` with the process that entered `op` on it.
pub fn record_op(path: &str, op: WriteOp, actor: Arc<ProcessLineage>) {
    if let Ok(mut g) = global().lock() {
        g.record_op(path, Some(op), actor, Instant::now());
    }
}

/// See [`FileActors::record_unplaced`].
pub fn record_unplaced(name: &str, op: WriteOp) {
    if let Ok(mut g) = global().lock() {
        g.record_unplaced(name, op, Instant::now());
    }
}

/// See [`FileActors::attribute`].
pub fn attribute(
    path: &str,
    entry: Option<&str>,
    ops: &[WriteOp],
    from: Instant,
    until: Instant,
) -> Option<ProcessLineage> {
    global()
        .lock()
        .ok()?
        .attribute(path, entry, ops, from, until)
}

/// The process the kernel saw write `path` within [`WINDOW`], if any.
pub fn lookup(path: &str) -> Option<ProcessLineage> {
    global().lock().ok()?.find(path, Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(pid: i32) -> Arc<ProcessLineage> {
        Arc::new(ProcessLineage {
            pid,
            process_start_time: Some(133_000_000_000_000_000 + pid as u64),
            uid: 0,
            gid: 0,
            username: String::new(),
            comm: "evil.exe".into(),
            exe: Some("C:\\Users\\a\\evil.exe".into()),
            cmdline: None,
            ancestors: vec![],
        })
    }

    #[test]
    fn lookup_is_case_and_separator_insensitive_and_keeps_identity() {
        let mut c = FileActors::new(true);
        let t0 = Instant::now();
        c.record("C:\\Users\\A\\Doc.txt", actor(42), t0);
        let hit = c.find("\\\\?\\c:/users/a/doc.TXT", t0).unwrap();
        assert_eq!(hit.pid, 42);
        assert_eq!(hit.process_start_time, Some(133_000_000_000_000_042));
        assert!(c.find("C:\\Users\\A\\other.txt", t0).is_none());
    }

    #[test]
    fn posix_paths_are_case_sensitive() {
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        c.record("/var/spool/cron/crontabs/root", actor(7), t0);
        assert_eq!(c.find("/var/spool/cron/crontabs/root", t0).unwrap().pid, 7);
        assert!(c.find("/var/spool/cron/crontabs/ROOT", t0).is_none());
        assert!(c.find("\\var\\spool\\cron\\crontabs\\root", t0).is_none());
    }

    #[test]
    fn stamps_expire_and_the_newest_writer_wins() {
        let mut c = FileActors::new(true);
        let t0 = Instant::now();
        c.record("C:\\a.txt", actor(1), t0);
        c.record("C:\\a.txt", actor(2), t0 + Duration::from_secs(1));
        assert_eq!(
            c.find("C:\\a.txt", t0 + Duration::from_secs(2))
                .unwrap()
                .pid,
            2
        );
        assert!(c
            .find("C:\\a.txt", t0 + WINDOW + Duration::from_secs(5))
            .is_none());
        // Expiry also reclaims memory.
        c.record("C:\\b.txt", actor(3), t0 + WINDOW + Duration::from_secs(60));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn attribution_needs_a_unique_fresh_writer_of_the_matching_kind() {
        use WriteOp::*;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_millis(n);
        let p = "/etc/cron.d/job";
        // An old writer outside the window is ignored.
        c.record_op(p, Some(Open), actor(1), t0);
        assert!(c.attribute(p, None, &[Open], s(5_000), s(5_200)).is_none());
        c.record_op(p, Some(Open), actor(2), s(5_100));
        assert_eq!(
            c.attribute(p, None, &[Open], s(5_000), s(5_200))
                .unwrap()
                .pid,
            2
        );
        // A second stamp in the window, even with the same pid (which may be
        // recycled), makes it ambiguous.
        let mut unproven = (*actor(2)).clone();
        unproven.process_start_time = None;
        c.record_op(p, Some(Open), Arc::new(unproven), s(5_110));
        assert!(c.attribute(p, None, &[Open], s(5_000), s(5_200)).is_none());
        // A stamp of another kind does not explain the change.
        let q = "/etc/cron.d/other";
        c.record_op(q, Some(Unlink), actor(4), s(5_100));
        assert!(c
            .attribute(q, None, &[Open, Rename], s(5_000), s(5_200))
            .is_none());
        assert_eq!(
            c.attribute(q, None, &[Unlink], s(5_000), s(5_200))
                .unwrap()
                .pid,
            4
        );
        // Windows stamps carry no kind and never satisfy `attribute`.
        let w = "/w";
        c.record(w, actor(5), s(5_100));
        assert!(c
            .attribute(w, None, &[Open, Unlink, Rename], s(5_000), s(5_200))
            .is_none());
    }

    #[test]
    fn a_proven_process_that_writes_again_stays_the_one_writer() {
        use WriteOp::*;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_millis(n);
        for i in 0..50 {
            c.record_op("/etc/crontab", Some(Open), actor(1), s(100 + i * 10));
        }
        assert_eq!(c.by_path["/etc/crontab"].stamps.len(), 1);
        let named = |c: &FileActors, from, until| {
            c.attribute("/etc/crontab", None, &[Open, Rename], s(from), s(until))
                .map(|a| a.pid)
        };
        assert_eq!(named(&c, 0, 1_000), Some(1));
        // It opened and renamed: still one process.
        c.record_op("/etc/crontab", Some(Rename), actor(1), s(700));
        assert_eq!(named(&c, 0, 1_000), Some(1));
        // Seen before and after this window, but not provably inside it.
        assert_eq!(named(&c, 200, 210), None);
        // Another process, or the same pid as another generation, is another writer.
        let mut reused = (*actor(1)).clone();
        reused.process_start_time = Some(5);
        c.record_op("/etc/crontab", Some(Open), Arc::new(reused), s(800));
        assert_eq!(named(&c, 0, 1_000), None);
        assert_eq!(named(&c, 750, 1_000), Some(1), "only the later owner");
    }

    #[test]
    fn a_writer_without_a_known_place_leaves_its_file_name_undecided() {
        use WriteOp::*;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_millis(n);
        // `cd /etc; echo > passwd` next to somebody whose open of /etc/passwd
        // was refused.
        c.record_unplaced("passwd", Open, s(100));
        c.record_op("/etc/passwd", Some(Open), actor(1), s(110));
        c.record_op("/etc/shadow", Some(Open), actor(1), s(110));
        c.record_op("/etc/passwd", Some(Unlink), actor(1), s(110));
        assert!(c
            .attribute("/etc/passwd", None, &[Open], s(0), s(200))
            .is_none());
        assert!(c
            .attribute("/etc/shadow", None, &[Open], s(0), s(200))
            .is_some());
        assert!(c
            .attribute("/etc/passwd", None, &[Unlink], s(0), s(200))
            .is_some());
        assert!(c
            .attribute("/etc/passwd", None, &[Open], s(105), s(200))
            .is_some());
    }

    #[test]
    fn a_path_and_a_directory_entry_are_one_file() {
        use WriteOp::Open;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let (path, entry) = ("/etc/x", "800001:c:7/x");
        let named =
            |c: &FileActors, entry| c.attribute(path, entry, &[Open], t0, t0).map(|a| a.pid);
        c.record_op(entry, Some(Open), actor(1), t0);
        assert_eq!(named(&c, Some(entry)), Some(1));
        assert_eq!(named(&c, None), None);
        assert_eq!(named(&c, Some("800001:c:8/x")), None, "a later directory");
        // The same process by its full path, then another one.
        c.record_op(path, Some(Open), actor(1), t0);
        assert_eq!(named(&c, Some(entry)), Some(1));
        c.record_op(path, Some(Open), actor(2), t0);
        assert_eq!(named(&c, Some(entry)), None);
    }

    #[test]
    fn unplaced_names_are_bounded_and_a_loss_is_undecided() {
        use WriteOp::Open;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        for i in 0..=MAX_PATHS {
            c.record_unplaced(&format!("n{i}"), Open, t0);
        }
        assert!(c.unplaced.len() <= MAX_PATHS);
        c.record_op("/a", Some(Open), actor(1), t0);
        assert!(c.attribute("/a", None, &[Open], t0, t0).is_none());
        let later = t0 + Duration::from_secs(1);
        c.record_op("/a", Some(Open), actor(1), later);
        assert!(c.attribute("/a", None, &[Open], later, later).is_some());
    }

    #[test]
    fn stamps_per_path_are_bounded() {
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        for pid in 0..10 {
            c.record_op("/a", Some(WriteOp::Open), actor(pid), t0);
        }
        assert_eq!(c.by_path["/a"].stamps.len(), MAX_STAMPS_PER_PATH);
        assert_eq!(c.find("/a", t0).unwrap().pid, 9);
    }

    #[test]
    fn dropped_stamps_keep_the_window_undecided() {
        use WriteOp::Open;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_millis(n);
        // Process 1 writes, then process 2 floods matching stamps: 1's stamp
        // is dropped, but 2 must not become the unique writer.
        c.record_op("/p", Some(Open), actor(1), s(10));
        for i in 0..MAX_STAMPS_PER_PATH as u64 {
            c.record_op("/p", Some(Open), actor(2), s(20 + i));
        }
        assert!(c.attribute("/p", None, &[Open], s(0), s(200)).is_none());
        // A window entirely after the dropped stamp is decided normally.
        assert_eq!(
            c.attribute("/p", None, &[Open], s(23), s(23)).unwrap().pid,
            2
        );
    }

    #[test]
    fn path_eviction_keeps_the_window_undecided() {
        use WriteOp::Open;
        let mut c = FileActors::new(false);
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_millis(n);
        c.record_op("/target", Some(Open), actor(1), s(10));
        for i in 0..MAX_PATHS {
            c.record_op(&format!("/f/{i}"), Some(Open), actor(9), s(20));
        }
        c.record_op("/target", Some(Open), actor(2), s(30));
        assert!(c
            .attribute("/target", None, &[Open], s(0), s(200))
            .is_none());
        assert_eq!(
            c.attribute("/target", None, &[Open], s(25), s(200))
                .unwrap()
                .pid,
            2
        );
    }

    #[test]
    fn state_is_bounded_and_evictions_are_counted() {
        let mut c = FileActors::new(true);
        let t0 = Instant::now();
        for i in 0..(MAX_PATHS + 10) {
            c.record(&format!("C:\\f\\{i}.txt"), actor(1), t0);
        }
        assert_eq!(c.len(), MAX_PATHS);
        assert_eq!(c.evicted, 10);
        assert!(c.find("C:\\f\\0.txt", t0).is_none());
        assert!(c
            .find(&format!("C:\\f\\{}.txt", MAX_PATHS + 9), t0)
            .is_some());
        c.record(&"x".repeat(MAX_PATH_BYTES + 1), actor(1), t0);
        assert_eq!(c.rejected_long, 1);
        assert_eq!(c.len(), MAX_PATHS);
    }
}
