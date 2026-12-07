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
//! (no actor) instead of attributing it to the wrong process.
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
    seen: Instant,
    op: Option<WriteOp>,
    actor: Arc<ProcessLineage>,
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
            seen: now,
            op,
            actor,
        };
        match self.by_path.get_mut(&key) {
            Some(entry) => {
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
    /// process qualifies, or when a stamp inside the window was dropped.
    pub fn attribute(
        &self,
        path: &str,
        ops: &[WriteOp],
        from: Instant,
        until: Instant,
    ) -> Option<ProcessLineage> {
        if self.evicted_until.is_some_and(|t| t >= from) {
            return None;
        }
        let entry = self.by_path.get(&self.key(path))?;
        if entry.truncated.is_some_and(|t| t >= from) {
            return None;
        }
        let mut found: Option<&ProcessLineage> = None;
        for s in &entry.stamps {
            if s.seen < from || s.seen > until || !s.op.is_some_and(|op| ops.contains(&op)) {
                continue;
            }
            // Two stamps are never merged: without a verified process
            // generation a recycled pid with the same uid and comm would
            // look like the same writer.
            if found.replace(&s.actor).is_some() {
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

/// See [`FileActors::attribute`].
pub fn attribute(
    path: &str,
    ops: &[WriteOp],
    from: Instant,
    until: Instant,
) -> Option<ProcessLineage> {
    global().lock().ok()?.attribute(path, ops, from, until)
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
        assert!(c.attribute(p, &[Open], s(5_000), s(5_200)).is_none());
        c.record_op(p, Some(Open), actor(2), s(5_100));
        assert_eq!(c.attribute(p, &[Open], s(5_000), s(5_200)).unwrap().pid, 2);
        // A second stamp in the window, even with the same pid (which may be
        // recycled), makes it ambiguous.
        c.record_op(p, Some(Open), actor(2), s(5_110));
        assert!(c.attribute(p, &[Open], s(5_000), s(5_200)).is_none());
        // A stamp of another kind does not explain the change.
        let q = "/etc/cron.d/other";
        c.record_op(q, Some(Unlink), actor(4), s(5_100));
        assert!(c
            .attribute(q, &[Open, Rename], s(5_000), s(5_200))
            .is_none());
        assert_eq!(
            c.attribute(q, &[Unlink], s(5_000), s(5_200)).unwrap().pid,
            4
        );
        // Windows stamps carry no kind and never satisfy `attribute`.
        let w = "/w";
        c.record(w, actor(5), s(5_100));
        assert!(c
            .attribute(w, &[Open, Unlink, Rename], s(5_000), s(5_200))
            .is_none());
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
        assert!(c.attribute("/p", &[Open], s(0), s(200)).is_none());
        // A window entirely after the dropped stamp is decided normally.
        assert_eq!(c.attribute("/p", &[Open], s(23), s(23)).unwrap().pid, 2);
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
        assert!(c.attribute("/target", &[Open], s(0), s(200)).is_none());
        assert_eq!(
            c.attribute("/target", &[Open], s(25), s(200)).unwrap().pid,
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
