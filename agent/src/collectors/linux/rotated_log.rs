//! Deletion of rotated agent log generations (`events.ndjson.N`,
//! `events.ndjson-DATE[.gz]`).
//!
//! Owner decision dec5: deleting a rotated generation raises a **low** agent
//! tamper alert, except when the deleting process is one of the system log
//! rotators (logrotate, systemd-journald) **and its image is verified**:
//!
//! * the unlink is attributed by the eBPF `unlinkat` tracepoint (pid), not by
//!   inotify, which carries no process;
//! * `/proc/<pid>/exe` is read when the kernel event is handled, and the
//!   process start time in `/proc/<pid>/stat` must equal the one the kernel
//!   recorded, so a recycled pid cannot borrow a rotator's identity;
//! * the image path must be exactly one of [`TRUSTED_ROTATORS`], not
//!   ` (deleted)`, and the file plus every ancestor directory must be owned by
//!   root and not group/world writable. A copy of logrotate in `/tmp`, a
//!   binary renamed to `logrotate`, or a `comm` set with `prctl` never match.
//!
//! Anything else (no attribution, eBPF unavailable, process already gone,
//! unknown image) is reported: the exclusion is the narrow case, the alert is
//! the default. The agent's own rotation is excluded separately through the
//! in-memory self-write record (never derived from the filesystem).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Base name of the agent's local event log.
pub const LOG_BASE: &str = "events.ndjson";

/// Exact images allowed to delete rotated generations.
pub const TRUSTED_ROTATORS: &[&str] = &[
    "/usr/sbin/logrotate",
    "/usr/bin/logrotate",
    "/sbin/logrotate",
    "/usr/lib/systemd/systemd-journald",
    "/lib/systemd/systemd-journald",
];

/// How long an attributed unlink is kept for the tamper watcher.
const KEEP: Duration = Duration::from_secs(10);
const CAP: usize = 64;

/// `name` is a rotated generation of the agent log (not the live file).
pub fn is_rotated_generation(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(LOG_BASE) else {
        return false;
    };
    let mut chars = rest.chars();
    matches!(chars.next(), Some('.') | Some('-'))
        && rest.len() > 1
        && !rest.contains('/')
        && rest.len() <= 64
}

/// `(uid, mode)` of a path.
pub type StatFn<'a> = &'a dyn Fn(&Path) -> Option<(u32, u32)>;

/// The verified rotator image, if `exe` is one.
pub fn trusted_rotator(exe: &str, stat: StatFn<'_>) -> Option<&'static str> {
    let hit = TRUSTED_ROTATORS.iter().find(|t| **t == exe)?;
    super::memscan::is_root_owned_system_path(exe, stat).then_some(*hit)
}

/// What the kernel side learned about one unlink of a rotated generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlinker {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    /// Image read from `/proc/<pid>/exe` with a matching start time;
    /// `None` when it could not be verified.
    pub exe: Option<String>,
}

impl Unlinker {
    /// The rotator this unlink is excused as, if any.
    pub fn excused_as(&self, stat: StatFn<'_>) -> Option<&'static str> {
        if self.uid != 0 {
            return None;
        }
        trusted_rotator(self.exe.as_deref()?, stat)
    }
}

struct Seen {
    path: PathBuf,
    at: Instant,
    who: Unlinker,
}

fn recent() -> &'static Mutex<VecDeque<Seen>> {
    static R: Mutex<VecDeque<Seen>> = Mutex::new(VecDeque::new());
    &R
}

/// Whether `path` is a rotated generation inside the agent log directory.
pub fn watched(path: &Path, log_dir: &Path) -> bool {
    path.parent() == Some(log_dir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_rotated_generation)
}

/// Read `/proc/<pid>/exe`, but only if `/proc/<pid>` is still the process the
/// kernel saw (same start time). `kernel_start` in clock ticks.
pub fn verified_exe(pid: u32, kernel_start: Option<u64>) -> Option<String> {
    let kernel_start = kernel_start?;
    let before = trapd_platform::procstart::process_start_time(pid as i32)?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let after = trapd_platform::procstart::process_start_time(pid as i32)?;
    (before == kernel_start && after == kernel_start)
        .then(|| exe.to_str().map(str::to_string))
        .flatten()
}

/// Called from the eBPF unlink handler for every unlink of a watched path.
pub fn record(path: &Path, who: Unlinker) {
    record_at(path, who, Instant::now());
}

fn record_at(path: &Path, who: Unlinker, at: Instant) {
    if let Ok(mut r) = recent().lock() {
        r.retain(|s| at.saturating_duration_since(s.at) < KEEP);
        if r.len() >= CAP {
            r.pop_front();
        }
        r.push_back(Seen {
            path: path.to_path_buf(),
            at,
            who,
        });
    }
}

/// The single process that unlinked `path` since `since`. `None` when there
/// is none or more than one candidate (ambiguous: report).
pub fn take(path: &Path, since: Instant) -> Option<Unlinker> {
    let mut r = recent().lock().ok()?;
    let mut found: Option<Unlinker> = None;
    let mut n = 0;
    for s in r.iter().filter(|s| s.path == path && s.at >= since) {
        n += 1;
        found = Some(s.who.clone());
    }
    r.retain(|s| s.path != path);
    (n == 1).then_some(found).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_dirs(_: &Path) -> Option<(u32, u32)> {
        Some((0, 0o40755))
    }

    #[test]
    fn rotated_generation_names() {
        for ok in [
            "events.ndjson.1",
            "events.ndjson.3",
            "events.ndjson.1.gz",
            "events.ndjson-20261215",
            "events.ndjson-20261215.gz",
        ] {
            assert!(is_rotated_generation(ok), "{ok}");
        }
        for no in [
            "events.ndjson",
            "events.ndjson.",
            "events.ndjsonx",
            "other.ndjson.1",
            "xevents.ndjson.1",
        ] {
            assert!(!is_rotated_generation(no), "{no}");
        }
        let dir = Path::new("/var/log/trapd");
        assert!(watched(&dir.join("events.ndjson.2"), dir));
        assert!(!watched(Path::new("/tmp/events.ndjson.2"), dir));
        assert!(!watched(&dir.join("events.ndjson"), dir));
    }

    #[test]
    fn only_exact_root_owned_rotator_images_are_excused() {
        let who = |exe: Option<&str>, uid: u32| Unlinker {
            pid: 42,
            uid,
            comm: "logrotate".into(),
            exe: exe.map(str::to_string),
        };
        assert_eq!(
            who(Some("/usr/sbin/logrotate"), 0).excused_as(&root_dirs),
            Some("/usr/sbin/logrotate")
        );
        assert_eq!(
            who(Some("/usr/lib/systemd/systemd-journald"), 0).excused_as(&root_dirs),
            Some("/usr/lib/systemd/systemd-journald")
        );
        // The name alone proves nothing.
        for exe in [
            "/tmp/logrotate",
            "/usr/local/bin/logrotate",
            "/usr/sbin/logrotate (deleted)",
            "/usr/sbin/../../tmp/logrotate",
            "/home/u/systemd-journald",
            "/usr/bin/rm",
        ] {
            assert_eq!(who(Some(exe), 0).excused_as(&root_dirs), None, "{exe}");
        }
        // Unverified image (process gone or pid recycled): reported.
        assert_eq!(who(None, 0).excused_as(&root_dirs), None);
        // Not root.
        assert_eq!(
            who(Some("/usr/sbin/logrotate"), 1000).excused_as(&root_dirs),
            None
        );
        // A writable image or directory is not trusted.
        let writable = |p: &Path| {
            Some(if p == Path::new("/usr/sbin") {
                (0, 0o40777)
            } else {
                (0, 0o40755)
            })
        };
        assert_eq!(
            who(Some("/usr/sbin/logrotate"), 0).excused_as(&writable),
            None
        );
        let foreign_owner = |p: &Path| {
            Some(if p.ends_with("logrotate") {
                (1000, 0o100755)
            } else {
                (0, 0o40755)
            })
        };
        assert_eq!(
            who(Some("/usr/sbin/logrotate"), 0).excused_as(&foreign_owner),
            None
        );
    }

    #[test]
    fn verified_exe_requires_the_kernel_start_time() {
        let me = std::process::id();
        let start = trapd_platform::procstart::process_start_time(me as i32);
        assert!(verified_exe(me, start).is_some());
        assert_eq!(verified_exe(me, start.map(|s| s + 1)), None, "recycled pid");
        assert_eq!(verified_exe(me, None), None, "unknown start time");
    }

    #[test]
    fn take_returns_one_unambiguous_unlinker() {
        let p = Path::new("/var/log/trapd-test-take/events.ndjson.3");
        let t0 = Instant::now();
        let who = |pid| Unlinker {
            pid,
            uid: 0,
            comm: "x".into(),
            exe: None,
        };
        record_at(p, who(1), t0);
        assert_eq!(take(p, t0).map(|u| u.pid), Some(1));
        assert!(take(p, t0).is_none(), "consumed");
        record_at(p, who(1), t0);
        record_at(p, who(2), t0);
        assert!(take(p, t0).is_none(), "two candidates are ambiguous");
        record_at(p, who(3), t0);
        assert!(
            take(p, t0 + Duration::from_millis(1)).is_none(),
            "older than the deletion"
        );
    }
}
