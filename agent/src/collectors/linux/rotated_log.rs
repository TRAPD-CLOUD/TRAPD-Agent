//! Deletion of rotated agent log generations (`events.ndjson.N`,
//! `events.ndjson-DATE[.gz]`).
//!
//! Owner decision dec5: deleting a rotated generation raises a **low** agent
//! tamper alert, except when the deleting process is one of the system log
//! rotators (logrotate, systemd-journald) **and its image is verified**:
//!
//! * the unlink is attributed by the eBPF `unlinkat` tracepoint (pid), not by
//!   inotify, which carries no process;
//! * the process is identified by **file identity, not by path or mount
//!   namespace**: the shipped unit (`ProtectSystem=strict`, ...) gives the
//!   agent its own mount namespace, so a host logrotate never shares it. The
//!   image is opened through `/proc/<pid>/exe` (works across namespaces) and
//!   its `(st_dev, st_ino)` must equal one of [`TRUSTED_ROTATORS`] resolved
//!   from the host root (`/proc/1/root/...`) or, failing that, from the
//!   agent's own view (a read-only bind keeps device and inode). The image
//!   must be a root-owned regular file without group/world write, and the
//!   known path plus its ancestors root-owned and not group/world writable in
//!   the view that matched;
//! * the deleted file's parent directory, as the process sees it
//!   (`/proc/<pid>/root/<log dir>`), must have the same `(st_dev, st_ino)` as
//!   the directory the agent watches, so a rotator working on a look-alike
//!   path in a container is not taken for one deleting the agent's logs;
//! * the process start time in `/proc/<pid>/stat` must equal the one the
//!   kernel recorded, before and after these reads, so a recycled pid cannot
//!   borrow a rotator's identity.
//!
//! A copy of logrotate in `/tmp`, a binary renamed to `logrotate`, or a
//! `comm` set with `prctl` never match. Any identity that differs or cannot
//! be read fails closed (reported).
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

/// Identity and ownership of a file: `(dev, ino, uid, mode)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ident {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub mode: u32,
}

/// `stat` (following symlinks) as an [`Ident`].
pub type IdentFn<'a> = &'a dyn Fn(&Path) -> Option<Ident>;

pub fn fs_ident(p: &Path) -> Option<Ident> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(p).ok()?;
    Some(Ident {
        dev: m.dev(),
        ino: m.ino(),
        uid: m.uid(),
        mode: m.mode(),
    })
}

/// Host-root prefixes a known rotator path is resolved under, in order.
const ROOT_VIEWS: &[&str] = &["/proc/1/root", ""];

/// The known rotator whose file `exe` is, by `(dev, ino)`. `exe` is the
/// identity of `/proc/<pid>/exe`. The image must be a root-owned regular file
/// without group/world write; the known path and its ancestors must be
/// root-owned and not group/world writable in the view that matched.
pub fn match_rotator(exe: Ident, ident: IdentFn<'_>) -> Option<&'static str> {
    if exe.uid != 0 || exe.mode & libc::S_IFMT != libc::S_IFREG || exe.mode & 0o022 != 0 {
        return None;
    }
    for known in TRUSTED_ROTATORS {
        for root in ROOT_VIEWS {
            let at = |p: &Path| -> PathBuf {
                if root.is_empty() {
                    p.to_path_buf()
                } else {
                    Path::new(root).join(p.strip_prefix("/").unwrap_or(p))
                }
            };
            let Some(k) = ident(&at(Path::new(known))) else {
                continue;
            };
            if (k.dev, k.ino) != (exe.dev, exe.ino) {
                continue;
            }
            let stat = |p: &Path| ident(&at(p)).map(|i| (i.uid, i.mode));
            if super::memscan::is_root_owned_system_path(known, &stat) {
                return Some(known);
            }
        }
    }
    None
}

/// The deleted file's directory as process `pid` sees it is the directory
/// the agent watches (same `(dev, ino)`).
pub fn same_log_dir(pid: u32, log_dir: &Path, ident: IdentFn<'_>) -> bool {
    let rel = log_dir.strip_prefix("/").unwrap_or(log_dir);
    let theirs = ident(&Path::new(&format!("/proc/{pid}/root")).join(rel));
    let ours = ident(log_dir);
    matches!((theirs, ours), (Some(a), Some(b)) if (a.dev, a.ino) == (b.dev, b.ino))
}

/// What the kernel side learned about one unlink of a rotated generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlinker {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    /// The known rotator path this process was verified as (see
    /// [`verify_rotator`]); `None` when it was not.
    pub exe: Option<String>,
}

impl Unlinker {
    /// The rotator this unlink is excused as, if any.
    pub fn excused_as(&self) -> Option<&'static str> {
        if self.uid != 0 {
            return None;
        }
        let exe = self.exe.as_deref()?;
        TRUSTED_ROTATORS.iter().find(|t| **t == exe).copied()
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

/// The known rotator process `pid` is, verified by file identity (see the
/// module docs), while `/proc/<pid>` is still the process the kernel saw
/// (same start time before and after). `kernel_start` in clock ticks.
pub fn verify_rotator(pid: u32, kernel_start: Option<u64>, log_dir: &Path) -> Option<&'static str> {
    verify_rotator_with(pid, kernel_start, log_dir, &fs_ident, &|p| {
        trapd_platform::procstart::process_start_time(p as i32)
    })
}

fn verify_rotator_with(
    pid: u32,
    kernel_start: Option<u64>,
    log_dir: &Path,
    ident: IdentFn<'_>,
    start: &dyn Fn(u32) -> Option<u64>,
) -> Option<&'static str> {
    let kernel_start = kernel_start?;
    if start(pid)? != kernel_start {
        return None;
    }
    let exe = ident(Path::new(&format!("/proc/{pid}/exe")))?;
    let known = match_rotator(exe, ident)?;
    if !same_log_dir(pid, log_dir, ident) {
        return None;
    }
    (start(pid)? == kernel_start).then_some(known)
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
    fn excused_only_for_root_and_a_verified_rotator() {
        let who = |exe: Option<&str>, uid: u32| Unlinker {
            pid: 42,
            uid,
            comm: "logrotate".into(),
            exe: exe.map(str::to_string),
        };
        assert_eq!(
            who(Some("/usr/sbin/logrotate"), 0).excused_as(),
            Some("/usr/sbin/logrotate")
        );
        assert_eq!(who(None, 0).excused_as(), None, "unverified");
        assert_eq!(who(Some("/usr/sbin/logrotate"), 1000).excused_as(), None);
        assert_eq!(who(Some("/tmp/logrotate"), 0).excused_as(), None);
    }

    const DIR: Ident = Ident {
        dev: 1,
        ino: 2,
        uid: 0,
        mode: 0o40755,
    };
    const LOGROTATE: Ident = Ident {
        dev: 8,
        ino: 777,
        uid: 0,
        mode: 0o100755,
    };
    const LOGDIR: Ident = Ident {
        dev: 9,
        ino: 55,
        uid: 0,
        mode: 0o40700,
    };

    /// A fake filesystem: path -> ident. Directories not listed are
    /// root-owned 0755.
    fn fs(map: Vec<(&'static str, Ident)>) -> impl Fn(&Path) -> Option<Ident> {
        move |p: &Path| {
            let s = p.to_str()?;
            map.iter()
                .find(|(k, _)| *k == s)
                .map(|(_, v)| *v)
                .or_else(|| (!s.contains("logrotate") && !s.contains("trapd")).then_some(DIR))
        }
    }

    fn host(extra: Vec<(&'static str, Ident)>) -> Vec<(&'static str, Ident)> {
        let mut v = vec![
            ("/proc/1/root/usr/sbin/logrotate", LOGROTATE),
            ("/usr/sbin/logrotate", LOGROTATE),
            ("/var/log/trapd", LOGDIR),
            ("/proc/42/root/var/log/trapd", LOGDIR),
        ];
        v.extend(extra);
        v
    }

    fn verify(f: &dyn Fn(&Path) -> Option<Ident>, start: Option<u64>) -> Option<&'static str> {
        verify_rotator_with(42, Some(100), Path::new("/var/log/trapd"), f, &|_| start)
    }

    #[test]
    fn host_logrotate_is_verified_across_mount_namespaces() {
        // The agent runs in its own mount namespace (ProtectSystem=strict):
        // identity is compared by (dev, ino), not by path or namespace id.
        let f = fs(host(vec![("/proc/42/exe", LOGROTATE)]));
        assert_eq!(verify(&f, Some(100)), Some("/usr/sbin/logrotate"));
        // Without access to /proc/1/root the agent's own view still matches.
        let f = fs(vec![
            ("/proc/42/exe", LOGROTATE),
            ("/usr/sbin/logrotate", LOGROTATE),
            ("/var/log/trapd", LOGDIR),
            ("/proc/42/root/var/log/trapd", LOGDIR),
        ]);
        assert_eq!(verify(&f, Some(100)), Some("/usr/sbin/logrotate"));
    }

    #[test]
    fn identity_mismatches_and_unreadable_identities_fail_closed() {
        // A copy of logrotate elsewhere: other inode.
        let copy = Ident {
            ino: 778,
            ..LOGROTATE
        };
        assert_eq!(
            verify(&fs(host(vec![("/proc/42/exe", copy)])), Some(100)),
            None
        );
        // Same inode but other device.
        let other_dev = Ident {
            dev: 99,
            ..LOGROTATE
        };
        assert_eq!(
            verify(&fs(host(vec![("/proc/42/exe", other_dev)])), Some(100)),
            None
        );
        // Image not root-owned, or group/world writable, or not a file.
        for bad in [
            Ident {
                uid: 1000,
                ..LOGROTATE
            },
            Ident {
                mode: 0o100775,
                ..LOGROTATE
            },
            Ident {
                mode: 0o40755,
                ..LOGROTATE
            },
        ] {
            let f = fs(vec![
                ("/proc/42/exe", bad),
                ("/proc/1/root/usr/sbin/logrotate", bad),
                ("/usr/sbin/logrotate", bad),
                ("/var/log/trapd", LOGDIR),
                ("/proc/42/root/var/log/trapd", LOGDIR),
            ]);
            assert_eq!(verify(&f, Some(100)), None, "{bad:?}");
        }
        // Exe unreadable (process gone).
        assert_eq!(verify(&fs(host(vec![])), Some(100)), None);
        // Known path unreadable in every view.
        let f = fs(vec![
            ("/proc/42/exe", LOGROTATE),
            ("/var/log/trapd", LOGDIR),
            ("/proc/42/root/var/log/trapd", LOGDIR),
        ]);
        assert_eq!(verify(&f, Some(100)), None);
        // A writable ancestor of the known path.
        let f = fs(host(vec![
            ("/proc/42/exe", LOGROTATE),
            (
                "/proc/1/root/usr/sbin",
                Ident {
                    mode: 0o40777,
                    ..DIR
                },
            ),
            (
                "/usr/sbin",
                Ident {
                    mode: 0o40777,
                    ..DIR
                },
            ),
        ]));
        assert_eq!(verify(&f, Some(100)), None);
        // Start time differs (recycled pid) or unknown.
        let f = fs(host(vec![("/proc/42/exe", LOGROTATE)]));
        assert_eq!(verify(&f, Some(101)), None);
        assert_eq!(verify(&f, None), None);
        assert_eq!(
            verify_rotator_with(42, None, Path::new("/var/log/trapd"), &f, &|_| Some(100)),
            None
        );
    }

    #[test]
    fn the_rotator_must_see_the_watched_log_directory() {
        // Genuine logrotate, but in a container whose /var/log/trapd is
        // another directory.
        let f = fs(vec![
            ("/proc/42/exe", LOGROTATE),
            ("/proc/1/root/usr/sbin/logrotate", LOGROTATE),
            ("/var/log/trapd", LOGDIR),
            ("/proc/42/root/var/log/trapd", Ident { ino: 56, ..LOGDIR }),
        ]);
        assert_eq!(verify(&f, Some(100)), None);
        // Its view of the directory cannot be read.
        let f = fs(vec![
            ("/proc/42/exe", LOGROTATE),
            ("/proc/1/root/usr/sbin/logrotate", LOGROTATE),
            ("/var/log/trapd", LOGDIR),
        ]);
        assert_eq!(verify(&f, Some(100)), None);
    }

    #[test]
    fn live_process_is_not_a_rotator() {
        let me = std::process::id();
        let start = trapd_platform::procstart::process_start_time(me as i32);
        assert!(start.is_some());
        assert_eq!(
            verify_rotator(me, start, &std::env::temp_dir()),
            None,
            "the test binary is not logrotate"
        );
        assert!(same_log_dir(me, &std::env::temp_dir(), &fs_ident));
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
