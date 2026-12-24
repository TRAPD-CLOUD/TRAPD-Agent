//! One event per process, directory, file type and minute for files opened for writing.
//!
//! An `open` stays a **single event** when somebody could need that very event:
//! it hits a sensitive file, belongs to a validation run, or its path passes
//! [`stands_alone`]. Everything else (caches, data files, `/dev/null`) is counted per
//! process, directory and file type until the calendar minute ends. Then the newest of
//! these events is sent and says for how many others it stands (`suppressed_repeats`). It is an
//! ordinary `open`, so it counts with its weight for a rule on that directory or type and for the
//! volume of the host.
//!
//! Opens of [`SINKS`] and of a process's bookkeeping in `/proc` say nothing about the
//! file; they are counted per program and user, because every command of a
//! script that ends in `>/dev/null` is a process of its own.
//!
//! [`stands_alone`] is deliberately generous, but it does **not** know the rules a customer
//! wrote. A rule on one file name, or on the number of *different* files, needs
//! the directory in `TRAPD_FOLD_OPENS_KEEP`. Nothing can remove a built-in path.
//!
//! The state is bounded: [`GROUPS_CAP`] events. At the limit the window ends early.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::schema::{AgentEvent, EventData, FileOpenData};
use crate::telemetry::metrics::{metrics, Withheld};

/// How long opens are counted at most before they are sent.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Counts kept at once, about 4 MB.
pub const GROUPS_CAP: usize = 1024;
/// Directories `TRAPD_FOLD_OPENS_KEEP` can add.
pub const KEEP_CAP: usize = 64;
/// The kernel side cuts a path at 255 bytes; one this long may be incomplete.
const CUT_AT: usize = 255;

const O_TRUNC: u64 = 0o1000;

/// Below these every write matters: libraries, modules, boot files, web roots, system
/// logs that a service holds open and so opens rarely, and the agent's own files.
const DIRECTORIES: &[&str] = &[
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/opt/",
    "/snap/",
    "/boot/",
    "/srv/",
    "/var/www/",
    "/var/log/audit/",
    "/var/log/journal/",
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/kern.log",
    "/var/lib/dpkg/",
    "/var/lib/rpm/",
    "/var/lib/kubelet/",
    "/var/lib/trapd/",
    "/var/lib/cloud/",
];

/// Anywhere in the path, so also below a container's or chroot's root.
const FRAGMENTS: &[&str] = &[
    "/etc/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/cron",
    "/spool/at/",
    "/spool/cron/",
    "/systemd/",
    "/init.d/",
    "/rc.d/",
    "/udev/",
    "/security/",
    "/autostart",
    "/update-motd.d/",
    "/.ssh/",
    "/.aws/",
    "/.kube/",
    "/.docker/",
    "/.gnupg/",
    "/.config/gcloud/",
    "/.git/hooks/",
    "/.git/config",
    "/.bashrc.d/",
    "/.vim/",
    "/.config/nvim/",
    "/.config/rclone/",
    "/.config/gh/",
    "/.config/fish/",
    "/.config/environment.d/",
    "/wtmp",
    "/btmp",
    "/utmp",
    "/lastlog",
];

/// Names of what gets executed or loaded, and of credentials. Hidden files, which start-up
/// and credential files in a home mostly are, are all kept.
const NAME_ENDS: &[&str] = &[
    "authorized_keys",
    ".service",
    ".timer",
    ".desktop",
    ".rules",
    ".so",
    ".ko",
    ".sh",
    ".py",
    ".pl",
    ".rb",
    ".php",
    ".phtml",
    ".jsp",
    ".jspx",
    ".war",
];

/// Devices that swallow or produce data and hold none.
const SINKS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
];

/// Files of a process in `/proc` that service managers, browsers and thread
/// libraries write all the time.
const PROC_BOOKKEEPING: &[&str] = &[
    "oom_score_adj",
    "oom_adj",
    "loginuid",
    "comm",
    "timerslack_ns",
    "coredump_filter",
];

/// `/proc/<pid>/<file>` or `/proc/<pid>/task/<tid>/<file>`, and nothing below, where
/// `root` and `cwd` lead to any file of the system.
fn is_bookkeeping(path: &str) -> bool {
    let is_id = |s: &str| {
        s == "self"
            || s == "thread-self"
            || (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    };
    let Some(rest) = path.strip_prefix("/proc/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        [pid, file] => is_id(pid) && PROC_BOOKKEEPING.contains(file),
        [pid, "task", tid, file] => is_id(pid) && is_id(tid) && PROC_BOOKKEEPING.contains(file),
        _ => false,
    }
}

fn is_sink(path: &str) -> bool {
    SINKS.contains(&path) || path.starts_with("/dev/pts/")
}

/// Whether an open of `path` for writing must be sent on its own. Paths are
/// compared without case.
pub fn stands_alone(path: &str, flags: u64, keep: &[String]) -> bool {
    // Covers relative, empty and unnormalised paths, which could name anything.
    if path.len() >= CUT_AT || crate::pipeline::is_security_sensitive_path(path) {
        return true;
    }
    let path = path.to_ascii_lowercase();
    if keep.iter().any(|dir| path.starts_with(dir.as_str()))
        || DIRECTORIES.iter().any(|dir| path.starts_with(dir))
        || FRAGMENTS.iter().any(|part| path.contains(part))
    {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(&path);
    if name.starts_with('.')
        || name.contains("history")
        || name.contains(".so.")
        || NAME_ENDS.iter().any(|end| name.ends_with(end))
    {
        return true;
    }
    if path.starts_with("/proc/") {
        return !is_bookkeeping(&path);
    }
    if path.starts_with("/sys/") {
        // A cgroup's release agent runs on the host, and its device list opens
        // the host's disks: ways out of a container.
        return !path.starts_with("/sys/fs/cgroup/")
            || matches!(name, "release_agent" | "notify_on_release")
            || name.starts_with("devices.");
    }
    let world_writable = ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|dir| path.starts_with(dir));
    if world_writable {
        return path.contains("/.");
    }
    if path.starts_with("/dev/") {
        return !is_sink(&path);
    }
    // Emptied, not appended to.
    path.starts_with("/var/log/") && flags & O_TRUNC != 0
}

/// Read `TRAPD_FOLD_OPENS_KEEP`: absolute directories separated by `:`.
pub fn parse_keep(value: &str) -> Vec<String> {
    let (good, bad): (Vec<&str>, Vec<&str>) = value
        .split(':')
        .map(str::trim)
        .filter(|dir| !dir.is_empty())
        .partition(|dir| dir.starts_with('/'));
    if !bad.is_empty() || good.len() > KEEP_CAP {
        tracing::warn!(
            relative = bad.len(),
            over_the_limit = good.len().saturating_sub(KEEP_CAP),
            "TRAPD_FOLD_OPENS_KEEP: entries ignored"
        );
    }
    good.into_iter()
        .take(KEEP_CAP)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// What is counted together. `exe` and `uid` belong to it because both can change within a
/// process, and the event sent in the end must not blame one program for another's.
#[derive(PartialEq, Eq, Hash)]
struct Key {
    opener: Opener,
    exe: Option<String>,
    uid: u32,
    directory: String,
    file_type: String,
}

#[derive(PartialEq, Eq, Hash)]
enum Opener {
    Process(i32, u64),
    /// A process whose start time is not known; the name tells most of them apart.
    Unproven(i32, String),
    /// Opens that say nothing about a file, by program name.
    Program(String),
}

fn key(open: &FileOpenData) -> Key {
    let (directory, name) = match open.path.rfind('/') {
        Some(at) => (&open.path[..=at], &open.path[at + 1..]),
        None => ("", open.path.as_str()),
    };
    let nothing = is_sink(&open.path) || is_bookkeeping(&open.path);
    let (opener, directory, file_type) = if nothing {
        let place = if open.path.starts_with("/proc/") {
            "/proc/"
        } else {
            directory
        };
        (Opener::Program(open.comm.clone()), place, name)
    } else {
        let opener = match open.process_start_time {
            Some(start) => Opener::Process(open.pid, start),
            None => Opener::Unproven(open.pid, open.comm.clone()),
        };
        (opener, directory, file_type(name))
    };
    Key {
        opener,
        exe: open.exe.clone(),
        uid: open.uid,
        directory: directory.to_string(),
        file_type: file_type.to_string(),
    }
}

/// The extension, unless it is a number or too long for one.
fn file_type(name: &str) -> &str {
    name.rsplit_once('.')
        .map(|(_, end)| end)
        .filter(|end| (1..=12).contains(&end.len()) && !end.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_default()
}

struct Group {
    /// The newest event; it stands for all.
    event: AgentEvent,
    more: u64,
}

#[derive(Default)]
pub struct OpenCounter {
    keep: Vec<String>,
    groups: HashMap<Key, Group>,
    window_end: Option<Instant>,
}

impl OpenCounter {
    pub fn new(keep: Vec<String>) -> Self {
        Self {
            keep,
            ..Self::default()
        }
    }

    /// Count the event, or give it back.
    pub fn process(
        &mut self,
        event: AgentEvent,
        now: Instant,
        out: &mut Vec<AgentEvent>,
    ) -> Option<AgentEvent> {
        self.flush_due(now, out);
        let EventData::FileOpen(open) = &event.data else {
            return Some(event);
        };
        if event.validation.is_some()
            || open.sensitive_class.is_some()
            || open.suppressed_repeats.is_some()
            || stands_alone(&open.path, open.flags, &self.keep)
        {
            return Some(event);
        }
        let key = key(open);
        if let Some(group) = self.groups.get_mut(&key) {
            if event.timestamp >= group.event.timestamp {
                group.event = event;
            }
            group.more += 1;
            metrics().event_withheld(Withheld::CountedOpen);
            return None;
        }
        if self.groups.len() >= GROUPS_CAP {
            self.report(out);
        }
        self.window_end.get_or_insert(now + WINDOW);
        self.groups.insert(key, Group { event, more: 0 });
        None
    }

    /// The first event of a new minute is about to pass, `left` before that minute ends.
    pub fn new_minute(&mut self, left: Duration, now: Instant, out: &mut Vec<AgentEvent>) {
        self.report(out);
        self.window_end = Some(now + left);
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.window_end.filter(|_| !self.groups.is_empty())
    }

    pub fn flush_due(&mut self, now: Instant, out: &mut Vec<AgentEvent>) {
        if self.window_end.is_some_and(|end| end <= now) {
            self.report(out);
        }
    }

    /// Send everything counted and begin anew.
    pub fn report(&mut self, out: &mut Vec<AgentEvent>) {
        self.window_end = None;
        let mut groups: Vec<Group> = self.groups.drain().map(|(_, group)| group).collect();
        groups.sort_by_key(|group| group.event.timestamp);
        for mut group in groups {
            if let EventData::FileOpen(open) = &mut group.event.data {
                open.suppressed_repeats = (group.more > 0).then_some(group.more);
            }
            out.push(group.event);
        }
    }
}

#[cfg(test)]
#[path = "open_tests.rs"]
mod tests;
