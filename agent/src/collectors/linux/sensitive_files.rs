//! Sensitive credential-file read sensor (GAP-MATRIX T9).
//!
//! Read-only access to real credential stores (`/etc/shadow`, SSH host keys,
//! `/etc/sudoers*`, root's SSH private keys, ...) leaves no trace in the
//! path-based open telemetry: `FILE_OPEN_EVENTS` is write-biased and the only
//! read path used to be the honeytoken inode gate. This module extends that
//! same mechanism:
//!
//! * a **fixed, built-in** list of paths is resolved to `(dev, ino)` and armed in
//!   the `SENSITIVE_INODES` BPF map: the system stores, and in every home
//!   directory the SSH private keys and a few credential files (classes
//!   `user_ssh_private_key` and `user_credential`);
//! * the existing `vfs_open` kprobe checks the opened inode against the map in
//!   kernel space, so an ordinary open costs one extra hash lookup and never
//!   reaches userspace;
//! * a hit is emitted on a dedicated ring buffer and becomes a
//!   `filesystem`/`open` [`FileOpenData`] (the backend maps this to DCS
//!   File/Read) with pid, process start time, exe, uid, path and flags.
//!
//! Package tools replace these files (`passwd`, `useradd`, `ssh-keygen` write a
//! temp file and `rename(2)` it over the target), which gives the path a new
//! inode. The armed set is therefore re-resolved on every change of the watched
//! directories (inotify) and on a periodic safety tick. The file system hands
//! the old inode number out again at once (`useradd` replaces `/etc/shadow`,
//! and the new `/etc/passwd` gets its number), so a hit is checked against the
//! file the path names now before it is reported ([`still_the_file`]).
//!
//! Legitimate readers (sshd, login, sudo, unix_chkpwd, ...) are **not**
//! filtered here: the detection layer decides. Volume is bounded instead by a
//! per-`(exe, path)` rate limit and a global budget; every suppressed event is
//! counted as [`DropReason::RateLimitApplied`] and summarised in the log, and the
//! next emitted event for the same key carries `suppressed_repeats`.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aya::maps::{HashMap as BpfHashMap, MapData, RingBuf};
use aya::Ebpf;
use inotify::{Inotify, WatchMask};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use tracing::{info, warn};

use crate::config::AgentConfig;
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, FileOpenData, Severity};
use crate::telemetry::metrics::metrics;
use crate::telemetry::DropReason;

/// Safety-net re-resolution interval; inotify is the fast path.
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Delay between a directory change and the re-resolution, so a rename burst
/// (`passwd` touches several files) is handled once.
const DEBOUNCE: Duration = Duration::from_millis(200);
/// How long a replaced inode is remembered for hits still in the ring buffer.
const RETIRED_FOR: Duration = Duration::from_secs(10);
/// A file's change time comes from the kernel's coarse clock, which runs up to
/// one timer tick (10 ms at 100 Hz) behind the clock of the open.
const CHANGE_TIME_LAG_NS: i128 = 10_000_000;
/// Per-directory cap on enumerated entries (bounds map use and stat cost).
const MAX_DIR_ENTRIES: usize = 64;
/// How long one reconciliation waits for the scan of the home directories.
const HOME_SCAN_WAIT: Duration = Duration::from_secs(2);
/// Upper bound on armed inodes; the BPF map holds 256.
const MAX_ARMED: usize = 200;

/// Events allowed per `(exe, path)` per window.
const KEY_BURST: u32 = 3;
const LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// Events allowed across all keys per window.
const GLOBAL_BURST: u32 = 120;
/// Tracked `(exe, path)` keys; beyond this only the global budget applies.
const MAX_KEYS: usize = 512;
const SUMMARY_INTERVAL: Duration = Duration::from_secs(300);

// ── Path list ────────────────────────────────────────────────────────────────

/// Credential class of an armed file. The numeric id is the BPF map value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveClass {
    Shadow = 1,
    Gshadow = 2,
    Opasswd = 3,
    Sudoers = 4,
    SshHostKey = 5,
    SshPrivateKey = 6,
    Keytab = 7,
    /// A user's SSH private key (`/home/<user>/.ssh/id_*`). Its own class:
    /// `ssh` reads these all day, so rules written for root's keys must not
    /// start matching them.
    UserSshPrivateKey = 8,
    /// A credential file in a home directory ([`HOME_CREDENTIAL_FILES`]).
    UserCredential = 9,
}

impl SensitiveClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Gshadow => "gshadow",
            Self::Opasswd => "opasswd",
            Self::Sudoers => "sudoers",
            Self::SshHostKey => "ssh_host_key",
            Self::SshPrivateKey => "ssh_private_key",
            Self::Keytab => "keytab",
            Self::UserSshPrivateKey => "user_ssh_private_key",
            Self::UserCredential => "user_credential",
        }
    }

    /// Whether the file lives in a home directory. Its owner decides what the
    /// path points to and how often it is read, so these classes are resolved
    /// without following links and have their own rate-limit budget.
    pub fn user_level(self) -> bool {
        matches!(self, Self::UserSshPrivateKey | Self::UserCredential)
    }

    fn from_id(id: u32) -> Option<Self> {
        [
            Self::Shadow,
            Self::Gshadow,
            Self::Opasswd,
            Self::Sudoers,
            Self::SshHostKey,
            Self::SshPrivateKey,
            Self::Keytab,
            Self::UserSshPrivateKey,
            Self::UserCredential,
        ]
        .into_iter()
        .find(|c| *c as u32 == id)
    }
}

/// Directories whose entries change the armed set. The bool says whether every
/// entry of the directory is relevant (`sudoers.d`) or only well-known names.
const WATCHED_DIRS: [(&str, bool); 4] = [
    ("/etc", false),
    ("/etc/sudoers.d", true),
    ("/etc/ssh", false),
    ("/root/.ssh", false),
];

/// Home directories read below `/home`. More are not armed.
const MAX_HOMES: usize = 32;
/// SSH private keys armed per home directory.
const MAX_HOME_KEYS: usize = 8;
/// Credential files armed in every home directory, `/root` included: the AWS
/// CLI, kubectl, gcloud application-default, git and netrc credential stores.
const HOME_CREDENTIAL_FILES: [&str; 5] = [
    ".aws/credentials",
    ".kube/config",
    ".config/gcloud/application_default_credentials.json",
    ".git-credentials",
    ".netrc",
];

/// One resolvable candidate: the absolute path reported in events and the
/// filesystem path actually stat'ed (differs only under a test root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub display: String,
    pub fs_path: PathBuf,
    pub class: SensitiveClass,
}

fn is_ssh_host_key(name: &str) -> bool {
    name.starts_with("ssh_host_") && name.ends_with("_key")
}

fn is_ssh_private_key(name: &str) -> bool {
    name.starts_with("id_") && !name.ends_with(".pub")
}

/// Whether a directory-entry name can change the armed set.
pub fn is_relevant_name(name: &str, all_entries: bool) -> bool {
    all_entries
        || matches!(
            name,
            "shadow" | "gshadow" | "sudoers" | "krb5.keytab" | "opasswd"
        )
        || is_ssh_host_key(name)
        || is_ssh_private_key(name)
}

fn push_dir(
    root: &Path,
    dir: &str,
    class: SensitiveClass,
    accept: impl Fn(&str) -> bool,
    out: &mut Vec<Candidate>,
) {
    push_dir_capped(root, dir, class, MAX_DIR_ENTRIES, accept, out);
}

fn push_dir_capped(
    root: &Path,
    dir: &str,
    class: SensitiveClass,
    cap: usize,
    accept: impl Fn(&str) -> bool,
    out: &mut Vec<Candidate>,
) {
    let rel = dir.trim_start_matches('/');
    let Ok(read) = std::fs::read_dir(root.join(rel)) else {
        return;
    };
    let mut names = std::collections::BTreeSet::new();
    let mut omitted = 0;
    for name in read
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| accept(n))
    {
        names.insert(name);
        if names.len() > cap {
            names.pop_last();
            omitted += 1;
        }
    }
    crate::telemetry::metrics::metrics().state_capacity_dropped(omitted);
    for name in names {
        out.push(Candidate {
            display: format!("{dir}/{name}"),
            fs_path: root.join(rel).join(&name),
            class,
        });
    }
}

/// The built-in path list, expanded against `root` (`/` in production).
/// Deliberately fixed: no operator-supplied paths, so the map content cannot be
/// steered by a config change. `/etc/passwd` is world-readable and far too
/// noisy. The system stores come first, so that files in home directories can
/// never take their place in the bounded map.
pub fn candidates(root: &Path) -> Vec<Candidate> {
    let mut out = Vec::new();
    for (path, class) in [
        ("/etc/shadow", SensitiveClass::Shadow),
        ("/etc/gshadow", SensitiveClass::Gshadow),
        ("/etc/security/opasswd", SensitiveClass::Opasswd),
        ("/etc/sudoers", SensitiveClass::Sudoers),
        ("/etc/krb5.keytab", SensitiveClass::Keytab),
    ] {
        out.push(Candidate {
            display: path.to_string(),
            fs_path: root.join(path.trim_start_matches('/')),
            class,
        });
    }
    push_dir(
        root,
        "/etc/sudoers.d",
        SensitiveClass::Sudoers,
        |_| true,
        &mut out,
    );
    push_dir(
        root,
        "/etc/ssh",
        SensitiveClass::SshHostKey,
        is_ssh_host_key,
        &mut out,
    );
    push_dir(
        root,
        "/root/.ssh",
        SensitiveClass::SshPrivateKey,
        is_ssh_private_key,
        &mut out,
    );
    out.extend(home_candidates(root));
    out
}

/// The system stores only: local files under `/etc` and `/root/.ssh`.
pub fn system_candidates(root: &Path) -> Vec<Candidate> {
    let mut out = candidates(root);
    out.retain(|c| !c.class.user_level());
    out
}

/// The files in home directories. Separate from the system stores because a
/// home directory can be on a network filesystem that does not answer.
pub fn home_candidates(root: &Path) -> Vec<Candidate> {
    let mut out = Vec::new();
    // Built on the canonical root: `inode_without_links` follows no link.
    let real_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    push_home_files(&real_root, "/root", false, &mut out);
    for home in home_dirs(&real_root) {
        push_home_files(&real_root, &home, true, &mut out);
    }
    out
}

/// The system stores plus as many home-directory files as still fit.
pub fn merge(
    mut system: BTreeMap<[u64; 2], Armed>,
    home: &BTreeMap<[u64; 2], Armed>,
) -> BTreeMap<[u64; 2], Armed> {
    for (key, armed) in home {
        if system.len() >= MAX_ARMED {
            break;
        }
        system.entry(*key).or_insert_with(|| armed.clone());
    }
    system
}

/// Home directories below `/home`, by name, at most [`MAX_HOMES`]. A link is
/// not a home directory: following it would let its owner point the sensor at
/// another tree.
fn home_dirs(root: &Path) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(root.join("home")) else {
        return Vec::new();
    };
    let mut names = std::collections::BTreeSet::new();
    let mut omitted = 0;
    for entry in read.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        names.insert(name);
        if names.len() > MAX_HOMES {
            names.pop_last();
            omitted += 1;
        }
    }
    crate::telemetry::metrics::metrics().state_capacity_dropped(omitted);
    names.into_iter().map(|n| format!("/home/{n}")).collect()
}

/// The credential files of one home directory. Root's SSH keys are already
/// armed as `ssh_private_key`, so `/root` only adds the credential files.
fn push_home_files(root: &Path, home: &str, ssh_keys: bool, out: &mut Vec<Candidate>) {
    if ssh_keys {
        push_dir_capped(
            root,
            &format!("{home}/.ssh"),
            SensitiveClass::UserSshPrivateKey,
            MAX_HOME_KEYS,
            is_ssh_private_key,
            out,
        );
    }
    for file in HOME_CREDENTIAL_FILES {
        let display = format!("{home}/{file}");
        out.push(Candidate {
            fs_path: root.join(display.trim_start_matches('/')),
            display,
            class: SensitiveClass::UserCredential,
        });
    }
}

/// What an armed inode stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Armed {
    pub path: String,
    pub class: SensitiveClass,
}

/// Resolve candidates to `(dev, ino)` keys. Only regular files are armed (a
/// symlink is followed so the *target* inode, which is what `vfs_open` sees, is
/// armed); missing or unreadable candidates are skipped. Deterministic: when two
/// candidates share an inode (hard link) the first in list order wins.
///
/// A file in a home directory is armed only when no link is on the way to it
/// (see [`inode_without_links`]):
/// the owner of the home directory would otherwise choose the inode, and reads
/// of any file on the host would be reported as reads of their key.
pub fn resolve(cands: &[Candidate]) -> BTreeMap<[u64; 2], Armed> {
    let mut out = BTreeMap::new();
    for c in cands {
        if out.len() >= MAX_ARMED {
            break;
        }
        let found = if c.class.user_level() {
            inode_without_links(&c.fs_path)
        } else {
            std::fs::metadata(&c.fs_path)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| (m.dev(), m.ino()))
        };
        let Some((dev, ino)) = found else {
            continue;
        };
        out.entry(super::honeytoken_layout::inode_key(dev, ino))
            .or_insert_with(|| Armed {
                path: c.display.clone(),
                class: c.class,
            });
    }
    out
}

/// A descriptor closed on drop.
struct Fd(std::os::fd::RawFd);

impl Drop for Fd {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}

/// `(dev, ino)` of the regular file `path` names, reached without following a
/// symbolic link in any component. Each component is opened relative to the
/// one before it with `O_NOFOLLOW`, and the inode is read from the descriptor
/// that was opened, so there is no moment at which the owner of the home
/// directory can put a link in place between a check and the stat.
fn inode_without_links(path: &Path) -> Option<(u64, u64)> {
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::{fstat, Mode, SFlag};
    use std::path::Component;

    let step = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return None;
    }
    let names: Vec<_> = parts
        .map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect::<Option<_>>()?;
    let (file, dirs) = names.split_last()?;
    let mut dir = Fd(open("/", step | OFlag::O_DIRECTORY, Mode::empty()).ok()?);
    for name in dirs {
        // A link here fails with ENOTDIR: O_PATH | O_NOFOLLOW opens the link
        // itself, which is not a directory.
        dir = Fd(openat(Some(dir.0), *name, step | OFlag::O_DIRECTORY, Mode::empty()).ok()?);
    }
    let fd = Fd(openat(Some(dir.0), *file, step, Mode::empty()).ok()?);
    let st = fstat(fd.0).ok()?;
    let regular = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG;
    #[allow(clippy::unnecessary_cast)]
    regular.then_some((st.st_dev as u64, st.st_ino as u64))
}

/// Difference between the armed and the desired inode sets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub add: Vec<([u64; 2], u32)>,
    pub remove: Vec<[u64; 2]>,
}

/// Compute the map updates. A class change on a stable inode is remove + add.
pub fn plan(
    current: &BTreeMap<[u64; 2], SensitiveClass>,
    desired: &BTreeMap<[u64; 2], Armed>,
) -> Plan {
    let mut p = Plan::default();
    for (key, armed) in desired {
        if current.get(key) != Some(&armed.class) {
            p.add.push((*key, armed.class as u32));
        }
    }
    for (key, class) in current {
        if desired.get(key).map(|a| a.class) != Some(*class) {
            // A class change is re-added above; removal is only for the stale
            // key itself and must not undo that insert.
            if !desired.contains_key(key) {
                p.remove.push(*key);
            }
        }
    }
    p
}

/// The armed files by inode, and the ones replaced a moment ago: a hit is
/// looked up after the kernel matched it, when the set may have moved on.
#[derive(Default)]
struct ArmedIndex {
    armed: BTreeMap<[u64; 2], Armed>,
    retired: BTreeMap<[u64; 2], (Armed, Instant)>,
}

/// What a kernel match stands for.
#[derive(Debug, PartialEq, Eq)]
enum Hit {
    File(Armed),
    /// The inode number belongs to another file by now, and did when it was
    /// opened. Nothing sensitive was read.
    Reused,
    /// No armed file has or recently had this inode.
    Unknown,
}

impl ArmedIndex {
    fn replace(&mut self, armed: BTreeMap<[u64; 2], Armed>, now: Instant) {
        self.retired
            .retain(|_, (_, since)| now.duration_since(*since) < RETIRED_FOR);
        for (key, old) in std::mem::replace(&mut self.armed, armed) {
            if self.armed.get(&key) != Some(&old) {
                self.retired.insert(key, (old, now));
            }
        }
    }

    /// `is_file` says whether an armed file is the one that was opened.
    fn lookup(&self, key: &[u64; 2], is_file: impl Fn(&Armed) -> bool) -> Hit {
        let known = [
            self.armed.get(key),
            self.retired.get(key).map(|(armed, _)| armed),
        ];
        match known.iter().flatten().find(|armed| is_file(armed)) {
            Some(armed) => Hit::File((*armed).clone()),
            None if known.iter().any(Option::is_some) => Hit::Reused,
            None => Hit::Unknown,
        }
    }
}

/// Whether the inode `key`, opened at `opened_ns` (wall clock), was the file
/// at `path` at that moment.
///
/// It was not when the path names another inode that was put there before the
/// open: replacing a file by `rename(2)` sets the change time of the new one.
/// Every doubt counts as a read of the file: the path is gone, its change time
/// is later than the open or too close to it to tell.
fn still_the_file(path: &Path, key: [u64; 2], opened_ns: i128) -> bool {
    let Ok(now) = std::fs::metadata(path) else {
        return true;
    };
    let changed_ns = i128::from(now.ctime()) * 1_000_000_000 + i128::from(now.ctime_nsec());
    super::honeytoken_layout::inode_key(now.dev(), now.ino()) == key
        || opened_ns < changed_ns + CHANGE_TIME_LAG_NS
}

/// Wall-clock time of a kernel timestamp (`bpf_ktime_get_ns`).
fn wall_clock_ns(monotonic_ns: u64) -> Option<i128> {
    let age = i128::from(crate::telemetry::identity::monotonic_ns()) - i128::from(monotonic_ns);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(i128::try_from(now.as_nanos()).ok()? - age)
}

// ── Rate limit ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Emit; `suppressed_before` events of this key were dropped since the last
    /// emitted one.
    Emit {
        suppressed_before: u64,
    },
    Suppress,
}

struct KeyState {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}

/// Rate limiter for identical `(exe, path)` events plus a global budget. Pure
/// (time is injected) so it is unit-testable.
pub struct ReadLimiter {
    keys: HashMap<(String, String), KeyState>,
    global_start: Instant,
    global_emitted: u32,
    global_suppressed: u64,
}

/// One idle key whose suppressed count was never carried by a later event.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub exe: String,
    pub path: String,
    pub suppressed: u64,
}

/// Rate-limit key for an opener. When the opener's image can no longer be
/// resolved (it already exited), the key is one bucket per uid: `comm` is
/// chosen by the caller (the basename of any symlink it execs), so keying on
/// it would let one user mint unlimited keys and use up the global budget.
fn limiter_key(exe: Option<String>, uid: u32) -> String {
    exe.unwrap_or_else(|| format!("unresolved:uid:{uid}"))
}

impl ReadLimiter {
    pub fn new(now: Instant) -> Self {
        Self {
            keys: HashMap::new(),
            global_start: now,
            global_emitted: 0,
            global_suppressed: 0,
        }
    }

    pub fn check(&mut self, exe: &str, path: &str, now: Instant) -> Verdict {
        if now.duration_since(self.global_start) >= LIMIT_WINDOW {
            self.global_start = now;
            self.global_emitted = 0;
        }
        let global_ok = self.global_emitted < GLOBAL_BURST;

        if self.keys.len() >= MAX_KEYS
            && !self.keys.contains_key(&(exe.to_string(), path.to_string()))
        {
            self.keys.retain(|_, s| {
                now.duration_since(s.window_start) < LIMIT_WINDOW || s.suppressed > 0
            });
        }
        let tracked = self.keys.len() < MAX_KEYS
            || self.keys.contains_key(&(exe.to_string(), path.to_string()));

        if !tracked {
            // Key table saturated with live keys: only the global budget applies.
            return if global_ok {
                self.global_emitted += 1;
                Verdict::Emit {
                    suppressed_before: 0,
                }
            } else {
                self.global_suppressed += 1;
                Verdict::Suppress
            };
        }

        let st = self
            .keys
            .entry((exe.to_string(), path.to_string()))
            .or_insert(KeyState {
                window_start: now,
                emitted: 0,
                suppressed: 0,
            });
        if now.duration_since(st.window_start) >= LIMIT_WINDOW {
            st.window_start = now;
            st.emitted = 0;
        }
        if st.emitted >= KEY_BURST || !global_ok {
            st.suppressed += 1;
            if !global_ok {
                self.global_suppressed += 1;
            }
            return Verdict::Suppress;
        }
        st.emitted += 1;
        self.global_emitted += 1;
        Verdict::Emit {
            suppressed_before: std::mem::take(&mut st.suppressed),
        }
    }

    /// Remove keys idle for a full window and report the ones that still hold
    /// an unreported suppressed count, plus the global-budget suppressions.
    pub fn drain_idle(&mut self, now: Instant) -> (Vec<Summary>, u64) {
        let mut out = Vec::new();
        self.keys.retain(|(exe, path), s| {
            if now.duration_since(s.window_start) < LIMIT_WINDOW {
                return true;
            }
            if s.suppressed > 0 {
                out.push(Summary {
                    exe: exe.clone(),
                    path: path.clone(),
                    suppressed: s.suppressed,
                });
            }
            false
        });
        out.sort_by_key(|a| std::cmp::Reverse(a.suppressed));
        (out, std::mem::take(&mut self.global_suppressed))
    }
}

// ── Kernel event ─────────────────────────────────────────────────────────────

const COMM_LEN: usize = 16;
const PID_MAX: u32 = 4_194_304;

/// Matches `SensitiveReadEvent` in trapd-agent-ebpf/src/file_open.rs exactly.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawSensitiveReadEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    class_id: u32,
    flags: u64,
    dev: u64,
    ino: u64,
    observed_monotonic_ns: u64,
    comm: [u8; COMM_LEN],
}

fn decode(bytes: &[u8]) -> Option<RawSensitiveReadEvent> {
    if bytes.len() < std::mem::size_of::<RawSensitiveReadEvent>() {
        return None;
    }
    // SAFETY: length checked above; repr(C) of plain integers, read unaligned.
    let ev: RawSensitiveReadEvent =
        unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RawSensitiveReadEvent>()) };
    // A layout drift between kernel and userspace shows up as an implausible
    // pid or class; drop rather than ship garbage (same canary as `read_raw`).
    ((1..=PID_MAX).contains(&ev.pid) && SensitiveClass::from_id(ev.class_id).is_some())
        .then_some(ev)
}

fn cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// How long the consumer waits for the exec tracer's record of a reader that
/// `/proc` can no longer describe.
const RECORD_WAIT: Duration = Duration::from_millis(20);
/// A process this young (ns since its start) was exec'd while its record is
/// still kept, so the record is worth one wait.
const RECORD_EXPECTED_NS: u64 = 30_000_000_000;
/// Such waits per second, at most: half a second of every second.
const RECORD_WAITS_PER_SECOND: u32 = 25;

/// Fixed one-second windows of [`RECORD_WAITS_PER_SECOND`] waits.
struct WaitBudget {
    window: Instant,
    used: u32,
}

impl WaitBudget {
    fn new(now: Instant) -> Self {
        Self {
            window: now,
            used: 0,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.used = 0;
        }
        let granted = self.used < RECORD_WAITS_PER_SECOND;
        if granted {
            self.used += 1;
        }
        granted
    }
}

/// Start time of the opening task, appended to the kernel record. `None` for
/// an older eBPF object and when the kernel side could not read it.
fn start_ns_of(bytes: &[u8]) -> Option<u64> {
    let offset = std::mem::size_of::<RawSensitiveReadEvent>();
    let value = u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
    (value > 0).then_some(value)
}

/// The opener's program file and parent as the kernel saw them at the open,
/// appended to the record after the start time. `None` for an older eBPF
/// object and when the kernel side could not read the file's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KernelImage {
    /// Kernel `dev_t`: major << 20 | minor.
    dev: u64,
    ino: u64,
    ppid: Option<i32>,
}

fn image_of(bytes: &[u8]) -> Option<KernelImage> {
    let base = std::mem::size_of::<RawSensitiveReadEvent>() + 8;
    let word = |index: usize| {
        let at = base + index * 8;
        Some(u64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
    };
    let (dev, ino, ppid) = (word(0)?, word(1)?, word(2)?);
    (ino != 0).then_some(KernelImage {
        dev,
        ino,
        ppid: i32::try_from(ppid).ok().filter(|ppid| *ppid > 0),
    })
}

/// Whether a file `stat` describes is the one the kernel named. `st_dev` and
/// the kernel's `dev_t` encode major and minor differently.
fn is_image(image: KernelImage, st_dev: u64, st_ino: u64) -> bool {
    let (major, minor) = (
        u64::from(libc::major(st_dev)),
        u64::from(libc::minor(st_dev)),
    );
    image.ino == st_ino && image.dev == (major << 20 | minor)
}

/// The program of an opener that is gone and never exec'd, named through its
/// parent: `(parent pid, program path)`.
///
/// A process runs its parent's program until it execs. Nothing a process says
/// about itself is believed for this: the kernel reported which file the
/// opener ran, and the parent's path is taken only when that path names the
/// same file (device and inode) and is of a generation that can be the
/// parent, before and after the reads. A file system whose `stat` reports
/// another device than its superblock (btrfs subvolumes, overlayfs) fails the
/// comparison and leaves the program unknown.
fn inherited_image(image: KernelImage, ppid: i32, start_ns: u64) -> Option<(i32, String)> {
    use super::recent_exec::can_be_parent;
    use crate::telemetry::identity::process_start_time;
    use std::os::unix::fs::MetadataExt;

    let ticks = process_start_time(ppid)?;
    if !can_be_parent(ticks, start_ns) {
        return None;
    }
    let exe = proc_exe(ppid)?;
    // The path is checked itself, not `/proc/<ppid>/exe`: a parent that execs
    // between the two reads would otherwise pair the old image's inode with
    // the new image's path. A path that names the kernel-reported file is the
    // opener's program whatever the parent runs now.
    let file = std::fs::metadata(&exe).ok()?;
    (is_image(image, file.dev(), file.ino()) && process_start_time(ppid) == Some(ticks))
        .then_some((ppid, exe))
}

/// Process facts that can be established after the fact.
#[derive(Default)]
pub struct Opener {
    pub exe: Option<String>,
    pub start_time: Option<u64>,
    pub cmdline: Option<String>,
    pub cmdline_truncation: Option<crate::schema::Truncation>,
    /// `cmdline` is the argv the kernel captured at the exec before the open.
    pub cmdline_at_exec: bool,
    pub argv_sha256: Option<String>,
    pub ppid: Option<i32>,
    pub parent_exe: Option<String>,
}

fn proc_exe(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Threads looked at when the process itself does not bear the reader's name.
const MAX_THREADS_CHECKED: usize = 512;

/// Whether process `pid` or one of its threads is named `comm` (the kernel
/// reports the name of the thread that opened the file).
fn bears_name(pid: i32, comm: &str) -> bool {
    let named = |path: String| {
        std::fs::read_to_string(path).is_ok_and(|name| name.trim_end_matches('\n') == comm)
    };
    if named(format!("/proc/{pid}/comm")) {
        return true;
    }
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    tasks
        .flatten()
        .take(MAX_THREADS_CHECKED)
        .any(|task| named(format!("{}/comm", task.path().display())))
}

/// Identify the opener of an event that carries the task's start time.
///
/// Everything reported is bound to that start time: `/proc` is believed only
/// while it shows the same generation, the exec tracer's record otherwise (see
/// [`recent_exec::identify`]). The start time itself comes from the kernel, so
/// a reader that has already exited keeps its process identity.
fn identify_opener(
    pid: u32,
    comm: &str,
    start_ns: u64,
    observed_ns: u64,
    image: Option<KernelImage>,
) -> Opener {
    use super::recent_exec::{self, ProcReads};
    use crate::telemetry::identity::process_start_time;

    let pid = pid as i32;
    let start_ticks_before = process_start_time(pid);
    let (cmdline, cmdline_truncation) = super::ebpf_exec::proc_cmdline(pid as u32)
        .ok()
        .filter(|(cmdline, _)| !cmdline.is_empty())
        .map_or((None, None), |(cmdline, cut)| (Some(cmdline), cut));
    let proc = ProcReads {
        start_ticks_before,
        exe: proc_exe(pid),
        cmdline,
        cmdline_truncation,
        ppid: super::ebpf_exec::proc_ppid(pid as u32)
            .ok()
            .and_then(|ppid| i32::try_from(ppid).ok()),
        bears_reader_name: bears_name(pid, comm),
        start_ticks_after: process_start_time(pid),
    };
    let mut who = recent_exec::identify(pid, comm, start_ns, observed_ns, proc);
    // Gone without an exec record: a process that never exec'd runs its
    // parent's program, if the kernel saw the same file behind both.
    if who.exe.is_none() {
        let inherited =
            image.and_then(|image| inherited_image(image, who.ppid.or(image.ppid)?, start_ns));
        if let Some((ppid, exe)) = inherited {
            who.exe = Some(exe);
            who.ppid = Some(ppid);
        }
    }
    // The parent's image, while a process that can be the parent holds the PID
    // before and after the read.
    let parent_exe = who.ppid.and_then(|ppid| {
        let ticks = process_start_time(ppid)?;
        let exe = proc_exe(ppid)?;
        (recent_exec::can_be_parent(ticks, start_ns) && process_start_time(ppid) == Some(ticks))
            .then_some(exe)
    });
    Opener {
        exe: who.exe,
        start_time: recent_exec::start_ticks(pid, start_ns),
        cmdline: who.cmdline,
        cmdline_truncation: who.cmdline_truncation,
        cmdline_at_exec: who.cmdline_at_exec,
        argv_sha256: who.argv_sha256,
        ppid: who.ppid,
        parent_exe,
    }
}

/// Look the opener up in `/proc`. `process_start_time` is only reported when its
/// creation tick provably ended before the kernel timestamp of the open and is
/// unchanged after the `exe` read (PID-reuse guard, AGENTS.md process identity).
fn lookup_opener(pid: u32, observed_ns: u64) -> Opener {
    let exe = proc_exe(pid as i32);
    let start = crate::telemetry::identity::process_start_time(pid as i32);
    // SAFETY: sysconf takes no pointers and queries a constant property.
    let ticks = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).unwrap_or(0);
    let start_time = start.filter(|s| {
        trapd_detection::honeytoken::generation_before_access(*s, observed_ns, ticks)
            && crate::telemetry::identity::process_start_time(pid as i32) == Some(*s)
    });
    Opener {
        exe,
        start_time,
        ..Opener::default()
    }
}

/// Build the event. Pure apart from the supplied `Opener`.
#[allow(clippy::too_many_arguments)]
fn build_event(
    agent_id: &str,
    hostname: &str,
    ev: &RawSensitiveReadEvent,
    armed: &Armed,
    opener: Opener,
    username: String,
    suppressed_before: u64,
) -> AgentEvent {
    AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Filesystem,
        EventAction::Open,
        Severity::Info,
        EventData::FileOpen(FileOpenData {
            pid: ev.pid as i32,
            uid: ev.uid,
            gid: ev.gid,
            username,
            comm: cstr(&ev.comm),
            path: armed.path.clone(),
            flags: ev.flags,
            exe: opener.exe,
            process_start_time: opener.start_time,
            cmdline_evidence: (opener.cmdline.is_some() && opener.cmdline_at_exec)
                .then_some(crate::schema::CmdlineEvidence::Exec),
            argv_sha256: opener.argv_sha256,
            cmdline: opener.cmdline,
            truncated_fields: opener
                .cmdline_truncation
                .map(|cut| [("cmdline".to_string(), cut)].into()),
            ppid: opener.ppid,
            parent_exe: opener.parent_exe,
            sensitive_class: Some(armed.class.name().to_string()),
            suppressed_repeats: (suppressed_before > 0).then_some(suppressed_before),
        }),
    )
}

// ── Wiring ───────────────────────────────────────────────────────────────────

type InodeMap = BpfHashMap<MapData, [u64; 2], u32>;
type Index = Arc<RwLock<ArmedIndex>>;

fn enabled(cfg: &Option<Arc<RwLock<AgentConfig>>>) -> bool {
    // No live config (minimal/test wiring) keeps the compiled-in default.
    cfg.as_ref()
        .and_then(|c| c.read().ok().map(|c| c.sensitive_file_read_enabled))
        .unwrap_or(true)
}

fn apply(map: &mut InodeMap, armed: &mut BTreeMap<[u64; 2], SensitiveClass>, p: Plan) {
    for (key, class) in p.add {
        // Insert before remove-on-failure bookkeeping: only record what the
        // kernel accepted so a failed insert is retried on the next refresh.
        match map.insert(key, class, 0) {
            Ok(()) => {
                if let Some(c) = SensitiveClass::from_id(class) {
                    armed.insert(key, c);
                }
            }
            Err(e) => warn!(error = %e, "sensitive-file inode arm failed"),
        }
    }
    for key in p.remove {
        if map.remove(&key).is_ok() || !armed.contains_key(&key) {
            armed.remove(&key);
        }
    }
}

/// Take the sensitive-file maps from `bpf` and spawn the reconciler and the
/// consumer. Returns the task handles for the caller to abort on teardown.
/// Missing maps (older eBPF object) or an inactive `vfs_open` kprobe disable the
/// feature without touching the other sensors.
pub fn spawn(
    bpf: &mut Ebpf,
    kprobe_active: bool,
    cfg: Option<Arc<RwLock<AgentConfig>>>,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) -> Vec<tokio::task::AbortHandle> {
    let mut handles = Vec::new();
    crate::telemetry::coverage::update(|c| c.ebpf_sensitive_file_read = Some(false));
    if !kprobe_active {
        info!("sensitive-file read sensor inactive: vfs_open inode probe is not attached");
        return handles;
    }
    let (Some(inodes_raw), Some(ring_raw)) = (
        bpf.take_map("SENSITIVE_INODES"),
        bpf.take_map("SENSITIVE_READ_EVENTS"),
    ) else {
        info!("eBPF binary has no sensitive-file maps — sensitive-file read sensor unavailable");
        return handles;
    };
    let (Ok(mut inodes), Ok(ring)) = (InodeMap::try_from(inodes_raw), RingBuf::try_from(ring_raw))
    else {
        warn!("sensitive-file maps not usable — sensor disabled");
        return handles;
    };
    let Ok(mut ring) = AsyncFd::new(ring) else {
        warn!("sensitive-file ring buffer not pollable — sensor disabled");
        return handles;
    };
    crate::telemetry::coverage::update(|c| c.ebpf_sensitive_file_read = Some(true));
    info!("sensitive-file read sensor active");

    let index: Index = Arc::new(RwLock::new(ArmedIndex::default()));

    // Reconciler.
    {
        let index = Arc::clone(&index);
        let cfg = cfg.clone();
        handles.push(
            tokio::spawn(async move {
                let mut armed: BTreeMap<[u64; 2], SensitiveClass> = BTreeMap::new();
                let mut watcher = DirWatcher::new();
                let mut home: BTreeMap<[u64; 2], Armed> = BTreeMap::new();
                let mut home_scan: Option<tokio::task::JoinHandle<BTreeMap<[u64; 2], Armed>>> =
                    None;
                let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
                let mut settling = false;
                loop {
                    let on = enabled(&cfg);
                    // The home directories are scanned on the blocking pool
                    // and given HOME_SCAN_WAIT: one on a network filesystem
                    // that does not answer must not hold back the system
                    // stores. A scan still running is picked up by a later
                    // round; until then the last result stands.
                    let desired = if on {
                        let system = resolve(&system_candidates(Path::new("/")));
                        let scan = home_scan.get_or_insert_with(|| {
                            tokio::task::spawn_blocking(|| {
                                resolve(&home_candidates(Path::new("/")))
                            })
                        });
                        // The first round after a change is for the system
                        // stores and does not wait.
                        let wait = if settling {
                            Duration::ZERO
                        } else {
                            HOME_SCAN_WAIT
                        };
                        if let Ok(done) = tokio::time::timeout(wait, &mut *scan).await {
                            home_scan = None;
                            if let Ok(found) = done {
                                home = found;
                            }
                        }
                        merge(system, &home)
                    } else {
                        BTreeMap::new()
                    };
                    let p = plan(&armed, &desired);
                    apply(&mut inodes, &mut armed, p);
                    // Index only what the kernel actually holds, so an event is
                    // never attributed to a path that was not armed.
                    if let Ok(mut idx) = index.write() {
                        let held = desired
                            .into_iter()
                            .filter(|(k, _)| armed.contains_key(k))
                            .collect();
                        idx.replace(held, Instant::now());
                    }
                    // A change is taken over at once, because the new file is
                    // not armed until then, and again when the burst is over.
                    if std::mem::take(&mut settling) {
                        tokio::time::sleep(DEBOUNCE).await;
                        watcher.drain();
                        continue;
                    }
                    tokio::select! {
                        _ = ticker.tick() => {}
                        _ = watcher.changed() => settling = true,
                    }
                }
            })
            .abort_handle(),
        );
    }

    // Consumer.
    handles.push(
        tokio::spawn(async move {
            let agent_pid = std::process::id();
            // Index 1 is for files in home directories: whoever owns one can
            // read it as often as they like, and must not be able to use up
            // the budget of the system credential stores that way.
            let mut limiters = [ReadLimiter::new(Instant::now()), ReadLimiter::new(Instant::now())];
            let mut record_waits = WaitBudget::new(Instant::now());
            let mut summary = tokio::time::interval(SUMMARY_INTERVAL);
            summary.tick().await;
            loop {
                tokio::select! {
                    _ = summary.tick() => {
                        let now = Instant::now();
                        let (mut idle, mut global) = limiters[0].drain_idle(now);
                        let (user_idle, user_global) = limiters[1].drain_idle(now);
                        idle.extend(user_idle);
                        global += user_global;
                        if !idle.is_empty() || global > 0 {
                            let top: Vec<String> = idle
                                .iter()
                                .take(10)
                                .map(|s| format!("{} {} x{}", s.exe, s.path, s.suppressed))
                                .collect();
                            info!(
                                idle_keys = idle.len(),
                                global_budget_suppressed = global,
                                top = ?top,
                                "sensitive-file reads suppressed by rate limit (counted as rate_limit_applied)"
                            );
                        }
                    }
                    guard = ring.readable_mut() => {
                        let Ok(mut guard) = guard else {
                            warn!("sensitive-file ring buffer closed — sensor stopped");
                            crate::telemetry::coverage::update(|c| c.ebpf_sensitive_file_read = Some(false));
                            return;
                        };
                        let rb = guard.get_inner_mut();
                        let mut drained = false;
                        for _ in 0..64 {
                            let Some(item) = rb.next() else { drained = true; break; };
                            let Some(ev) = decode(&item) else {
                                metrics().event_dropped(DropReason::InternalError);
                                continue;
                            };
                            if !enabled(&cfg) || ev.pid == agent_pid {
                                // Disabled by config, or the agent's own read:
                                // intentional exclusion, not a loss.
                                continue;
                            }
                            let key = [ev.dev, ev.ino];
                            let opened_ns = wall_clock_ns(ev.observed_monotonic_ns);
                            let hit = index.read().map_or(Hit::Unknown, |index| {
                                index.lookup(&key, |armed| {
                                    // No stat in home directories: one on a
                                    // network filesystem could block here.
                                    armed.class.user_level()
                                        || opened_ns.is_none_or(|opened_ns| {
                                            still_the_file(Path::new(&armed.path), key, opened_ns)
                                        })
                                })
                            });
                            let armed = match hit {
                                Hit::File(armed) => armed,
                                // Another file, so there is no event to lose.
                                Hit::Reused => continue,
                                // The event cannot be attributed to a path.
                                // Counted, never silent.
                                Hit::Unknown => {
                                    metrics().event_dropped(DropReason::InternalError);
                                    continue;
                                }
                            };
                            // With the task's start time the opener is
                            // identified against it. Without (no kernel BTF,
                            // older eBPF object) the /proc lookup is all there
                            // is, as before.
                            let start_ns = start_ns_of(&item);
                            let image = image_of(&item);
                            drop(item);
                            let mut opener = match start_ns {
                                Some(start_ns) => identify_opener(
                                    ev.pid,
                                    &cstr(&ev.comm),
                                    start_ns,
                                    ev.observed_monotonic_ns,
                                    image,
                                ),
                                None => lookup_opener(ev.pid, ev.observed_monotonic_ns),
                            };
                            // A reader that is already exiting has no image in
                            // /proc, and the exec tracer reports on its own
                            // channel: its record of this process may be a few
                            // milliseconds behind. Look once more, within a
                            // budget so that a burst of such readers cannot
                            // hold the sensor back.
                            if let Some(start_ns) = start_ns {
                                // The same wait when the command line is not
                                // yet the one captured at the exec and the
                                // process is young enough to have a record.
                                let record_due = !opener.cmdline_at_exec
                                    && opener.argv_sha256.is_none()
                                    && ev.observed_monotonic_ns.saturating_sub(start_ns)
                                        < RECORD_EXPECTED_NS;
                                if (opener.exe.is_none() || record_due)
                                    && record_waits.take(Instant::now())
                                {
                                    tokio::time::sleep(RECORD_WAIT).await;
                                    opener = identify_opener(
                                        ev.pid,
                                        &cstr(&ev.comm),
                                        start_ns,
                                        ev.observed_monotonic_ns,
                                        image,
                                    );
                                }
                            }
                            let exe_hint = limiter_key(opener.exe.clone(), ev.uid);
                            let suppressed_before = match limiters[usize::from(armed.class.user_level())].check(&exe_hint, &armed.path, Instant::now()) {
                                Verdict::Emit { suppressed_before } => suppressed_before,
                                Verdict::Suppress => {
                                    metrics().event_dropped(DropReason::RateLimitApplied);
                                    continue;
                                }
                            };
                            let username = super::ebpf_syscalls::proc_username(ev.uid);
                            let event = build_event(&agent_id, &hostname, &ev, &armed, opener, username, suppressed_before);
                            if tx.is_closed() {
                                return;
                            }
                            crate::pipeline::try_emit(&tx, event, "sensitive_file_read");
                        }
                        if drained { guard.clear_ready(); }
                    }
                }
            }
        })
        .abort_handle(),
    );
    handles
}

/// inotify watch on the directories that hold armed files. Directories missing
/// at start are covered by the periodic refresh.
struct DirWatcher {
    fd: Option<AsyncFd<Inotify>>,
    /// Descriptors of directories where every entry is relevant.
    all_entries: Vec<inotify::WatchDescriptor>,
}

impl DirWatcher {
    fn new() -> Self {
        let fd = Inotify::init().ok().and_then(|i| {
            let mask = WatchMask::CREATE
                | WatchMask::MOVED_TO
                | WatchMask::MOVED_FROM
                | WatchMask::DELETE
                | WatchMask::CLOSE_WRITE;
            let mut all = Vec::new();
            let mut any = false;
            for (dir, every) in WATCHED_DIRS {
                if let Ok(wd) = i.watches().add(dir, mask) {
                    any = true;
                    if every {
                        all.push(wd);
                    }
                }
            }
            any.then_some((i, all))
        });
        let (fd, all_entries) = match fd {
            Some((i, all)) => (AsyncFd::new(i).ok(), all),
            None => (None, Vec::new()),
        };
        if fd.is_none() {
            warn!(
                "sensitive-file watcher unavailable — relying on the {REFRESH_INTERVAL:?} refresh"
            );
        }
        Self { fd, all_entries }
    }

    /// Resolve when a relevant entry changed; pends forever without a watcher.
    async fn changed(&mut self) {
        let all_entries = self.all_entries.clone();
        let Some(fd) = self.fd.as_mut() else {
            return std::future::pending().await;
        };
        loop {
            let Ok(mut guard) = fd.readable_mut().await else {
                return std::future::pending().await;
            };
            let mut buf = [0u8; 4096];
            let mut relevant = false;
            while let Ok(events) = guard.get_inner_mut().read_events(&mut buf) {
                let mut seen = false;
                for e in events {
                    seen = true;
                    if let Some(name) = e.name.and_then(|n| n.to_str()) {
                        relevant |= is_relevant_name(name, all_entries.contains(&e.wd));
                    }
                }
                if !seen {
                    break;
                }
            }
            guard.clear_ready();
            if relevant {
                return;
            }
        }
    }

    /// Discard events queued during the debounce delay.
    fn drain(&mut self) {
        if let Some(fd) = self.fd.as_mut() {
            let mut buf = [0u8; 4096];
            while let Ok(events) = fd.get_mut().read_events(&mut buf) {
                if events.count() == 0 {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("trapd-sens-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn touch(root: &Path, rel: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }

    #[test]
    fn candidates_expand_fixed_list() {
        let r = tmp("cand");
        for f in [
            "etc/shadow",
            "etc/sudoers.d/90-admin",
            "etc/ssh/ssh_host_ed25519_key",
            "etc/ssh/ssh_host_ed25519_key.pub",
            "etc/ssh/sshd_config",
            "root/.ssh/id_rsa",
            "root/.ssh/id_rsa.pub",
            "root/.ssh/known_hosts",
        ] {
            touch(&r, f);
        }
        let c = candidates(&r);
        let shown: Vec<&str> = c.iter().map(|c| c.display.as_str()).collect();
        assert!(shown.contains(&"/etc/shadow"));
        assert!(shown.contains(&"/etc/sudoers.d/90-admin"));
        assert!(shown.contains(&"/etc/ssh/ssh_host_ed25519_key"));
        assert!(shown.contains(&"/root/.ssh/id_rsa"));
        assert!(!shown.iter().any(|p| p.ends_with(".pub")));
        assert!(!shown.contains(&"/etc/ssh/sshd_config"));
        assert!(!shown.contains(&"/root/.ssh/known_hosts"));
        assert!(!shown.contains(&"/etc/passwd"));
        let _ = fs::remove_dir_all(r);
    }

    #[test]
    fn home_directories_add_keys_and_credential_files_in_their_own_classes() {
        let r = tmp("home");
        for f in [
            "etc/shadow",
            "root/.ssh/id_rsa",
            "root/.aws/credentials",
            "home/alice/.ssh/id_ed25519",
            "home/alice/.ssh/id_ed25519.pub",
            "home/alice/.ssh/known_hosts",
            "home/alice/.kube/config",
            "home/bob/.netrc",
            "elsewhere/.ssh/id_rsa",
        ] {
            touch(&r, f);
        }
        // A home directory that is a link is not one.
        std::os::unix::fs::symlink(r.join("elsewhere"), r.join("home/mallory")).unwrap();
        let armed = resolve(&candidates(&r));
        let mut got: Vec<(&str, SensitiveClass)> =
            armed.values().map(|a| (a.path.as_str(), a.class)).collect();
        got.sort_by_key(|(p, _)| *p);
        assert_eq!(
            got,
            vec![
                ("/etc/shadow", SensitiveClass::Shadow),
                ("/home/alice/.kube/config", SensitiveClass::UserCredential),
                (
                    "/home/alice/.ssh/id_ed25519",
                    SensitiveClass::UserSshPrivateKey
                ),
                ("/home/bob/.netrc", SensitiveClass::UserCredential),
                ("/root/.aws/credentials", SensitiveClass::UserCredential),
                ("/root/.ssh/id_rsa", SensitiveClass::SshPrivateKey),
            ]
        );
        let _ = fs::remove_dir_all(r);
    }

    #[test]
    fn a_link_in_a_home_directory_arms_nothing() {
        let r = tmp("homelink");
        for f in [
            "etc/hostname",
            "srv/keys/id_rsa",
            "srv/aws/credentials",
            "home/eve/x",
        ] {
            touch(&r, f);
        }
        fs::create_dir_all(r.join("home/eve/.ssh")).unwrap();
        // The file itself is a link, a directory on the way is a link, and the
        // key directory is a link: none may choose the armed inode.
        std::os::unix::fs::symlink(r.join("etc/hostname"), r.join("home/eve/.ssh/id_rsa")).unwrap();
        std::os::unix::fs::symlink(r.join("srv/aws"), r.join("home/eve/.aws")).unwrap();
        fs::create_dir_all(r.join("home/dan")).unwrap();
        std::os::unix::fs::symlink(r.join("srv/keys"), r.join("home/dan/.ssh")).unwrap();
        assert!(candidates(&r)
            .iter()
            .any(|c| c.display == "/home/eve/.ssh/id_rsa"));
        assert_eq!(resolve(&candidates(&r)), BTreeMap::new());

        // The system stores keep following links, as before.
        std::os::unix::fs::symlink(r.join("etc/hostname"), r.join("etc/shadow")).unwrap();
        let armed = resolve(&candidates(&r));
        assert_eq!(armed.len(), 1);
        assert_eq!(armed.values().next().unwrap().path, "/etc/shadow");
        let _ = fs::remove_dir_all(r);
    }

    #[test]
    fn system_stores_come_before_home_files_and_keys_per_home_are_capped() {
        let r = tmp("homecap");
        touch(&r, "etc/shadow");
        for i in 0..(MAX_HOME_KEYS + 5) {
            touch(&r, &format!("home/alice/.ssh/id_k{i:02}"));
        }
        let c = candidates(&r);
        let keys = c
            .iter()
            .filter(|c| c.class == SensitiveClass::UserSshPrivateKey)
            .count();
        assert_eq!(keys, MAX_HOME_KEYS);
        let first_user = c.iter().position(|c| c.class.user_level()).unwrap();
        assert!(c[first_user..].iter().all(|c| c.class.user_level()));
        assert!(c[..first_user].iter().any(|c| c.display == "/etc/shadow"));
        for class in [
            SensitiveClass::UserSshPrivateKey,
            SensitiveClass::UserCredential,
        ] {
            assert_eq!(SensitiveClass::from_id(class as u32), Some(class));
        }
        assert!(!SensitiveClass::SshPrivateKey.user_level());
        // The two halves the reconciler resolves separately add up to the list.
        assert!(system_candidates(&r).iter().all(|c| !c.class.user_level()));
        assert!(home_candidates(&r).iter().all(|c| c.class.user_level()));
        let merged = merge(
            resolve(&system_candidates(&r)),
            &resolve(&home_candidates(&r)),
        );
        assert_eq!(merged, resolve(&c));
        let _ = fs::remove_dir_all(r);
    }

    #[test]
    fn resolve_skips_missing_and_non_regular_and_follows_replacement() {
        let r = tmp("res");
        touch(&r, "etc/shadow");
        fs::create_dir_all(r.join("etc/gshadow")).unwrap(); // directory: not armed
        let first = resolve(&candidates(&r));
        assert_eq!(first.len(), 1);
        let (k1, a1) = first.iter().next().unwrap();
        assert_eq!(a1.path, "/etc/shadow");
        assert_eq!(a1.class, SensitiveClass::Shadow);

        // passwd-style replacement: new file renamed over the old one.
        fs::write(r.join("etc/nshadow"), b"y").unwrap();
        fs::rename(r.join("etc/nshadow"), r.join("etc/shadow")).unwrap();
        let second = resolve(&candidates(&r));
        let k2 = second.keys().next().unwrap();
        assert_ne!(k1, k2, "replacement must yield a new inode key");

        let cur: BTreeMap<_, _> = first.iter().map(|(k, a)| (*k, a.class)).collect();
        let p = plan(&cur, &second);
        assert_eq!(p.add, vec![(*k2, SensitiveClass::Shadow as u32)]);
        assert_eq!(p.remove, vec![*k1]);
        let _ = fs::remove_dir_all(r);
    }

    fn key_of(path: &Path) -> ([u64; 2], i128) {
        let m = fs::metadata(path).unwrap();
        (
            super::super::honeytoken_layout::inode_key(m.dev(), m.ino()),
            i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
        )
    }

    /// `useradd` renames a new file over `/etc/shadow`; the next file written
    /// gets the old inode number while it is still armed.
    #[test]
    fn an_inode_that_was_handed_on_is_no_read_of_the_old_file() {
        const MS: i128 = 1_000_000;
        let r = tmp("reuse");
        touch(&r, "etc/shadow");
        let path = r.join("etc/shadow");
        let (old, _) = key_of(&path);
        touch(&r, "etc/shadow+");
        fs::rename(r.join("etc/shadow+"), &path).unwrap();
        let (new, replaced) = key_of(&path);
        assert_ne!(old, new);

        assert!(!still_the_file(&path, old, replaced + 30 * MS));
        // Read before the replacement, or too close to it to tell.
        assert!(still_the_file(&path, old, replaced - 5 * MS));
        assert!(still_the_file(&path, old, replaced + 5 * MS));
        // The current file, whenever it was opened.
        assert!(still_the_file(&path, new, replaced + 30 * MS));
        // Moved away: whoever holds the inode may be reading the hashes.
        fs::remove_file(&path).unwrap();
        assert!(still_the_file(&path, old, replaced + 30 * MS));
        let _ = fs::remove_dir_all(r);
    }

    #[test]
    fn a_replaced_file_stays_attributable_until_its_hits_are_read() {
        let file = |path: &str, class| Armed {
            path: path.to_string(),
            class,
        };
        let shadow = file("/etc/shadow", SensitiveClass::Shadow);
        let gshadow = file("/etc/gshadow", SensitiveClass::Gshadow);
        let start = Instant::now();
        let mut index = ArmedIndex::default();
        index.replace([([1, 10], shadow.clone())].into(), start);
        index.replace([([1, 11], shadow.clone())].into(), start);
        assert_eq!(index.lookup(&[1, 10], |_| true), Hit::File(shadow.clone()));
        assert_eq!(index.lookup(&[1, 10], |_| false), Hit::Reused);
        assert_eq!(index.lookup(&[1, 12], |_| true), Hit::Unknown);

        // The number went to another armed file: both readings are tried.
        index.replace(
            [([1, 11], shadow.clone()), ([1, 10], gshadow.clone())].into(),
            start,
        );
        assert_eq!(index.lookup(&[1, 10], |_| true), Hit::File(gshadow));
        assert_eq!(
            index.lookup(&[1, 10], |a| a.class == SensitiveClass::Shadow),
            Hit::File(shadow.clone())
        );

        index.replace([([1, 11], shadow)].into(), start + RETIRED_FOR * 2);
        index.replace(BTreeMap::new(), start + RETIRED_FOR * 4);
        assert_eq!(index.lookup(&[1, 10], |_| true), Hit::Unknown);
    }

    #[test]
    fn a_kernel_timestamp_becomes_wall_clock_time() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let opened = wall_clock_ns(crate::telemetry::identity::monotonic_ns()).unwrap();
        let apart = opened - i128::try_from(now.as_nanos()).unwrap();
        assert!((0..1_000_000_000).contains(&apart), "{apart}");
    }

    #[test]
    fn plan_is_noop_when_unchanged_and_clears_when_disabled() {
        let key = [1, 2];
        let armed = Armed {
            path: "/etc/shadow".into(),
            class: SensitiveClass::Shadow,
        };
        let desired = BTreeMap::from([(key, armed)]);
        let cur = BTreeMap::from([(key, SensitiveClass::Shadow)]);
        assert_eq!(plan(&cur, &desired), Plan::default());
        let p = plan(&cur, &BTreeMap::new());
        assert_eq!(p.remove, vec![key]);
        assert!(p.add.is_empty());
        // class change on same inode: re-added, not removed
        let cur2 = BTreeMap::from([(key, SensitiveClass::Gshadow)]);
        let p = plan(&cur2, &desired);
        assert_eq!(p.add.len(), 1);
        assert!(p.remove.is_empty());
    }

    #[test]
    fn relevant_names() {
        assert!(is_relevant_name("shadow", false));
        assert!(is_relevant_name("ssh_host_rsa_key", false));
        assert!(is_relevant_name("id_ed25519", false));
        assert!(!is_relevant_name("id_ed25519.pub", false));
        assert!(!is_relevant_name("hosts", false));
        assert!(is_relevant_name("anything", true));
    }

    #[test]
    fn f56_unresolved_openers_share_one_key_per_uid() {
        assert_eq!(limiter_key(None, 1000), limiter_key(None, 1000));
        assert_ne!(limiter_key(None, 1000), limiter_key(None, 0));
        assert_eq!(
            limiter_key(Some("/usr/sbin/unix_chkpwd".into()), 7),
            "/usr/sbin/unix_chkpwd"
        );
        // Distinct comms of exited openers can no longer exhaust the global
        // budget: one uid gets KEY_BURST events, then is suppressed.
        let t0 = Instant::now();
        let mut l = ReadLimiter::new(t0);
        let emitted = (0..GLOBAL_BURST)
            .filter(|_| {
                matches!(
                    l.check(&limiter_key(None, 1000), "/etc/shadow", t0),
                    Verdict::Emit { .. }
                )
            })
            .count();
        assert_eq!(emitted, KEY_BURST as usize);
        assert!(matches!(
            l.check("/usr/bin/sudo", "/etc/shadow", t0),
            Verdict::Emit { .. }
        ));
    }

    #[test]
    fn limiter_bursts_then_suppresses_and_reports_count() {
        let t0 = Instant::now();
        let mut l = ReadLimiter::new(t0);
        for _ in 0..KEY_BURST {
            assert_eq!(
                l.check("/usr/sbin/sshd", "/etc/shadow", t0),
                Verdict::Emit {
                    suppressed_before: 0
                }
            );
        }
        assert_eq!(
            l.check("/usr/sbin/sshd", "/etc/shadow", t0),
            Verdict::Suppress
        );
        assert_eq!(
            l.check("/usr/sbin/sshd", "/etc/shadow", t0),
            Verdict::Suppress
        );
        // a different exe is not affected
        assert_eq!(
            l.check("/usr/bin/cat", "/etc/shadow", t0),
            Verdict::Emit {
                suppressed_before: 0
            }
        );
        // next window: count is carried by the next emitted event
        let t1 = t0 + LIMIT_WINDOW + Duration::from_secs(1);
        assert_eq!(
            l.check("/usr/sbin/sshd", "/etc/shadow", t1),
            Verdict::Emit {
                suppressed_before: 2
            }
        );
    }

    #[test]
    fn limiter_global_budget_and_idle_summary() {
        let t0 = Instant::now();
        let mut l = ReadLimiter::new(t0);
        let mut emitted = 0;
        for i in 0..(GLOBAL_BURST + 10) {
            if matches!(
                l.check(&format!("/bin/p{i}"), "/etc/shadow", t0),
                Verdict::Emit { .. }
            ) {
                emitted += 1;
            }
        }
        assert_eq!(emitted, GLOBAL_BURST);
        // idle key with unreported suppressions is summarised, then forgotten
        for _ in 0..(KEY_BURST + 2) {
            l.check("/bin/loop", "/etc/gshadow", t0 + LIMIT_WINDOW);
        }
        let (idle, global) = l.drain_idle(t0 + LIMIT_WINDOW * 3);
        assert_eq!(global, 10);
        assert!(idle
            .iter()
            .any(|s| s.exe == "/bin/loop" && s.suppressed == 2));
        let (idle, global) = l.drain_idle(t0 + LIMIT_WINDOW * 4);
        assert!(idle.is_empty());
        assert_eq!(global, 0);
    }

    #[test]
    fn decode_rejects_short_and_implausible() {
        assert!(decode(&[0u8; 8]).is_none());
        assert!(decode(&[0u8; std::mem::size_of::<RawSensitiveReadEvent>()]).is_none());
        assert_eq!(std::mem::size_of::<RawSensitiveReadEvent>(), 64);
    }

    #[test]
    fn waits_for_an_exec_record_are_budgeted_per_second() {
        let t0 = Instant::now();
        let mut budget = WaitBudget::new(t0);
        for _ in 0..RECORD_WAITS_PER_SECOND {
            assert!(budget.take(t0));
        }
        assert!(!budget.take(t0 + Duration::from_millis(999)));
        assert!(budget.take(t0 + Duration::from_secs(1)));
    }

    #[test]
    fn the_program_file_is_read_from_the_record_tail() {
        let fixed = std::mem::size_of::<RawSensitiveReadEvent>();
        let mut bytes = vec![0u8; fixed + 8];
        // The record of an eBPF object that ends at the start time.
        assert_eq!(image_of(&bytes), None);
        for word in [(8_u64 << 20) | 2, 4242, 629] {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        let image = image_of(&bytes).expect("device, inode and parent");
        assert_eq!((image.ino, image.ppid), (4242, Some(629)));
        // Device 8:2 as stat reports it.
        assert!(is_image(image, libc::makedev(8, 2), 4242));
        assert!(!is_image(image, libc::makedev(8, 3), 4242));
        assert!(!is_image(image, libc::makedev(8, 2), 4243));
        // No inode: the kernel side could not read the file.
        bytes[fixed + 16..fixed + 24].copy_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(image_of(&bytes), None);
    }

    #[test]
    fn a_gone_opener_is_named_through_a_parent_that_runs_the_same_file() {
        use std::os::unix::fs::MetadataExt;
        // This test process stands in for the parent.
        let me = std::process::id() as i32;
        let file = std::fs::metadata("/proc/self/exe").unwrap();
        let (major, minor) = (libc::major(file.dev()), libc::minor(file.dev()));
        let image = KernelImage {
            dev: u64::from(major) << 20 | u64::from(minor),
            ino: file.ino(),
            ppid: Some(me),
        };
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        // btrfs and overlayfs report another device in stat: nothing to check there.
        if std::fs::metadata(&exe).map(|m| m.dev()).ok() != Some(file.dev()) {
            return;
        }
        let later = u64::MAX;
        assert_eq!(
            inherited_image(image, me, later),
            Some((me, exe.to_string_lossy().into_owned()))
        );
        // Another file behind the parent: not its program.
        let other = KernelImage {
            ino: image.ino + 1,
            ..image
        };
        assert_eq!(inherited_image(other, me, later), None);
        // A "parent" that started after the opener cannot be its parent.
        assert_eq!(inherited_image(image, me, 1), None);
        // Nobody holds the PID.
        assert_eq!(inherited_image(image, i32::MAX, later), None);
    }

    #[test]
    fn the_start_time_is_read_from_the_record_tail() {
        let fixed = std::mem::size_of::<RawSensitiveReadEvent>();
        let mut bytes = vec![0u8; fixed];
        // The shorter record of an older eBPF object.
        assert_eq!(start_ns_of(&bytes), None);
        bytes.extend_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(start_ns_of(&bytes), None);
        bytes.truncate(fixed);
        bytes.extend_from_slice(&9_000_000_123_u64.to_ne_bytes());
        assert_eq!(start_ns_of(&bytes), Some(9_000_000_123));
    }

    #[test]
    fn an_opener_without_proven_facts_adds_no_fields() {
        let ev = RawSensitiveReadEvent {
            pid: 42,
            uid: 0,
            gid: 0,
            class_id: 1,
            flags: 0,
            dev: 1,
            ino: 2,
            observed_monotonic_ns: 5,
            comm: [0u8; COMM_LEN],
        };
        let armed = Armed {
            path: "/etc/shadow".into(),
            class: SensitiveClass::Shadow,
        };
        let e = build_event("a", "h", &ev, &armed, Opener::default(), "root".into(), 0);
        let v = serde_json::to_value(&e).unwrap();
        for key in [
            "exe",
            "cmdline",
            "cmdline_evidence",
            "truncated_fields",
            "ppid",
            "parent_exe",
            "process_start_time",
        ] {
            assert!(v["data"].get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn event_shape() {
        let mut comm = [0u8; COMM_LEN];
        comm[..3].copy_from_slice(b"cat");
        let ev = RawSensitiveReadEvent {
            pid: 42,
            uid: 1000,
            gid: 1000,
            class_id: 1,
            flags: 0,
            dev: 1,
            ino: 2,
            observed_monotonic_ns: 5,
            comm,
        };
        let armed = Armed {
            path: "/etc/shadow".into(),
            class: SensitiveClass::Shadow,
        };
        let e = build_event(
            "a",
            "h",
            &ev,
            &armed,
            Opener {
                exe: Some("/usr/bin/cat".into()),
                start_time: Some(77),
                cmdline: Some("cat /etc/shadow".into()),
                cmdline_truncation: Some(crate::schema::Truncation::new(90_000, 15)),
                cmdline_at_exec: true,
                argv_sha256: Some("ab".into()),
                ppid: Some(7),
                parent_exe: Some("/usr/bin/bash".into()),
            },
            "alice".into(),
            4,
        );
        assert!(matches!(e.class, EventClass::Filesystem));
        assert!(matches!(e.action, EventAction::Open));
        let v = serde_json::to_value(&e).unwrap();
        let d = &v["data"];
        assert_eq!(d["path"], "/etc/shadow");
        assert_eq!(d["pid"], 42);
        assert_eq!(d["process_start_time"], 77);
        assert_eq!(d["exe"], "/usr/bin/cat");
        assert_eq!(d["cmdline"], "cat /etc/shadow");
        assert_eq!(d["cmdline_evidence"], "exec");
        assert_eq!(d["argv_sha256"], "ab");
        assert_eq!(d["truncated_fields"]["cmdline"]["original_length"], 90_000);
        assert_eq!(d["truncated_fields"]["cmdline"]["captured_length"], 15);
        assert_eq!(d["ppid"], 7);
        assert_eq!(d["parent_exe"], "/usr/bin/bash");
        assert_eq!(d["comm"], "cat");
        assert_eq!(d["sensitive_class"], "shadow");
        assert_eq!(d["suppressed_repeats"], 4);
        assert_eq!(d["flags"], 0);
    }
}
