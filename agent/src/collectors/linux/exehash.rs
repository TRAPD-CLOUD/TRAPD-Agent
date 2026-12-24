//! Shared executable hashing — one cached, size-capped SHA256 implementation.
//!
//! Every exec is hashed once, at the point of collection, and the digest then
//! flows into the event (`exe_sha256`), the IOC hash-match in the detection
//! engine, and the IOA process-tree lineage.  Centralising it here means the
//! hot path hashes a given binary at most once per file identity and timestamps — repeated
//! execs of `bash`, `python`, … are cache hits — and never twice across the
//! exec tracer and the `/proc` poller.
//!
//! Bounds, so a busy host can never be stalled or grown without limit:
//!   * only absolute, regular files are hashed (memfd / `(deleted)` → `None`);
//!   * files larger than [`MAX_HASH_BYTES`] are skipped;
//!   * the cache is keyed by file identity `(dev, inode)` and validated against
//!     size and nanosecond change times; it is cleared wholesale at a cap;
//!   * cache misses of unprivileged uids share a per-uid byte budget
//!     ([`UID_HASH_BUDGET`] per [`UID_HASH_WINDOW`]), so one user cannot keep
//!     the exec path busy re-hashing large files;
//!   * running processes are hashed through `/proc/<pid>/exe`, the image the
//!     kernel actually executes, not a path string from the event.
//!
//! Disable entirely with `TRAPD_EXEC_HASH=off`.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::{Mutex, OnceLock};

/// Executables larger than this are not hashed (cost bound).
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Cap on the cache before it is cleared wholesale.
const CACHE_CAP: usize = 8_192;
/// Bytes of cache-miss hashing one non-root uid may cause per window.
const UID_HASH_BUDGET: u64 = 256 * 1024 * 1024;
const UID_HASH_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
/// Cap on tracked uids before the budget table is reset.
const UID_BUDGET_CAP: usize = 4_096;

struct Cache {
    enabled: bool,
    entries: HashMap<(u64, u64), (FileStamp, String)>,
    budgets: HashMap<u32, (std::time::Instant, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            inode: meta.ino(),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let enabled = !std::env::var("TRAPD_EXEC_HASH")
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(false);
        Mutex::new(Cache {
            enabled,
            entries: HashMap::new(),
            budgets: HashMap::new(),
        })
    })
}

/// Charge `bytes` of hashing to `uid`. Root is never throttled (root can stop
/// the agent anyway); every other uid gets [`UID_HASH_BUDGET`] per window.
fn charge_uid(budgets: &mut HashMap<u32, (std::time::Instant, u64)>, uid: u32, bytes: u64) -> bool {
    if uid == 0 {
        return true;
    }
    let now = std::time::Instant::now();
    if budgets.len() >= UID_BUDGET_CAP && !budgets.contains_key(&uid) {
        budgets.retain(|_, (start, _)| now.duration_since(*start) < UID_HASH_WINDOW);
        if budgets.len() >= UID_BUDGET_CAP {
            return false;
        }
    }
    let entry = budgets.entry(uid).or_insert((now, 0));
    if now.duration_since(entry.0) >= UID_HASH_WINDOW {
        *entry = (now, 0);
    }
    if entry.1.saturating_add(bytes) > UID_HASH_BUDGET {
        return false;
    }
    entry.1 += bytes;
    true
}

/// Refuse anything that is not a regular file before it is opened: opening a
/// TTY, FIFO or device as root has side effects (controlling terminal,
/// blocking, rewinding a tape).
fn open_regular(path: &str) -> Option<std::fs::File> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

/// SHA256 the executable at `path`, hex-encoded.  Returns `None` when hashing is
/// disabled, the path is not an absolute regular file, it exceeds
/// [`MAX_HASH_BYTES`], or the read fails.  Cached by opened-file identity and nanosecond change times.
#[cfg(test)]
pub fn hash_executable(path: &str) -> Option<String> {
    if !is_hashable_path(path) {
        return None;
    }
    hash_file(open_regular(path)?, false, None)
}

/// [`hash_executable`] with cache misses charged to `uid`'s hashing budget.
/// Used for exec paths that come straight from an event (pre-exec records),
/// where no running image exists to hash through `/proc/<pid>/exe`.
pub fn hash_path_for_uid(path: &str, uid: u32) -> Option<String> {
    if !is_hashable_path(path) {
        return None;
    }
    hash_file(open_regular(path)?, false, Some(uid))
}

/// Prevention still evaluates configured hash rules when telemetry image
/// hashing is disabled. It shares the same bounded reader and identity cache.
pub(crate) fn hash_for_policy(path: &str) -> Option<String> {
    if !is_hashable_path(path) {
        return None;
    }
    hash_file(open_regular(path)?, true, None)
}

/// SHA256 of the image process `pid` is running, read through the
/// `/proc/<pid>/exe` magic link. This is the file the kernel executes: it is
/// correct for relative exec paths, `fexecve`/`/dev/fd/N`, memfd images and
/// processes in other mount namespaces (containers), where a path string would
/// resolve to a different (host) file. `expected_start` guards against PID
/// reuse between the event and the open. Cache misses are charged to `uid`.
pub fn hash_process_image(pid: u32, expected_start: Option<u64>, uid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/{pid}/exe"))
        .ok()?;
    if let Some(expected) = expected_start {
        if crate::telemetry::identity::process_start_time(pid as i32) != Some(expected) {
            return None;
        }
    }
    hash_file(file, false, Some(uid))
}

/// SHA256 of the file an already exited process was started from, for a caller
/// that knows `path` named it below `root` (empty for the agent's own root, or
/// `/proc/<pid>/root` of another mount namespace). `exec_ns` is
/// the kernel's monotonic time of the exec: a file created, replaced, renamed
/// or changed since then has a later change time (which no user can set back)
/// and is refused, because it may not be the one that ran.
pub fn hash_exited_image(root: &str, path: &str, exec_ns: u64, uid: u32) -> Option<String> {
    if exec_ns == 0 || !is_hashable_path(path) {
        return None;
    }
    let file = open_regular(&format!("{root}{path}"))?;
    let meta = file.metadata().ok()?;
    let ago = crate::telemetry::identity::monotonic_ns().checked_sub(exec_ns)?;
    let exec_at = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_nanos(ago))?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let changed = u64::try_from(meta.ctime()).ok()?;
    let changed_nsec = u32::try_from(meta.ctime_nsec()).ok()?;
    if std::time::Duration::new(changed, changed_nsec) > exec_at {
        return None;
    }
    hash_file(file, false, Some(uid))
}

/// SHA256 of the image `pid` runs, for a decision about that process: also when
/// telemetry hashing is off, and never refused by a hashing budget.
pub(crate) fn hash_image_for_policy(pid: i32) -> Option<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/{pid}/exe"))
        .ok()?;
    hash_file(file, true, None)
}

fn is_hashable_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains("(deleted)")
        && !path.starts_with("/dev/")
        && !path.starts_with("/proc/")
}

fn hash_file(mut file: std::fs::File, for_policy: bool, uid: Option<u32>) -> Option<String> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_HASH_BYTES {
        return None;
    }
    let stamp = FileStamp::from_metadata(&meta);
    let key = (stamp.dev, stamp.inode);
    let mut guard = cache().lock().ok()?;
    if !for_policy && !guard.enabled {
        return None;
    }
    if let Some((cached_stamp, hash)) = guard.entries.get(&key) {
        if *cached_stamp == stamp {
            return Some(hash.clone());
        }
    }
    if let Some(uid) = uid {
        if !charge_uid(&mut guard.budgets, uid, meta.len()) {
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            return None;
        }
    }
    drop(guard);
    let mut limited = (&mut file).take(MAX_HASH_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut count = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = limited.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > MAX_HASH_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    // A concurrent edit is not a trustworthy image identity and must not
    // enter the cache. The opened handle also pins identity across rename.
    if FileStamp::from_metadata(&file.metadata().ok()?) != stamp {
        return None;
    }
    let hash = hex::encode(hasher.finalize());
    if let Ok(mut guard) = cache().lock() {
        if guard.entries.len() >= CACHE_CAP {
            guard.entries.clear();
        }
        guard.entries.insert(key, (stamp, hash.clone()));
    }
    Some(hash)
}

/// Uncached SHA256 (hex) of an arbitrary file's contents.  Used by the FIM
/// collector, which keeps its own on-disk baseline and must not pollute (or be
/// served stale data by) the exec-hash cache.  Returns `None` on read error.
pub fn sha256_file(path: &std::path::Path) -> Option<String> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let stamp = FileStamp::from_metadata(&metadata);
    // Hash arbitrary stable files without buffering them. Growth while reading
    // cannot turn a scan into an unending stream.
    let mut limited = (&mut file).take(metadata.len().saturating_add(1));
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = limited.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        if bytes > metadata.len() {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    if bytes != metadata.len() || FileStamp::from_metadata(&file.metadata().ok()?) != stamp {
        return None;
    }

    Some(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn replacing_executable_with_same_mtime_invalidates_cache() {
        let mut original = tempfile_in_tmp("trapd_cache_identity");
        original.write_all(b"good").unwrap();
        let path = original.path_str();
        let mtime = original.metadata().unwrap().modified().unwrap();
        let first = hash_executable(&path).unwrap();
        let mut replacement = tempfile_in_tmp("trapd_cache_replacement");
        replacement.write_all(b"evil").unwrap();
        replacement
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        std::fs::rename(replacement.path_str(), &path).unwrap();
        let second = hash_executable(&path).unwrap();
        assert_ne!(
            first, second,
            "same timestamp must not hide a replaced executable"
        );
    }

    #[test]
    fn hashes_a_real_file_and_caches_it() {
        let mut f = tempfile_in_tmp("trapd_exehash_test");
        f.write_all(b"hello trapd").unwrap();
        let path = f.path_str();

        let h1 = hash_executable(&path).expect("a regular file should hash");
        assert_eq!(h1.len(), 64, "SHA256 hex is 64 chars");
        // Second call hits the cache and returns the same digest.
        let h2 = hash_executable(&path).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn an_exited_image_is_hashed_only_when_unchanged_since_the_exec() {
        let mut f = tempfile_in_tmp("trapd_exited_image");
        f.write_all(b"short lived").unwrap();
        let path = f.path_str();
        // Change times come from a coarse clock; stay clear of its tick.
        let pause = || std::thread::sleep(std::time::Duration::from_millis(30));
        pause();
        let exec_ns = crate::telemetry::identity::monotonic_ns();
        assert_eq!(
            hash_exited_image("", &path, exec_ns, 0),
            hash_executable(&path),
            "unchanged since the exec"
        );
        assert_eq!(
            hash_exited_image("", &path, 0, 0),
            None,
            "unknown exec time"
        );
        assert_eq!(hash_exited_image("", "relative", exec_ns, 0), None);

        // The content put there afterwards did not run, even with an old mtime.
        pause();
        let mtime = f.metadata().unwrap().modified().unwrap();
        f.write_all(b" changed").unwrap();
        f.set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        assert_eq!(
            hash_exited_image("", &path, exec_ns, 0),
            None,
            "written since"
        );

        let mut other = tempfile_in_tmp("trapd_exited_other");
        other.write_all(b"other").unwrap();
        pause();
        let exec_ns = crate::telemetry::identity::monotonic_ns();
        pause();
        std::fs::rename(other.path_str(), &path).unwrap();
        assert_eq!(
            hash_exited_image("", &path, exec_ns, 0),
            None,
            "replaced since"
        );
    }

    #[test]
    fn rejects_non_absolute_and_memfd() {
        assert!(hash_executable("").is_none());
        assert!(hash_executable("relative/path").is_none());
        assert!(hash_executable("memfd:payload").is_none());
        assert!(hash_executable("/tmp/x (deleted)").is_none());
        assert!(hash_executable("/nonexistent/trapd/xyz").is_none());
    }

    #[test]
    fn f17_never_opens_ttys_or_devices() {
        assert!(hash_executable("/dev/null").is_none());
        assert!(hash_executable("/dev/tty").is_none());
        assert!(hash_executable("/proc/self/exe").is_none());
        // A FIFO is refused before open (an O_RDONLY open would block).
        let path = format!("/tmp/trapd_exehash_fifo_{}", std::process::id());
        let c = std::ffi::CString::new(path.clone()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(hash_executable(&path).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn f5_f108_hashes_the_running_image_through_proc() {
        // The test binary itself may exceed MAX_HASH_BYTES; use a small child.
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let start = crate::telemetry::identity::process_start_time(pid as i32);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        let via_proc = hash_process_image(pid, start, 0);
        // A start time that does not match (PID reuse) is refused.
        let reused = hash_process_image(pid, Some(start.unwrap() + 1), 0);
        let _ = child.kill();
        let _ = child.wait();
        assert!(via_proc.is_some(), "running image hashes");
        assert_eq!(via_proc, sha256_file(&exe));
        assert!(reused.is_none());
    }

    #[test]
    fn f32_unprivileged_uid_budget_is_bounded() {
        let mut b = HashMap::new();
        assert!(charge_uid(&mut b, 1000, UID_HASH_BUDGET));
        assert!(!charge_uid(&mut b, 1000, 1));
        assert!(charge_uid(&mut b, 1001, 1), "budgets are per uid");
        assert!(charge_uid(&mut b, 0, u64::MAX), "root is not throttled");
    }

    // Minimal temp-file helper to avoid pulling in a dev-dependency.
    struct TmpFile {
        path: String,
        file: std::fs::File,
    }
    impl TmpFile {
        fn path_str(&self) -> String {
            self.path.clone()
        }
    }
    impl std::ops::Deref for TmpFile {
        type Target = std::fs::File;
        fn deref(&self) -> &std::fs::File {
            &self.file
        }
    }
    impl std::ops::DerefMut for TmpFile {
        fn deref_mut(&mut self) -> &mut std::fs::File {
            &mut self.file
        }
    }
    impl Drop for TmpFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
    fn tempfile_in_tmp(prefix: &str) -> TmpFile {
        let path = format!(
            "/tmp/{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let file = std::fs::File::create(&path).unwrap();
        TmpFile { path, file }
    }
}
