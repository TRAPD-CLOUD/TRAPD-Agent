//! Executable-image hashing shared by the Windows process collectors
//! (polling and ETW).
//!
//! One streaming implementation with one process-wide cache, so both
//! collectors hash an unchanged image once and agree on the outcome. Hashing is
//! synchronous file IO: callers on an async worker must run [`hash_image`] via
//! `tokio::task::spawn_blocking`.
//!
//! The outcome is explicit ([`HashOutcome`]): an image that was too large or
//! could not be read is reported as such through the existing
//! `enrichment_errors["exe_sha256"]` marker instead of silently producing no
//! hash, so IOC matching gaps are visible and countable.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use super::EnrichmentError;

/// Largest image that is hashed. Electron/Chromium-based applications ship
/// 150-250 MB binaries that IOC matching must still cover; beyond this a
/// single hash would hold a blocking thread for many seconds.
pub const MAX_IMAGE_HASH_BYTES: u64 = 256 * 1024 * 1024;

/// Streaming read size.
const CHUNK: usize = 64 * 1024;

/// Upper bound on cached entries before the cache is reset.
const MAX_CACHE_ENTRIES: usize = 4096;

/// Result of hashing one executable image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashOutcome {
    /// `sha256:<hex>`.
    Hashed(String),
    /// Not a regular file, or larger than [`MAX_IMAGE_HASH_BYTES`].
    TooLarge,
    /// Missing, locked or otherwise unreadable.
    Unreadable(EnrichmentError),
    /// No image path was available.
    NoPath,
}

impl HashOutcome {
    /// The digest, when one was computed.
    pub fn digest(&self) -> Option<&str> {
        match self {
            HashOutcome::Hashed(h) => Some(h),
            _ => None,
        }
    }

    /// Cause to record under `enrichment_errors["exe_sha256"]`. `NoPath` is
    /// already reported through the `exe` field, so it adds nothing here.
    /// `TooLarge` maps to `unsupported` (the image is outside what this agent
    /// hashes) so the wire vocabulary stays unchanged.
    pub fn failure(&self) -> Option<EnrichmentError> {
        match self {
            HashOutcome::Hashed(_) | HashOutcome::NoPath => None,
            HashOutcome::TooLarge => Some(EnrichmentError::Unsupported),
            HashOutcome::Unreadable(cause) => Some(*cause),
        }
    }
}

fn classify_io(err: &std::io::Error) -> EnrichmentError {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => EnrichmentError::PermissionDenied,
        std::io::ErrorKind::NotFound => EnrichmentError::ProcessExited,
        _ => EnrichmentError::IoError,
    }
}

/// Hash `reader` in [`CHUNK`]-sized reads; `None` when it yields more than
/// `max` bytes (a file that grew after the size check).
pub(crate) fn stream_sha256<R: Read>(reader: R, max: u64) -> std::io::Result<Option<String>> {
    let mut reader = reader.take(max.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(format!("sha256:{}", hex::encode(hasher.finalize()))))
}

/// Identity of an opened file, taken from its handle: size, modification and
/// change time plus the file's own identity (volume + file index on Windows,
/// device + inode on Unix). Path, size and mtime alone can be replayed by the
/// file's owner (rewrite in place, restore the mtime).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    volume: u64,
    file: u64,
    changed: i64,
}

#[cfg(unix)]
fn stamp_of(file: &std::fs::File) -> std::io::Result<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(Stamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        volume: meta.dev(),
        file: meta.ino(),
        changed: meta.ctime().saturating_mul(1_000_000_000) + meta.ctime_nsec(),
    })
}

#[cfg(windows)]
fn stamp_of(file: &std::fs::File) -> std::io::Result<Stamp> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO,
    };
    let meta = file.metadata()?;
    let handle = file.as_raw_handle() as _;
    // SAFETY: `handle` is a valid open file handle owned by `file` for the
    // duration of both calls; the out-structs are plain data of the size given.
    let (by_handle, basic) = unsafe {
        let mut by_handle: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(handle, &mut by_handle) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&mut basic as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        (by_handle, basic)
    };
    Ok(Stamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        volume: u64::from(by_handle.dwVolumeSerialNumber),
        file: (u64::from(by_handle.nFileIndexHigh) << 32) | u64::from(by_handle.nFileIndexLow),
        changed: basic.ChangeTime,
    })
}

#[cfg(not(any(unix, windows)))]
fn stamp_of(file: &std::fs::File) -> std::io::Result<Stamp> {
    let meta = file.metadata()?;
    Ok(Stamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        volume: 0,
        file: 0,
        changed: 0,
    })
}

fn open_image(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        // A path can be a FIFO or TTY. Preserve ordinary executable symlinks
        // while avoiding a blocking FIFO open or acquiring a terminal.
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    opts.open(path)
}

#[derive(Default)]
struct Cache(HashMap<PathBuf, (Stamp, HashOutcome)>);

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Cache::default()))
}

/// Hash the image at `path`, cached per path and opened-file identity (file
/// id, size, modification and change time). Blocking.
///
/// The file is opened once; its identity, the cache lookup and the hash all
/// refer to that handle, and a result is cached only when the identity is
/// unchanged after hashing. `Unreadable` results are not cached: a transient
/// lock must not hide the image for good. The lock is not held while hashing.
pub fn hash_image(path: &Path) -> HashOutcome {
    hash_image_with(path, MAX_IMAGE_HASH_BYTES, None, cache())
}

/// Hash the image of a process that started earlier, also if it is gone by now.
/// Nothing ties the path to that process any more (an updater renames the
/// running file and puts another in its place), so the file counts only when it
/// has not changed since `start`, the creation FILETIME; a file moved to the
/// path changes as well.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn hash_image_unchanged_since(path: &Path, start: u64) -> HashOutcome {
    let start = i64::try_from(start).unwrap_or(0);
    hash_image_with(path, MAX_IMAGE_HASH_BYTES, Some(start), cache())
}

/// `not_after` has the unit of [`Stamp::changed`].
fn hash_image_with(
    path: &Path,
    max: u64,
    not_after: Option<i64>,
    cache: &Mutex<Cache>,
) -> HashOutcome {
    if path.as_os_str().is_empty() {
        return HashOutcome::NoPath;
    }
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return HashOutcome::Unreadable(classify_io(&e)),
    };
    // Refuse non-regular files before opening them.
    if !meta.is_file() {
        return HashOutcome::TooLarge;
    }
    let file = match open_image(path) {
        Ok(f) => f,
        Err(e) => return HashOutcome::Unreadable(classify_io(&e)),
    };
    let stamp = match (file.metadata(), stamp_of(&file)) {
        (Ok(m), Ok(stamp)) if m.is_file() => stamp,
        (Ok(_), Ok(_)) => return HashOutcome::TooLarge,
        (Err(e), _) | (_, Err(e)) => return HashOutcome::Unreadable(classify_io(&e)),
    };
    if not_after.is_some_and(|t| stamp.changed <= 0 || stamp.changed > t) {
        return HashOutcome::Unreadable(EnrichmentError::ProcessExited);
    }
    // Without an mtime an in-place rewrite of equal length is undetectable.
    let cacheable = stamp.modified.is_some();
    if cacheable {
        if let Ok(guard) = cache.lock() {
            if let Some((k, outcome)) = guard.0.get(path) {
                if *k == stamp {
                    return outcome.clone();
                }
            }
        }
    }
    let outcome = if stamp.len > max {
        HashOutcome::TooLarge
    } else {
        match stream_sha256(&file, max) {
            Ok(Some(h)) => HashOutcome::Hashed(h),
            Ok(None) => HashOutcome::TooLarge,
            Err(e) => HashOutcome::Unreadable(classify_io(&e)),
        }
    };
    // A file changed while it was read is not a trustworthy identity.
    let unchanged = stamp_of(&file).is_ok_and(|after| after == stamp);
    if !unchanged {
        return outcome;
    }
    if cacheable && !matches!(outcome, HashOutcome::Unreadable(_)) {
        if let Ok(mut guard) = cache.lock() {
            if guard.0.len() >= MAX_CACHE_ENTRIES && !guard.0.contains_key(path) {
                super::metrics::metrics().state_capacity_dropped(guard.0.len() as u64);
                guard.0.clear();
            }
            guard.0.insert(path.to_path_buf(), (stamp, outcome.clone()));
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const ABC: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("trapd-imghash-{}-{name}", std::process::id()));
        std::fs::File::create(&p).unwrap().write_all(bytes).unwrap();
        p
    }

    #[test]
    fn streams_known_digest() {
        assert_eq!(
            stream_sha256(&b"abc"[..], 10).unwrap().as_deref(),
            Some(ABC)
        );
    }

    #[test]
    fn digest_spans_multiple_chunks() {
        let data = vec![7u8; CHUNK * 3 + 5];
        let expect = format!("sha256:{}", hex::encode(Sha256::digest(&data)));
        assert_eq!(
            stream_sha256(&data[..], u64::MAX - 1).unwrap(),
            Some(expect)
        );
    }

    #[test]
    fn growth_past_limit_is_reported() {
        assert_eq!(stream_sha256(&[0u8; 11][..], 10).unwrap(), None);
        assert!(stream_sha256(&[0u8; 10][..], 10).unwrap().is_some());
    }

    #[test]
    fn oversize_missing_and_empty_path_are_explicit() {
        let c = Mutex::new(Cache::default());
        let p = temp_file("big", b"0123456789");
        assert_eq!(hash_image_with(&p, 4, None, &c), HashOutcome::TooLarge);
        assert_eq!(
            HashOutcome::TooLarge.failure(),
            Some(EnrichmentError::Unsupported)
        );
        let c = Mutex::new(Cache::default()); // max is not part of the cache key
        assert!(hash_image_with(&p, 64, None, &c).digest().is_some());
        std::fs::remove_file(&p).unwrap();
        assert_eq!(
            hash_image_with(&p, 64, None, &c),
            HashOutcome::Unreadable(EnrichmentError::ProcessExited)
        );
        assert_eq!(
            hash_image_with(Path::new(""), 64, None, &c),
            HashOutcome::NoPath
        );
        assert_eq!(HashOutcome::NoPath.failure(), None);
        // A directory is not an image.
        assert_eq!(
            hash_image_with(&std::env::temp_dir(), 64, None, &c),
            HashOutcome::TooLarge
        );
    }

    #[test]
    fn cache_hits_and_invalidates_on_change() {
        let c = Mutex::new(Cache::default());
        let p = temp_file("cache", b"abc");
        assert_eq!(hash_image_with(&p, 64, None, &c).digest(), Some(ABC));
        assert_eq!(c.lock().unwrap().0.len(), 1);
        // Different length -> different key -> rehash.
        std::fs::write(&p, b"abcd").unwrap();
        let second = hash_image_with(&p, 64, None, &c);
        assert_ne!(second.digest(), Some(ABC));
        assert!(second.digest().is_some());
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn f54_same_size_and_mtime_rewrite_is_rehashed() {
        let c = Mutex::new(Cache::default());
        let p = temp_file("replay", b"abc");
        let mtime = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert_eq!(hash_image_with(&p, 64, None, &c).digest(), Some(ABC));
        // Same length, mtime restored: only the change time / file id differ.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        (&f).write_all(b"xyz").unwrap();
        f.set_modified(mtime).unwrap();
        drop(f);
        let again = hash_image_with(&p, 64, None, &c);
        assert!(again.digest().is_some());
        assert_ne!(
            again.digest(),
            Some(ABC),
            "replayed size+mtime must not hit the cache"
        );
        std::fs::remove_file(&p).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_changed_after_the_start_is_not_taken_for_the_image() {
        let cache = Mutex::new(Cache::default());
        let p = temp_file("exited", b"abc");
        let changed = stamp_of(&std::fs::File::open(&p).unwrap()).unwrap().changed;
        let hash = |t| hash_image_with(&p, 100, Some(t), &cache);
        assert_eq!(hash(changed).digest(), Some(ABC));
        // Cached by now, and still refused for an earlier start.
        assert_eq!(
            hash(changed - 1),
            HashOutcome::Unreadable(EnrichmentError::ProcessExited)
        );
        std::fs::remove_file(&p).unwrap();
    }
}
