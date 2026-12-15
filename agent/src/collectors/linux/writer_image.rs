//! The program file behind a file event, named by path (issue #306).
//!
//! A file event names its process by `comm`, which the process sets itself
//! (`prctl(PR_SET_NAME)`), so a rule cannot exempt a package manager by it.
//! The eBPF side appends the device and inode of the program the writer runs
//! (`mm->exe_file`, read in the kernel at the event); this module turns that
//! identity into a path and trusts a path only while it names that very file.
//!
//! The path comes from `/proc/<pid>/exe` or from an earlier event of the same
//! program. Either way it is `stat`ed and must report the kernel's device and
//! inode, so neither a recycled PID nor a path replaced since (an upgrade
//! renames a new file over the old one) can lend a writer another program's
//! name. A file system whose `stat` reports another device than its
//! superblock (btrfs subvolumes, overlayfs) and a program in another mount
//! namespace fail the comparison: the writer stays unnamed, never misnamed.

use std::collections::{HashMap, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};

use tokio::sync::Semaphore;

/// Program files whose path is remembered. Writers are mostly a few daemons
/// and tools, so a small table holds the busy ones.
const MAX_NAMES: usize = 512;

/// The program file a record carries `at` its byte offset: kernel `dev_t`
/// (major << 20 | minor) and inode. `None` for the shorter record of an older
/// eBPF object and when the kernel side could not read the file.
pub(super) fn image_at(bytes: &[u8], at: usize) -> Option<(u64, u64)> {
    let word = |at: usize| Some(u64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
    let (dev, ino) = (word(at)?, word(at + 8)?);
    (ino != 0).then_some((dev, ino))
}

/// Whether a `stat` result describes the file the kernel named. `st_dev` and
/// the kernel's `dev_t` encode major and minor differently.
fn same_file((dev, ino): (u64, u64), st_dev: u64, st_ino: u64) -> bool {
    let (major, minor) = (
        u64::from(libc::major(st_dev)),
        u64::from(libc::minor(st_dev)),
    );
    ino == st_ino && dev == (major << 20 | minor)
}

fn names(path: &str, image: (u64, u64)) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| same_file(image, meta.dev(), meta.ino()))
}

/// How long one lookup may take before the event goes out without a name.
const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// Lookups that may run at once. A lookup that hangs (a program on a network
/// file system that does not answer) keeps its slot; once all are taken,
/// further events go out without a name at once instead of waiting.
const MAX_LOOKUPS: usize = 4;

/// Remembered paths of program files, checked again on every use.
#[derive(Default)]
struct Table {
    paths: HashMap<(u64, u64), String>,
    order: VecDeque<(u64, u64)>,
}

impl Table {
    fn remember(&mut self, image: (u64, u64), path: String) {
        if self.paths.insert(image, path).is_some() {
            return;
        }
        self.order.push_back(image);
        // `order` may hold keys removed since; trim it with the table.
        while self.order.len() > MAX_NAMES {
            if let Some(old) = self.order.pop_front() {
                self.paths.remove(&old);
            }
        }
    }
}

/// The path of the program file `image` that process `pid` ran, or `None`
/// when no path provably names that file. Blocking: `stat` and `readlink`.
fn lookup(table: &Mutex<Table>, pid: u32, image: (u64, u64)) -> Option<String> {
    let known = table.lock().ok()?.paths.get(&image).cloned();
    if let Some(path) = known {
        if names(&path, image) {
            return Some(path);
        }
        table.lock().ok()?.paths.remove(&image);
    }
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let path = path.to_str()?.to_owned();
    if !names(&path, image) {
        return None;
    }
    table.lock().ok()?.remember(image, path.clone());
    Some(path)
}

/// Names program files for the eBPF consumer loop without blocking it: the
/// file system work runs on the blocking pool, bounded in time and count.
pub(super) struct ImageNames {
    table: Arc<Mutex<Table>>,
    slots: Arc<Semaphore>,
    timeout: std::time::Duration,
}

impl Default for ImageNames {
    fn default() -> Self {
        Self {
            table: Arc::default(),
            slots: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            timeout: LOOKUP_TIMEOUT,
        }
    }
}

impl ImageNames {
    /// See [`lookup`]. `None` as well when the lookup does not finish within
    /// [`LOOKUP_TIMEOUT`] or every lookup slot is held by a hung one.
    ///
    /// Cost: one `stat` for a known program; `readlink` and `stat` for a new
    /// one, plus the hand-off to the blocking pool.
    pub(super) async fn name(&self, pid: u32, image: (u64, u64)) -> Option<String> {
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let table = Arc::clone(&self.table);
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            lookup(&table, pid, image)
        });
        tokio::time::timeout(self.timeout, task).await.ok()?.ok()?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_image() -> Option<((u64, u64), String)> {
        let file = std::fs::metadata("/proc/self/exe").ok()?;
        let (major, minor) = (libc::major(file.dev()), libc::minor(file.dev()));
        let image = (u64::from(major) << 20 | u64::from(minor), file.ino());
        let path = std::fs::read_link("/proc/self/exe").ok()?;
        let path = path.to_str()?.to_owned();
        // btrfs and overlayfs report another device in stat: nothing to check.
        (std::fs::metadata(&path).ok()?.dev() == file.dev()).then_some((image, path))
    }

    #[test]
    fn the_program_file_is_read_after_the_start_time() {
        let mut bytes = vec![0u8; 20];
        assert_eq!(image_at(&bytes, 12), None, "older, shorter record");
        bytes.extend_from_slice(&((8_u64 << 20) | 2).to_ne_bytes());
        bytes.extend_from_slice(&4242_u64.to_ne_bytes());
        assert_eq!(image_at(&bytes, 20), Some(((8 << 20) | 2, 4242)));
        assert!(same_file(((8 << 20) | 2, 4242), libc::makedev(8, 2), 4242));
        assert!(!same_file(((8 << 20) | 2, 4242), libc::makedev(8, 3), 4242));
        bytes[28..36].copy_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(image_at(&bytes, 20), None, "kernel could not read it");
    }

    #[tokio::test]
    async fn a_writer_is_named_only_by_a_path_to_its_own_program() {
        let Some((image, path)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::default();
        assert_eq!(names.name(me, image).await, Some(path.clone()));
        // Another file than the one the kernel saw: no name, from /proc or
        // from the table.
        let other = (image.0, image.1 + 1);
        assert_eq!(names.name(me, other).await, None);
        // The PID is gone (or never existed): the remembered path still names
        // the file, so a short-lived writer keeps its name.
        assert_eq!(names.name(u32::MAX, image).await, Some(path.clone()));
        // A remembered path that names another file now is dropped.
        names.table.lock().unwrap().paths.insert(other, path);
        assert_eq!(names.name(u32::MAX, other).await, None);
        assert!(!names.table.lock().unwrap().paths.contains_key(&other));
    }

    #[tokio::test]
    // The lock is held on purpose: it stands in for a hung file system.
    #[allow(clippy::await_holding_lock)]
    async fn a_hung_lookup_does_not_hold_up_events() {
        let Some((image, path)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames {
            timeout: std::time::Duration::from_millis(20),
            ..ImageNames::default()
        };
        // Lookups block while the table is locked, as a stat on a file
        // system that does not answer would.
        let guard = names.table.lock().unwrap();
        let start = std::time::Instant::now();
        for _ in 0..MAX_LOOKUPS {
            assert_eq!(names.name(me, image).await, None, "timed out");
        }
        // Every slot is held by a hung lookup: no wait at all now.
        let busy = std::time::Instant::now();
        assert_eq!(names.name(me, image).await, None);
        assert!(busy.elapsed() < std::time::Duration::from_millis(15));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        drop(guard);
        // The slots come back once the hung lookups finish.
        let mut named = None;
        for _ in 0..100 {
            named = names.name(me, image).await;
            if named.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(named, Some(path));
    }

    #[test]
    fn the_table_is_bounded() {
        let mut table = Table::default();
        for ino in 1..=(MAX_NAMES as u64 + 50) {
            table.remember((1, ino), format!("/x/{ino}"));
        }
        assert_eq!(table.paths.len(), MAX_NAMES);
        assert!(!table.paths.contains_key(&(1, 1)));
        assert!(table.paths.contains_key(&(1, MAX_NAMES as u64 + 50)));
    }

    /// Cost on the file event path, `cargo test -p trapd-agent --release
    /// writer_image -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn cost_per_event() {
        let Some((image, _)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::default();
        let rounds = 20_000;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(names.name(me, image).await);
        }
        let hit = start.elapsed() / rounds;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            names.table.lock().unwrap().paths.clear();
            std::hint::black_box(names.name(me, image).await);
        }
        let miss = start.elapsed() / rounds;
        println!("known program: {hit:?} per event, new program: {miss:?} per event");
    }
}
