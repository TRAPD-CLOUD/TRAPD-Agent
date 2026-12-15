//! The program file behind a file event, named by path (issue #306).
//!
//! A file event names its process by `comm`, which the process sets itself
//! (`prctl(PR_SET_NAME)`), so a rule cannot exempt a package manager by it.
//! The eBPF side appends the device and inode of the program the writer runs
//! (`mm->exe_file`, read in the kernel at the event); this module turns that
//! identity into a path and trusts a path only while it names that very file.
//!
//! The path comes from `/proc/<pid>/exe`, resolved in the background, and is
//! kept only if `stat` reports the kernel's device and inode, so a recycled
//! PID cannot lend a writer another program's name. Events never wait for a
//! lookup: they carry the remembered path, if any. A remembered path is
//! checked again after 60 s; until then a path whose file was replaced
//! (an upgrade renames a new file over it) still names the program that was
//! there, which is the one the kernel saw running. A file system whose `stat` reports another device than its
//! superblock (btrfs subvolumes, overlayfs) and a program in another mount
//! namespace fail the comparison: the writer stays unnamed, never misnamed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Semaphore};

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

/// How long one lookup may take before it is given up.
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(50);

/// Lookups that may run at once. A lookup that hangs (a program on a network
/// file system that does not answer) keeps its slot until it returns.
const MAX_LOOKUPS: usize = 4;

/// Programs waiting for a lookup. Further requests are dropped (the event
/// goes out without a name; the next event of the program asks again).
const MAX_PENDING: usize = 256;

/// A remembered path is checked again in the background after this long.
const RECHECK_AFTER: Duration = Duration::from_secs(60);

struct Entry {
    path: String,
    checked: Instant,
}

/// Remembered paths of program files, by kernel identity.
#[derive(Default)]
struct Table {
    paths: HashMap<(u64, u64), Entry>,
    order: VecDeque<(u64, u64)>,
    /// Programs with a lookup queued or running.
    pending: HashSet<(u64, u64)>,
}

impl Table {
    fn remember(&mut self, image: (u64, u64), path: String) {
        let entry = Entry {
            path,
            checked: Instant::now(),
        };
        if self.paths.insert(image, entry).is_some() {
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
fn lookup(known: Option<String>, pid: u32, image: (u64, u64)) -> Option<String> {
    if let Some(path) = known.filter(|path| names(path, image)) {
        return Some(path);
    }
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let path = path.to_str()?.to_owned();
    names(&path, image).then_some(path)
}

/// Names program files for the eBPF consumer loop without ever making it
/// wait: [`ImageNames::name`] answers from the table only and queues a lookup
/// for what it does not know. Lookups run on the blocking pool, at most
/// [`MAX_LOOKUPS`] at once, each given up after [`LOOKUP_TIMEOUT`].
///
/// The table is keyed by the program file's kernel identity (device, inode),
/// not by process: every process of a program shares the entry, including
/// one that has exited by the time its event is read, and a recycled PID
/// cannot reach another program's entry. The first event of a program not
/// seen before goes out without a name.
#[derive(Clone)]
pub(super) struct ImageNames {
    table: Arc<Mutex<Table>>,
    queue: mpsc::Sender<(u32, (u64, u64))>,
}

impl ImageNames {
    /// Start the lookup worker on the current runtime. It ends when the
    /// last `ImageNames` is dropped.
    pub(super) fn spawn() -> Self {
        Self::spawn_with(LOOKUP_TIMEOUT)
    }

    fn spawn_with(timeout: Duration) -> Self {
        let table = Arc::new(Mutex::new(Table::default()));
        let (queue, mut requests) = mpsc::channel::<(u32, (u64, u64))>(MAX_PENDING);
        let worker_table = Arc::clone(&table);
        tokio::spawn(async move {
            let slots = Arc::new(Semaphore::new(MAX_LOOKUPS));
            while let Some((pid, image)) = requests.recv().await {
                let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                    break;
                };
                let table = Arc::clone(&worker_table);
                tokio::spawn(async move {
                    let known = table
                        .lock()
                        .ok()
                        .and_then(|t| t.paths.get(&image).map(|e| e.path.clone()));
                    // The permit goes with the blocking call: a hung `stat`
                    // keeps its slot after the timeout gives up on it.
                    let task = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        lookup(known, pid, image)
                    });
                    let found = tokio::time::timeout(timeout, task).await;
                    let Ok(mut table) = table.lock() else {
                        return;
                    };
                    table.pending.remove(&image);
                    match found {
                        Ok(Ok(Some(path))) => table.remember(image, path),
                        // Checked and no longer the file: forget the path.
                        Ok(Ok(None)) => {
                            table.paths.remove(&image);
                        }
                        // Timed out or failed: keep what is known.
                        _ => {}
                    }
                });
            }
        });
        Self { table, queue }
    }

    /// The remembered path of program file `image`, without waiting. Queues a
    /// lookup (through process `pid`) when the program is unknown or its path
    /// is due for a check.
    pub(super) fn name(&self, pid: u32, image: (u64, u64)) -> Option<String> {
        let Ok(mut table) = self.table.lock() else {
            return None;
        };
        let (path, due) = match table.paths.get(&image) {
            Some(entry) => (
                Some(entry.path.clone()),
                entry.checked.elapsed() >= RECHECK_AFTER,
            ),
            None => (None, true),
        };
        if due && !table.pending.contains(&image) && self.queue.try_send((pid, image)).is_ok() {
            table.pending.insert(image);
        }
        path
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

    /// Ask until the worker has answered (or give up after ~2 s).
    async fn settle(names: &ImageNames, pid: u32, image: (u64, u64)) -> Option<String> {
        for _ in 0..200 {
            if let Some(path) = names.name(pid, image) {
                return Some(path);
            }
            if !names.table.lock().unwrap().pending.contains(&image) {
                tokio::time::sleep(Duration::from_millis(10)).await;
                return names.name(pid, image);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    #[tokio::test]
    async fn the_first_event_does_not_wait_and_later_ones_carry_the_name() {
        let Some((image, path)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::spawn();
        // Answered from the table only: unknown at first, queued.
        assert_eq!(names.name(me, image), None);
        assert_eq!(settle(&names, me, image).await, Some(path.clone()));
        // The PID is gone (or never existed): the remembered path still
        // names the file, so a short-lived writer keeps its name.
        assert_eq!(names.name(u32::MAX, image), Some(path));
    }

    #[tokio::test]
    async fn a_writer_is_named_only_by_a_path_to_its_own_program() {
        let Some((image, path)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::spawn();
        // Another file than the one the kernel saw: never named.
        let other = (image.0, image.1 + 1);
        assert_eq!(settle(&names, me, other).await, None);
        // A remembered path that names another file now is dropped at its
        // next check.
        {
            let mut table = names.table.lock().unwrap();
            table.remember(other, path);
            table.paths.get_mut(&other).unwrap().checked -= RECHECK_AFTER;
        }
        assert!(names.name(u32::MAX, other).is_some(), "stale until checked");
        for _ in 0..200 {
            if !names.table.lock().unwrap().paths.contains_key(&other) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the stale path was not dropped");
    }

    #[tokio::test]
    async fn a_hung_lookup_never_holds_up_events() {
        let Some((image, _)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::spawn_with(Duration::from_millis(20));
        // Flood the queue: every call returns at once, the queue stays bounded.
        let start = Instant::now();
        for ino in 0..(MAX_PENDING as u64 * 4) {
            assert_eq!(names.name(me, (image.0, ino + 1)), None);
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(names.table.lock().unwrap().pending.len() <= MAX_PENDING);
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

    /// Cost on the consumer loop, `cargo test -p trapd-agent --release
    /// writer_image -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn cost_per_event() {
        let Some((image, _)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let names = ImageNames::spawn();
        settle(&names, me, image).await;
        let rounds = 1_000_000;
        let start = Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(names.name(me, image));
        }
        let hit = start.elapsed() / rounds;
        let start = Instant::now();
        for ino in 0..rounds as u64 {
            std::hint::black_box(names.name(me, (image.0, ino + 1)));
        }
        let miss = start.elapsed() / rounds;
        println!("known program: {hit:?} per event, unknown program: {miss:?} per event");
    }
}
