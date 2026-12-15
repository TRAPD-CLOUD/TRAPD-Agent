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

/// Remembered paths of program files, checked again on every use.
#[derive(Default)]
pub(super) struct ImageNames {
    paths: HashMap<(u64, u64), String>,
    order: VecDeque<(u64, u64)>,
}

impl ImageNames {
    /// The path of the program file `image` that process `pid` ran at the
    /// event, or `None` when no path provably names that file.
    ///
    /// Cost: one `stat` for a known program; `readlink` and `stat` for a new
    /// one.
    pub(super) fn name(&mut self, pid: u32, image: (u64, u64)) -> Option<String> {
        if let Some(path) = self.paths.get(&image) {
            if names(path, image) {
                return Some(path.clone());
            }
            self.paths.remove(&image);
        }
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let path = path.to_str()?.to_owned();
        if !names(&path, image) {
            return None;
        }
        self.remember(image, path.clone());
        Some(path)
    }

    fn remember(&mut self, image: (u64, u64), path: String) {
        if self.paths.insert(image, path).is_some() {
            return;
        }
        self.order.push_back(image);
        // `order` may hold keys removed above; trim it with the table.
        while self.order.len() > MAX_NAMES {
            if let Some(old) = self.order.pop_front() {
                self.paths.remove(&old);
            }
        }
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

    #[test]
    fn a_writer_is_named_only_by_a_path_to_its_own_program() {
        let Some((image, path)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let mut names = ImageNames::default();
        assert_eq!(names.name(me, image), Some(path.clone()));
        // Another file than the one the kernel saw: no name, from /proc or
        // from the table.
        let other = (image.0, image.1 + 1);
        assert_eq!(names.name(me, other), None);
        // The PID is gone (or never existed): the remembered path still names
        // the file, so a short-lived writer keeps its name.
        assert_eq!(names.name(u32::MAX, image), Some(path.clone()));
        // A remembered path that names another file now is dropped.
        names.paths.insert(other, path);
        assert_eq!(names.name(u32::MAX, other), None);
        assert!(!names.paths.contains_key(&other));
    }

    #[test]
    fn the_table_is_bounded() {
        let mut names = ImageNames::default();
        for ino in 1..=(MAX_NAMES as u64 + 50) {
            names.remember((1, ino), format!("/x/{ino}"));
        }
        assert_eq!(names.paths.len(), MAX_NAMES);
        assert!(!names.paths.contains_key(&(1, 1)));
        assert!(names.paths.contains_key(&(1, MAX_NAMES as u64 + 50)));
    }

    /// Cost on the file event path, `cargo test -p trapd-agent --release
    /// writer_image -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cost_per_event() {
        let Some((image, _)) = own_image() else {
            return;
        };
        let me = std::process::id();
        let mut names = ImageNames::default();
        let rounds = 100_000;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(names.name(me, image));
        }
        let hit = start.elapsed() / rounds;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            names.paths.clear();
            std::hint::black_box(names.name(me, image));
        }
        let miss = start.elapsed() / rounds;
        println!("known program: {hit:?} per event, new program: {miss:?} per event");
    }
}
