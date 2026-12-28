//! The directories the agent watches, by what they are instead of by name.
//!
//! `cd /etc; echo > x`, `rm -r dir` and `mv x dir/` name a file from a directory
//! the kernel record cannot spell as a path. It can say which directory that is:
//! file system, inode number and generation ([`StartDir`]). An inotify watch is
//! bound to the same thing, not to a path, and a change is reported as "this
//! entry of this directory". So writer and change meet on (directory, name)
//! without any path in between, whatever the directory is called meanwhile. The
//! watch keeps the inode in use, so its number cannot pass to another directory
//! as long as the watch exists; the generation tells apart what comes after.
//!
//! A path with several components (`dir/x`) first needs the directory it ends
//! in. [`end_of`] takes it from the watches, which were set without following
//! symbolic links, and checks with `stat` that both directories are still there.
//!
//! Inode numbers must be unique for this. They are on ext4, XFS and tmpfs.
//! btrfs repeats them in every subvolume and overlayfs shows others than the
//! kernel uses; there relative paths stay without a writer.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, OnceLock};

const EXT4: u64 = 0xEF53;
const XFS: u64 = 0x5846_5342;
/// Hands out inode numbers in sequence and keeps the generation to itself.
const TMPFS: u64 = 0x0102_1994;

/// One directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct DirId {
    /// Kernel `dev_t` (major << 20 | minor).
    dev: u64,
    ino: u64,
    /// 0 on a file system that does not tell it.
    generation: u32,
}

impl DirId {
    fn new(magic: u64, dev: u64, ino: u64, generation: Option<u32>) -> Option<Self> {
        let generation = match magic {
            EXT4 | XFS => generation?,
            TMPFS => 0,
            _ => return None,
        };
        Some(Self {
            dev,
            ino,
            generation,
        })
    }

    /// The open directory `dir`.
    pub(super) fn of(dir: &File) -> Option<Self> {
        // SAFETY: an all-zero `statfs` is valid, and `dir` is open.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut fs) } != 0 {
            return None;
        }
        let meta = dir.metadata().ok()?;
        // The kernel writes an int; the request is declared with a long.
        let mut generation = [0u32; 2];
        // SAFETY: `generation` has room for either.
        let known = unsafe {
            libc::ioctl(
                dir.as_raw_fd(),
                libc::FS_IOC_GETVERSION,
                generation.as_mut_ptr(),
            )
        } == 0;
        Self::new(
            fs.f_type as u64,
            kernel_dev(meta.dev()),
            meta.ino(),
            known.then_some(generation[0]),
        )
    }

    /// The name under which [`crate::detection::file_actor`] keeps the entry
    /// `name` of this directory. No path looks like it: it does not start
    /// with `/`.
    pub(super) fn entry(&self, name: &str) -> String {
        format!("{:x}:{:x}:{:x}/{name}", self.dev, self.ino, self.generation)
    }

    fn is_at(&self, path: &str) -> bool {
        std::fs::metadata(path)
            .is_ok_and(|m| m.is_dir() && m.ino() == self.ino && kernel_dev(m.dev()) == self.dev)
    }
}

/// `st_dev` as the kernel keeps it.
fn kernel_dev(st_dev: u64) -> u64 {
    u64::from(libc::major(st_dev)) << 20 | u64::from(libc::minor(st_dev))
}

/// Where a relative path started, as the kernel saw it during the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StartDir {
    /// Id of the mount through which the process reached it.
    pub mount: u64,
    pub dir: DirId,
}

/// Size of `StartDir` in trapd-agent-ebpf/src/task.rs.
pub(super) const START_LEN: usize = 32;

/// The start directory a record carries at byte offset `at`. `None` for an
/// absolute path, the record of an older eBPF object and a file system whose
/// inode numbers say too little.
pub(super) fn start_at(bytes: &[u8], at: usize) -> Option<StartDir> {
    let raw = bytes.get(at..at + START_LEN)?;
    let long = |i: usize| Some(u64::from_ne_bytes(raw.get(i..i + 8)?.try_into().ok()?));
    let int = |i: usize| Some(u32::from_ne_bytes(raw.get(i..i + 4)?.try_into().ok()?));
    let mount = long(0).filter(|id| *id != 0)?;
    let dir = DirId::new(long(16)?, int(24)?.into(), long(8)?, Some(int(28)?))?;
    Some(StartDir { mount, dir })
}

#[derive(Default)]
struct Watched {
    paths: HashMap<DirId, String>,
    dirs: HashMap<String, DirId>,
}

impl Watched {
    fn add(&mut self, path: &str, dir: DirId) {
        self.paths.insert(dir, path.to_owned());
        self.dirs.insert(path.to_owned(), dir);
    }

    fn remove(&mut self, path: &str, dir: DirId) {
        // Either may already belong to a later directory or path.
        if self.paths.get(&dir).is_some_and(|p| p == path) {
            self.paths.remove(&dir);
        }
        if self.dirs.get(path) == Some(&dir) {
            self.dirs.remove(path);
        }
    }

    fn end_of(&self, start: DirId, below: &str) -> Option<(String, String, DirId)> {
        let from = self.paths.get(&start)?;
        let to = format!("{}/{below}", from.trim_end_matches('/'));
        let dir = *self.dirs.get(&to)?;
        Some((from.clone(), to, dir))
    }
}

fn watched() -> &'static Mutex<Watched> {
    static WATCHED: OnceLock<Mutex<Watched>> = OnceLock::new();
    WATCHED.get_or_init(Mutex::default)
}

/// `dir` is watched under `path`.
pub(super) fn add(path: &str, dir: DirId) {
    if let Ok(mut watched) = watched().lock() {
        watched.add(path, dir);
    }
}

/// The watch on `dir`, added under `path`, is gone.
pub(super) fn remove(path: &str, dir: DirId) {
    if let Ok(mut watched) = watched().lock() {
        watched.remove(path, dir);
    }
}

/// The watched directory that `below` (plain components) leads to from the
/// watched directory `start`: the paths of both, and the one at the end. `None`
/// when either is not watched, a symbolic link lies between them, or one was
/// moved or replaced and the sensor has not caught up. Costs two `stat` calls.
pub(super) fn end_of(start: DirId, below: &str) -> Option<(String, String, DirId)> {
    let (from, to, dir) = watched().lock().ok()?.end_of(start, below)?;
    (start.is_at(&from) && dir.is_at(&to)).then_some((from, to, dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(ino: u64) -> DirId {
        DirId {
            dev: 0x80_0001,
            ino,
            generation: 7,
        }
    }

    fn record(mount: u64, ino: u64, magic: u64, dev: u32, generation: u32) -> Vec<u8> {
        let mut raw = vec![0xEE; 5];
        for word in [mount, ino, magic] {
            raw.extend(word.to_ne_bytes());
        }
        raw.extend(dev.to_ne_bytes());
        raw.extend(generation.to_ne_bytes());
        raw
    }

    #[test]
    fn a_record_tells_its_start_directory_or_nothing() {
        let start = start_at(&record(30, 12, EXT4, 0x80_0001, 7), 5).unwrap();
        assert_eq!((start.mount, start.dir), (30, dir(12)));
        // Absolute path or unreadable; older object; btrfs and overlayfs.
        assert_eq!(start_at(&record(0, 0, 0, 0, 0), 5), None);
        assert_eq!(start_at(&record(30, 12, EXT4, 1, 7)[..36], 5), None);
        assert_eq!(start_at(&[], 5), None);
        for magic in [0x9123_683E, 0x794C_7630] {
            assert_eq!(start_at(&record(30, 256, magic, 1, 7), 5), None);
        }
    }

    #[test]
    fn a_reused_inode_number_is_another_directory() {
        let start = |generation| start_at(&record(30, 12, EXT4, 1, generation), 5).unwrap();
        assert_ne!(start(7).dir.entry("x"), start(8).dir.entry("x"));
        // tmpfs does not repeat numbers, and nobody could tell the generation.
        let start = |generation| start_at(&record(30, 12, TMPFS, 1, generation), 5).unwrap();
        assert_eq!(start(7).dir.entry("x"), start(8).dir.entry("x"));
        assert_eq!(DirId::new(EXT4, 1, 12, None), None);
    }

    #[test]
    fn a_path_of_several_components_ends_in_a_watched_directory_only() {
        let mut watched = Watched::default();
        watched.add("/etc", dir(1));
        watched.add("/etc/cron.d", dir(2));
        let end = |w: &Watched, start, below| w.end_of(dir(start), below).map(|e| e.2);
        assert_eq!(end(&watched, 1, "cron.d"), Some(dir(2)));
        // Not watched, for example because it is a symbolic link.
        assert_eq!(end(&watched, 1, "link"), None);
        assert_eq!(end(&watched, 9, "cron.d"), None);
        // Replaced: the old watch ends after the new one was set.
        watched.add("/etc/cron.d", dir(3));
        watched.remove("/etc/cron.d", dir(2));
        assert_eq!(end(&watched, 1, "cron.d"), Some(dir(3)));
        // Moved within the tree.
        watched.add("/etc/moved", dir(3));
        watched.remove("/etc/cron.d", dir(3));
        assert_eq!(end(&watched, 1, "cron.d"), None);
        assert_eq!(end(&watched, 1, "moved"), Some(dir(3)));
    }

    #[test]
    fn a_directory_replaced_behind_the_sensors_back_is_noticed() {
        let base = std::env::temp_dir().join(format!("trapd-watched-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        let path = |p: &str| base.join(p).to_string_lossy().into_owned();
        let of = |p: &str| {
            let dir = File::open(path(p)).unwrap();
            let meta = dir.metadata().unwrap();
            // Whatever file system the test runs on.
            DirId::of(&dir).unwrap_or(DirId {
                dev: kernel_dev(meta.dev()),
                ino: meta.ino(),
                generation: 0,
            })
        };
        let (top, sub) = (of(""), of("sub"));
        add(&path(""), top);
        add(&format!("{}/sub", path("").trim_end_matches('/')), sub);
        assert_eq!(end_of(top, "sub").map(|e| e.2), Some(sub));
        std::fs::rename(base.join("sub"), base.join("old")).unwrap();
        assert_eq!(end_of(top, "sub"), None, "gone");
        std::fs::create_dir(base.join("sub")).unwrap();
        assert_eq!(end_of(top, "sub"), None, "another one");
        std::fs::remove_dir(base.join("sub")).unwrap();
        remove(&path(""), top);
        assert_eq!(end_of(top, "sub"), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}
