//! Which files can be looked at without waiting for a server or a daemon.
//!
//! Any access to a file on a network or FUSE file system can block for ever, even
//! `stat`, and a thread that waits for a FUSE daemon cannot be ended either: the
//! agent could not stop. So a path is resolved here one folder at a time, and is
//! given up as soon as it enters such a mount. What the agent does not look at
//! it does not see; the caller counts it.
//!
//! A mount made between this check and the access is not noticed. Only then can
//! the worker hang, which the liveness watchdog reports.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use super::{host_namespace, Key};

/// How long the mounts of a container are used. Its list is not kept open: that
/// would keep its mounts alive after it ended.
const VALID: Duration = Duration::from_secs(1);
const MAX_TREES: usize = 256;
const MAX_LIST: u64 = 8 << 20;
const MAX_LINKS: usize = 40;

/// How long a folder is taken to be where it was. Programs that write many files
/// write them folder by folder.
const SAME: Duration = Duration::from_millis(20);

/// Mount points and whether what is there may block.
type Table = HashMap<PathBuf, bool>;

#[derive(Default)]
pub struct Mounts {
    host: RefCell<Option<Host>>,
    others: RefCell<HashMap<u64, (Instant, Table)>>,
}

struct Host {
    list: std::fs::File,
    table: Table,
    /// The folder of the last file, where it really is, and since when.
    last: Option<(PathBuf, PathBuf, Instant)>,
}

impl Mounts {
    /// Where the agent finds `path` of the tree of the host, or of `process`
    /// in the tree `id`. The last part is not followed if it is a link. `None`
    /// if that may block.
    pub fn resolve(&self, process: Option<(Key, u64)>, path: &Path) -> Option<PathBuf> {
        let Some((key, id)) = process else {
            // The service has a mount namespace of its own, in which files of
            // users may be hidden.
            let outside = host_namespace().is_some_and(|host| !host.1);
            let (list, below) = if outside {
                ("/proc/1/mountinfo", "/proc/1/root")
            } else {
                ("/proc/self/mountinfo", "/")
            };
            let mut host = self.host.borrow_mut();
            if host.is_none() {
                *host = Host::open(list).ok();
            }
            if host.as_mut()?.refresh().is_err() {
                *host = None;
            }
            let host = host.as_mut()?;
            let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
                return walk(&host.table, Path::new(below), path);
            };
            if let Some((last, real, at)) = &host.last {
                let real = real.join(name);
                let point = Path::new("/").join(real.strip_prefix(below).unwrap_or(&real));
                if last == folder && at.elapsed() < SAME && !host.table.contains_key(&point) {
                    return Some(real);
                }
            }
            let real = walk(&host.table, Path::new(below), path)?;
            let into = real.parent().map(Path::to_path_buf);
            host.last = into.map(|into| (folder.to_owned(), into, Instant::now()));
            return Some(real);
        };
        let mut others = self.others.borrow_mut();
        if others.get(&id).is_none_or(|(at, _)| at.elapsed() > VALID) {
            if others.len() >= MAX_TREES {
                others.retain(|_, (at, _)| at.elapsed() <= VALID);
            }
            // Of a process that is gone nothing can be opened: the last list
            // will do, and none is as good.
            if let Ok(list) = std::fs::File::open(format!("/proc/{}/mountinfo", key.pid)) {
                others.insert(id, (Instant::now(), parse(&read(list).ok()?)));
            }
        }
        let none = Table::new();
        let table = others.get(&id).map_or(&none, |(_, table)| table);
        walk(table, Path::new(&format!("/proc/{}/root", key.pid)), path)
    }
}

impl Host {
    fn open(list: &str) -> std::io::Result<Self> {
        let list = std::fs::File::open(list)?;
        let table = parse(&read(&list)?);
        Ok(Self {
            list,
            table,
            last: None,
        })
    }

    /// The kernel says through `poll` whether anything was mounted since.
    fn refresh(&mut self) -> std::io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.list.as_raw_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        // SAFETY: one valid pollfd; with a timeout of 0 it does not wait.
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        if ready != 0 {
            self.list.seek(SeekFrom::Start(0))?;
            self.last = None;
            self.table = parse(&read(&self.list)?);
        }
        Ok(())
    }
}

fn read(list: impl Read) -> std::io::Result<Vec<u8>> {
    let mut all = Vec::new();
    list.take(MAX_LIST).read_to_end(&mut all)?;
    Ok(all)
}

/// `36 35 98:0 / /mnt rw,noatime master:1 - ext3 /dev/root rw`. Of several mounts
/// at one place the last one counts.
fn parse(list: &[u8]) -> Table {
    list.split(|b| *b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|b| *b == b' ');
            let point = fields.nth(4)?;
            fields.find(|f| *f == b"-")?;
            let kind = std::str::from_utf8(fields.next()?).unwrap_or_default();
            Some((PathBuf::from(unescape(point)), may_block(kind)))
        })
        .collect()
}

fn may_block(kind: &str) -> bool {
    crate::rootkit::hidden_mount::may_block_on_stat(kind)
        // `autofs` mounts something as soon as it is entered.
        || matches!(kind, "autofs" | "ncpfs" | "coda" | "orangefs" | "beegfs" | "gpfs" | "vboxsf")
}

/// `\040` is a space.
fn unescape(field: &[u8]) -> OsString {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        let code = tail.get(..3).filter(|_| first == b'\\');
        let code = code.and_then(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 8).ok());
        out.push(code.unwrap_or(first));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    OsString::from_vec(out)
}

/// Follow `path` as a process does whose root is `below`.
fn walk(mounts: &Table, below: &Path, path: &Path) -> Option<PathBuf> {
    let blocks = |at: &Path| mounts.get(at).copied().unwrap_or(false);
    let real = |at: &Path| below.join(at.strip_prefix("/").unwrap_or(at));
    let mut at = PathBuf::from("/");
    let mut todo = parts(path);
    let mut links = 0;
    if blocks(&at) {
        return None;
    }
    while let Some(part) = todo.pop() {
        if part == OsStr::new("..") {
            at.pop();
            continue;
        }
        at.push(part);
        if blocks(&at) {
            return None;
        }
        if todo.is_empty() {
            break;
        }
        let Ok(target) = std::fs::read_link(real(&at)) else {
            continue;
        };
        links += 1;
        if links > MAX_LINKS {
            break;
        }
        at.pop();
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        todo.extend(parts(&target));
    }
    Some(real(&at))
}

/// The parts of `path`, the first one at the end.
fn parts(path: &Path) -> Vec<OsString> {
    let named = path.components().rev().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_owned()),
        Component::ParentDir => Some(OsStr::from_bytes(b"..").to_owned()),
        _ => None,
    });
    named.collect()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A FUSE file system whose daemon never answers. Ends when dropped.
    pub struct Silent {
        point: std::ffi::CString,
        _daemon: std::fs::File,
    }

    impl Silent {
        pub fn mount(point: &Path) -> Option<Self> {
            let daemon = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fuse")
                .ok()?;
            let data = format!(
                "fd={},rootmode=40000,user_id=0,group_id=0",
                daemon.as_raw_fd()
            );
            let data = std::ffi::CString::new(data).unwrap();
            let point = std::ffi::CString::new(point.as_os_str().as_bytes()).unwrap();
            // SAFETY: all strings end with NUL and outlive the call.
            let done = unsafe {
                libc::mount(
                    c"silent".as_ptr(),
                    point.as_ptr(),
                    c"fuse.silent".as_ptr(),
                    0,
                    data.as_ptr().cast(),
                )
            };
            (done == 0).then_some(Self {
                point,
                _daemon: daemon,
            })
        }
    }

    impl Drop for Silent {
        fn drop(&mut self) {
            // SAFETY: a valid string. Closing the daemon ends whoever waits.
            unsafe { libc::umount2(self.point.as_ptr(), libc::MNT_DETACH) };
        }
    }

    fn folder() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("trapd-mounts-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn network_and_fuse_mounts_are_told_from_disks() {
        let table = parse(
            b"22 1 254:0 / / rw - ext4 /dev/vda rw\n\
              23 22 0:5 / /mnt/my\\040share rw master:1 shared:2 - nfs4 srv:/x rw\n\
              24 22 0:6 / /auto rw - autofs systemd-1 rw\n\
              25 22 0:7 / /twice rw - cifs //srv/x rw\n\
              26 22 0:8 / /twice rw - tmpfs t rw\n\
              27 22 0:9 / /home/u/drive rw - fuse.rclone remote: rw\n\
              broken\n",
        );
        let blocks = |path: &str| walk(&table, Path::new("/"), Path::new(path)).is_none();
        for path in [
            "/mnt/my share/a/b.txt",
            "/mnt/my share",
            "/auto/x",
            "/home/u/drive/a.pdf",
            "/home/u/other/../drive/a.pdf",
        ] {
            assert!(blocks(path), "{path}");
        }
        for path in [
            "/mnt/my",
            "/mnt/my shares/a",
            "/twice/a",
            "/home/u/a.pdf",
            "/home/u/driver/a",
        ] {
            assert!(!blocks(path), "{path}");
        }
        let diskless = parse(b"1 0 0:1 / / rw - nfs srv:/root rw");
        assert!(walk(&diskless, Path::new("/"), Path::new("/a.txt")).is_none());
    }

    #[test]
    fn a_link_does_not_lead_into_such_a_mount_and_the_last_part_stays() {
        let dir = folder();
        std::fs::create_dir(dir.join("disk")).unwrap();
        let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, dir.join(name)).unwrap();
        link("net/deep", "relative");
        link(dir.join("relative").to_str().unwrap(), "absolute");
        link("disk", "harmless");
        link("loop", "loop");
        let table = Table::from([(dir.join("net"), true)]);
        let at = |name: &str| walk(&table, Path::new("/"), &dir.join(name));
        assert_eq!(at("relative/a.txt"), None);
        assert_eq!(at("absolute/a.txt"), None);
        assert_eq!(at("harmless/a.txt"), Some(dir.join("disk/a.txt")));
        assert_eq!(at("absolute"), Some(dir.join("absolute")));
        assert!(at("loop/a.txt").is_some(), "ends");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_mount_is_known_as_soon_as_it_is_there() {
        let dir = folder();
        let (mounts, file) = (Mounts::default(), dir.join("a.txt"));
        assert_eq!(mounts.resolve(None, &file), Some(file.clone()));
        if let Some(silent) = Silent::mount(&dir) {
            assert_eq!(mounts.resolve(None, &file), None);
            drop(silent);
            assert_eq!(mounts.resolve(None, &file), Some(file));
        }
        std::fs::remove_dir(dir).unwrap();
    }
}
