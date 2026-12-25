//! Which files can be looked at without waiting for a server or a daemon.
//!
//! Any access to a file on a network or FUSE file system can block for ever, even
//! `stat`, and a thread that waits for a FUSE daemon cannot be ended either: the
//! agent could not stop. So a path is entered here one folder at a time, each from
//! the descriptor of the one before, and given up where it enters such a mount.
//! The kernel follows no link on the way, and with `openat2` (Linux 5.6) enters no
//! mount that is not in the list, so nothing can be swapped in between. Older
//! kernels leave the instant between reading the list and the call.
//!
//! What the agent does not look at it does not see; the caller counts it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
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

/// A process in a tree of its own, and the number of that tree.
type Inside = Option<(Key, u64)>;

#[derive(Default)]
pub struct Mounts {
    host: RefCell<Option<Host>>,
    others: RefCell<HashMap<u64, (Instant, Rc<Table>)>>,
    last: RefCell<Option<Last>>,
}

/// The folder of the last file.
struct Last {
    entered: Instant,
    tree: u64,
    name: PathBuf,
    reached: Rc<Reached>,
}

struct Host {
    list: File,
    table: Rc<Table>,
}

/// A folder that was entered.
pub struct Reached {
    /// It is really there in its tree.
    at: PathBuf,
    pub folder: File,
    table: Rc<Table>,
}

/// The error for a file that is not touched.
fn refused() -> std::io::Error {
    std::io::ErrorKind::Unsupported.into()
}

pub fn is_refused(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::Unsupported
}

impl Reached {
    /// What has this name in the folder, as a handle that cannot read (`O_PATH`).
    /// A link is not followed.
    pub fn find(&self, name: &OsStr) -> std::io::Result<File> {
        enter(&self.table, &self.folder, &self.at.join(name), 0)
    }
}

impl Mounts {
    /// Enter the folder of `path` in the tree of the host or of a process.
    pub fn folder_of(&self, inside: Inside, path: &Path) -> std::io::Result<Rc<Reached>> {
        let (table, root) = self.tree(inside)?;
        let folder = path.parent().unwrap_or(path);
        let tree = inside.map_or(0, |(_, tree)| tree);
        if let Some(last) = &*self.last.borrow() {
            let same = last.tree == tree && last.name.as_os_str() == folder.as_os_str();
            let valid = last.entered.elapsed() < SAME && Rc::ptr_eq(&last.reached.table, &table);
            if same && valid {
                return Ok(Rc::clone(&last.reached));
            }
        }
        let reached = Rc::new(walk(&table, &root, folder)?);
        self.last.replace(Some(Last {
            entered: Instant::now(),
            tree,
            name: folder.to_owned(),
            reached: Rc::clone(&reached),
        }));
        Ok(reached)
    }

    /// A folder that is kept open keeps its file system from being unmounted.
    pub fn let_go(&self) {
        let mut last = self.last.borrow_mut();
        if last.as_ref().is_some_and(|l| l.entered.elapsed() >= SAME) {
            *last = None;
        }
    }

    /// The mounts of a tree and the way to its root.
    fn tree(&self, inside: Inside) -> std::io::Result<(Rc<Table>, PathBuf)> {
        let Some((key, tree)) = inside else {
            // The service has a mount namespace of its own, in which files of
            // users may be hidden.
            let outside = host_namespace().is_some_and(|host| !host.1);
            let (list, root) = if outside {
                ("/proc/1/mountinfo", "/proc/1/root/")
            } else {
                ("/proc/self/mountinfo", "/")
            };
            let mut host = self.host.borrow_mut();
            let known = match host.take() {
                Some(known) => known.refresh()?,
                None => Host::open(list)?,
            };
            let table = Rc::clone(&known.table);
            *host = Some(known);
            return Ok((table, root.into()));
        };
        let mut others = self.others.borrow_mut();
        if others.get(&tree).is_none_or(|(at, _)| at.elapsed() > VALID) {
            if others.len() >= MAX_TREES {
                others.retain(|_, (at, _)| at.elapsed() <= VALID);
            }
            // Of a process that is gone nothing can be opened: the last list
            // will do, and none is as good.
            if let Ok(list) = File::open(format!("/proc/{}/mountinfo", key.pid)) {
                others.insert(tree, (Instant::now(), Rc::new(parse(&read(list)?))));
            }
        }
        let table = others.get(&tree).map(|(_, table)| Rc::clone(table));
        let root = format!("/proc/{}/root/", key.pid);
        Ok((table.unwrap_or_default(), root.into()))
    }
}

impl Host {
    fn open(list: &str) -> std::io::Result<Self> {
        let list = File::open(list)?;
        let table = Rc::new(parse(&read(&list)?));
        Ok(Self { list, table })
    }

    /// The kernel says through `poll` whether anything was mounted since.
    fn refresh(mut self) -> std::io::Result<Self> {
        let mut poll = libc::pollfd {
            fd: self.list.as_raw_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        // SAFETY: one valid pollfd; with a timeout of 0 it does not wait.
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        if ready != 0 {
            self.list.seek(SeekFrom::Start(0))?;
            self.table = Rc::new(parse(&read(&self.list)?));
        }
        Ok(self)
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

/// Enter `folder` as a process does whose root is `root`.
fn walk(table: &Rc<Table>, root: &Path, folder: &Path) -> std::io::Result<Reached> {
    use std::os::unix::fs::OpenOptionsExt;
    let top = PathBuf::from("/");
    if table.get(&top) == Some(&true) {
        return Err(refused());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_PATH | libc::O_DIRECTORY);
    // Every folder on the way, for `..` and links.
    let mut way = vec![options.open(root)?];
    let mut at = top.clone();
    let mut todo = parts(folder);
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == OsStr::new("..") {
            at.pop();
            way.truncate((way.len() - 1).max(1));
            continue;
        }
        let next = at.join(&part);
        let here = &way[way.len() - 1];
        match enter(table, here, &next, libc::O_DIRECTORY) {
            Ok(entered) => {
                way.push(entered);
                at = next;
            }
            Err(e) if is_refused(&e) => return Err(e),
            Err(e) => {
                let Ok(target) = nix::fcntl::readlinkat(Some(here.as_raw_fd()), part.as_os_str())
                else {
                    return Err(e);
                };
                links += 1;
                if links > MAX_LINKS {
                    return Err(e);
                }
                let target = PathBuf::from(target);
                if target.is_absolute() {
                    way.truncate(1);
                    at.clone_from(&top);
                }
                todo.extend(parts(&target));
            }
        }
    }
    Ok(Reached {
        at,
        folder: way.pop().ok_or_else(refused)?,
        table: Rc::clone(table),
    })
}

/// Open the last part of `path`, which lies in `folder`, without following it if
/// it is a link and without access to what is in it.
fn enter(table: &Table, folder: &File, path: &Path, flags: i32) -> std::io::Result<File> {
    let known = table.get(path);
    if known == Some(&true) {
        return Err(refused());
    }
    let name = path.file_name().unwrap_or_default().as_bytes();
    let name = std::ffi::CString::new(name)?;
    let flags = flags | libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: all fields are numbers, for which 0 is valid.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    if known.is_none() {
        how.resolve = libc::RESOLVE_NO_XDEV;
    }
    // SAFETY: a valid descriptor, string and structure with its size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            folder.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    } as i32;
    let fd = match std::io::Error::last_os_error().raw_os_error() {
        _ if fd >= 0 => fd,
        Some(libc::EXDEV) => return Err(refused()),
        // Not known to the kernel, or to the filter of the service.
        Some(libc::ENOSYS | libc::EPERM) => {
            // SAFETY: a valid descriptor and string.
            unsafe { libc::openat(folder.as_raw_fd(), name.as_ptr(), flags) }
        }
        _ => fd,
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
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
        _daemon: File,
    }

    impl Silent {
        pub fn mount(point: &Path) -> Option<Self> {
            let daemon = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fuse");
            let Ok(daemon) = daemon else {
                eprintln!("skipped: needs root and /dev/fuse");
                return None;
            };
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
            if done != 0 {
                eprintln!("skipped: needs the right to mount");
            }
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
        let mut blocking: Vec<_> = table.iter().filter(|(_, blocks)| **blocks).collect();
        blocking.sort();
        let blocking: Vec<_> = blocking
            .iter()
            .map(|(at, _)| at.to_str().unwrap())
            .collect();
        assert_eq!(blocking, ["/auto", "/home/u/drive", "/mnt/my share"]);
        assert_eq!(table.len(), 5);
        let diskless = Rc::new(parse(b"1 0 0:1 / / rw - nfs srv:/root rw"));
        let reached = walk(&diskless, Path::new("/"), Path::new("/tmp"));
        assert!(is_refused(&reached.err().unwrap()));
    }

    #[test]
    fn a_link_does_not_lead_into_such_a_mount_and_the_last_part_stays() {
        let dir = folder();
        for name in ["disk/below", "net/deep"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        std::fs::write(dir.join("disk/a.txt"), "x").unwrap();
        let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, dir.join(name)).unwrap();
        link("net/deep", "relative");
        link(dir.join("relative").to_str().unwrap(), "absolute");
        link("disk/below/../../disk", "harmless");
        link("loop", "loop");
        let table = Rc::new(Table::from([(dir.join("net"), true)]));
        let walk = |name: &str| super::walk(&table, Path::new("/"), &dir.join(name));
        for name in ["net", "net/deep", "relative", "absolute", "disk/../net"] {
            assert!(is_refused(&walk(name).err().unwrap()), "{name}");
        }
        let disk = walk("harmless").unwrap();
        assert_eq!(disk.at, dir.join("disk"));
        assert!(disk
            .find(OsStr::new("a.txt"))
            .unwrap()
            .metadata()
            .unwrap()
            .is_file());
        let missing = disk.find(OsStr::new("b.txt")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        let last = walk("").unwrap().find(OsStr::new("absolute")).unwrap();
        assert!(last.metadata().unwrap().is_symlink());
        assert!(walk("loop").is_err(), "ends");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Nothing waits for the daemon, whatever was put there in the meantime.
    #[test]
    fn a_mount_is_never_entered() {
        let dir = folder();
        for name in ["d", "net"] {
            std::fs::create_dir(dir.join(name)).unwrap();
        }
        let (mounts, file) = (Mounts::default(), dir.join("d/a.txt"));
        std::fs::write(&file, "x").unwrap();
        let reached = mounts.folder_of(None, &file).unwrap();
        let Some(silent) = Silent::mount(&dir.join("net")) else {
            std::fs::remove_dir_all(dir).unwrap();
            return;
        };
        let refused = |file: &Path| {
            mounts
                .folder_of(None, file)
                .err()
                .is_some_and(|e| is_refused(&e))
        };
        assert!(refused(&dir.join("net/a.txt")), "seen at once");
        // Another folder under the same name: what was entered stays.
        std::fs::rename(dir.join("d"), dir.join("old")).unwrap();
        std::os::unix::fs::symlink("net", dir.join("d")).unwrap();
        assert!(reached.find(OsStr::new("a.txt")).is_ok());
        std::thread::sleep(SAME);
        assert!(refused(&file), "the link leads to the mount");
        // Not in the list yet: only `openat2` notices.
        if kernel_has_openat2() {
            let old = Rc::new(Table::new());
            let into = walk(&old, Path::new("/"), &dir.join("net"));
            // Every other mount on the way is unknown too.
            assert!(is_refused(&into.err().unwrap()));
        }
        drop(reached);
        mounts.let_go();
        assert!(mounts.last.borrow().is_none());
        drop(silent);
        assert!(!refused(&dir.join("net/a.txt")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn kernel_has_openat2() -> bool {
        // SAFETY: the kernel refuses the size before it reads anything.
        unsafe { libc::syscall(libc::SYS_openat2, 0, 0, 0, 0) };
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
    }
}
