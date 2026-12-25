//! Who really wrote a file and who had read the original, as the kernel saw it.
//!
//! Input are the records of `trapd-agent-ebpf/src/file_proof.rs`. [`Proofs`]
//! answers one question: which process alone is responsible for what is in a
//! file now? Whenever something is missing for the answer (a lost or evicted
//! record, a second writer, somebody else who has the file open for writing, a
//! remote file system, an unknown user) there is none, and then nothing may be
//! done to any process; [`Doubt`] says which part was missing.
//!
//! The kernel side runs only where an action is released
//! ([`super::is_released`]). Without it nothing is proven.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::SystemTime;

use aya::maps::{Array, HashMap as KernelMap, MapData, RingBuf};
use aya::programs::RawTracePoint;
use aya::Ebpf;
use trapd_platform::procstart::own_monotonic_ns;

use super::accounting::{Key, Owner};
use super::{gap, PAIR};
use crate::collectors::linux::kernel_btf::{self, Field, FieldType};

const NAME_LEN: usize = 64;
const KIND_WRITE: u32 = 1;
const KIND_MAP: u32 = 2;
const KIND_NAMES: u32 = 3;
const KIND_SWAP: u32 = 4;
const SAME_PARENT: u32 = 1;
const SAME_GRANDPARENT: u32 = 2;
const SHARED: u32 = 4;
const USERS_KNOWN: u32 = 8;
const MAPPED: u32 = 16;

/// Time in which the kernel does not repeat a write (`REPEAT_NS` there), and
/// some slack.
const REPEAT_NS: u64 = 600_000_000;
/// What is evicted later than this is out of use.
const RECENT_NS: u64 = PAIR.as_nanos() as u64;
/// File times have the granularity of the kernel tick.
const TICK_NS: u64 = 20_000_000;
/// Files whose writers are remembered.
const MAX_FILES: usize = 65_536;
/// Different writers of one file; more are never told apart.
const MAX_WRITERS: usize = 4;
/// Processes that lately removed or renamed something.
const MAX_ACTORS: usize = 8192;

/// Local file systems whose content changes through this kernel only.
const LOCAL: &[u64] = &[
    0xEF53,      // ext2, ext3, ext4
    0x5846_5342, // xfs
    0xF2F5_2010, // f2fs
    0x0102_1994, // tmpfs
    0x794c_7630, // overlayfs
    0x9123_683E, // btrfs
    0xca45_1a4e, // bcachefs
    0x2fc1_2fc1, // zfs
];

/// `FileProof` in trapd-agent-ebpf/src/file_proof.rs.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RawProof {
    pub kind: u32,
    pub pid: u32,
    pub start_ns: u64,
    pub ppid: u32,
    pub gpid: u32,
    pub parent_start_ns: u64,
    pub grandparent_start_ns: u64,
    pub uids: [u32; 3],
    pub flags: u32,
    pub dev: u64,
    pub ino: u64,
    pub magic: u64,
    pub at_ns: u64,
    pub pid_ns: u64,
    pub level: u64,
    pub generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ReadKey {
    dev: u64,
    folder: u64,
    pid: u64,
    name: [u8; NAME_LEN],
}
// SAFETY: integers and bytes without padding.
unsafe impl aya::Pod for ReadKey {}

/// What a process read under a name.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ReadFile {
    pub start_ns: u64,
    pub ino: u64,
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    pub _pad: u32,
}
// SAFETY: integers without implicit padding.
unsafe impl aya::Pod for ReadFile {}

const fn field(structure: &'static str, member: &'static str, ty: FieldType) -> Field {
    Field {
        structure,
        member,
        ty,
        max_offset: 16_384,
    }
}

/// Slots 0.. of `PROOF_LAYOUT`.
const FIELDS: [Field; 35] = {
    use FieldType::{Anonymous32, Int, Pointer, Struct};
    [
        field("file", "f_inode", Pointer),
        field("file", "f_path", Struct("path")),
        field("path", "dentry", Pointer),
        field("file", "f_mode", Int(4)),
        field("file", "f_pos", Int(8)),
        field("inode", "i_ino", Int(8)),
        field("inode", "i_sb", Pointer),
        field("super_block", "s_dev", Int(4)),
        field("super_block", "s_magic", Int(8)),
        field("inode", "i_mode", Int(2)),
        field("inode", "i_uid", Anonymous32),
        field("inode", "i_gid", Anonymous32),
        field("inode", "i_mapping", Pointer),
        field("address_space", "i_mmap_writable", Anonymous32),
        field("address_space", "host", Pointer),
        field("inode", "i_writecount", Anonymous32),
        field("dentry", "d_parent", Pointer),
        field("dentry", "d_inode", Pointer),
        field("dentry", "d_name", Struct("qstr")),
        field("qstr", "name", Pointer),
        field("task_struct", "cred", Pointer),
        field("cred", "uid", Anonymous32),
        field("cred", "euid", Anonymous32),
        field("cred", "suid", Anonymous32),
        field("cred", "user_ns", Pointer),
        field("task_struct", "thread_pid", Pointer),
        field("pid", "level", Int(4)),
        field("task_struct", "files", Pointer),
        field("files_struct", "fdt", Pointer),
        field("fdtable", "fd", Pointer),
        field("fdtable", "max_fds", Int(4)),
        field("task_struct", "flags", Int(4)),
        field("task_struct", "nsproxy", Pointer),
        field("nsproxy", "pid_ns_for_children", Pointer),
        field("inode", "i_generation", Int(4)),
    ]
};
const SLOT_ACTIVE: u32 = 38;
const SLOT_AGENT: u32 = 39;

type Programs = [(&'static str, &'static [&'static str]); 2];
/// Programs with the names their tracepoint has in different kernels.
const PROGRAMS: Programs = [
    ("raw_proof_sys_enter", &["sys_enter"]),
    (
        "raw_proof_dirty_folio",
        &["writeback_dirty_folio", "writeback_dirty_page"],
    ),
];

/// The large maps of the kernel side, a page or an entry unless it is used.
pub const PROOF_MAPS: [&str; 3] = ["PROOF_EVENTS", "FILE_READS", "FILE_WRITES"];

/// The kernel side. Owned by the worker.
pub struct Source {
    records: RingBuf<MapData>,
    reads: KernelMap<MapData, ReadKey, ReadFile>,
    lost: Array<MapData, u64>,
}

impl Source {
    /// Attach all programs. Any failure means there is no proof at all: a
    /// missing one would leave a way to write unseen. Then nothing stays behind.
    pub fn attach(bpf: &mut Ebpf) -> anyhow::Result<Self> {
        Self::attach_or_remove(bpf, &PROGRAMS)
    }

    fn attach_or_remove(bpf: &mut Ebpf, programs: &Programs) -> anyhow::Result<Self> {
        Self::attach_all(bpf, programs).inspect_err(|_| Self::remove(bpf))
    }

    fn remove(bpf: &mut Ebpf) {
        for (name, _) in PROGRAMS {
            let program = bpf.program_mut(name).map(<&mut RawTracePoint>::try_from);
            if let Some(Ok(program)) = program {
                // It may not have been loaded.
                let _ = program.unload();
            }
        }
        for map in PROOF_MAPS {
            drop(bpf.take_map(map));
        }
    }

    fn attach_all(bpf: &mut Ebpf, programs: &Programs) -> anyhow::Result<Self> {
        use anyhow::Context;
        // The program decodes the registers of this one.
        anyhow::ensure!(cfg!(target_arch = "x86_64"), "x86_64 only");
        let offsets = kernel_btf::running_offsets(&FIELDS).context("kernel BTF layout")?;
        let mut layout: Array<_, u32> = bpf
            .map_mut("PROOF_LAYOUT")
            .context("PROOF_LAYOUT is missing")?
            .try_into()?;
        layout.set(SLOT_ACTIVE, 0, 0)?;
        for (slot, offset) in (0u32..).zip(offsets) {
            layout.set(slot, offset, 0)?;
        }
        layout.set(SLOT_AGENT, std::process::id(), 0)?;
        for &(name, hooks) in programs {
            let program: &mut RawTracePoint = bpf
                .program_mut(name)
                .with_context(|| format!("{name} is missing"))?
                .try_into()?;
            program.load().context(name)?;
            let attached = hooks.iter().any(|hook| program.attach(hook).is_ok());
            anyhow::ensure!(attached, "{name}: no tracepoint");
        }
        let mut layout: Array<_, u32> = bpf
            .map_mut("PROOF_LAYOUT")
            .context("PROOF_LAYOUT is missing")?
            .try_into()?;
        layout.set(SLOT_ACTIVE, 1, 0)?;
        let take = |bpf: &mut Ebpf, name: &str| {
            bpf.take_map(name)
                .with_context(|| format!("{name} is missing"))
        };
        Ok(Self {
            records: take(bpf, "PROOF_EVENTS")?.try_into()?,
            reads: take(bpf, "FILE_READS")?.try_into()?,
            lost: take(bpf, "PROOF_LOST")?.try_into()?,
        })
    }
}

/// `CLOCK_MONOTONIC` of this process.
pub fn now_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// The [`now_ns`] of a wall clock time.
pub fn monotonic(at: SystemTime) -> u64 {
    let now = now_ns();
    match SystemTime::now().duration_since(at) {
        Ok(ago) => now.saturating_sub(ago.as_nanos() as u64),
        Err(ahead) => {
            now.saturating_add(ahead.duration().as_nanos().try_into().unwrap_or(u64::MAX))
        }
    }
}

/// A file by kernel device number and inode number.
pub type Inode = (u64, u64);
/// Under this folder the kernel side notes files of other users by name alone.
const ANYWHERE: Inode = (0, 0);

/// One process with those above it that have the same users and namespaces.
#[derive(Debug, Clone)]
pub struct Actor {
    /// The process, its parent, its grandparent.
    chain: Vec<(Key, u64)>,
    /// The user, if real, effective and saved user are the same.
    uid: Option<u32>,
    /// Its process list and how deep that is, 0 for the host.
    container: (u64, u64),
}

impl Actor {
    fn of(raw: &RawProof) -> Option<Self> {
        let key = |pid: u32, start_ns: u64| {
            let pid = i32::try_from(pid).ok().filter(|p| *p > 1)?;
            let start = crate::collectors::linux::recent_exec::start_ticks(pid, start_ns)?;
            Some((Key { pid, start }, start_ns))
        };
        let mut chain = vec![key(raw.pid, raw.start_ns)?];
        if raw.flags & SAME_PARENT != 0 {
            if let Some(parent) = key(raw.ppid, raw.parent_start_ns) {
                chain.push(parent);
                if raw.flags & SAME_GRANDPARENT != 0 {
                    chain.extend(key(raw.gpid, raw.grandparent_start_ns));
                }
            }
        }
        let [real, effective, saved] = raw.uids;
        let known = raw.flags & USERS_KNOWN != 0 && real == effective && effective == saved;
        Some(Self {
            chain,
            uid: known.then_some(real),
            container: (raw.pid_ns, raw.level),
        })
    }

    pub fn key(&self) -> Key {
        self.chain[0].0
    }

    pub fn keys(&self) -> impl Iterator<Item = Key> + '_ {
        self.chain.iter().map(|(key, _)| *key)
    }

    /// Whether `other` may do anything to this process as it is: the same user
    /// in the same container, or root of the host.
    fn is_open_to(&self, other: &Self) -> bool {
        other.uid.is_some()
            && (other.uid == self.uid && other.container == self.container
                || other.uid == Some(0) && other.container.1 == 0)
    }

    /// The same process, parent and child, or two children of one parent.
    fn works_with(&self, other: &Self) -> bool {
        let near = |a: &Self| a.keys().take(2).collect::<Vec<_>>();
        let others = near(other);
        near(self).iter().any(|k| others.contains(k))
    }
}

#[derive(Debug, Clone)]
struct Writer {
    actor: Actor,
    last_ns: u64,
    maps: bool,
    /// Somebody else could write as well when this process did.
    shared: bool,
    local: bool,
}

#[derive(Debug, Default)]
struct Writers {
    all: Vec<Writer>,
    /// Of the inode. Another one means another file.
    version: u64,
    generation: u64,
    last_ns: u64,
    /// There were more than are kept.
    more: bool,
}

/// What happened to the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss<'a> {
    /// It is the file itself, overwritten. It may have been read under its name
    /// now or the one it had before.
    Overwritten([&'a [u8]; 2]),
    /// The file called `was` was removed, or replaced by this one.
    Name {
        was: &'a [u8],
        is: &'a [u8],
        /// Who did that, if not the writer.
        by: Option<Key>,
    },
}

/// The folder of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Folder {
    pub inode: Inode,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Who is responsible for one destroyed file.
#[derive(Debug, Clone)]
pub struct Proven {
    /// The writer first, then what is above it and took part.
    pub chain: Vec<Key>,
    pub owner: Owner,
}

/// Why it is not certain who is responsible, for the evidence.
pub type Doubt = &'static str;

type Reads = Box<dyn Fn(Inode, &[u8], Key) -> Option<ReadFile> + Send>;

#[derive(Default)]
pub struct Proofs {
    source: Option<Source>,
    /// Stands in for the kernel's map in tests.
    reads: Option<Reads>,
    files: HashMap<Inode, Writers>,
    order: VecDeque<(u64, Inode)>,
    generation: u64,
    actors: HashMap<Key, Actor>,
    actors_order: VecDeque<(u64, Key)>,
    /// All writers since this moment are known.
    complete_since: u64,
    lost: u64,
    groups: HashMap<(u32, u32), (u64, bool)>,
}

impl Proofs {
    pub fn new(source: Option<Source>) -> Self {
        Self {
            source,
            complete_since: now_ns(),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub fn with_reads(reads: Reads) -> Self {
        Self {
            reads: Some(reads),
            complete_since: 0,
            ..Self::default()
        }
    }

    /// Take what the kernel has recorded up to now.
    pub fn drain(&mut self) {
        let Some(mut source) = self.source.take() else {
            return;
        };
        // Bounded, so that a flood of writes cannot hold the worker here.
        let mut left = 200_000;
        while let Some(item) = source.records.next() {
            if item.len() < std::mem::size_of::<RawProof>() {
                continue;
            }
            // SAFETY: length checked; the record is plain integers.
            let raw = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<RawProof>()) };
            drop(item);
            self.take(&raw);
            left -= 1;
            if left == 0 {
                gap("records of writers left for later");
                self.complete_since = u64::MAX;
                break;
            }
        }
        if left > 0 && self.complete_since == u64::MAX {
            self.complete_since = now_ns();
        }
        let lost = source.lost.get(&0, 0).unwrap_or(u64::MAX);
        if lost != self.lost {
            self.lost = lost;
            self.complete_since = now_ns();
        }
        self.source = Some(source);
    }

    pub fn take(&mut self, raw: &RawProof) {
        let Some(at_ns) = own_monotonic_ns(raw.at_ns) else {
            self.complete_since = u64::MAX;
            return;
        };
        if raw.kind == KIND_SWAP {
            gap("content moved between files");
            self.complete_since = self.complete_since.max(at_ns);
            return;
        }
        let inode = (raw.dev, raw.ino);
        let Some(actor) = Actor::of(raw) else {
            // Somebody wrote it, nobody knows who.
            if matches!(raw.kind, KIND_WRITE | KIND_MAP) {
                self.writers(inode, at_ns).more = true;
            }
            return;
        };
        match raw.kind {
            KIND_WRITE | KIND_MAP => {
                let maps = raw.kind == KIND_MAP;
                let foreign_map = |maps: bool| raw.flags & MAPPED != 0 && !maps;
                let writers = self.writers(inode, at_ns);
                if writers.version != raw.generation {
                    writers.version = raw.generation;
                    writers.all.clear();
                    writers.more = false;
                }
                let key = actor.key();
                let writer = Writer {
                    actor,
                    last_ns: at_ns,
                    maps,
                    shared: raw.flags & SHARED != 0 || foreign_map(maps),
                    local: LOCAL.contains(&raw.magic),
                };
                match writers.all.iter().position(|w| w.actor.key() == key) {
                    Some(at) => {
                        let known = &mut writers.all[at];
                        let maps = known.maps || maps;
                        let shared = known.shared || raw.flags & SHARED != 0 || foreign_map(maps);
                        *known = Writer {
                            maps,
                            shared,
                            ..writer
                        };
                    }
                    None if writers.all.len() < MAX_WRITERS => writers.all.push(writer),
                    None => {
                        if !writers.more {
                            gap("too many writers of one file");
                        }
                        writers.more = true;
                    }
                }
            }
            KIND_NAMES => {
                let key = actor.key();
                if self.actors.insert(key, actor).is_none() {
                    self.actors_order.push_back((at_ns, key));
                }
                while self.actors_order.len() > MAX_ACTORS {
                    if let Some((seen, old)) = self.actors_order.pop_front() {
                        self.actors.remove(&old);
                        if at_ns.saturating_sub(seen) < RECENT_NS {
                            gap("a process that renamed something");
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// The writers of `inode`, to be changed. Keeps the number bounded.
    fn writers(&mut self, inode: Inode, at_ns: u64) -> &mut Writers {
        self.generation += 1;
        let generation = self.generation;
        self.order.push_back((generation, inode));
        while self.order.len() > MAX_FILES {
            let Some((old, file)) = self.order.pop_front() else {
                break;
            };
            // Written again since: a later place in the order stands for it.
            if self.files.get(&file).is_none_or(|w| w.generation != old) {
                continue;
            }
            if let Some(evicted) = self.files.remove(&file) {
                if at_ns.saturating_sub(evicted.last_ns) < RECENT_NS {
                    gap("writers of a file");
                }
                // A mapping writes at any later time.
                let open = evicted.more || evicted.all.iter().any(|w| w.maps);
                let known = if open {
                    at_ns
                } else {
                    evicted.last_ns + REPEAT_NS
                };
                self.complete_since = self.complete_since.max(known);
            }
        }
        let writers = self.files.entry(inode).or_default();
        writers.generation = generation;
        writers.last_ns = at_ns;
        writers
    }

    /// The only process seen writing `inode` since `since`. Good enough for a
    /// report, but others may have had a chance to.
    pub fn seen_writer(&self, inode: Inode, since: u64) -> Option<Key> {
        self.seen(inode, since).map(|w| w.actor.key())
    }

    fn seen(&self, inode: Inode, since: u64) -> Option<&Writer> {
        let writers = self.files.get(&inode).filter(|w| !w.more)?;
        let recent = |w: &&Writer| w.maps || w.last_ns + REPEAT_NS >= since;
        let mut all = writers.all.iter().filter(recent);
        let writer = all.next()?;
        all.next().is_none().then_some(writer)
    }

    /// As [`Self::seen_writer`], and nobody else can have written it.
    fn only(&self, inode: Inode, since: u64) -> Result<&Writer, Doubt> {
        if self.source.is_none() && self.reads.is_none() {
            return Err("writers_not_watched");
        }
        if since < self.complete_since {
            return Err("records_incomplete");
        }
        let Some(writer) = self.seen(inode, since) else {
            let written = self.files.contains_key(&inode);
            return Err(if written {
                "not_one_writer"
            } else {
                "writer_not_seen"
            });
        };
        if writer.shared {
            return Err("open_for_others");
        }
        if !writer.local {
            return Err("file_system");
        }
        Ok(writer)
    }

    /// Who alone turned a document into the unreadable `inode`? All of this
    /// has to hold:
    ///
    /// - one process wrote the file since `since`, and nobody could but it,
    /// - no other user ever wrote it, as far back as is known: an old descriptor
    ///   survives a change of owner,
    /// - it, or one it works with, took the original away,
    /// - one of them had read the original: a program that brings files from
    ///   elsewhere, as a copy or a restore does, has not,
    /// - none of them had read a file of that name that belongs to another user
    ///   and is not the original: a mirror that compares has read both.
    pub fn prove(
        &mut self,
        inode: Inode,
        since: u64,
        loss: Loss<'_>,
        folder: Folder,
    ) -> Result<Proven, Doubt> {
        let writer = self.only(inode, since)?.actor.clone();
        let uid = writer.uid.ok_or("user_not_known")?;
        let trusted = |w: &Writer| writer.is_open_to(&w.actor);
        let all = self.files.get(&inode).map_or(&[][..], |w| &w.all);
        if !all.iter().all(trusted) {
            return Err("written_by_other_user");
        }
        let mut chain = writer.chain.clone();
        let mut readers = chain.clone();
        if let Loss::Name {
            by: Some(other), ..
        } = loss
        {
            if other != writer.key() {
                let other = self.actors.get(&other).ok_or("remover_not_seen")?;
                if other.uid != Some(uid)
                    || other.container != writer.container
                    || !other.works_with(&writer)
                {
                    return Err("remover_not_related");
                }
                readers.extend(other.chain.iter().copied());
                // Two processes shared the work: charge what they have in common.
                chain.retain(|(k, _)| other.keys().any(|o| o == *k));
            }
        }
        let read_in = |folder: Inode, name: &[u8]| {
            let read = |(key, start_ns): &(Key, u64)| {
                self.read_by(folder, name, *key)
                    .filter(|r| r.start_ns == *start_ns)
            };
            readers.iter().find_map(read)
        };
        let read = |name: &[u8]| read_in(folder.inode, name);
        let original = match loss {
            Loss::Overwritten(names) => names
                .iter()
                .find_map(|name| read(name).filter(|r| r.ino == inode.1)),
            // A new file often gets the inode number of the one just removed.
            Loss::Name { was, is, .. } => read(was).filter(|r| was != is || r.ino != inode.1),
        }
        .ok_or("original_not_read")?;
        let names = match loss {
            Loss::Overwritten(names) => names,
            Loss::Name { was, is, .. } => [was, is],
        };
        let copied = names.iter().filter_map(|name| read_in(ANYWHERE, name));
        if copied.into_iter().any(|r| r.ino != original.ino) {
            return Err("copied_from_other_user");
        }
        if chain.is_empty() {
            return Err("remover_not_related");
        }
        let owner = self.owner(uid, (original.owner, original.group, original.mode), folder);
        Ok(Proven {
            chain: chain.into_iter().map(|(key, _)| key).collect(),
            owner,
        })
    }

    fn read_by(&self, folder: Inode, name: &[u8], key: Key) -> Option<ReadFile> {
        if let Some(reads) = &self.reads {
            return reads(folder, name, key);
        }
        let mut wanted = ReadKey {
            dev: folder.0,
            folder: folder.1,
            pid: key.pid as u64,
            name: [0; NAME_LEN],
        };
        // The kernel side cuts long names and ends them with a zero.
        let length = name.len().min(NAME_LEN - 1);
        wanted.name[..length].copy_from_slice(&name[..length]);
        self.source.as_ref()?.reads.get(&wanted, 0).ok()
    }

    /// Who besides the user of the process decides what is in the file.
    fn owner(&mut self, uid: u32, file: (u32, u32, u32), folder: Folder) -> Owner {
        let (owner, group, mode) = file;
        let anyone = |t: &mut Self, gid: u32, mode: u32| {
            mode & 0o002 != 0 || mode & 0o020 != 0 && !t.is_private(gid, uid)
        };
        // Below a sticky folder nobody can touch the names of others.
        let sticky = folder.mode & 0o1000 != 0;
        if anyone(self, group, mode) || !sticky && anyone(self, folder.gid, folder.mode) {
            return Owner::Anyone;
        }
        let foreign = |id: u32| id != uid && id != 0;
        match (owner != uid).then_some(owner) {
            // Files of root are nobody's bait, but root is not this process.
            Some(0) if !foreign(folder.uid) => Owner::Own,
            Some(other) if other == folder.uid || !foreign(folder.uid) => Owner::Of(other),
            Some(_) => Owner::Anyone,
            None if foreign(folder.uid) => Owner::Of(folder.uid),
            None => Owner::Own,
        }
    }

    /// Whether group `gid` has no other member than `uid`, as the group that
    /// distributions create with every user.
    fn is_private(&mut self, gid: u32, uid: u32) -> bool {
        const VALID_NS: u64 = 60_000_000_000;
        let now = now_ns();
        if let Some((at, private)) = self.groups.get(&(gid, uid)) {
            if now.saturating_sub(*at) < VALID_NS {
                return *private;
            }
        }
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let private = only_member(&read("/etc/passwd"), &read("/etc/group"), gid, uid);
        if self.groups.len() > 1024 {
            self.groups.clear();
        }
        self.groups.insert((gid, uid), (now, private));
        private
    }
}

fn only_member(passwd: &str, group: &str, gid: u32, uid: u32) -> bool {
    let mut names = HashSet::new();
    let mut primary = false;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let (Some(name), Some(id), Some(main)) = (
            fields.first(),
            fields.get(2).and_then(|v| v.parse::<u32>().ok()),
            fields.get(3).and_then(|v| v.parse::<u32>().ok()),
        ) else {
            continue;
        };
        if id == uid {
            names.insert(*name);
            primary |= main == gid;
        } else if main == gid {
            return false;
        }
    }
    let members = group.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.get(2)?.parse::<u32>().ok()? == gid).then(|| fields.get(3).copied())?
    });
    let mut listed = false;
    for line in members {
        listed = true;
        let mut others = line.split(',').map(str::trim).filter(|m| !m.is_empty());
        if others.any(|m| !names.contains(m)) {
            return false;
        }
    }
    primary && listed
}

/// Kernel device number of a `stat` device number.
pub fn kernel_inode(dev: u64, ino: u64) -> Inode {
    let [dev, ino] = crate::collectors::linux::honeytoken_layout::inode_key(dev, ino);
    (dev, ino)
}

/// How long before a time read from a file something can have happened.
pub fn with_slack(at: u64) -> u64 {
    at.saturating_sub(TICK_NS)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const WRITE: u32 = KIND_WRITE;
    pub const MAP: u32 = KIND_MAP;
    pub const NAMES: u32 = KIND_NAMES;

    /// A record of `who`, a process of root.
    pub fn raw(kind: u32, who: Key, (dev, ino): Inode) -> RawProof {
        let units = trapd_platform::procstart::start_time_units_per_second().unwrap();
        RawProof {
            kind,
            pid: who.pid as u32,
            start_ns: who.start * (1_000_000_000 / units) + 1,
            ppid: 0,
            gpid: 0,
            parent_start_ns: 0,
            grandparent_start_ns: 0,
            uids: [0; 3],
            flags: USERS_KNOWN,
            dev,
            ino,
            magic: LOCAL[0],
            at_ns: now_ns(),
            pid_ns: 1,
            level: 0,
            generation: 1,
        }
    }

    /// What the kernel notes when `who` reads a file of root.
    pub fn read_file(who: Key, ino: u64) -> ReadFile {
        ReadFile {
            start_ns: raw(WRITE, who, (0, 0)).start_ns,
            ino,
            owner: 0,
            group: 0,
            mode: 0o100_644,
            _pad: 0,
        }
    }

    const FILE: Inode = (8, 100);
    const OWN: Folder = Folder {
        inode: (8, 2),
        uid: 0,
        gid: 0,
        mode: 0o755,
    };

    fn key(pid: i32) -> Key {
        // Ids beyond what Linux gives out: no other test shares them.
        let pid = 50_000_000 + pid;
        Key { pid, start: 700 }
    }

    fn proofs() -> Proofs {
        Proofs::with_reads(Box::new(|folder, _, key| {
            (folder != ANYWHERE).then(|| read_file(key, FILE.1))
        }))
    }

    /// Whether the process of `raw` is made responsible for overwriting.
    fn proves(p: &mut Proofs, since: u64) -> Result<Proven, Doubt> {
        p.prove(FILE, since, Loss::Overwritten([b"a.txt"; 2]), OWN)
    }

    #[test]
    fn the_only_writer_is_responsible() {
        let mut p = proofs();
        let since = now_ns();
        assert!(proves(&mut p, since).is_err(), "nobody wrote");
        p.take(&raw(WRITE, key(1), FILE));
        p.take(&raw(WRITE, key(2), (8, 101)));
        let proven = proves(&mut p, since).unwrap();
        assert_eq!((proven.chain, proven.owner), (vec![key(1)], Owner::Own));
    }

    /// Each of these alone is enough for not acting.
    #[test]
    fn one_missing_condition_leaves_nobody_responsible() {
        type Change = fn(&mut RawProof);
        let changes: [(&str, Change); 6] = [
            ("open for writing elsewhere", |r| r.flags |= SHARED),
            ("mapped by somebody", |r| r.flags |= MAPPED),
            ("users not read", |r| r.flags = 0),
            ("a setuid program", |r| r.uids = [1000, 0, 0]),
            ("a network file system", |r| r.magic = 0x6969),
            ("no start time", |r| r.start_ns = 0),
        ];
        for (what, change) in changes {
            let mut p = proofs();
            let since = now_ns();
            let mut record = raw(WRITE, key(1), FILE);
            change(&mut record);
            p.take(&record);
            assert!(proves(&mut p, since).is_err(), "{what}");
        }
        let mut p = Proofs::with_reads(Box::new(|_, _, _| None));
        let since = now_ns();
        p.take(&raw(WRITE, key(1), FILE));
        assert!(proves(&mut p, since).is_err(), "never read");
        let mut p = Proofs::with_reads(Box::new(|_, _, key| Some(read_file(key, 999))));
        p.take(&raw(WRITE, key(1), FILE));
        assert!(proves(&mut p, since).is_err(), "read another file");
    }

    #[test]
    fn a_mapping_of_its_own_does_not_clear_the_writer_of_a_second_one() {
        for (flags, alone) in [(0, true), (MAPPED, true), (MAPPED | SHARED, false)] {
            let mut p = proofs();
            let since = now_ns();
            p.take(&raw(MAP, key(1), FILE));
            let mut fault = raw(WRITE, key(1), FILE);
            fault.flags |= flags;
            p.take(&fault);
            assert_eq!(proves(&mut p, since).is_ok(), alone, "{flags}");
        }
    }

    #[test]
    fn the_inode_number_of_the_removed_original_may_be_used_again() {
        // A file under the same name with the same number is the new file.
        for (is, lost) in [(&b"a.txt.x"[..], true), (b"a.txt", false)] {
            let mut p = proofs();
            let since = now_ns();
            p.take(&raw(WRITE, key(1), FILE));
            let (was, by) = (&b"a.txt"[..], None);
            let proven = p.prove(FILE, since, Loss::Name { was, is, by }, OWN);
            assert_eq!(proven.is_ok(), lost);
        }
    }

    #[test]
    fn a_copy_of_another_users_file_is_no_encryption() {
        for (source, alone) in [(FILE.1, true), (77, false)] {
            let mut p = Proofs::with_reads(Box::new(move |folder, _, key| {
                let ino = if folder == ANYWHERE { source } else { FILE.1 };
                Some(read_file(key, ino))
            }));
            let since = now_ns();
            p.take(&raw(WRITE, key(1), FILE));
            assert_eq!(proves(&mut p, since).is_ok(), alone, "{source}");
        }
    }

    #[test]
    fn a_write_of_another_user_is_never_forgotten() {
        // User, depth of the container, and whether that is harmless.
        for (case, (uid, level, alone)) in [(1000, 0, false), (0, 0, true), (0, 1, false)]
            .into_iter()
            .enumerate()
        {
            let mut p = proofs();
            let mut early = raw(WRITE, key(2), FILE);
            early.at_ns = 0;
            early.uids = [uid; 3];
            early.level = level;
            p.take(&early);
            let since = now_ns();
            p.take(&raw(WRITE, key(1), FILE));
            assert_eq!(proves(&mut p, since).is_ok(), alone, "case {case}");
        }
    }

    #[test]
    fn a_second_writer_counts_from_the_given_moment_and_a_mapping_always() {
        for (kind, ago, alone) in [
            (WRITE, 0, false),
            // Within the time in which the kernel does not repeat itself.
            (WRITE, REPEAT_NS / 2, false),
            (WRITE, 3 * REPEAT_NS, true),
            (MAP, 1000 * REPEAT_NS, false),
        ] {
            let mut p = proofs();
            let since = now_ns();
            let mut other = raw(kind, key(2), FILE);
            other.at_ns = since.saturating_sub(ago);
            p.take(&other);
            p.take(&raw(WRITE, key(1), FILE));
            assert_eq!(proves(&mut p, since).is_ok(), alone, "{kind} {ago}");
        }
    }

    #[test]
    fn a_new_file_does_not_inherit_the_writers_of_the_last_one() {
        for (generation, alone) in [(1, false), (2, true)] {
            let mut p = proofs();
            let since = now_ns();
            p.take(&raw(WRITE, key(2), FILE));
            let mut record = raw(WRITE, key(1), FILE);
            record.generation = generation;
            p.take(&record);
            assert_eq!(proves(&mut p, since).is_ok(), alone, "{generation}");
        }
    }

    /// Needs root and `TRAPD_EBPF_PATH`, as the lab in
    /// `prevention/engine/ransomware_lab_tests.rs`.
    #[test]
    #[ignore = "needs root and eBPF"]
    fn ransomware_lab_a_proof_that_fails_halfway_leaves_nothing() {
        use crate::collectors::linux::tracepoint_layout::{load, load_with_proof};
        let bytes = std::fs::read(std::env::var_os("TRAPD_EBPF_PATH").unwrap()).unwrap();
        // The memory of all maps this process holds.
        let memory = || -> u64 {
            let info = std::fs::read_dir("/proc/self/fdinfo").unwrap().flatten();
            info.filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .filter(|text| text.contains("map_type:"))
                .filter_map(|text| {
                    let line = text.lines().find_map(|l| l.strip_prefix("memlock:"));
                    line?.trim().parse::<u64>().ok()
                })
                .sum()
        };
        let small = load(&bytes).unwrap();
        let without = memory();
        drop(small);
        let mut bpf = load_with_proof(&bytes).unwrap();
        assert!(memory() > without + 10_000_000);
        let mut broken = PROGRAMS;
        broken[1].1 = &["no_such_tracepoint"];
        assert!(Source::attach_or_remove(&mut bpf, &broken).is_err());
        assert!(memory() <= without);
        for (name, _) in PROGRAMS {
            assert!(bpf.program(name).unwrap().fd().is_err(), "{name}");
        }
    }

    #[test]
    fn a_gap_in_the_records_ends_every_proof_before_it() {
        let run = |gap: fn(&mut Proofs)| {
            let mut p = proofs();
            let since = now_ns();
            p.take(&raw(WRITE, key(1), FILE));
            gap(&mut p);
            proves(&mut p, since).is_ok()
        };
        assert!(run(|_| {}));
        assert!(!run(|p| p.complete_since = now_ns()), "lost records");
        assert!(!run(|p| p.take(&raw(KIND_SWAP, key(3), (8, 1)))));
        let flood = |p: &mut Proofs| {
            for ino in 0..=MAX_FILES as u64 {
                p.take(&raw(WRITE, key(4), (9, ino)));
            }
            assert!(p.files.len() <= MAX_FILES && p.order.len() <= MAX_FILES);
        };
        assert!(!run(flood), "evicted");
    }

    #[test]
    fn the_chain_ends_where_the_kernel_says_the_user_changes() {
        for (flags, length) in [
            (0, 1),
            (SAME_PARENT, 2),
            (SAME_GRANDPARENT, 1),
            (SAME_PARENT | SAME_GRANDPARENT, 3),
        ] {
            let mut p = proofs();
            let since = now_ns();
            let mut record = raw(WRITE, key(1), FILE);
            record.flags |= flags;
            record.ppid = key(2).pid as u32;
            record.gpid = key(3).pid as u32;
            record.parent_start_ns = record.start_ns;
            record.grandparent_start_ns = record.start_ns;
            p.take(&record);
            let chain = proves(&mut p, since).unwrap().chain;
            assert_eq!(chain, [key(1), key(2), key(3)][..length], "{flags}");
        }
    }

    #[test]
    fn whoever_else_controls_the_file_is_known() {
        let folder = |uid, mode| Folder {
            inode: OWN.inode,
            uid,
            gid: uid,
            mode,
        };
        // Ids no system has, so no group is private.
        let (user, other) = (3_999_001, 3_999_002);
        for (case, (uid, owner, mode, folder, expected)) in [
            (0, 0, 0o644, folder(0, 0o755), Owner::Own),
            (0, 0, 0o644, folder(0, 0o1777), Owner::Own),
            (0, 0, 0o644, folder(0, 0o777), Owner::Anyone),
            (0, 0, 0o666, folder(0, 0o755), Owner::Anyone),
            (0, user, 0o644, folder(user, 0o755), Owner::Of(user)),
            (0, user, 0o644, folder(0, 0o755), Owner::Of(user)),
            (0, 0, 0o644, folder(user, 0o755), Owner::Of(user)),
            (0, user, 0o664, folder(user, 0o755), Owner::Anyone),
            (0, user, 0o644, folder(other, 0o755), Owner::Anyone),
            (user, user, 0o644, folder(user, 0o700), Owner::Own),
            (user, other, 0o644, folder(user, 0o755), Owner::Of(other)),
        ]
        .into_iter()
        .enumerate()
        {
            let found = proofs().owner(uid, (owner, owner, mode), folder);
            assert_eq!(found, expected, "case {case}");
        }
    }

    #[test]
    fn a_group_of_one_is_private() {
        let passwd = "root:x:0:0::/root:/bin/sh\na:x:1000:1000::/h:/bin/sh\n\
                      b:x:1001:1001::/h:/bin/sh\nc:x:1002:100::/h:/bin/sh\n";
        let group = "root:x:0:\na:x:1000:\nb:x:1001:a\nusers:x:100:\n";
        for (case, (gid, uid, private)) in [
            (0, 0, true),
            (1000, 1000, true),
            (1001, 1001, false), // a is a member
            (100, 1002, true),
            (100, 1000, false),
            (55, 1000, false), // not known here
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(only_member(passwd, group, gid, uid), private, "case {case}");
        }
    }

    #[test]
    fn an_original_is_taken_away_by_a_process_that_belongs_to_the_writer() {
        let run = |shared_parent: bool, seen: bool, uid: u32| {
            let mut p = Proofs::with_reads(Box::new(|folder, name, key| {
                (folder != ANYWHERE && name == b"a.txt").then(|| read_file(key, 7))
            }));
            let since = now_ns();
            let mut write = raw(WRITE, key(1), FILE);
            let mut unlink = raw(NAMES, key(2), (0, 0));
            if shared_parent {
                for record in [&mut write, &mut unlink] {
                    record.flags |= SAME_PARENT;
                    record.ppid = key(3).pid as u32;
                    record.parent_start_ns = record.start_ns;
                }
            }
            unlink.uids = [uid; 3];
            p.take(&write);
            if seen {
                p.take(&unlink);
            }
            let loss = Loss::Name {
                was: b"a.txt",
                is: b"a.txt.x",
                by: Some(key(2)),
            };
            p.prove(FILE, since, loss, OWN).map(|p| p.chain)
        };
        assert_eq!(run(true, true, 0), Ok(vec![key(3)]));
        assert_eq!(run(false, true, 0), Err("remover_not_related"));
        assert_eq!(run(true, false, 0), Err("remover_not_seen"));
        assert_eq!(run(true, true, 1000), Err("remover_not_related"));
    }
}
