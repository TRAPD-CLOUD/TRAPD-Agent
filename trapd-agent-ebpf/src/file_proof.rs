//! Who really wrote a file, and who had read it before.
//!
//! The syscall records of `file_open` and `file_manip` say what a process asked
//! for. That is a hint where to look, never a proof: the call may fail, and
//! whoever opens a file need not be the one who writes it. The two programs
//! here name the inode behind a descriptor and the process with its users.
//!
//! - [`raw_proof_sys_enter`] sees every call that writes through a descriptor
//!   or maps a file. It runs before the kernel acts: whoever reads a file first
//!   and drains `PROOF_EVENTS` afterwards has seen these writers of what was
//!   read. A call that then fails names one writer too many, which only leads
//!   to less being done.
//! - [`raw_proof_dirty_folio`] sees a page of a file become dirty, by whatever
//!   way: `io_uring`, AIO, a mapping. A page that is dirty already is not
//!   reported again.
//!
//! Neither sees a write that goes around both, such as direct I/O through
//! `io_uring`. Therefore each record also says whether anybody else has the
//! file open for writing at that moment ([`SHARED`]).
//!
//! Raw tracepoints, because they run on every supported kernel, also where
//! kprobes and trampolines are not allowed. x86_64 only, see `raw_syscalls`.

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{map, raw_tracepoint},
    maps::{Array, LruHashMap, RingBuf},
    programs::RawTracePointContext,
    EbpfContext,
};

pub const NAME_LEN: usize = 64;

const KIND_WRITE: u32 = 1;
/// A writable shared mapping: may write at any later time.
const KIND_MAP: u32 = 2;
/// The process asked to unlink or rename something.
const KIND_NAMES: u32 = 3;
/// An ioctl that moves content between files without a write.
const KIND_SWAP: u32 = 4;
/// Not reported, only limits how often [`FILE_READS`] is written.
const KIND_READ: u32 = 5;

/// The parent has the same users and namespaces as the process.
const SAME_PARENT: u32 = 1;
/// So has the grandparent.
const SAME_GRANDPARENT: u32 = 2;
/// More than one open file or more than one mapping can write the file.
const SHARED: u32 = 4;
/// `uids` were read.
const USERS_KNOWN: u32 = 8;
/// There is a writable shared mapping. A child inherits those of its parent
/// without a call, but each one counts.
const MAPPED: u32 = 16;

/// `RawProof` in agent/src/collectors/linux/file_encryption/proof.rs.
#[repr(C)]
pub struct FileProof {
    pub kind: u32,
    pub pid: u32,
    pub start_ns: u64,
    pub ppid: u32,
    pub gpid: u32,
    pub parent_start_ns: u64,
    pub grandparent_start_ns: u64,
    /// Real, effective and saved user of the process.
    pub uids: [u32; 3],
    pub flags: u32,
    /// Kernel `dev_t`.
    pub dev: u64,
    pub ino: u64,
    /// `super_block.s_magic`: the kind of file system.
    pub magic: u64,
    pub at_ns: u64,
    /// Identifies the process list (pid namespace) the process works in, and
    /// how deep that is; 0 is the host. The root user of a container is not the
    /// one of the host.
    pub pid_ns: u64,
    pub level: u64,
    /// Tells files apart that had the same inode number one after the other.
    pub generation: u64,
}

#[map]
static PROOF_EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Records that did not fit. After one nobody can say who wrote what.
#[map]
static PROOF_LOST: Array<u64> = Array::with_max_entries(1, 0);

/// Offsets from the running kernel's BTF in the order of `FIELDS` in
/// agent/src/collectors/linux/file_encryption/proof.rs, then [`ACTIVE`] and
/// [`AGENT`].
#[map]
static PROOF_LAYOUT: Array<u32> = Array::with_max_entries(40, 0);
const FILE_INODE: u32 = 0;
const FILE_PATH: u32 = 1;
const PATH_DENTRY: u32 = 2;
const FILE_MODE: u32 = 3;
const FILE_POS: u32 = 4;
const INODE_INO: u32 = 5;
const INODE_SB: u32 = 6;
const SB_DEV: u32 = 7;
const SB_MAGIC: u32 = 8;
const INODE_MODE: u32 = 9;
const INODE_UID: u32 = 10;
const INODE_GID: u32 = 11;
const INODE_MAPPING: u32 = 12;
const MAPPING_WRITABLE: u32 = 13;
const MAPPING_HOST: u32 = 14;
const INODE_WRITERS: u32 = 15;
const DENTRY_PARENT: u32 = 16;
const DENTRY_INODE: u32 = 17;
const DENTRY_NAME: u32 = 18;
const QSTR_NAME: u32 = 19;
const TASK_CRED: u32 = 20;
const CRED_UID: u32 = 21;
const CRED_EUID: u32 = 22;
const CRED_SUID: u32 = 23;
const CRED_USER_NS: u32 = 24;
const TASK_PID: u32 = 25;
const PID_LEVEL: u32 = 26;
const TASK_FILES: u32 = 27;
const FILES_TABLE: u32 = 28;
const TABLE_FILES: u32 = 29;
const TABLE_SIZE: u32 = 30;
const TASK_FLAGS: u32 = 31;
const TASK_PROXY: u32 = 32;
const PROXY_PID_NS: u32 = 33;
const INODE_GENERATION: u32 = 34;
/// 1 once all offsets are set.
const ACTIVE: u32 = 38;
/// Process id of the agent, whose own reads are no evidence.
const AGENT: u32 = 39;

const MAX_OFFSET: u32 = 16384;

/// A name in a folder, and a process.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReadKey {
    pub dev: u64,
    pub folder: u64,
    pub pid: u64,
    pub name: [u8; NAME_LEN],
}

/// What the process read there.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReadFile {
    pub start_ns: u64,
    pub ino: u64,
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    pub _pad: u32,
}

/// Files that were read from their start. Each read is noted for a parent of the
/// same user as well, so that `cat a | tool > b` counts for the script.
#[map]
static FILE_READS: LruHashMap<ReadKey, ReadFile> = LruHashMap::with_max_entries(65_536, 0);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WriteKey {
    pub dev: u64,
    pub ino: u64,
    pub pid: u64,
}

/// When this was last reported of this process and file. `dev` holds the kind of
/// record in its upper half, `pid` the generation of the inode.
#[map]
static FILE_WRITES: LruHashMap<WriteKey, u64> = LruHashMap::with_max_entries(32_768, 0);
/// A process that keeps writing is reported this often. Userspace adds it to
/// the time it looks back (`REPEAT_NS` there).
const REPEAT_NS: u64 = 500_000_000;

const FMODE_WRITE: u32 = 2;
const PF_KTHREAD: u32 = 0x0020_0000;
const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;

// `struct pt_regs` offsets of the syscall arguments (di, si, dx, r10, r8).
const ARGS: [usize; 5] = [112, 104, 96, 56, 72];
const PT_REGS_CS: usize = 136;
/// See `raw_syscalls::USER_CS_64`.
const USER_CS_64: u64 = 0x33;

#[inline(always)]
fn offset(slot: u32) -> usize {
    match PROOF_LAYOUT.get(slot) {
        Some(&o) if o <= MAX_OFFSET => o as usize,
        _ => 0,
    }
}

#[inline(always)]
fn read<T: Copy + Default>(base: usize, slot: u32) -> T {
    if base == 0 {
        return T::default();
    }
    unsafe { bpf_probe_read_kernel(base.wrapping_add(offset(slot)) as *const T) }
        .unwrap_or_default()
}

#[inline(always)]
fn active() -> bool {
    PROOF_LAYOUT.get(ACTIVE).copied() == Some(1)
}

#[inline(always)]
fn is_regular(inode: usize) -> bool {
    inode != 0 && read::<u16>(inode, INODE_MODE) & S_IFMT == S_IFREG
}

/// The open file behind a descriptor of the current process, if regular.
#[inline(always)]
fn file_of(fd: u64) -> Option<(usize, usize)> {
    let task = unsafe { bpf_get_current_task() } as usize;
    let table: usize = read(read(task, TASK_FILES), FILES_TABLE);
    let fd = fd as u32;
    if table == 0 || fd >= read::<u32>(table, TABLE_SIZE) {
        return None;
    }
    let files: usize = read(table, TABLE_FILES);
    let file = unsafe { bpf_probe_read_kernel((files as *const usize).wrapping_add(fd as usize)) }
        .unwrap_or(0);
    let inode: usize = read(file, FILE_INODE);
    is_regular(inode).then_some((file, inode))
}

/// Not an `Option`: the compiler reads the fields of a `None` from the stack
/// before it looks whether there are any, which verifiers before Linux 6.3 (and
/// without the backport) reject as a read of uninitialised memory.
#[derive(Clone, Copy)]
struct Users {
    /// Without it the rest means nothing.
    known: bool,
    uids: [u32; 3],
    user_ns: usize,
    pid_ns: usize,
    level: u32,
}

#[inline(always)]
fn users(task: usize) -> Users {
    let cred: usize = read(task, TASK_CRED);
    let pid: usize = read(task, TASK_PID);
    let user_ns: usize = read(cred, CRED_USER_NS);
    Users {
        known: cred != 0 && pid != 0 && user_ns != 0,
        uids: [
            read(cred, CRED_UID),
            read(cred, CRED_EUID),
            read(cred, CRED_SUID),
        ],
        user_ns,
        pid_ns: read(read(task, TASK_PROXY), PROXY_PID_NS),
        level: read(pid, PID_LEVEL),
    }
}

#[inline(always)]
fn same(a: &Users, b: &Users) -> bool {
    a.known
        && b.known
        && a.uids[0] == b.uids[0]
        && a.uids[1] == b.uids[1]
        && a.uids[2] == b.uids[2]
        && a.user_ns == b.user_ns
        && a.level == b.level
}

#[inline(never)]
fn emit(kind: u32, inode: usize) -> i32 {
    let task = unsafe { bpf_get_current_task() } as usize;
    let Some(mut entry) = PROOF_EVENTS.reserve::<FileProof>(0) else {
        if let Some(lost) = PROOF_LOST.get_ptr_mut(0) {
            // Racing increments may merge, but the value always changes.
            unsafe { *lost += 1 };
        }
        crate::dropcount::record_drop(crate::dropcount::SLOT_FILE_PROOF);
        return 0;
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.kind = kind;
    ev.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    ev.start_ns = crate::task::current_start_ns();
    ev.at_ns = unsafe { bpf_ktime_get_ns() };
    let (parent, ppid, parent_start) = crate::task::parent_of(task);
    let (grandparent, gpid, grandparent_start) = crate::task::parent_of(parent);
    ev.ppid = ppid;
    ev.parent_start_ns = parent_start;
    ev.gpid = gpid;
    ev.grandparent_start_ns = grandparent_start;
    ev.uids = [u32::MAX; 3];
    ev.flags = 0;
    ev.pid_ns = 0;
    ev.level = u64::MAX;
    let own = users(task);
    if own.known {
        ev.uids[0] = own.uids[0];
        ev.uids[1] = own.uids[1];
        ev.uids[2] = own.uids[2];
        ev.pid_ns = own.pid_ns as u64;
        ev.level = own.level as u64;
        ev.flags |= USERS_KNOWN;
        if same(&own, &users(parent)) {
            ev.flags |= SAME_PARENT;
            if same(&own, &users(grandparent)) {
                ev.flags |= SAME_GRANDPARENT;
            }
        }
    }
    let sb: usize = read(inode, INODE_SB);
    ev.dev = read::<u32>(sb, SB_DEV) as u64;
    ev.magic = read(sb, SB_MAGIC);
    ev.ino = read(inode, INODE_INO);
    ev.generation = read::<u32>(inode, INODE_GENERATION) as u64;
    let mapping: usize = read(inode, INODE_MAPPING);
    let mappings = read::<i32>(mapping, MAPPING_WRITABLE);
    if mappings > 0 {
        ev.flags |= MAPPED;
    }
    if mappings > 1 || read::<i32>(inode, INODE_WRITERS) > 1 {
        ev.flags |= SHARED;
    }
    entry.submit(0);
    0
}

/// Whether the process did the same to the file a moment ago.
#[inline(always)]
fn repeated(kind: u32, inode: usize) -> bool {
    let sb: usize = read(inode, INODE_SB);
    let key = WriteKey {
        dev: read::<u32>(sb, SB_DEV) as u64 | (kind as u64) << 32,
        ino: read(inode, INODE_INO),
        pid: bpf_get_current_pid_tgid() >> 32
            | (read::<u32>(inode, INODE_GENERATION) as u64) << 32,
    };
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(&last) = unsafe { FILE_WRITES.get(&key) } {
        if now.wrapping_sub(last) < REPEAT_NS {
            return true;
        }
    }
    let _ = FILE_WRITES.insert(&key, &now, 0);
    false
}

/// Report, unless the same was reported a moment ago: no program may be able
/// to fill the buffer with repetitions.
#[inline(never)]
fn note(kind: u32, inode: usize) -> i32 {
    if repeated(kind, inode) {
        return 0;
    }
    emit(kind, inode)
}

/// Note a file of another user by its name alone: who writes a file of the
/// same name elsewhere may only be copying it.
#[inline(always)]
fn note_foreign(key: &mut ReadKey, value: &ReadFile) {
    let (dev, folder) = (key.dev, key.folder);
    (key.dev, key.folder) = (0, 0);
    let _ = FILE_READS.insert(key, value, 0);
    (key.dev, key.folder) = (dev, folder);
}

#[inline(never)]
fn note_read(file: usize, inode: usize) -> i32 {
    let pid = bpf_get_current_pid_tgid() >> 32;
    // A database reads one file all the time, and always at position 0.
    if PROOF_LAYOUT.get(AGENT).copied() == Some(pid as u32) || repeated(KIND_READ, inode) {
        return 0;
    }
    let dentry: usize = read(file.wrapping_add(offset(FILE_PATH)), PATH_DENTRY);
    let folder: usize = read(read(dentry, DENTRY_PARENT), DENTRY_INODE);
    let name: usize = read(dentry.wrapping_add(offset(DENTRY_NAME)), QSTR_NAME);
    if dentry == 0 || folder == 0 || name == 0 {
        return 0;
    }
    let sb: usize = read(inode, INODE_SB);
    let mut key = ReadKey {
        dev: read::<u32>(sb, SB_DEV) as u64,
        folder: read(folder, INODE_INO),
        pid,
        name: [0; NAME_LEN],
    };
    if unsafe { bpf_probe_read_kernel_str_bytes(name as *const u8, &mut key.name) }.is_err() {
        return 0;
    }
    let mut value = ReadFile {
        start_ns: crate::task::current_start_ns(),
        ino: read(inode, INODE_INO),
        owner: read(inode, INODE_UID),
        group: read(inode, INODE_GID),
        mode: read::<u16>(inode, INODE_MODE) as u32,
        _pad: 0,
    };
    let _ = FILE_READS.insert(&key, &value, 0);
    let foreign = value.owner != 0 && value.owner != bpf_get_current_uid_gid() as u32;
    if foreign {
        note_foreign(&mut key, &value);
    }
    let task = unsafe { bpf_get_current_task() } as usize;
    let (parent, ppid, parent_start) = crate::task::parent_of(task);
    // What another user reads says nothing about the parent.
    let own = same(&users(task), &users(parent));
    if ppid > 1 && own {
        key.pid = ppid as u64;
        value.start_ns = parent_start;
        let _ = FILE_READS.insert(&key, &value, 0);
        if foreign {
            note_foreign(&mut key, &value);
        }
    }
    0
}

#[inline(always)]
fn reads(fd: u64) {
    if let Some((file, inode)) = file_of(fd) {
        // Reading on is no news.
        if read::<u64>(file, FILE_POS) == 0 {
            note_read(file, inode);
        }
    }
}

#[inline(always)]
fn writes(fd: u64) {
    if let Some((file, inode)) = file_of(fd) {
        if read::<u32>(file, FILE_MODE) & FMODE_WRITE != 0 {
            note(KIND_WRITE, inode);
        }
    }
}

#[inline(always)]
fn maps(fd: u64, flags: u64) {
    let Some((file, inode)) = file_of(fd) else {
        return;
    };
    note_read(file, inode);
    // MAP_SHARED, MAP_SHARED_VALIDATE. The protection can be raised later as
    // long as the file was opened for writing.
    if matches!(flags & 0xf, 1 | 3) && read::<u32>(file, FILE_MODE) & FMODE_WRITE != 0 {
        note(KIND_MAP, inode);
    }
}

/// Raw tracepoint: raw_syscalls/sys_enter, see `raw_syscalls::raw_sys_enter`.
#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn raw_proof_sys_enter(ctx: RawTracePointContext) -> i32 {
    let args = ctx.as_ptr() as *const u64;
    let nr = unsafe { *args.add(1) };
    if !matches!(
        nr,
        0 | 1 | 9 | 16..=20 | 40 | 82 | 87 | 263 | 264 | 275 | 295 | 296 | 316 | 326 | 327 | 328
    ) || !active()
    {
        return 0;
    }
    let regs = unsafe { *args } as *const u8;
    let at = |offset: usize| -> u64 {
        unsafe { bpf_probe_read_kernel(regs.wrapping_add(offset) as *const u64) }.unwrap_or(0)
    };
    if at(PT_REGS_CS) & 0xffff != USER_CS_64 {
        return 0;
    }
    match nr {
        // read, pread64, readv, preadv, preadv2
        0 | 17 | 19 | 295 | 327 => reads(at(ARGS[0])),
        // write, pwrite64, writev, pwritev, pwritev2
        1 | 18 | 20 | 296 | 328 => writes(at(ARGS[0])),
        // mmap without MAP_ANONYMOUS
        9 if at(ARGS[3]) & 0x20 == 0 => maps(at(ARGS[4]), at(ARGS[3])),
        // sendfile(out, in, ...)
        40 => {
            reads(at(ARGS[1]));
            writes(at(ARGS[0]));
        }
        // splice, copy_file_range (in, offset, out, ...)
        275 | 326 => {
            reads(at(ARGS[0]));
            writes(at(ARGS[2]));
        }
        16 => match at(ARGS[1]) as u32 {
            // FICLONE, FICLONERANGE
            0x4004_9409 | 0x4020_940d => writes(at(ARGS[0])),
            // Type and number: EXT4_IOC_MOVE_EXT, XFS_IOC_SWAPEXT,
            // XFS_IOC_EXCHANGE_RANGE, F2FS_IOC_MOVE_RANGE.
            cmd if matches!(cmd & 0xffff, 0x660f | 0x586d | 0x5881 | 0xf509) => {
                note(KIND_SWAP, 0);
            }
            _ => {}
        },
        82 | 87 | 263 | 264 | 316 => {
            note(KIND_NAMES, 0);
        }
        _ => {}
    }
    0
}

/// Raw tracepoint: writeback/writeback_dirty_folio(folio, mapping), before
/// Linux 5.18 writeback_dirty_page(page, mapping).
#[raw_tracepoint(tracepoint = "writeback_dirty_folio")]
pub fn raw_proof_dirty_folio(ctx: RawTracePointContext) -> i32 {
    if !active() {
        return 0;
    }
    let mapping = unsafe { *(ctx.as_ptr() as *const u64).add(1) } as usize;
    let inode: usize = read(mapping, MAPPING_HOST);
    if !is_regular(inode) {
        return 0;
    }
    // Writeback itself, not a program.
    let task = unsafe { bpf_get_current_task() } as usize;
    if read::<u32>(task, TASK_FLAGS) & PF_KTHREAD != 0 {
        return 0;
    }
    note(KIND_WRITE, inode)
}
