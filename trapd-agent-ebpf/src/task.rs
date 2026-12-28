//! The start time of the current task, as process-generation evidence.
//!
//! A PID names a process only together with its start time. Events that carry
//! it let userspace tell a process from a later owner of the same PID.

use aya_ebpf::{
    helpers::{bpf_get_current_task, bpf_probe_read_kernel},
    macros::map,
    maps::Array,
};

/// Slot 0: offset of `task_struct.start_boottime` (`real_start_time` before
/// Linux 5.5), slot 2: offset of `task_struct.group_leader`, both written by
/// the agent from the running kernel's BTF. Slot 1: 1 once both are set.
/// Unset (no BTF, old agent) reports no start time.
///
/// Slots 3 to 10 lead from the task to its program file and its parent (see
/// [`current_image`]): `task_struct.mm`, `mm_struct.exe_file`, `file.f_inode`,
/// `inode.i_ino`, `inode.i_sb`, `super_block.s_dev`, `task_struct.real_parent`,
/// `task_struct.tgid`. Slot 11: 1 once all eight are set. An offset may be 0
/// here, so only the activation slot says whether they are valid.
///
/// Slot 12: `task_struct.pid`. Slot 13: 1 once the slots 0, 2, 10 and 12 that
/// [`fork_identity`] needs are set.
///
/// Slots 14 and 15: `inode.i_mode`, `inode.i_uid`. Slot 16: 1 once both and
/// the slots 3 to 5 are set (see [`current_image_setuid_root`]).
///
/// Slots 17 to 21 lead from the task to the mount of its root directory (see
/// [`current_root_mount_into`]): `task_struct.fs`, `fs->root.mnt`,
/// `fs->root.dentry`, `vfsmount.mnt_root`, and the distance from the `vfsmount`
/// in a `mount` to `mount.mnt_id`. Slot 22: 1 once all five are set.
#[map]
static TASK_LAYOUT: Array<u32> = Array::with_max_entries(23, 0);

/// Bound the agent enforces too; anything larger is treated as unset.
const MAX_TASK_OFFSET: u32 = 16384;

/// Boot-based start time of the current process in nanoseconds, the value
/// behind field 22 of `/proc/<pid>/stat`; 0 when unknown. Read from the thread
/// group leader: events carry the process id (tgid), and a worker thread's own
/// start time would name no process at all.
#[inline(always)]
pub(crate) fn current_start_ns() -> u64 {
    if TASK_LAYOUT.get(1).copied() != Some(1) {
        return 0;
    }
    let offset = match TASK_LAYOUT.get(0) {
        Some(&offset) if offset != 0 && offset <= MAX_TASK_OFFSET => offset,
        _ => return 0,
    };
    let leader_offset = match TASK_LAYOUT.get(2) {
        Some(&offset) if offset != 0 && offset <= MAX_TASK_OFFSET => offset,
        _ => return 0,
    };
    let task = unsafe { bpf_get_current_task() } as usize;
    if task == 0 {
        return 0;
    }
    let leader = unsafe {
        bpf_probe_read_kernel(task.wrapping_add(leader_offset as usize) as *const usize)
    }
    .unwrap_or(0);
    if leader == 0 {
        return 0;
    }
    unsafe { bpf_probe_read_kernel(leader.wrapping_add(offset as usize) as *const u64) }.unwrap_or(0)
}

/// Process id and start time (as [`current_start_ns`]) of the process that is
/// the parent of the current one right now; `(0, 0)` when unknown, a start time
/// of 0 when only that could not be read. The parent may be a worker thread, so
/// both are read by process. A parent that exits cannot be freed meanwhile:
/// tracepoint programs run inside an RCU read section.
#[inline(always)]
pub(crate) fn current_parent() -> (u32, u64) {
    if TASK_LAYOUT.get(1).copied() != Some(1) || TASK_LAYOUT.get(11).copied() != Some(1) {
        return (0, 0);
    }
    let (Some(start), Some(leader), Some(real_parent), Some(tgid)) =
        (layout(0), layout(2), layout(9), layout(10))
    else {
        return (0, 0);
    };
    let parent = read_ptr(unsafe { bpf_get_current_task() } as usize, real_parent);
    if parent == 0 {
        return (0, 0);
    }
    let pid = unsafe { bpf_probe_read_kernel(parent.wrapping_add(tgid) as *const u32) }.unwrap_or(0);
    let parent_leader = read_ptr(parent, leader);
    if pid == 0 || parent_leader == 0 {
        return (pid, 0);
    }
    let started = unsafe {
        bpf_probe_read_kernel(parent_leader.wrapping_add(start) as *const u64)
    };
    (pid, started.unwrap_or(0))
}

/// Task, process id and start time of the parent process of `task`; zeros when
/// unknown. See [`current_parent`] for why the pointers stay valid.
#[inline(always)]
pub(crate) fn parent_of(task: usize) -> (usize, u32, u64) {
    if task == 0 || TASK_LAYOUT.get(1).copied() != Some(1) || TASK_LAYOUT.get(11).copied() != Some(1)
    {
        return (0, 0, 0);
    }
    let (Some(start), Some(leader), Some(real_parent), Some(tgid)) =
        (layout(0), layout(2), layout(9), layout(10))
    else {
        return (0, 0, 0);
    };
    let parent = read_ptr(read_ptr(task, real_parent), leader);
    if parent == 0 {
        return (0, 0, 0);
    }
    let pid = unsafe { bpf_probe_read_kernel(parent.wrapping_add(tgid) as *const u32) };
    let started = unsafe { bpf_probe_read_kernel(parent.wrapping_add(start) as *const u64) };
    (parent, pid.unwrap_or(0), started.unwrap_or(0))
}

/// Both sides of a fork, by process rather than by thread.
pub(crate) struct Fork {
    pub parent_tgid: u32,
    pub parent_start_ns: u64,
    pub child_pid: u32,
    pub child_tgid: u32,
    pub child_start_ns: u64,
}

/// Read who forked whom from the two `task_struct`s of `sched_process_fork`.
/// `None` without the layout or when an id cannot be read. A start time that
/// cannot be read is 0, never replaced by another one. Six reads of kernel
/// memory per created task.
#[inline(always)]
pub(crate) fn fork_identity(parent: usize, child: usize) -> Option<Fork> {
    if TASK_LAYOUT.get(13).copied() != Some(1) || parent == 0 || child == 0 {
        return None;
    }
    let (start, leader, tgid, pid) = (layout(0)?, layout(2)?, layout(10)?, layout(12)?);
    let id = |task: usize, offset: usize| unsafe {
        bpf_probe_read_kernel(task.wrapping_add(offset) as *const u32).ok()
    };
    let started = |task: usize| {
        if task == 0 {
            return 0;
        }
        unsafe { bpf_probe_read_kernel(task.wrapping_add(start) as *const u64) }.unwrap_or(0)
    };
    Some(Fork {
        parent_tgid: id(parent, tgid)?,
        parent_start_ns: started(read_ptr(parent, leader)),
        child_pid: id(child, pid)?,
        child_tgid: id(child, tgid)?,
        child_start_ns: started(child),
    })
}

/// The program file a process runs and the process that created it.
pub(crate) struct Image {
    /// Kernel-encoded `dev_t` (major << 20 | minor) of the program file; 0
    /// together with `ino` when unknown.
    pub dev: u64,
    pub ino: u64,
    /// Process id of the parent, 0 when unknown.
    pub ppid: u32,
}

#[inline(always)]
fn layout(slot: u32) -> Option<usize> {
    match TASK_LAYOUT.get(slot) {
        Some(&offset) if offset <= MAX_TASK_OFFSET => Some(offset as usize),
        _ => None,
    }
}

#[inline(always)]
fn read_ptr(base: usize, offset: usize) -> usize {
    if base == 0 {
        return 0;
    }
    unsafe { bpf_probe_read_kernel(base.wrapping_add(offset) as *const usize) }.unwrap_or(0)
}

/// Which file the current process runs (`mm->exe_file`) and who its parent
/// is, read at the moment of the event. A process that exits right after an
/// access leaves nothing in `/proc`; with the file's identity userspace can
/// still prove that it ran the same program as its parent (it never exec'd)
/// and name that program. Kernel threads have no `mm` and report zeros.
#[inline(always)]
pub(crate) fn current_image() -> Image {
    let mut image = Image { dev: 0, ino: 0, ppid: 0 };
    if TASK_LAYOUT.get(11).copied() != Some(1) {
        return image;
    }
    let (Some(mm), Some(exe_file), Some(f_inode), Some(i_ino), Some(i_sb), Some(s_dev), Some(parent), Some(tgid)) = (
        layout(3), layout(4), layout(5), layout(6), layout(7), layout(8), layout(9), layout(10),
    ) else {
        return image;
    };
    let task = unsafe { bpf_get_current_task() } as usize;
    if task == 0 {
        return image;
    }
    let parent = read_ptr(task, parent);
    if parent != 0 {
        image.ppid = unsafe { bpf_probe_read_kernel(parent.wrapping_add(tgid) as *const u32) }.unwrap_or(0);
    }
    let inode = read_ptr(read_ptr(read_ptr(task, mm), exe_file), f_inode);
    let sb = read_ptr(inode, i_sb);
    if sb == 0 {
        return image;
    }
    let ino = unsafe { bpf_probe_read_kernel(inode.wrapping_add(i_ino) as *const u64) }.unwrap_or(0);
    let dev = unsafe { bpf_probe_read_kernel(sb.wrapping_add(s_dev) as *const u32) }.unwrap_or(0);
    if ino != 0 {
        image.dev = dev as u64;
        image.ino = ino;
    }
    image
}

/// [`current_image_setuid_root`]: the program file could not be read.
pub(crate) const SETUID_ROOT_UNKNOWN: u32 = 0;
/// The program file is not setuid root.
pub(crate) const SETUID_ROOT_NO: u32 = 1;
/// The program file has the setuid bit and belongs to root.
pub(crate) const SETUID_ROOT_YES: u32 = 2;

/// Whether the program the current process runs at this moment is setuid root.
/// sudo becomes root and execs the command within a millisecond; from `/proc`
/// userspace then reads the command's file, not sudo's.
#[inline(always)]
pub(crate) fn current_image_setuid_root() -> u32 {
    if TASK_LAYOUT.get(16).copied() != Some(1) {
        return SETUID_ROOT_UNKNOWN;
    }
    let (Some(mm), Some(exe_file), Some(f_inode), Some(i_mode), Some(i_uid)) =
        (layout(3), layout(4), layout(5), layout(14), layout(15))
    else {
        return SETUID_ROOT_UNKNOWN;
    };
    let task = unsafe { bpf_get_current_task() } as usize;
    let inode = read_ptr(read_ptr(read_ptr(task, mm), exe_file), f_inode);
    if inode == 0 {
        return SETUID_ROOT_UNKNOWN;
    }
    let mode = unsafe { bpf_probe_read_kernel(inode.wrapping_add(i_mode) as *const u16) };
    let owner = unsafe { bpf_probe_read_kernel(inode.wrapping_add(i_uid) as *const u32) };
    match (mode, owner) {
        (Ok(mode), Ok(0)) if mode & 0o4000 != 0 => SETUID_ROOT_YES,
        (Ok(_), Ok(_)) => SETUID_ROOT_NO,
        _ => SETUID_ROOT_UNKNOWN,
    }
}

/// Read 8 bytes of kernel memory at `base + offset` into `slot` and return
/// them; 0 when `base` is 0 or the read fails. `slot` is event memory, so the
/// read needs no stack.
#[inline(always)]
unsafe fn step(slot: *mut u8, base: u64, offset: u64) -> u64 {
    if base == 0 {
        return 0;
    }
    let src = base.wrapping_add(offset) as *const core::ffi::c_void;
    if aya_ebpf::helpers::gen::bpf_probe_read_kernel(slot as *mut core::ffi::c_void, 8, src) != 0 {
        return 0;
    }
    core::ptr::read_unaligned(slot as *const u64)
}

#[inline(always)]
fn slot_offset(slot: u32) -> u64 {
    match TASK_LAYOUT.get(slot) {
        Some(&offset) if offset <= MAX_TASK_OFFSET => offset as u64,
        _ => 0,
    }
}

/// [`current_image`]'s program file written into an event: `out` points to
/// 16 bytes of the record, device (kernel `dev_t`) then inode, native-endian,
/// both zero when unknown. The path handlers are inlined into the raw
/// `sys_enter` dispatcher, whose frame is nearly 512 bytes; every intermediate
/// pointer goes through the record itself, so this call adds (almost) no
/// stack to that chain.
///
/// # Safety
/// `out` must point to 16 writable bytes of a reserved ring-buffer record.
#[inline(never)]
pub(crate) unsafe fn current_image_into(out: *mut u8) {
    let dev = out;
    let ino = out.add(8);
    core::ptr::write_unaligned(dev as *mut u64, 0);
    core::ptr::write_unaligned(ino as *mut u64, 0);
    if TASK_LAYOUT.get(11).copied() != Some(1) {
        return;
    }
    let task = bpf_get_current_task();
    // task->mm->exe_file->f_inode, through the inode slot.
    let mut at = step(ino, task, slot_offset(3));
    at = step(ino, at, slot_offset(4));
    let inode = step(ino, at, slot_offset(5));
    let sb = step(ino, inode, slot_offset(7));
    let number = step(ino, inode, slot_offset(6));
    if sb == 0 || number == 0 {
        core::ptr::write_unaligned(ino as *mut u64, 0);
        return;
    }
    // s_dev is 32 bits: read it into the low half of a zeroed slot.
    core::ptr::write_unaligned(dev as *mut u64, 0);
    let src = sb.wrapping_add(slot_offset(8)) as *const core::ffi::c_void;
    if aya_ebpf::helpers::gen::bpf_probe_read_kernel(dev as *mut core::ffi::c_void, 4, src) != 0 {
        core::ptr::write_unaligned(dev as *mut u64, 0);
        core::ptr::write_unaligned(ino as *mut u64, 0);
    }
}

/// The root directory is not the top of a mount: a chroot. `INSIDE` in
/// agent/src/collectors/linux/mount_view.rs.
const ROOT_INSIDE: u64 = u64::MAX;

/// What an absolute path of the current thread starts from, in 8 bytes at
/// `out`, native-endian: the id of the mount whose top its root directory is,
/// [`ROOT_INSIDE`] when it is the top of none, 0 when unknown. The mount alone
/// decides, whatever namespace the process is in. Five reads of kernel memory;
/// for the stack see [`current_image_into`].
///
/// # Safety
/// `out` must point to 8 writable bytes of a reserved ring-buffer record.
#[inline(never)]
pub(crate) unsafe fn current_root_mount_into(out: *mut u8) {
    let slot = out as *mut u64;
    core::ptr::write_unaligned(slot, 0);
    if TASK_LAYOUT.get(22).copied() != Some(1) {
        return;
    }
    let fs = step(out, bpf_get_current_task(), slot_offset(17));
    let mnt = step(out, fs, slot_offset(18));
    let dentry = step(out, fs, slot_offset(19));
    let top = step(out, mnt, slot_offset(20));
    core::ptr::write_unaligned(slot, 0);
    if dentry == 0 || top == 0 {
        return;
    }
    if dentry != top {
        core::ptr::write_unaligned(slot, ROOT_INSIDE);
        return;
    }
    // The id is 32 bits: read it into the low half of the zeroed slot.
    let src = mnt.wrapping_add(slot_offset(21)) as *const core::ffi::c_void;
    if aya_ebpf::helpers::gen::bpf_probe_read_kernel(slot as *mut core::ffi::c_void, 4, src) != 0 {
        core::ptr::write_unaligned(slot, 0);
    }
}

/// Offsets [`start_dir_into`] follows, from the running kernel's BTF (`START`
/// in agent/src/collectors/linux/task_layout.rs), and in slot 16 a 1 once all
/// are set.
#[map]
static START_LAYOUT: Array<u32> = Array::with_max_entries(17, 0);
const TASK_FS: u32 = 0;
const FS_PWD: u32 = 1;
const PATH_MNT: u32 = 2;
const PATH_DENTRY: u32 = 3;
const DENTRY_INODE: u32 = 4;
const INODE_SB: u32 = 5;
const INODE_INO: u32 = 6;
const INODE_GENERATION: u32 = 7;
const SB_MAGIC: u32 = 8;
const SB_DEV: u32 = 9;
/// From the `vfsmount` in a `mount` to `mount.mnt_id`.
const MNT_ID: u32 = 10;
const TASK_FILES: u32 = 11;
const FILES_TABLE: u32 = 12;
const TABLE_SIZE: u32 = 13;
const TABLE_FILES: u32 = 14;
const FILE_PATH: u32 = 15;
const START_ACTIVE: u32 = 16;

const AT_FDCWD: u32 = -100i32 as u32;

/// The directory a relative path starts from, as it is during the call.
/// `StartDir` in agent/src/collectors/linux/watched_dirs.rs.
#[repr(C)]
pub struct StartDir {
    /// `mount.mnt_id` of the mount it was reached through; 0: nothing known.
    pub mount: [u8; 8],
    pub ino: [u8; 8],
    /// `super_block.s_magic`: the kind of file system.
    pub magic: [u8; 8],
    /// Kernel `dev_t`.
    pub dev: [u8; 4],
    /// Tells directories apart that had the same inode number.
    pub generation: [u8; 4],
}

#[inline(always)]
fn start_offset(slot: u32) -> u64 {
    match START_LAYOUT.get(slot) {
        Some(&offset) if offset <= MAX_TASK_OFFSET => offset as u64,
        _ => 0,
    }
}

/// Read 4 bytes of kernel memory to `out`; whether that worked.
#[inline(always)]
unsafe fn read_u32(out: *mut u8, at: u64) -> bool {
    let src = at as *const core::ffi::c_void;
    aya_ebpf::helpers::gen::bpf_probe_read_kernel(out as *mut core::ffi::c_void, 4, src) == 0
}

/// Describe in `out` where `path` starts: at the directory `dirfd`, or at the
/// current one for `AT_FDCWD`. All zero for an absolute path, which costs
/// nothing more, and when anything on the way cannot be read. About ten reads
/// of kernel memory otherwise; for the stack see [`current_image_into`].
///
/// # Safety
/// `out` must point to a [`StartDir`] in a reserved ring-buffer record.
#[inline(always)]
pub(crate) unsafe fn start_of_path(out: *mut StartDir, path: &[u8; crate::PATH_LEN], dirfd: u64) {
    let words = out as *mut u64;
    for word in 0..4 {
        core::ptr::write_unaligned(words.add(word), 0);
    }
    if path[0] != b'/' && path[0] != 0 {
        start_dir_into(out as *mut u8, dirfd as u32);
    }
}

#[inline(never)]
unsafe fn start_dir_into(out: *mut u8, dirfd: u32) {
    if START_LAYOUT.get(START_ACTIVE).copied() != Some(1) {
        return;
    }
    // The first word holds each pointer on the way; it becomes the mount id
    // last, so that a record cut short says "nothing known".
    let task = bpf_get_current_task();
    let path = if dirfd == AT_FDCWD {
        let fs = step(out, task, start_offset(TASK_FS));
        if fs == 0 { 0 } else { fs.wrapping_add(start_offset(FS_PWD)) }
    } else {
        let files = step(out, task, start_offset(TASK_FILES));
        let table = step(out, files, start_offset(FILES_TABLE));
        if table == 0 || !read_u32(out, table.wrapping_add(start_offset(TABLE_SIZE))) {
            0
        } else if dirfd >= core::ptr::read_unaligned(out as *const u32) {
            0
        } else {
            let list = step(out, table, start_offset(TABLE_FILES));
            let file = step(out, list, u64::from(dirfd) * 8);
            if file == 0 { 0 } else { file.wrapping_add(start_offset(FILE_PATH)) }
        }
    };
    let mnt = step(out, path, start_offset(PATH_MNT));
    let dentry = step(out, path, start_offset(PATH_DENTRY));
    let inode = step(out, dentry, start_offset(DENTRY_INODE));
    let sb = step(out, inode, start_offset(INODE_SB));
    core::ptr::write_unaligned(out as *mut u64, 0);
    if mnt == 0 || sb == 0 {
        return;
    }
    if step(out.add(8), inode, start_offset(INODE_INO)) != 0
        && step(out.add(16), sb, start_offset(SB_MAGIC)) != 0
        && read_u32(out.add(24), sb.wrapping_add(start_offset(SB_DEV)))
        && read_u32(out.add(28), inode.wrapping_add(start_offset(INODE_GENERATION)))
    {
        // 32 bits, into the low half of the zeroed word.
        if !read_u32(out, mnt.wrapping_add(start_offset(MNT_ID))) {
            core::ptr::write_unaligned(out as *mut u64, 0);
        }
    }
}

/// [`current_start_ns`] as a call of its own. The path-syscall handlers are
/// all inlined into one program whose frame is nearly full with path buffers;
/// inlining the reads there as well exceeds the 512-byte stack.
#[inline(never)]
pub(crate) fn current_start_ns_call() -> u64 {
    current_start_ns()
}
