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
#[map]
static TASK_LAYOUT: Array<u32> = Array::with_max_entries(12, 0);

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

/// Device of [`current_image`]'s program file (kernel `dev_t`), 0 when
/// unknown. Calls of their own returning a scalar, like
/// [`current_start_ns_call`]: the path handlers are inlined into the raw
/// `sys_enter` dispatcher, whose frame has no room left for the reads or for
/// an `Image` on the stack.
#[inline(never)]
pub(crate) fn current_exe_dev_call() -> u64 {
    current_image().dev
}

/// Inode of [`current_image`]'s program file, 0 when unknown. See
/// [`current_exe_dev_call`].
#[inline(never)]
pub(crate) fn current_exe_ino_call() -> u64 {
    current_image().ino
}

/// [`current_start_ns`] as a call of its own. The path-syscall handlers are
/// all inlined into one program whose frame is nearly full with path buffers;
/// inlining the reads there as well exceeds the 512-byte stack.
#[inline(never)]
pub(crate) fn current_start_ns_call() -> u64 {
    current_start_ns()
}
