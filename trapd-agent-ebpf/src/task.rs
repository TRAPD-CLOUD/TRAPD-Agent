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
#[map]
static TASK_LAYOUT: Array<u32> = Array::with_max_entries(3, 0);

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
