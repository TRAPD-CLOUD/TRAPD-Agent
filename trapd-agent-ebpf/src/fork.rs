use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_ktime_get_ns},
    macros::{map, raw_tracepoint, tracepoint},
    maps::RingBuf,
    programs::{RawTracePointContext, TracePointContext},
    EbpfContext,
};

use crate::COMM_LEN;

/// `ForkEvent::kind`: the classic tracepoint cannot tell.
const KIND_UNKNOWN: u64 = 0;
/// `ForkEvent::kind`: the child is a process of its own.
const KIND_PROCESS: u64 = 1;
/// `ForkEvent::kind`: the child is a thread of the calling process.
const KIND_THREAD: u64 = 2;

/// Fork/clone event emitted on every successful task creation, threads
/// included. The fields after the comms were appended; an older agent reads
/// the first 40 bytes.
#[repr(C)]
pub struct ForkEvent {
    pub parent_pid:  u32,
    pub child_pid:   u32,
    pub parent_comm: [u8; COMM_LEN],
    pub child_comm:  [u8; COMM_LEN],
    /// Start time of the child (`task_struct.start_boottime`), native-endian,
    /// zero when unknown and for a thread, which is no process.
    pub child_start_ns:  [u8; 8],
    /// Start time of the parent process (its thread group leader).
    pub parent_start_ns: [u8; 8],
    /// `bpf_ktime_get_ns` of the fork.
    pub fork_ns:         [u8; 8],
    /// One of the `KIND_*` values.
    pub kind:            [u8; 8],
}

/// 256 KiB – fork events are moderately frequent.
#[map]
static FORK_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Raw tracepoint: sched_process_fork (`args[0]` = parent task, `args[1]` =
/// child task). Unlike the trace record of the classic tracepoint it leads to
/// both tasks, and so to the process ids and start times. The trace record
/// has only task ids: `parent_pid` there is the *thread* that forked, and on
/// kernels whose record stores the comms as `__data_loc` (seen on 6.18) its
/// layout differs altogether.
///
/// The parent is the current task here, and a new task carries a copy of its
/// parent's name. Attached only when the agent resolved the task layout.
#[raw_tracepoint(tracepoint = "sched_process_fork")]
pub fn raw_sched_process_fork(ctx: RawTracePointContext) -> i32 {
    let args = ctx.as_ptr() as *const u64;
    let parent = unsafe { *args } as usize;
    let child = unsafe { *args.add(1) } as usize;
    let Some(fork) = crate::task::fork_identity(parent, child) else {
        return 0;
    };
    let comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);
    let Some(mut entry) = FORK_EVENTS.reserve::<ForkEvent>(0) else {
        crate::dropcount::record_drop(crate::dropcount::SLOT_FORK);
        return 0;
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.parent_pid = fork.parent_tgid;
    ev.child_pid = fork.child_pid;
    ev.parent_comm = comm;
    ev.child_comm = comm;
    let thread = fork.child_tgid != fork.child_pid;
    ev.child_start_ns = if thread { 0 } else { fork.child_start_ns }.to_ne_bytes();
    ev.parent_start_ns = fork.parent_start_ns.to_ne_bytes();
    ev.fork_ns = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    ev.kind = if thread { KIND_THREAD } else { KIND_PROCESS }.to_ne_bytes();
    entry.submit(0);
    0
}

/// Tracepoint: sched/sched_process_fork. Fallback of [`raw_sched_process_fork`]
/// for kernels without BTF; never attached together with it.
///
/// Record layout, upstream offsets; the running kernel's come from
/// [`crate::tp`] (RHEL 9 adds 4 bytes to the header):
///   offset  8 │ char[16]  parent_comm
///   offset 24 │ i32       parent_pid
///   offset 28 │ char[16]  child_comm
///   offset 44 │ i32       child_pid
#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    match try_fork(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

#[inline(always)]
fn try_fork(ctx: &TracePointContext) -> Result<(), i64> {
    let parent_pid: i32 = unsafe { ctx.read_at(crate::tp::fork_parent_pid()).map_err(|_| -1i64)? };
    let child_pid:  i32 = unsafe { ctx.read_at(crate::tp::fork_child_pid()).map_err(|_| -1i64)? };

    let mut parent_comm = [0u8; COMM_LEN];
    let mut child_comm  = [0u8; COMM_LEN];

    // comm arrays are directly embedded in the TP record (kernel memory)
    let parent_comm_raw: [u8; COMM_LEN] =
        unsafe { ctx.read_at(crate::tp::fork_parent_comm()).map_err(|_| -1i64)? };
    let child_comm_raw:  [u8; COMM_LEN] =
        unsafe { ctx.read_at(crate::tp::fork_child_comm()).map_err(|_| -1i64)? };
    parent_comm.copy_from_slice(&parent_comm_raw);
    child_comm.copy_from_slice(&child_comm_raw);

    let mut entry = match FORK_EVENTS.reserve::<ForkEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_FORK);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.parent_pid  = parent_pid as u32;
    ev.child_pid   = child_pid  as u32;
    ev.parent_comm = parent_comm;
    ev.child_comm  = child_comm;
    ev.child_start_ns  = [0u8; 8];
    ev.parent_start_ns = [0u8; 8];
    ev.fork_ns = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    ev.kind    = KIND_UNKNOWN.to_ne_bytes();

    entry.submit(0);
    Ok(())
}
