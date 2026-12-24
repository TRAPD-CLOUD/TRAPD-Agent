use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

use crate::COMM_LEN;

/// ptrace event — every ptrace(2) call is security-relevant.
#[repr(C)]
pub struct PtraceEvent {
    pub pid:        u32,
    pub uid:        u32,
    pub gid:        u32,
    /// PTRACE_ATTACH=16, PTRACE_PEEKDATA=2, PTRACE_POKEDATA=5, etc.
    pub request:    u32,
    /// Target process PID (arg1 of ptrace(2))
    pub target_pid: u32,
    pub _pad:       u32,
    pub comm:       [u8; COMM_LEN],
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Appended last: an older agent reads the fixed part.
    pub start_ns: [u8; 8],
}

/// 256 KiB – ptrace is uncommon; all calls are tracked.
#[map]
static PTRACE_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// `request` value marking a `process_vm_writev(2)` call in [`PtraceEvent`].
/// Outside the PTRACE_* range (largest is 0x4210), so userspace can tell the
/// two apart on the shared ring. Must match `PROCESS_VM_WRITEV_REQUEST` in the
/// agent's ebpf_syscalls collector.
pub const PROCESS_VM_WRITEV_REQUEST: u32 = 0xFFFF_0001;

/// Tracepoint: syscalls/sys_enter_process_vm_writev
///
///   offset 16 │ u64  arg0  pid (target)
///
/// Writes into another process's memory without ptrace; rare enough to report
/// every call on the ptrace ring. Userspace keeps only those that target the
/// agent's own processes.
#[tracepoint]
pub fn sys_enter_process_vm_writev(ctx: TracePointContext) -> u32 {
    let target_pid: u64 = match unsafe { ctx.read_at(crate::tp::sys(16)) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    emit(PROCESS_VM_WRITEV_REQUEST, target_pid as u32);
    0
}

/// Tracepoint: syscalls/sys_enter_ptrace
///
///   offset 16 │ u64  arg0  request  (PTRACE_* constant)
///   offset 24 │ u64  arg1  pid      (target PID)
///   offset 32 │ u64  arg2  addr
///   offset 40 │ u64  arg3  data
#[tracepoint]
pub fn sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    match try_ptrace(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

#[inline(always)]
fn try_ptrace(ctx: &TracePointContext) -> Result<(), i64> {
    let request:    u64 = unsafe { ctx.read_at(crate::tp::sys(16)).map_err(|_| -1i64)? };
    let target_pid: u64 = unsafe { ctx.read_at(crate::tp::sys(24)).map_err(|_| -1i64)? };
    emit(request as u32, target_pid as u32);
    Ok(())
}

#[inline(always)]
fn emit(request: u32, target_pid: u32) {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xFFFF_FFFF) as u32;
    let gid = (uid_gid >> 32) as u32;

    let comm = [0u8; COMM_LEN];
    let comm = bpf_get_current_comm().unwrap_or(comm);

    let mut entry = match PTRACE_EVENTS.reserve::<PtraceEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_PTRACE);
            return;
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid        = pid;
    ev.uid        = uid;
    ev.gid        = gid;
    ev.request    = request;
    ev.target_pid = target_pid;
    ev._pad       = 0;
    ev.comm       = comm;
    ev.start_ns = crate::task::current_start_ns().to_ne_bytes();

    entry.submit(0);
}
