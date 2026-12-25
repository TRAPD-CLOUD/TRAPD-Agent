use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

use crate::COMM_LEN;

/// setuid event — emitted for setuid/setreuid/setresuid syscalls.
#[repr(C)]
pub struct SetuidEvent {
    pub pid:     u32,
    pub old_uid: u32,
    pub new_uid: u32,
    pub _pad:    u32,
    pub comm:    [u8; COMM_LEN],
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Appended last: an older agent reads the fixed part.
    pub start_ns: [u8; 8],
    /// Program file the process runs at the call (`task::current_image_into`):
    /// kernel device, then inode, native-endian, zero when unknown.
    pub exe_dev:  [u8; 8],
    pub exe_ino:  [u8; 8],
    /// Whether that file is setuid root (`task::SETUID_ROOT_*`), native-endian.
    pub setuid_root: [u8; 4],
    pub _pad2:    [u8; 4],
}

/// 256 KiB – setuid calls are uncommon; all are tracked.
#[map]
static SETUID_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Tracepoint: syscalls/sys_enter_setuid
///
///   offset 16 │ u64  arg0  uid  (new uid to set)
#[tracepoint]
pub fn sys_enter_setuid(ctx: TracePointContext) -> u32 {
    let uid: u64 = match unsafe { ctx.read_at(crate::tp::sys(16)) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    emit_setuid_event(&ctx, uid as u32);
    0
}

/// Tracepoint: syscalls/sys_enter_setreuid
///
///   offset 16 │ u64  arg0  ruid
///   offset 24 │ u64  arg1  euid  ← effective uid — security-relevant
#[tracepoint]
pub fn sys_enter_setreuid(ctx: TracePointContext) -> u32 {
    let euid: u64 = match unsafe { ctx.read_at(crate::tp::sys(24)) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    emit_setuid_event(&ctx, euid as u32);
    0
}

/// Tracepoint: syscalls/sys_enter_setresuid
///
///   offset 16 │ u64  arg0  ruid
///   offset 24 │ u64  arg1  euid  ← effective uid — security-relevant
///   offset 32 │ u64  arg2  suid
#[tracepoint]
pub fn sys_enter_setresuid(ctx: TracePointContext) -> u32 {
    let euid: u64 = match unsafe { ctx.read_at(crate::tp::sys(24)) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    emit_setuid_event(&ctx, euid as u32);
    0
}

#[inline(always)]
fn emit_setuid_event(ctx: &TracePointContext, new_uid: u32) {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let old_uid = (uid_gid & 0xFFFF_FFFF) as u32;

    let comm = [0u8; COMM_LEN];
    let comm = bpf_get_current_comm().unwrap_or(comm);

    let mut entry = match SETUID_EVENTS.reserve::<SetuidEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_SETUID);
            return;
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid     = pid;
    ev.old_uid = old_uid;
    ev.new_uid = new_uid;
    ev._pad    = 0;
    ev.comm    = comm;
    ev.start_ns = crate::task::current_start_ns().to_ne_bytes();
    ev.exe_ino  = [0; 8];
    // Writes exe_dev and exe_ino, which follow each other.
    unsafe { crate::task::current_image_into(ev.exe_dev.as_mut_ptr()) };
    ev.setuid_root = crate::task::current_image_setuid_root().to_ne_bytes();
    ev._pad2    = [0; 4];

    entry.submit(0);
}
