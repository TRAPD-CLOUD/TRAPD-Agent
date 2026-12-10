//! Tracepoint record offsets.
//!
//! A tracepoint program gets the raw trace record: the common header
//! (`struct trace_entry`) followed by the event's fields. The header is not
//! the same size everywhere. Upstream it is 8 bytes; the RHEL 9 kernel adds
//! `common_preempt_lazy_count` and makes it 12, which moves every field of
//! `sched_process_exec`, `sched_process_fork` and `module_load` by 4 bytes.
//!
//! So the offsets are read-only globals: the defaults below are the upstream
//! layout, and the agent overwrites them before load with the offsets from
//! the running kernel's tracefs `format` files (see
//! agent/src/collectors/linux/tracepoint_layout.rs; the names must match
//! there). An agent that does not set them, or a kernel whose format cannot be
//! read, keeps the defaults.
//!
//! Syscall tracepoints (`syscalls/sys_enter_*`, `sys_exit_*`) put their
//! arguments (or `ret`) after an `int __syscall_nr`, 8-byte aligned. With an
//! 8- or 12-byte header that is offset 16 either way, which is why they read
//! correctly on RHEL 9; [`sys`] still takes the base from the format, so a
//! larger header would not silently shift every argument.

/// `sched/sched_process_exec`: `__data_loc char[] filename`.
#[no_mangle]
static TP_SCHED_EXEC_FILENAME: u32 = 8;
/// `sched/sched_process_exec`: `pid_t old_pid`.
#[no_mangle]
static TP_SCHED_EXEC_OLD_PID: u32 = 16;
/// `sched/sched_process_fork`: `char parent_comm[16]`.
#[no_mangle]
static TP_SCHED_FORK_PARENT_COMM: u32 = 8;
/// `sched/sched_process_fork`: `pid_t parent_pid`.
#[no_mangle]
static TP_SCHED_FORK_PARENT_PID: u32 = 24;
/// `sched/sched_process_fork`: `char child_comm[16]`.
#[no_mangle]
static TP_SCHED_FORK_CHILD_COMM: u32 = 28;
/// `sched/sched_process_fork`: `pid_t child_pid`.
#[no_mangle]
static TP_SCHED_FORK_CHILD_PID: u32 = 44;
/// `module/module_load`: `unsigned int taints`.
#[no_mangle]
static TP_MODULE_LOAD_TAINTS: u32 = 8;
/// `module/module_load`: `__data_loc char[] name`.
#[no_mangle]
static TP_MODULE_LOAD_NAME: u32 = 12;
/// Syscall tracepoints: offset of the first argument (`sys_enter_*`) and of
/// `ret` (`sys_exit_*`).
#[no_mangle]
static TP_SYSCALL_ARGS: u32 = 16;

/// Offsets below this bound are accepted; the agent enforces it too.
const MAX_OFFSET: u32 = 512;

#[inline(always)]
fn get(value: &'static u32, default: u32) -> usize {
    // Volatile: the value is patched into .rodata at load time, so the
    // compiler must not fold the default in.
    let v = unsafe { core::ptr::read_volatile(value) };
    (if v < MAX_OFFSET { v } else { default }) as usize
}

#[inline(always)]
pub fn exec_filename() -> usize {
    get(&TP_SCHED_EXEC_FILENAME, 8)
}

#[inline(always)]
pub fn exec_old_pid() -> usize {
    get(&TP_SCHED_EXEC_OLD_PID, 16)
}

#[inline(always)]
pub fn fork_parent_comm() -> usize {
    get(&TP_SCHED_FORK_PARENT_COMM, 8)
}

#[inline(always)]
pub fn fork_parent_pid() -> usize {
    get(&TP_SCHED_FORK_PARENT_PID, 24)
}

#[inline(always)]
pub fn fork_child_comm() -> usize {
    get(&TP_SCHED_FORK_CHILD_COMM, 28)
}

#[inline(always)]
pub fn fork_child_pid() -> usize {
    get(&TP_SCHED_FORK_CHILD_PID, 44)
}

#[inline(always)]
pub fn module_taints() -> usize {
    get(&TP_MODULE_LOAD_TAINTS, 8)
}

#[inline(always)]
pub fn module_name() -> usize {
    get(&TP_MODULE_LOAD_NAME, 12)
}

/// Offset in a syscall tracepoint record of the field that sits at `stock`
/// on an upstream kernel (16 = first argument or `ret`, 24 = second, ...).
#[inline(always)]
pub fn sys(stock: usize) -> usize {
    stock - 16 + get(&TP_SYSCALL_ARGS, 16)
}
