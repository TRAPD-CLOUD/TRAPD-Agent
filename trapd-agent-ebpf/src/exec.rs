use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_buf,
        bpf_probe_read_kernel_str_bytes, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
    EbpfContext,
};

use crate::{COMM_LEN, PATH_LEN};

const PRELOAD_LEN: usize = 256;

/// argv capture budget. A power of two so the write offset can be masked into
/// range for the verifier; the buffer carries one extra argument's worth of
/// slack so a masked offset plus `ARG_MAX` never leaves it.
const ARGS_LEN: usize = 1024;
const ARG_MAX: usize = 256;
const ARGS_BUF: usize = ARGS_LEN + ARG_MAX;
const MAX_ARGS: usize = 32;

/// `args_flags` bits.
const ARGS_PRESENT: u32 = 1;
const ARGS_TRUNCATED: u32 = 2;
/// Read from the new image (`mm->arg_start`), the bytes `/proc/<pid>/cmdline`
/// serves, rather than from the caller's memory at execve entry.
const ARGS_FROM_IMAGE: u32 = 4;

/// Raw exec event — layout must match `RawExecEvent` in agent/src/collectors/linux/ebpf_exec.rs.
#[repr(C)]
pub struct ExecEvent {
    pub pid:            u32,
    /// The parent at the exec (see `task::current_parent`), 0 when unknown and
    /// for the record sent at execve entry.
    pub ppid:           u32,
    pub uid:            u32,
    pub gid:            u32,
    pub comm:           [u8; COMM_LEN],
    pub filename:       [u8; PATH_LEN],
    pub filename_len:   u32,
    /// Non-zero when an LD_PRELOAD value was detected in the process environment.
    pub ld_preload_len: u32,
    pub ld_preload:     [u8; PRELOAD_LEN],
    /// argv as read at execve entry: NUL-terminated strings back to back,
    /// like `/proc/<pid>/cmdline`. Only `args_len` bytes are meaningful.
    pub args_len:       u32,
    pub args_flags:     u32,
    pub args:           [u8; ARGS_BUF],
    /// Start time of the process (see `task::current_start_ns`) as native-endian
    /// bytes, all zero when unknown. Bytes keep the record's alignment, and the
    /// field is last so older userspace field offsets remain valid.
    pub start_ns:       [u8; 8],
    /// `bpf_ktime_get_ns()` at the exec, same encoding; all zero for the
    /// record sent at execve entry. Orders the exec against a later access.
    pub exec_ns:        [u8; 8],
    /// Inode number of the process's mount namespace, same encoding; all zero
    /// when unknown and for the record sent at execve entry. It tells whether
    /// `filename` names the same file for the agent once the process is gone.
    pub mnt_ns:         [u8; 8],
    /// Start time of `ppid`, same encoding; all zero when unknown.
    pub parent_start_ns: [u8; 8],
}

/// argv captured at execve entry, waiting for `sched_process_exec`.
#[repr(C)]
pub struct PendingArgv {
    pub len:   u32,
    pub flags: u32,
    pub buf:   [u8; ARGS_BUF],
}

/// 2 MiB ring buffer – an exec event is ≈ 1.9 KiB with argv, so this keeps
/// about 1 000 events of headroom for exec bursts. Every collector that loads
/// this object gets its own instance, so keep it modest.
#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(2 * 1024 * 1024, 0);

/// An all-zero `PendingArgv` to create a pending entry from (too large for the
/// BPF stack). Never written: on kernels that run syscall tracepoints
/// preemptibly, two execs on one CPU would otherwise share a per-CPU buffer
/// and overwrite each other's capture.
#[map]
static ARGV_ZERO: PerCpuArray<PendingArgv> = PerCpuArray::with_max_entries(1, 0);

/// argv keyed by the exec'ing thread id. `/proc/<pid>/cmdline` is empty or
/// gone once a short-lived process has exited, so the command line is taken
/// from the syscall arguments instead (issue #218). LRU so failed execs that
/// never reach `sched_process_exec` age out.
#[map]
static ARGV_PENDING: LruHashMap<u32, PendingArgv> = LruHashMap::with_max_entries(1024, 0);

/// Offsets for reading argv from the new process image, written by the agent
/// from the running kernel's BTF (slot order must match `EXEC_ARGV_FIELDS` in
/// agent/src/collectors/linux/ebpf_exec.rs): `task_struct.mm`,
/// `mm_struct.arg_start`, `mm_struct.arg_end`, then 1 once all three are set.
/// Unset (no BTF, old agent) keeps the capture at execve entry.
#[map]
static EXEC_LAYOUT: Array<u32> = Array::with_max_entries(4, 0);

/// Bounds the agent enforces too; anything larger is treated as unset.
const MAX_TASK_OFFSET: u32 = 16384;
const MAX_MM_OFFSET: u32 = 4096;
const MAX_NS_OFFSET: u32 = 1024;

/// `(task_struct.mm, mm_struct.arg_start, mm_struct.arg_end)` when the agent
/// supplied a verified layout.
#[inline(always)]
fn exec_layout() -> Option<(u32, u32, u32)> {
    if EXEC_LAYOUT.get(3).copied() != Some(1) {
        return None;
    }
    let mm = *EXEC_LAYOUT.get(0)?;
    let start = *EXEC_LAYOUT.get(1)?;
    let end = *EXEC_LAYOUT.get(2)?;
    if mm > MAX_TASK_OFFSET || start > MAX_MM_OFFSET || end > MAX_MM_OFFSET {
        return None;
    }
    Some((mm, start, end))
}

/// Offsets of `task_struct.nsproxy`, `nsproxy.mnt_ns`, `mnt_namespace.ns` and
/// `ns_common.inum`, then 1 once all four are set. Apart from [`EXEC_LAYOUT`],
/// so a kernel that lacks one of them keeps the argv capture.
#[map]
static EXEC_NS_LAYOUT: Array<u32> = Array::with_max_entries(5, 0);

/// Mount namespace of the current task, 0 when unknown.
#[inline(always)]
fn mount_namespace() -> u64 {
    if EXEC_NS_LAYOUT.get(4).copied() != Some(1) {
        return 0;
    }
    let (Some(&nsproxy), Some(&mnt), Some(&common), Some(&inum)) = (
        EXEC_NS_LAYOUT.get(0),
        EXEC_NS_LAYOUT.get(1),
        EXEC_NS_LAYOUT.get(2),
        EXEC_NS_LAYOUT.get(3),
    ) else {
        return 0;
    };
    if nsproxy > MAX_TASK_OFFSET
        || mnt > MAX_NS_OFFSET
        || common > MAX_NS_OFFSET
        || inum > MAX_NS_OFFSET
    {
        return 0;
    }
    let task = unsafe { bpf_get_current_task() } as usize;
    if task == 0 {
        return 0;
    }
    let proxy: u64 = unsafe {
        bpf_probe_read_kernel(task.wrapping_add(nsproxy as usize) as *const u64).unwrap_or(0)
    };
    if proxy == 0 {
        return 0;
    }
    let ns: u64 = unsafe {
        bpf_probe_read_kernel((proxy as usize).wrapping_add(mnt as usize) as *const u64)
            .unwrap_or(0)
    };
    if ns == 0 {
        return 0;
    }
    let at = (ns as usize).wrapping_add(common as usize).wrapping_add(inum as usize);
    u64::from(unsafe { bpf_probe_read_kernel(at as *const u32).unwrap_or(0) })
}

/// Copy argv from the new image's `mm->arg_start..arg_end` into `ev`.
///
/// At `sched_process_exec` the kernel has just copied the arguments onto the
/// new stack, so the pages are resident and belong to exactly this exec. That
/// avoids both failure modes of the execve-entry capture: user pages that are
/// not resident (BPF cannot fault them in) and a pending entry lost before
/// the exec completes (issue #218 follow-up). For a script the result is the
/// interpreter line, the same as `/proc/<pid>/cmdline`.
#[inline(always)]
fn argv_from_image(ev: &mut ExecEvent, (mm_off, start_off, end_off): (u32, u32, u32)) -> bool {
    let task = unsafe { bpf_get_current_task() } as usize;
    if task == 0 {
        return false;
    }
    let mm: u64 = match unsafe {
        bpf_probe_read_kernel(task.wrapping_add(mm_off as usize) as *const u64)
    } {
        Ok(mm) if mm != 0 => mm,
        _ => return false,
    };
    let start: u64 = unsafe {
        bpf_probe_read_kernel((mm as usize).wrapping_add(start_off as usize) as *const u64)
            .unwrap_or(0)
    };
    let end: u64 = unsafe {
        bpf_probe_read_kernel((mm as usize).wrapping_add(end_off as usize) as *const u64)
            .unwrap_or(0)
    };
    if start == 0 || end <= start {
        return false;
    }
    let total = end - start;
    let (len, flags) = if total > ARGS_LEN as u64 {
        (ARGS_LEN as u32, ARGS_PRESENT | ARGS_FROM_IMAGE | ARGS_TRUNCATED)
    } else {
        (total as u32, ARGS_PRESENT | ARGS_FROM_IMAGE)
    };
    // 1..=ARGS_LEN in a form the verifier can prove for the helper's size.
    let len = ((len - 1) & (ARGS_LEN as u32 - 1)) + 1;
    let rc = unsafe {
        aya_ebpf::helpers::gen::bpf_probe_read_user(
            ev.args.as_mut_ptr() as *mut core::ffi::c_void,
            len,
            start as *const core::ffi::c_void,
        )
    };
    if rc != 0 {
        return false;
    }
    ev.args_len = len;
    ev.args_flags = flags;
    true
}

/// Tracepoint: sched/sched_process_exec
///
/// Fires after every successful execve(2)/execveat(2).
///
/// Record layout (sched_process_exec), upstream offsets; the running kernel's
/// come from [`crate::tp`] (RHEL 9 adds 4 bytes to the header):
///   offset  8 │ u32  __data_loc filename  (bits[15:0]=offset, bits[31:16]=len)
///   offset 12 │ i32  pid
///   offset 16 │ i32  old_pid
#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_exec(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

#[inline(always)]
fn try_exec(ctx: &TracePointContext) -> Result<(), i64> {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xFFFF_FFFF) as u32;
    let gid = (uid_gid >> 32) as u32;

    let comm = [0u8; COMM_LEN];
    let comm = bpf_get_current_comm().unwrap_or(comm);

    // __data_loc: bits[15:0] = byte offset from TP record start to the string
    let data_loc: u32 = unsafe { ctx.read_at(crate::tp::exec_filename()).map_err(|_| -1i64)? };
    let fn_offset = (data_loc & 0xFFFF) as usize;
    let filename_ptr = (ctx.as_ptr() as usize).checked_add(fn_offset).ok_or(-1i64)? as *const u8;

    // Read the executed binary's path into a local, zero-padded buffer first so
    // we can (a) run it through the honeytoken gate and (b) copy it into the
    // exec event. Doing the honeytoken check here — *before* reserving the exec
    // event — keeps the two ring-buffer reservations from overlapping.
    let mut filename = [0u8; PATH_LEN];
    let written = unsafe {
        bpf_probe_read_kernel_str_bytes(filename_ptr, &mut filename)
            .map(|s| s.len())
            .unwrap_or(0)
    };

    // ── Honeytoken gate: someone executed a bait file ────────────────────────
    crate::file_open::emit_honeytoken_buf(
        &filename,
        written as u32,
        0,
        crate::file_open::ACCESS_EXEC,
    );

    let mut entry = match EXEC_EVENTS.reserve::<ExecEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_EXEC);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid            = pid;
    let (ppid, parent_start_ns) = crate::task::current_parent();
    ev.ppid           = ppid;
    ev.parent_start_ns = parent_start_ns.to_ne_bytes();
    ev.uid            = uid;
    ev.gid            = gid;
    ev.comm           = comm;
    ev.ld_preload_len = 0;
    ev.filename       = filename;
    ev.filename_len   = written as u32;
    ev.args_len       = 0;
    ev.args_flags     = 0;
    ev.start_ns       = crate::task::current_start_ns().to_ne_bytes();
    ev.exec_ns        = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    ev.mnt_ns         = mount_namespace().to_ne_bytes();

    let from_image = match exec_layout() {
        Some(layout) => argv_from_image(ev, layout),
        None => false,
    };

    // old_pid is the id of the thread that called execve (a non-leader thread
    // takes over the leader's pid during exec), which is the pending key.
    let old_tid: i32 = unsafe { ctx.read_at(crate::tp::exec_old_pid()).unwrap_or(-1) };
    if old_tid > 0 {
        let key = old_tid as u32;
        let pending = if from_image { None } else { ARGV_PENDING.get_ptr_mut(&key) };
        if let Some(p) = pending {
            let p = p as *const PendingArgv;
            // Copy map memory to ring memory with a helper: a struct copy of
            // this size would go through the 512-byte BPF stack.
            let ok = unsafe {
                bpf_probe_read_kernel_buf((*p).buf.as_ptr(), &mut ev.args).is_ok()
            };
            if ok {
                let len = unsafe { (*p).len };
                ev.args_len   = if (len as usize) < ARGS_BUF { len } else { ARGS_BUF as u32 };
                ev.args_flags = unsafe { (*p).flags };
            }
        }
        let _ = ARGV_PENDING.remove(&key);
    }

    entry.submit(0);
    Ok(())
}

/// Read up to [`MAX_ARGS`] argv strings from user memory into the pending map
/// for the current thread. Always clears an older entry first, so a failed
/// capture can never leave a previous exec's argv to be attached. Skipped when
/// `sched_process_exec` reads argv from the new image instead.
#[inline(always)]
fn capture_argv(argv_uptr: u64) {
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = ARGV_PENDING.remove(&tid);
    if argv_uptr == 0 || exec_layout().is_some() {
        return;
    }
    // Create the entry first and fill it in place: it belongs to this thread
    // alone, and its zero flags mark it absent until the capture completes.
    let zero = match ARGV_ZERO.get(0) {
        Some(z) => z,
        None => return,
    };
    if ARGV_PENDING.insert(&tid, zero, 0).is_err() {
        crate::dropcount::record_drop(crate::dropcount::SLOT_EXEC);
        return;
    }
    let a = match ARGV_PENDING.get_ptr_mut(&tid) {
        Some(p) => unsafe { &mut *p },
        None => return,
    };
    let mut off: usize = 0;
    let mut flags = ARGS_PRESENT;
    let mut ended = false;
    for i in 0..MAX_ARGS {
        let slot = (argv_uptr as usize).wrapping_add(i.wrapping_mul(8)) as *const u64;
        let ptr: u64 = unsafe { bpf_probe_read_user(slot).unwrap_or(0) };
        if ptr == 0 {
            ended = true;
            break;
        }
        if off >= ARGS_LEN {
            flags |= ARGS_TRUNCATED;
            ended = true;
            break;
        }
        let at = off & (ARGS_LEN - 1);
        let n = unsafe {
            aya_ebpf::helpers::gen::bpf_probe_read_user_str(
                a.buf.as_mut_ptr().add(at) as *mut core::ffi::c_void,
                ARG_MAX as u32,
                ptr as *const core::ffi::c_void,
            )
        };
        if n <= 0 {
            ended = true;
            break;
        }
        // A full read may have cut the argument short.
        if n as usize >= ARG_MAX {
            flags |= ARGS_TRUNCATED;
        }
        off = at + n as usize;
    }
    if !ended {
        // MAX_ARGS strings read; anything after them is lost.
        let slot = (argv_uptr as usize).wrapping_add(MAX_ARGS * 8) as *const u64;
        if unsafe { bpf_probe_read_user(slot).unwrap_or(0) } != 0 {
            flags |= ARGS_TRUNCATED;
        }
    }
    a.len = if off < ARGS_BUF { off as u32 } else { ARGS_BUF as u32 };
    a.flags = flags;
}

/// Tracepoint: syscalls/sys_exit_execve and sys_exit_execveat.
///
/// A failed exec never reaches `sched_process_exec`, so its pending argv used
/// to stay until LRU eviction. Host-wide exec churn (shells trying every PATH
/// entry) fills the map, and the LRU can then also evict the capture of an
/// exec still in flight, leaving its command line empty. Drop the entry
/// when the syscall returns; after a successful exec it is already gone.
#[tracepoint]
pub fn exec_argv_exit(_ctx: TracePointContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = ARGV_PENDING.remove(&tid);
    0
}

/// Tracepoint: syscalls/sys_enter_execveat — argv capture only.
///
///   offset 32 │ u64  arg2  argv  (user pointer to char** array)
#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let argv: u64 = unsafe { ctx.read_at(crate::tp::sys(32)).unwrap_or(0) };
    capture_argv(argv);
    0
}

/// Tracepoint: syscalls/sys_enter_execve
///
/// Fires at the entry of execve(2). Scans the envp array for LD_PRELOAD and
/// emits an ExecEvent with ld_preload set only when found.
///
/// Record layout (sys_enter_execve, x86_64):
///   offset 16 │ u64  arg0  filename  (user pointer)
///   offset 24 │ u64  arg1  argv      (user pointer to char** array)
///   offset 32 │ u64  arg2  envp      (user pointer to char** array)
#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    match try_execve_ld_preload(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

#[inline(always)]
fn try_execve_ld_preload(ctx: &TracePointContext) -> Result<(), i64> {
    let filename_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(16)).map_err(|_| -1i64)? };
    let argv_uptr:     u64 = unsafe { ctx.read_at(crate::tp::sys(24)).unwrap_or(0) };
    let envp_uptr:     u64 = unsafe { ctx.read_at(crate::tp::sys(32)).map_err(|_| -1i64)? };

    capture_argv(argv_uptr);

    if envp_uptr == 0 {
        return Ok(());
    }

    // Scan up to 32 env vars for LD_PRELOAD=. The loop is bounded for the
    // BPF verifier. Using `continue` rather than `break` keeps the loop
    // structure simple and verifier-friendly.
    const MAX_ENV: usize = 32;
    const PREFIX_LEN: usize = 11; // len("LD_PRELOAD=")

    let mut found_str_ptr: u64 = 0;

    for i in 0..MAX_ENV {
        if found_str_ptr != 0 {
            continue;
        }

        let ptr_addr = (envp_uptr as usize).wrapping_add(i.wrapping_mul(8)) as *const u64;
        let str_ptr: u64 = unsafe { bpf_probe_read_user(ptr_addr).unwrap_or(0) };
        if str_ptr == 0 {
            continue;
        }

        // Read just enough bytes to check the "LD_PRELOAD=" prefix.
        let mut peek = [0u8; PREFIX_LEN + 1];
        let n = unsafe {
            bpf_probe_read_user_str_bytes(str_ptr as *const u8, &mut peek)
                .map(|s| s.len())
                .unwrap_or(0)
        };
        if n >= PREFIX_LEN && &peek[..PREFIX_LEN] == b"LD_PRELOAD=" {
            found_str_ptr = str_ptr;
        }
    }

    if found_str_ptr == 0 {
        return Ok(());
    }

    // LD_PRELOAD found — emit an exec event with the preload value.
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xFFFF_FFFF) as u32;
    let gid = (uid_gid >> 32) as u32;

    let comm = [0u8; COMM_LEN];
    let comm = bpf_get_current_comm().unwrap_or(comm);

    let mut entry = match EXEC_EVENTS.reserve::<ExecEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_EXEC);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid  = pid;
    ev.ppid = 0;
    ev.uid  = uid;
    ev.gid  = gid;
    ev.comm = comm;

    let fn_written = if filename_uptr != 0 {
        unsafe {
            bpf_probe_read_user_str_bytes(filename_uptr as *const u8, &mut ev.filename)
                .map(|s| s.len())
                .unwrap_or(0)
        }
    } else {
        0
    };
    ev.filename_len = fn_written as u32;

    let ld_written = unsafe {
        bpf_probe_read_user_str_bytes(found_str_ptr as *const u8, &mut ev.ld_preload)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.ld_preload_len = ld_written as u32;
    ev.args_len       = 0;
    ev.args_flags     = 0;
    // Before the exec: this is not yet the image the event names.
    ev.start_ns       = [0u8; 8];
    // Dates the event only: in front of the record of the exec itself.
    ev.exec_ns        = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    ev.mnt_ns         = [0; 8];
    ev.parent_start_ns = [0; 8];

    entry.submit(0);
    Ok(())
}
