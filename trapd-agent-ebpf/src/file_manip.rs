use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

use crate::{COMM_LEN, PATH_LEN};

// ── Event structs ─────────────────────────────────────────────────────────────

#[repr(C)]
pub struct FileUnlinkEvent {
    pub pid:      u32,
    pub uid:      u32,
    pub gid:      u32,
    pub _pad:     u32,
    pub comm:     [u8; COMM_LEN],
    pub path:     [u8; PATH_LEN],
    pub path_len: u32,
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Bytes, so the record gains no padding. Appended:
    /// userspace built against the shorter record ignores it.
    pub start_ns: [u8; 8],
    /// Program file of the process (`task::current_image_into`): kernel
    /// `dev_t` (major << 20 | minor) and inode number, native-endian, both all
    /// zero when unknown. Appended after `start_ns`, so the comm (which a
    /// process sets itself) is no longer the only name of the writer.
    pub exe_dev: [u8; 8],
    pub exe_ino: [u8; 8],
    /// `dirfd` argument a relative `path` starts from (`AT_FDCWD` for calls
    /// without one), native-endian. Appended after `exe_ino`.
    pub dirfd: [u8; 4],
    /// `bpf_ktime_get_ns()` at the call, native-endian. Appended.
    pub at_ns: [u8; 8],
    /// Root directory of the caller (`task::current_root_mount_into`),
    /// native-endian. Appended after `at_ns`.
    pub root_mount: [u8; 8],
    /// Where a relative path starts (`task::start_of_path`). Appended.
    pub start: crate::task::StartDir,
}

#[repr(C)]
pub struct FileRenameEvent {
    pub pid:          u32,
    pub uid:          u32,
    pub gid:          u32,
    pub _pad:         u32,
    pub comm:         [u8; COMM_LEN],
    pub old_path:     [u8; PATH_LEN],
    pub old_path_len: u32,
    pub new_path:     [u8; PATH_LEN],
    pub new_path_len: u32,
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Bytes, so the record gains no padding. Appended:
    /// userspace built against the shorter record ignores it.
    pub start_ns: [u8; 8],
    /// Program file of the process (`task::current_image_into`): kernel
    /// `dev_t` (major << 20 | minor) and inode number, native-endian, both all
    /// zero when unknown. Appended after `start_ns`, so the comm (which a
    /// process sets itself) is no longer the only name of the writer.
    pub exe_dev: [u8; 8],
    pub exe_ino: [u8; 8],
    /// The `dirfd` arguments relative paths start from (`AT_FDCWD` for calls
    /// without them), native-endian. Appended after `exe_ino`.
    pub old_dirfd: [u8; 4],
    pub new_dirfd: [u8; 4],
    /// `bpf_ktime_get_ns()` at the call, native-endian. Appended.
    pub at_ns: [u8; 8],
    /// Root directory of the caller (`task::current_root_mount_into`),
    /// native-endian. Appended after `at_ns`.
    pub root_mount: [u8; 8],
    /// Where relative paths start (`task::start_of_path`). Appended.
    pub old_start: crate::task::StartDir,
    pub new_start: crate::task::StartDir,
}

#[repr(C)]
pub struct FileChmodEvent {
    pub pid:      u32,
    pub uid:      u32,
    pub gid:      u32,
    pub mode:     u32,
    pub comm:     [u8; COMM_LEN],
    pub path:     [u8; PATH_LEN],
    pub path_len: u32,
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Bytes, so the record gains no padding. Appended:
    /// userspace built against the shorter record ignores it.
    pub start_ns: [u8; 8],
    /// Program file of the process (`task::current_image_into`): kernel
    /// `dev_t` (major << 20 | minor) and inode number, native-endian, both all
    /// zero when unknown. Appended after `start_ns`, so the comm (which a
    /// process sets itself) is no longer the only name of the writer.
    pub exe_dev: [u8; 8],
    pub exe_ino: [u8; 8],
}

#[repr(C)]
pub struct FileChownEvent {
    pub pid:      u32,
    pub uid:      u32,
    pub gid:      u32,
    pub new_uid:  u32,
    pub new_gid:  u32,
    pub _pad:     u32,
    pub comm:     [u8; COMM_LEN],
    pub path:     [u8; PATH_LEN],
    pub path_len: u32,
    /// Start time of the process (`task::current_start_ns`), native-endian, all
    /// zero when unknown. Bytes, so the record gains no padding. Appended:
    /// userspace built against the shorter record ignores it.
    pub start_ns: [u8; 8],
    /// Program file of the process (`task::current_image_into`): kernel
    /// `dev_t` (major << 20 | minor) and inode number, native-endian, both all
    /// zero when unknown. Appended after `start_ns`, so the comm (which a
    /// process sets itself) is no longer the only name of the writer.
    pub exe_dev: [u8; 8],
    pub exe_ino: [u8; 8],
}

// ── Maps ─────────────────────────────────────────────────────────────────────

#[map]
static UNLINK_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static RENAME_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static CHMOD_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static CHOWN_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

// ── Tracepoints ───────────────────────────────────────────────────────────────

/// Tracepoint: syscalls/sys_enter_unlinkat
///
///   offset 16 │ u64  arg0  dfd
///   offset 24 │ u64  arg1  pathname  ← user ptr
///   offset 32 │ u64  arg2  flag
#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    match try_unlink(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

/// Tracepoint: syscalls/sys_enter_renameat2
///
///   offset 16 │ u64  arg0  olddfd
///   offset 24 │ u64  arg1  oldname  ← user ptr
///   offset 32 │ u64  arg2  newdfd
///   offset 40 │ u64  arg3  newname  ← user ptr
///   offset 48 │ u64  arg4  flags
#[tracepoint]
pub fn sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    match try_rename(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

/// Tracepoint: syscalls/sys_enter_fchmodat
///
///   offset 16 │ u64  arg0  dfd
///   offset 24 │ u64  arg1  filename  ← user ptr
///   offset 32 │ u64  arg2  mode
#[tracepoint]
pub fn sys_enter_fchmodat(ctx: TracePointContext) -> u32 {
    match try_chmod(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

/// Tracepoint: syscalls/sys_enter_fchownat
///
///   offset 16 │ u64  arg0  dfd
///   offset 24 │ u64  arg1  filename  ← user ptr
///   offset 32 │ u64  arg2  user (new uid)
///   offset 40 │ u64  arg3  group (new gid)
///   offset 48 │ u64  arg4  flag
#[tracepoint]
pub fn sys_enter_fchownat(ctx: TracePointContext) -> u32 {
    match try_chown(&ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

// ── Implementations ───────────────────────────────────────────────────────────

#[inline(always)]
fn try_unlink(ctx: &TracePointContext) -> Result<(), i64> {
    let path_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(24)).map_err(|_| -1i64)? };
    let dirfd: u64 = unsafe { ctx.read_at(crate::tp::sys(16)).map_err(|_| -1i64)? };
    unlink_enter(dirfd, path_uptr, &crate::scratch::SCRATCH_UNLINKAT)
}

/// Shared with the raw `sys_enter` dispatcher (unlink/unlinkat).
#[inline(always)]
pub(crate) fn unlink_enter(
    dirfd: u64,
    path_uptr: u64,
    scratch: &crate::scratch::Scratch,
) -> Result<(), i64> {
    if path_uptr == 0 {
        return Ok(());
    }

    // ── Honeytoken tamper gate: a bait file is being deleted ─────────────────
    crate::file_open::check_honeytoken_user(path_uptr, 0, crate::file_open::ACCESS_UNLINK, scratch);

    let (pid, uid, gid, comm) = current_task_info();

    let mut entry = match UNLINK_EVENTS.reserve::<FileUnlinkEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_UNLINK);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid  = pid;
    ev.uid  = uid;
    ev.gid  = gid;
    ev._pad = 0;
    ev.comm = comm;

    let written = unsafe {
        bpf_probe_read_user_str_bytes(path_uptr as *const u8, &mut ev.path)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.path_len = written as u32;

    ev.start_ns = crate::task::current_start_ns_call().to_ne_bytes();
    // SAFETY: exe_dev and exe_ino are 16 adjacent bytes of the record.
    unsafe { crate::task::current_image_into(ev.exe_dev.as_mut_ptr()) };
    ev.dirfd = (dirfd as u32).to_ne_bytes();
    ev.at_ns = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    // SAFETY: root_mount is 8 bytes of the record.
    unsafe { crate::task::current_root_mount_into(ev.root_mount.as_mut_ptr()) };
    // SAFETY: start is part of the record.
    unsafe { crate::task::start_of_path(&mut ev.start, &ev.path, dirfd) };
    entry.submit(0);
    Ok(())
}

#[inline(always)]
fn try_rename(ctx: &TracePointContext) -> Result<(), i64> {
    let old_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(24)).map_err(|_| -1i64)? };
    let new_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(40)).map_err(|_| -1i64)? };
    let old_dirfd: u64 = unsafe { ctx.read_at(crate::tp::sys(16)).map_err(|_| -1i64)? };
    let new_dirfd: u64 = unsafe { ctx.read_at(crate::tp::sys(32)).map_err(|_| -1i64)? };
    rename_enter(old_dirfd, old_uptr, new_dirfd, new_uptr, &crate::scratch::SCRATCH_RENAMEAT2)
}

/// Shared with the raw `sys_enter` dispatcher (rename/renameat/renameat2).
#[inline(always)]
pub(crate) fn rename_enter(
    old_dirfd: u64,
    old_uptr: u64,
    new_dirfd: u64,
    new_uptr: u64,
    scratch: &crate::scratch::Scratch,
) -> Result<(), i64> {
    if old_uptr == 0 || new_uptr == 0 {
        return Ok(());
    }

    // ── Honeytoken tamper gate: a bait file is being renamed away ────────────
    crate::file_open::check_honeytoken_user(old_uptr, 0, crate::file_open::ACCESS_RENAME, scratch);

    let (pid, uid, gid, comm) = current_task_info();

    let mut entry = match RENAME_EVENTS.reserve::<FileRenameEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_RENAME);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid  = pid;
    ev.uid  = uid;
    ev.gid  = gid;
    ev._pad = 0;
    ev.comm = comm;

    let old_written = unsafe {
        bpf_probe_read_user_str_bytes(old_uptr as *const u8, &mut ev.old_path)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.old_path_len = old_written as u32;

    let new_written = unsafe {
        bpf_probe_read_user_str_bytes(new_uptr as *const u8, &mut ev.new_path)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.new_path_len = new_written as u32;

    ev.start_ns = crate::task::current_start_ns_call().to_ne_bytes();
    // SAFETY: exe_dev and exe_ino are 16 adjacent bytes of the record.
    unsafe { crate::task::current_image_into(ev.exe_dev.as_mut_ptr()) };
    ev.old_dirfd = (old_dirfd as u32).to_ne_bytes();
    ev.new_dirfd = (new_dirfd as u32).to_ne_bytes();
    ev.at_ns = unsafe { bpf_ktime_get_ns() }.to_ne_bytes();
    // SAFETY: root_mount is 8 bytes of the record.
    unsafe { crate::task::current_root_mount_into(ev.root_mount.as_mut_ptr()) };
    // SAFETY: both are part of the record.
    unsafe {
        crate::task::start_of_path(&mut ev.old_start, &ev.old_path, old_dirfd);
        crate::task::start_of_path(&mut ev.new_start, &ev.new_path, new_dirfd);
    }
    entry.submit(0);
    Ok(())
}

#[inline(always)]
fn try_chmod(ctx: &TracePointContext) -> Result<(), i64> {
    let path_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(24)).map_err(|_| -1i64)? };
    let mode: u64 = unsafe { ctx.read_at(crate::tp::sys(32)).map_err(|_| -1i64)? };
    chmod_enter(path_uptr, mode)
}

/// Shared with the raw `sys_enter` dispatcher (chmod/fchmodat/fchmodat2).
#[inline(always)]
pub(crate) fn chmod_enter(path_uptr: u64, mode: u64) -> Result<(), i64> {
    if path_uptr == 0 {
        return Ok(());
    }

    let (pid, uid, gid, comm) = current_task_info();

    let mut entry = match CHMOD_EVENTS.reserve::<FileChmodEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_CHMOD);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid  = pid;
    ev.uid  = uid;
    ev.gid  = gid;
    ev.mode = mode as u32;
    ev.comm = comm;

    let written = unsafe {
        bpf_probe_read_user_str_bytes(path_uptr as *const u8, &mut ev.path)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.path_len = written as u32;

    ev.start_ns = crate::task::current_start_ns_call().to_ne_bytes();
    // SAFETY: exe_dev and exe_ino are 16 adjacent bytes of the record.
    unsafe { crate::task::current_image_into(ev.exe_dev.as_mut_ptr()) };
    entry.submit(0);
    Ok(())
}

#[inline(always)]
fn try_chown(ctx: &TracePointContext) -> Result<(), i64> {
    let path_uptr: u64 = unsafe { ctx.read_at(crate::tp::sys(24)).map_err(|_| -1i64)? };
    let new_uid: u64 = unsafe { ctx.read_at(crate::tp::sys(32)).map_err(|_| -1i64)? };
    let new_gid: u64 = unsafe { ctx.read_at(crate::tp::sys(40)).map_err(|_| -1i64)? };
    chown_enter(path_uptr, new_uid, new_gid)
}

/// Shared with the raw `sys_enter` dispatcher (chown/lchown/fchownat).
#[inline(always)]
pub(crate) fn chown_enter(path_uptr: u64, new_uid: u64, new_gid: u64) -> Result<(), i64> {
    if path_uptr == 0 {
        return Ok(());
    }

    let (pid, uid, gid, comm) = current_task_info();

    let mut entry = match CHOWN_EVENTS.reserve::<FileChownEvent>(0) {
        Some(e) => e,
        None => {
            crate::dropcount::record_drop(crate::dropcount::SLOT_CHOWN);
            return Err(-1i64);
        }
    };
    let ev = unsafe { entry.assume_init_mut() };
    ev.pid     = pid;
    ev.uid     = uid;
    ev.gid     = gid;
    ev.new_uid = new_uid as u32;
    ev.new_gid = new_gid as u32;
    ev._pad    = 0;
    ev.comm    = comm;

    let written = unsafe {
        bpf_probe_read_user_str_bytes(path_uptr as *const u8, &mut ev.path)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    ev.path_len = written as u32;

    ev.start_ns = crate::task::current_start_ns_call().to_ne_bytes();
    // SAFETY: exe_dev and exe_ino are 16 adjacent bytes of the record.
    unsafe { crate::task::current_image_into(ev.exe_dev.as_mut_ptr()) };
    entry.submit(0);
    Ok(())
}

#[inline(always)]
fn current_task_info() -> (u32, u32, u32, [u8; COMM_LEN]) {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xFFFF_FFFF) as u32;
    let gid = (uid_gid >> 32) as u32;
    let comm = [0u8; COMM_LEN];
    let comm = bpf_get_current_comm().unwrap_or(comm);
    (pid, uid, gid, comm)
}
