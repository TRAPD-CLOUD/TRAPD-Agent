//! eBPF-backed syscall tracer for Linux (kernel ≥ 5.8).
//!
//! Loads the same `trapd-agent-exec` eBPF binary as [`EbpfExecCollector`] and
//! attaches the following programs:
//!
//! | Program               | Tracepoint / kprobe                   | Event type   |
//! |-----------------------|---------------------------------------|--------------|
//! | sys_enter_openat      | syscalls/sys_enter_openat             | FileOpen     |
//! | sys_enter_open*       | syscalls/sys_enter_open               | Honeytoken   |
//! | sys_enter_openat2*    | syscalls/sys_enter_openat2            | Honeytoken   |
//! | sys_enter_newfstatat* | syscalls/sys_enter_newfstatat         | Honeytoken   |
//! | sys_enter_statx*      | syscalls/sys_enter_statx              | Honeytoken   |
//! | sys_enter_readlinkat* | syscalls/sys_enter_readlinkat         | Honeytoken   |
//! | sys_enter_linkat*     | syscalls/sys_enter_linkat             | Honeytoken   |
//! | sys_exit_open{,at,at2}*| syscalls/sys_exit_open*              | (fd binding) |
//! | sys_enter_getdents64* | syscalls/sys_enter_getdents64         | Honeytoken   |
//! | sys_enter_close*      | syscalls/sys_enter_close              | (fd pruning) |
//! | sys_enter_connect     | syscalls/sys_enter_connect            | NetworkSocket|
//! | sys_enter_bind        | syscalls/sys_enter_bind               | NetworkSocket|
//! | sys_enter_accept4     | syscalls/sys_enter_accept4            | NetworkSocket|
//! | sched_process_fork    | sched/sched_process_fork              | Fork         |
//! | sys_enter_unlinkat    | syscalls/sys_enter_unlinkat           | FileUnlink   |
//! | sys_enter_renameat2   | syscalls/sys_enter_renameat2          | FileRename   |
//! | sys_enter_fchmodat    | syscalls/sys_enter_fchmodat           | FileChmod    |
//! | sys_enter_fchownat    | syscalls/sys_enter_fchownat           | FileChown    |
//! | sys_enter_mmap        | syscalls/sys_enter_mmap               | Mmap         |
//! | sys_enter_ptrace      | syscalls/sys_enter_ptrace             | Ptrace       |
//! | sys_enter_process_vm_writev | syscalls/sys_enter_process_vm_writev | Detection (only into the agent) |
//! | module_load           | module/module_load                    | ModuleLoad   |
//! | sys_enter_shmget      | syscalls/sys_enter_shmget             | Shm          |
//! | sys_enter_shmat       | syscalls/sys_enter_shmat              | Shm          |
//! | sys_enter_unshare     | syscalls/sys_enter_unshare            | NsChange     |
//! | sys_enter_setns       | syscalls/sys_enter_setns              | NsChange     |
//! | kprobe__udp_sendmsg   | kprobe:udp_sendmsg                    | Dns          |
//! | vfs_open*             | kprobe:vfs_open                       | Honeytoken   |
//! | raw_sys_enter         | raw_syscalls/sys_enter (x86_64)       | see below    |
//!
//! On x86_64 `raw_sys_enter` replaces the per-syscall programs for the
//! path-argument syscalls (open family incl. creat, newfstatat/statx/
//! readlinkat/linkat, unlinkat, renameat2, fchmodat, fchownat, plus their
//! legacy forms); those are attached only when it is unavailable. Current
//! kernels can skip BPF on the per-syscall tracepoints of exactly those
//! syscalls (see `attach_raw_sys_enter`).
//!
//! Honeytoken detection spans several programs, all feeding
//! `HoneytokenAccessEvent` tagged with an `access_kind`:
//!
//!   * **content read** — the `vfs_open` kprobe (issue #32, point 2a) resolves
//!     the opened *inode* and matches `HONEYTOKEN_INODES`, firing regardless of
//!     open flags and robust against symlinks, relative paths, `..` and
//!     hardlinks. This is the canonical open detector; the `sys_enter_open*`
//!     tracepoints no longer emit for opens, they only stash the returned fd.
//!   * **metadata recon / tamper / hardlink** — the `sys_enter_{newfstatat,
//!     statx,readlinkat,linkat,unlinkat,renameat2}` tracepoints match by path
//!     via `HONEYTOKEN_PATHS`; token exec is gated in `sched_process_exec`.
//!   * **mmap (content read) / getdents64 (directory recon)** — correlated by
//!     binding the fd a token `open` returns (`sys_exit_open*`) and releasing it
//!     on `close`.
//!
//! Programs marked `*` are attached best-effort: they are arch/kernel-specific
//! (e.g. `open` is absent on arm64, `openat2` needs ≥ 5.6, `statx` needs ≥ 4.11),
//! so a failed attach is logged and tolerated rather than aborting the collector.

use crate::selfprotect::process_access as pa;
use std::collections::{HashMap as StdHashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use std::{fs, net::Ipv4Addr};

use anyhow::{Context, Result};
use async_trait::async_trait;
use aya::{
    maps::RingBuf,
    programs::{KProbe, RawTracePoint, TracePoint},
    Ebpf,
};
// MapData is the owned map type returned by Ebpf::take_map; importing it here
// ensures the TryFrom<Map> → RingBuf<MapData> conversion is unambiguous.
use aya::maps::HashMap as BpfHashMap;
use aya::maps::{MapData, PerCpuArray};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use tokio::sync::Notify;
use tokio::time::{interval, Duration, MissedTickBehavior};
use tracing::{info, warn};

use crate::collectors::linux::ebpf_drops::DropMonitor;
use crate::collectors::linux::file_encryption;
use crate::collectors::linux::mount_view::{MountViews, RootMount};
use crate::collectors::linux::privilege_change;
use crate::collectors::linux::watched_dirs::{self, StartDir};
use crate::collectors::linux::writer_image;
use crate::collectors::Collector;
use crate::config::AgentConfig;
use crate::detection::honeytoken::{self, AccessHit, AccessKind, Allowlist};
use crate::detection_host::RealProc;
use crate::schema::{
    AgentEvent, DnsData, EventAction, EventClass, EventData, FileChmodData, FileChownData,
    FileOpenData, FileRenameData, FileUnlinkData, ForkData, KillAttemptData, MemfdCreateData,
    MmapData, ModuleLoadData, NetworkSocketData, NsChangeData, PtraceData, SetuidData, Severity,
    ShmData, WriteRateAnomalyData,
};

/// How often the eBPF ring-buffer drop counters are polled and exported (#52).
const DROP_POLL_INTERVAL: Duration = Duration::from_secs(30);

// ── Kernel ↔ Userspace struct layouts ────────────────────────────────────────
// Every struct here must be repr(C) and match its counterpart in
// trapd-agent-ebpf/src/*.rs exactly (field order, padding, sizes).

const COMM_LEN: usize = 16;
const PATH_LEN: usize = 256;

/// Shared `token_id → (uuid, path, kind)` lookup, written by the honeytoken
/// reconciler and read by the access consumer.
type TokenIndex = Arc<RwLock<StdHashMap<u64, (String, String, String)>>>;

#[repr(C)]
struct RawFileOpenEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    flags: u64,
    comm: [u8; COMM_LEN],
    filename: [u8; PATH_LEN],
    filename_len: u32,
}

#[repr(C)]
struct RawNetEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    op: u8,
    _pad0: [u8; 1],
    family: u16,
    port: u16,
    _pad1: [u8; 6],
    comm: [u8; COMM_LEN],
    addr: [u8; 16],
}

#[repr(C)]
struct RawForkEvent {
    parent_pid: u32,
    child_pid: u32,
    parent_comm: [u8; COMM_LEN],
    child_comm: [u8; COMM_LEN],
}

#[repr(C)]
struct RawFileUnlinkEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
    path: [u8; PATH_LEN],
    path_len: u32,
}

#[repr(C)]
struct RawFileRenameEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
    old_path: [u8; PATH_LEN],
    old_path_len: u32,
    new_path: [u8; PATH_LEN],
    new_path_len: u32,
}

#[repr(C)]
struct RawFileChmodEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    comm: [u8; COMM_LEN],
    path: [u8; PATH_LEN],
    path_len: u32,
}

#[repr(C)]
struct RawFileChownEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    new_uid: u32,
    new_gid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
    path: [u8; PATH_LEN],
    path_len: u32,
}

#[repr(C)]
struct RawMmapEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    prot: u32,
    flags: u32,
    _pad: u32,
    addr: u64,
    len: u64,
    comm: [u8; COMM_LEN],
}

#[repr(C)]
struct RawPtraceEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    request: u32,
    target_pid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
}

#[repr(C)]
struct RawModuleLoadEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    taints: u32,
    name: [u8; 64],
    name_len: u32,
}

#[repr(C)]
struct RawShmEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    op: u8,
    _pad: [u8; 3],
    comm: [u8; COMM_LEN],
    key: i32,
    _pad2: u32,
    size: u64,
    flags: i32,
    _pad3: u32,
}

#[repr(C)]
struct RawNsChangeEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    op: u8,
    _pad: [u8; 3],
    comm: [u8; COMM_LEN],
    flags: u64,
    nstype: u32,
    _pad2: u32,
}

#[repr(C)]
struct RawDnsEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    family: u16,
    dst_port: u16,
    comm: [u8; COMM_LEN],
    dst_addr: [u8; 16],
}

/// Matches `WriteRateEvent` in trapd-agent-ebpf/src/write.rs exactly.
#[repr(C)]
struct RawWriteRateEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
    write_count: u64,
    burst_threshold: u64,
}

/// Matches `KillSignalEvent` in trapd-agent-ebpf/src/kill.rs exactly.
#[repr(C)]
struct RawKillSignalEvent {
    sender_pid: u32,
    sender_uid: u32,
    sender_gid: u32,
    target_pid: i32,
    signal: i32,
    comm: [u8; COMM_LEN],
}

/// Matches `SetuidEvent` in trapd-agent-ebpf/src/setuid.rs exactly.
#[repr(C)]
struct RawSetuidEvent {
    pid: u32,
    old_uid: u32,
    new_uid: u32,
    _pad: u32,
    comm: [u8; COMM_LEN],
}

const MEMFD_NAME_LEN: usize = 64;

/// Matches `MemfdEvent` in trapd-agent-ebpf/src/memfd.rs exactly.
#[repr(C)]
struct RawMemfdEvent {
    pid: u32,
    flags: u32,
    comm: [u8; COMM_LEN],
    name: [u8; MEMFD_NAME_LEN],
    name_len: u32,
    _pad: u32,
}

/// Stable prefix of `HoneytokenAccessEvent` in the kernel file_open sensor.
/// New kernels append the original access timestamp; old objects still decode
/// this prefix and explicitly leave generation attribution unknown.
#[repr(C)]
struct RawHoneytokenAccessEvent {
    pid: u32,
    uid: u32,
    gid: u32,
    _pad: u32,
    token_id: u64,
    ino: u64,
    flags: u64,
    comm: [u8; COMM_LEN],
    filename: [u8; PATH_LEN],
    filename_len: u32,
    access_kind: u32,
}

/// Timestamp extension of the honeytoken kernel ABI. Legacy-sized records
/// remain telemetry, with no process identity suitable for destructive action.
fn honeytoken_observed_ns(bytes: &[u8]) -> Option<u64> {
    let offset = std::mem::size_of::<RawHoneytokenAccessEvent>();
    let value = u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
    (value > 0).then_some(value)
}

/// Start time of the accessing task, the second extension of the honeytoken
/// kernel ABI. `None` for older records and when the kernel side could not
/// read it: the accessor's process generation is then unknown.
fn honeytoken_start_ns(bytes: &[u8]) -> Option<u64> {
    let offset = std::mem::size_of::<RawHoneytokenAccessEvent>() + 8;
    let value = u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
    (value > 0).then_some(value)
}

// ── Event validation ──────────────────────────────────────────────────────────
// Each event exposes its primary PID field so `read_raw` can reject records
// whose decoded layout is implausible (see `RawEbpfEvent`).

macro_rules! impl_raw_event_pid {
    ($($ty:ty => $field:ident),+ $(,)?) => {
        $(impl RawEbpfEvent for $ty {
            #[inline]
            fn primary_pid(&self) -> u32 { self.$field }
        })+
    };
}

impl_raw_event_pid! {
    RawFileOpenEvent    => pid,
    RawNetEvent         => pid,
    RawFileUnlinkEvent  => pid,
    RawFileRenameEvent  => pid,
    RawFileChmodEvent   => pid,
    RawFileChownEvent   => pid,
    RawMmapEvent        => pid,
    RawPtraceEvent      => pid,
    RawModuleLoadEvent  => pid,
    RawShmEvent         => pid,
    RawNsChangeEvent    => pid,
    RawDnsEvent         => pid,
    RawWriteRateEvent   => pid,
    RawForkEvent        => parent_pid,
    RawKillSignalEvent  => sender_pid,
    RawSetuidEvent      => pid,
    RawMemfdEvent       => pid,
    RawHoneytokenAccessEvent => pid,
}

// ── Collector ─────────────────────────────────────────────────────────────────

struct HoneytokenCoverageGuard {
    active: Arc<std::sync::Mutex<bool>>,
    tasks: Vec<tokio::task::AbortHandle>,
}
impl Default for HoneytokenCoverageGuard {
    fn default() -> Self {
        Self {
            active: Arc::new(std::sync::Mutex::new(true)),
            tasks: Vec::new(),
        }
    }
}
impl Drop for HoneytokenCoverageGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            *active = false;
        }
        for task in &self.tasks {
            task.abort();
        }
        crate::telemetry::coverage::update(|c| c.clear_ebpf_attachments());
        honeytoken::set_kernel_consumer_running(false);
        honeytoken::set_kernel_arming_enabled(false);
    }
}

pub struct EbpfSyscallCollector {
    ebpf_path: Option<String>,
    /// Live agent config — drives honeytoken-detection enable + accessor
    /// allowlist. `None` disables honeytoken arming (e.g. in minimal tests).
    cfg: Option<Arc<RwLock<AgentConfig>>>,
    /// Kick from the prevention engine right after a deploy/revoke command so the
    /// reconciler arms/disarms the affected token immediately instead of waiting
    /// for the next periodic tick. `None` falls back to pure interval polling.
    reconcile_signal: Option<Arc<Notify>>,
    /// Let the kernel prove who writes a file. Costs time at every system call
    /// and memory, so only where something may act on it.
    proves_writers: bool,
}

impl EbpfSyscallCollector {
    pub fn new() -> Self {
        Self {
            ebpf_path: Self::locate_binary(),
            cfg: None,
            reconcile_signal: None,
            proves_writers: file_encryption::is_released(),
        }
    }

    /// The switch of the lab, where nothing has to be released for it.
    #[cfg(test)]
    pub fn proving_writers(mut self, on: bool) -> Self {
        self.proves_writers = on;
        self
    }

    /// Attach the live config so honeytoken detection can be enabled and its
    /// accessor allowlist read at runtime.
    pub fn with_config(mut self, cfg: Arc<RwLock<AgentConfig>>) -> Self {
        self.cfg = Some(cfg);
        self
    }

    /// Attach the shared deploy/revoke kick so freshly-deployed tokens are armed
    /// (and revoked ones disarmed) within ms instead of up to a full tick.
    pub fn with_reconcile_signal(mut self, signal: Arc<Notify>) -> Self {
        self.reconcile_signal = Some(signal);
        self
    }

    pub fn is_available(&self) -> bool {
        self.ebpf_path.is_some()
    }

    /// Wire up honeytoken detection on top of an already-loaded eBPF object.
    ///
    /// Two detached tasks: a reconciler that arms `HONEYTOKEN_PATHS` from the
    /// on-disk register every 15s, and a consumer that enriches each access hit
    /// into a `HoneytokenAccess` detection. No-ops if the binary lacks the maps.
    fn spawn_honeytoken_tasks(
        &self,
        bpf: &mut Ebpf,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
        owner: &mut HoneytokenCoverageGuard,
    ) {
        let Some(paths_raw) = bpf.take_map("HONEYTOKEN_PATHS") else {
            info!(
                "eBPF honeytoken detection unavailable (older eBPF binary) — continuing without it"
            );
            return;
        };
        let paths_map: BpfHashMap<MapData, [u8; PATH_LEN], u64> = match BpfHashMap::try_from(
            paths_raw,
        ) {
            Ok(m) => m,
            Err(e) => {
                warn!(error = %e, "HONEYTOKEN_PATHS not usable — honeytoken detection disabled");
                return;
            }
        };
        // Parent-directory match table for getdents recon. Optional: an older
        // eBPF binary without it simply means no directory-recon coverage.
        let dirs_map: Option<BpfHashMap<MapData, [u8; PATH_LEN], u64>> = bpf
            .take_map("HONEYTOKEN_DIRS")
            .and_then(|raw| match BpfHashMap::try_from(raw) {
                Ok(m) => Some(m),
                Err(e) => {
                    warn!(error = %e, "HONEYTOKEN_DIRS not usable — directory-recon coverage disabled");
                    None
                }
            });
        // Inode match table for the vfs_open content-read detector. Optional: an
        // older eBPF binary without it falls back to path-only coverage.
        let inodes_map: Option<BpfHashMap<MapData, [u64; 2], u64>> = bpf
            .take_map("HONEYTOKEN_INODES")
            .and_then(|raw| match BpfHashMap::try_from(raw) {
                Ok(m) => Some(m),
                Err(e) => {
                    warn!(error = %e, "HONEYTOKEN_INODES not usable — inode content-read detection disabled");
                    None
                }
            });
        let access_afd = match bpf.take_map("HONEYTOKEN_ACCESS_EVENTS") {
            Some(map) => match RingBuf::try_from(map)
                .map_err(anyhow::Error::from)
                .and_then(|rb| Ok(AsyncFd::new(rb)?))
            {
                Ok(afd) => afd,
                Err(e) => {
                    warn!(error = %e, "HONEYTOKEN_ACCESS_EVENTS not usable — honeytoken detection disabled");
                    return;
                }
            },
            None => {
                warn!("HONEYTOKEN_ACCESS_EVENTS missing — honeytoken detection disabled");
                return;
            }
        };

        let cfg = self.cfg.clone();
        let reconcile_signal = self.reconcile_signal.clone();
        let agent_pid = std::process::id();
        // token_id(u64) → (uuid string, path, kind), written by the reconciler,
        // read by the access consumer.
        let token_index: TokenIndex = Arc::new(RwLock::new(StdHashMap::new()));

        // Reconciler. Runs on a short periodic tick *and* on an explicit kick
        // from the prevention engine after a deploy/revoke, so a freshly-planted
        // token is armed within ms rather than up to a full tick later.
        {
            let token_index = Arc::clone(&token_index);
            let cfg = cfg.clone();
            let mut paths_map = paths_map;
            let mut dirs_map = dirs_map;
            let mut inodes_map = inodes_map;
            let active = Arc::clone(&owner.active);
            let task = tokio::spawn(async move {
                let mut armed: HashSet<[u8; PATH_LEN]> = HashSet::new();
                let mut armed_dirs: HashSet<[u8; PATH_LEN]> = HashSet::new();
                let mut armed_inodes: HashSet<[u64; 2]> = HashSet::new();
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    // Either the periodic safety net fires, or the engine kicks us
                    // immediately after placing/removing a token.
                    match &reconcile_signal {
                        Some(sig) => {
                            tokio::select! {
                                _ = ticker.tick() => {}
                                _ = sig.notified() => {}
                            }
                        }
                        None => {
                            ticker.tick().await;
                        }
                    }
                    let enabled = cfg
                        .as_ref()
                        .map(|c| {
                            c.read()
                                .map(|c| c.honeytoken_detection_enabled)
                                .unwrap_or(true)
                        })
                        .unwrap_or(false);
                    // File I/O off the async workers; the lock is held only
                    // for the map updates.
                    let want = tokio::task::spawn_blocking(move || desired_tokens(enabled))
                        .await
                        .ok()
                        .flatten();
                    let Ok(active) = active.lock() else {
                        return;
                    };
                    if !*active {
                        return;
                    }
                    honeytoken::set_kernel_arming_enabled(enabled);
                    if let Some(want) = want {
                        apply_honeytokens(
                            want,
                            &mut paths_map,
                            dirs_map.as_mut(),
                            inodes_map.as_mut(),
                            &token_index,
                            &mut armed,
                            &mut armed_dirs,
                            &mut armed_inodes,
                        );
                    }
                }
            });
            owner.tasks.push(task.abort_handle());
        }

        // Access consumer.
        {
            let mut access_afd = access_afd;
            let active = Arc::clone(&owner.active);
            let task = tokio::spawn(async move {
                {
                    let Ok(active) = active.lock() else {
                        return;
                    };
                    if !*active {
                        return;
                    }
                    info!("eBPF honeytoken detection active");
                    honeytoken::set_kernel_consumer_running(true);
                }
                loop {
                    let mut guard = match access_afd.readable_mut().await {
                        Ok(g) => g,
                        Err(_) => {
                            warn!("honeytoken access ring buffer closed — detection stopped");
                            honeytoken::set_kernel_consumer_running(false);
                            return;
                        }
                    };
                    let rb = guard.get_inner_mut();
                    let mut drained = false;
                    for _ in 0..64 {
                        let Some(item) = rb.next() else {
                            drained = true;
                            break;
                        };
                        let Some(ev) = (unsafe { read_raw::<RawHoneytokenAccessEvent>(&item) })
                        else {
                            continue;
                        };
                        // Resolve the token from the index. Fall back to the
                        // kernel-reported path (path-based gates) or the matched
                        // inode (the vfs_open detector sends no path) if the index
                        // has not caught up to a very fresh deploy.
                        let (tid, path, kind) = token_index
                            .read()
                            .ok()
                            .and_then(|idx| idx.get(&ev.token_id).cloned())
                            .unwrap_or_else(|| {
                                let fname = cstr(&ev.filename);
                                let subject = if fname.is_empty() {
                                    format!("inode:{}", ev.ino)
                                } else {
                                    fname.to_string()
                                };
                                (
                                    format!("0x{:x}", ev.token_id),
                                    subject,
                                    "unknown".to_string(),
                                )
                            });
                        let comm = cstr(&ev.comm).to_string();
                        let extra: Vec<String> = cfg
                            .as_ref()
                            .and_then(|c| {
                                c.read()
                                    .ok()
                                    .map(|c| c.honeytoken_accessor_allowlist.clone())
                            })
                            .unwrap_or_default();
                        let allowlist = Allowlist::new(agent_pid, &extra);
                        let hit = AccessHit {
                            pid: ev.pid as i32,
                            observed_monotonic_ns: honeytoken_observed_ns(&item),
                            uid: ev.uid,
                            gid: ev.gid,
                            comm: &comm,
                            open_flags: ev.flags,
                            token_id: &tid,
                            path: &path,
                            kind: &kind,
                            access_kind: AccessKind::from_u32(ev.access_kind),
                        };
                        // A reader that has already exited is described by
                        // what the exec tracer recorded of that very process.
                        let proc = super::recent_exec::WithExecFallback::new(
                            RealProc,
                            hit.pid,
                            &comm,
                            honeytoken_start_ns(&item),
                            hit.observed_monotonic_ns,
                        );
                        if let Some(event) = honeytoken::build_access_event(
                            &agent_id, &hostname, &hit, &allowlist, &proc,
                        ) {
                            if !crate::pipeline::try_emit(&tx, event, "ebpf_syscalls")
                                && tx.is_closed()
                            {
                                return;
                            }
                        }
                    }
                    if drained {
                        guard.clear_ready();
                    }
                }
            });
            owner.tasks.push(task.abort_handle());
        }
    }

    fn locate_binary() -> Option<String> {
        let sibling = std::env::current_exe().ok().and_then(|p| {
            p.parent()
                .map(|d| d.join("trapd-agent-exec").to_string_lossy().into_owned())
        });
        let candidates: &[Option<String>] = &[
            std::env::var("TRAPD_EBPF_PATH").ok(),
            Some("/usr/lib/trapd-agent/trapd-agent-exec".into()),
            Some("/usr/local/lib/trapd-agent/trapd-agent-exec".into()),
            sibling,
            Some("../../target/bpfel-unknown-none/release/trapd-agent-exec".into()),
        ];
        candidates
            .iter()
            .flatten()
            .find(|p| std::path::Path::new(p).exists())
            .cloned()
    }
}

impl Default for EbpfSyscallCollector {
    fn default() -> Self {
        Self::new()
    }
}

// ── /proc helpers (shared helpers, duplicated for independence) ───────────────

fn cstr(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Metadata of a token file that may be armed by inode: the path itself must be
/// a regular file (never followed through a symlink). A file with several
/// links is refused only when `fs.protected_hardlinks` is off: with it on (the
/// default on every common distro) a user cannot hard-link a file they do not
/// own into the token directory, and refusing multi-link tokens there would
/// let anyone disarm a decoy with a single `ln`.
fn armable_token_metadata(path: &str) -> Option<fs::Metadata> {
    armable_with(path, protected_hardlinks())
}

fn armable_with(path: &str, hardlinks_protected: bool) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    (meta.file_type().is_file() && (meta.nlink() == 1 || hardlinks_protected)).then_some(meta)
}

fn protected_hardlinks() -> bool {
    fs::read_to_string("/proc/sys/fs/protected_hardlinks").is_ok_and(|v| v.trim() == "1")
}

/// The process behind a write open, unlink or rename, as the kernel recorded it.
struct Writer<'a> {
    pid: u32,
    uid: u32,
    gid: u32,
    username: &'a str,
    comm: &'a str,
    process_start_time: Option<u64>,
    root: RootMount,
}

/// Remember the process that entered `op` on `path`, so the inotify collector
/// can name it on the change notification that follows (inotify itself carries
/// no writer). Only for a path that names the same file here (see
/// [`super::mount_view`]). A relative path is kept by the directory it ends in
/// and the name there, if the kernel said where it started. What cannot be
/// placed is remembered by its file name, so that nobody else is named in its
/// stead.
fn stamp_writer(
    views: &mut MountViews,
    op: crate::detection::file_actor::WriteOp,
    path: &str,
    start: Option<StartDir>,
    writer: &Writer,
) {
    use crate::detection::file_actor;
    // A path filling the eBPF buffer may be a truncated prefix of a longer
    // one, naming a different file.
    if path.len() >= PATH_LEN - 1 {
        return;
    }
    let placed = if path.starts_with('/') {
        plain_absolute(path).filter(|path| {
            views.leads_to_same_file(writer.root, writer.pid, writer.process_start_time, path)
        })
    } else {
        start.and_then(|start| Some(entry_of(views, start, path)?.into()))
    };
    let Some(path) = placed else {
        if let Some(name) = file_name(path) {
            file_actor::record_unplaced(name, op);
        }
        return;
    };
    file_actor::record_op(
        &path,
        op,
        std::sync::Arc::new(crate::schema::ProcessLineage {
            pid: writer.pid as i32,
            process_start_time: writer.process_start_time,
            uid: writer.uid,
            gid: writer.gid,
            username: writer.username.to_string(),
            comm: writer.comm.to_string(),
            exe: None,
            cmdline: None,
            ancestors: Vec::new(),
        }),
    );
}

/// The key of the file that the relative `path` names from `start`.
fn entry_of(views: &mut MountViews, start: StartDir, path: &str) -> Option<String> {
    let absolute = format!("/{path}");
    let plain = plain_absolute(&absolute)?;
    let (below, name) = plain.rsplit_once('/')?;
    if !views.shows_entry(start.mount, name) {
        return None;
    }
    if below.is_empty() {
        return Some(start.dir.entry(name));
    }
    let (from, to, dir) = watched_dirs::end_of(start.dir, &below[1..])?;
    views
        .leads_on(start.mount, &from, &to)
        .then(|| dir.entry(name))
}

/// Last component of `path` that names something.
fn file_name(path: &str) -> Option<&str> {
    path.rsplit('/').find(|part| !matches!(*part, "" | "."))
}

/// Write opens are stamped at their entry. One the kernel then refused changed
/// nothing, but may stand next to a change by a writer nobody saw open the
/// file. Its file name is left undecided for that moment. An older eBPF object
/// does not report them.
fn watch_refused_opens(bpf: &mut Ebpf, owner: &mut HoneytokenCoverageGuard) {
    let ring = bpf
        .take_map("REFUSED_OPENS")
        .and_then(|map| RingBuf::try_from(map).ok())
        .and_then(|ring| AsyncFd::new(ring).ok());
    let Some(mut ring) = ring else {
        warn!("refused file opens are not reported: one may be named as the writer of a file");
        return;
    };
    let task = tokio::spawn(async move {
        while let Ok(mut guard) = ring.readable_mut().await {
            let mut drained = false;
            for _ in 0..64 {
                let Some(item) = guard.get_inner_mut().next() else {
                    drained = true;
                    break;
                };
                if let Some(name) = file_name(cstr(&item)) {
                    crate::detection::file_actor::record_unplaced(
                        name,
                        crate::detection::file_actor::WriteOp::Open,
                    );
                }
            }
            if drained {
                guard.clear_ready();
            }
        }
    });
    owner.tasks.push(task.abort_handle());
}

/// `path` without empty and `.` components, which change nothing about the
/// file it names (dpkg writes `/./etc/x`). `None` for a relative path and for
/// one with `..`, which leads elsewhere when it follows a symbolic link.
fn plain_absolute(path: &str) -> Option<std::borrow::Cow<'_, str>> {
    let parts = path.strip_prefix('/')?.split('/');
    if parts.clone().any(|part| part == "..") {
        return None;
    }
    if parts.clone().all(|part| !matches!(part, "" | ".")) {
        return Some(path.into());
    }
    let mut plain = String::with_capacity(path.len());
    for part in parts.filter(|part| !matches!(*part, "" | ".")) {
        plain.push('/');
        plain.push_str(part);
    }
    (!plain.is_empty()).then(|| plain.into())
}

/// Remember who unlinked a rotated agent log generation, with the image read
/// now (while the process most likely still runs) and checked against the
/// kernel's start time. The tamper watcher decides on it; see
/// [`super::rotated_log`].
fn record_rotated_log_unlink(ev: &RawFileUnlinkEvent, item: &[u8]) {
    let raw = cstr(&ev.path);
    if raw.len() >= PATH_LEN - 1 {
        return;
    }
    let path = std::path::Path::new(raw);
    if !super::rotated_log::watched(path, crate::paths::log_dir()) {
        return;
    }
    // Verified by file identity, not by mount namespace: the shipped unit
    // gives the agent its own mount namespace (ProtectSystem=strict).
    let exe = super::rotated_log::verify_rotator(
        ev.pid,
        start_time_after(ev.pid, item, std::mem::size_of::<RawFileUnlinkEvent>()),
        crate::paths::log_dir(),
    )
    .map(str::to_string);
    super::rotated_log::record(
        path,
        super::rotated_log::Unlinker {
            pid: ev.pid,
            uid: ev.uid,
            comm: cstr(&ev.comm).to_string(),
            exe,
        },
    );
}

/// Target pid of a writable `/proc/<pid>/mem` open, if `path` is one.
fn proc_mem_write_target(path: &str, flags: u64) -> Option<u32> {
    if !pa::writable(flags) {
        return None;
    }
    pa::proc_mem_target(path)
}

/// The `selfprotect.process_injection` event when `target` is one of the
/// agent's own processes (see [`pa`]); `None` otherwise or when rate-limited.
#[allow(clippy::too_many_arguments)]
fn process_access_event(
    tracker: &mut pa::Tracker,
    agent_id: &str,
    hostname: &str,
    actor_pid: u32,
    actor_uid: u32,
    actor_comm: &[u8; COMM_LEN],
    target: Option<u32>,
    technique: pa::Technique,
) -> Option<AgentEvent> {
    let protected = pa::protected_pids();
    let target = pa::protected_target(target?, &protected)?;
    let actor = pa::Actor {
        pid: actor_pid,
        uid: actor_uid,
        comm: cstr(actor_comm).to_string(),
    };
    let data = tracker.check(
        std::time::Instant::now(),
        &actor,
        target,
        technique,
        &protected,
    )?;
    warn!(
        actor_pid, actor_uid, actor_comm = %actor.comm, target_pid = target,
        technique = technique.as_str(),
        "SELF-PROTECT: foreign process accessed agent process memory"
    );
    Some(pa::event(agent_id, hostname, data))
}

/// Name of `uid` from `/etc/passwd`, `uid:<n>` when absent. Called for every
/// kernel event, so the parsed table is cached and only re-read when the
/// file's identity (inode, size, mtime) changes: one `stat` per event instead
/// of reading and splitting up to 512 KiB.
pub(super) fn proc_username(uid: u32) -> String {
    use std::sync::Mutex;
    type Stamp = (u64, u64, i64, i64);
    static CACHE: Mutex<Option<(Stamp, StdHashMap<u32, String>)>> = Mutex::new(None);
    let fallback = || format!("uid:{uid}");
    let read = || {
        parse_passwd(
            &crate::collectors::read_text_capped("/etc/passwd", 512 * 1024).unwrap_or_default(),
        )
    };

    let Some(stamp) = fs::metadata("/etc/passwd")
        .ok()
        .map(|m| (m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
    else {
        // Unreadable: nothing to key a cache on, answer uncached.
        return read().remove(&uid).unwrap_or_else(fallback);
    };
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if !matches!(&*guard, Some((s, _)) if *s == stamp) {
        *guard = Some((stamp, read()));
    }
    guard
        .as_ref()
        .and_then(|(_, t)| t.get(&uid).cloned())
        .unwrap_or_else(fallback)
}

/// uid -> first name listed for it (the first matching line wins, as before).
fn parse_passwd(text: &str) -> StdHashMap<u32, String> {
    let mut map = StdHashMap::new();
    for line in text.lines() {
        let mut fields = line.splitn(7, ':');
        let (Some(name), Some(_), Some(uid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            map.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    map
}

/// A call that set the uid to 0, as the kernel reported it.
struct SetuidCall {
    pid: i32,
    old_uid: u32,
    comm: String,
    caller: privilege_change::Caller,
}

/// Verify a setuid-to-0 candidate off the ring-buffer loop and emit
/// `process/privilege_change` only for a proven escalation (see
/// [`privilege_change`]). Shed candidates are counted, never silent.
fn spawn_privilege_check(
    tracker: &Arc<std::sync::Mutex<privilege_change::Tracker>>,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
    call: SetuidCall,
    names: Option<(writer_image::ImageNames, (u64, u64))>,
) {
    use crate::telemetry::{metrics::metrics, DropReason};
    use privilege_change::{Admission, ProcSource, Verdict};
    let SetuidCall {
        pid,
        old_uid,
        comm,
        mut caller,
    } = call;
    let Some(start) = privilege_change::RealProc.start_time(pid) else {
        metrics().event_dropped(DropReason::EnrichmentTimeout);
        return;
    };
    let admission = match tracker.lock() {
        Ok(mut t) => t.admit(pid, start, std::time::Instant::now()),
        Err(_) => Admission::RateLimited,
    };
    if admission != Admission::Admit {
        metrics().event_dropped(DropReason::RateLimitApplied);
        return;
    }
    let tracker = Arc::clone(tracker);
    tokio::spawn(async move {
        let mut verdict = Verdict::Unprovable;
        for _ in 0..privilege_change::VERIFY_ATTEMPTS {
            tokio::time::sleep(privilege_change::VERIFY_DELAY).await;
            // A program not seen before is looked up in the background; the
            // answer is there by now if its path could be proven.
            if caller.exe.is_none() {
                caller.exe = names
                    .as_ref()
                    .and_then(|(names, image)| names.name(pid as u32, *image));
            }
            verdict = privilege_change::verify(
                &privilege_change::RealProc,
                pid,
                start,
                old_uid,
                &comm,
                &caller,
            );
            if !matches!(verdict, Verdict::NotEscalated) {
                break;
            }
        }
        match verdict {
            Verdict::Escalated(data) => {
                let sev = if data.setuid_binary {
                    Severity::Medium
                } else {
                    Severity::High
                };
                let event = AgentEvent::new(
                    agent_id,
                    hostname,
                    EventClass::Process,
                    EventAction::PrivilegeChange,
                    sev,
                    EventData::PrivilegeChange(data),
                );
                crate::pipeline::try_emit(&tx, event, "privilege_change");
            }
            Verdict::NotEscalated | Verdict::Unprovable => {
                if verdict == Verdict::Unprovable {
                    metrics().event_dropped(DropReason::EnrichmentTimeout);
                }
                if let Ok(mut t) = tracker.lock() {
                    t.release(pid, start);
                }
            }
        }
    });
}

/// Attach `raw_sys_enter`, which handles every syscall with a path argument
/// the collector watches (open family incl. creat/openat2, the honeytoken
/// stat/readlink/link gates, unlink, rename, chmod, chown) from the raw
/// `sys_enter` tracepoint.
///
/// The per-syscall tracepoints run BPF from `perf_syscall_enter()`, which on
/// kernels that copy user-space string arguments into syscall events returns
/// before BPF whenever that copy or its buffer fails. On the ubuntu-26.04 CI
/// kernel `sys_enter_linkat`/`sys_enter_renameat2` never ran for `ln`/`mv` and
/// write opens produced no telemetry. The raw tracepoint does not take that
/// path.
///
/// Returns false, leaving the per-syscall programs in charge, when this is not
/// x86_64 (the program decodes that ABI) or the program is missing or
/// rejected. The caller attaches the per-syscall programs only then, so no
/// event is reported twice.
fn attach_raw_sys_enter(bpf: &mut Ebpf) -> bool {
    let attached = cfg!(target_arch = "x86_64")
        && match bpf
            .program_mut("raw_sys_enter")
            .and_then(|p| TryInto::<&mut RawTracePoint>::try_into(p).ok())
        {
            Some(prog) => match prog.load().and_then(|_| prog.attach("sys_enter")) {
                Ok(_) => true,
                Err(e) => {
                    warn!(error = %e, "raw sys_enter not attached — using per-syscall tracepoints");
                    false
                }
            },
            None => {
                info!(
                    "raw sys_enter program absent in eBPF binary — using per-syscall tracepoints"
                );
                false
            }
        };
    crate::telemetry::coverage::update(|c| {
        c.ebpf_honeytoken_programs
            .insert("raw_syscalls/sys_enter".into(), attached);
        c.ebpf_telemetry_programs
            .insert("raw_syscalls/sys_enter".into(), attached);
    });
    attached
}

/// Attach the fork sensor that reads both tasks. It needs the kernel's task
/// layout; without it, or with an older eBPF object, the caller attaches the
/// classic tracepoint, whose events name threads and carry no start time.
fn attach_raw_fork(bpf: &mut Ebpf) -> bool {
    let attached = super::task_layout::enable_fork(bpf)
        && match bpf
            .program_mut("raw_sched_process_fork")
            .and_then(|p| TryInto::<&mut RawTracePoint>::try_into(p).ok())
        {
            Some(prog) => match prog.load().and_then(|_| prog.attach("sched_process_fork")) {
                Ok(_) => true,
                Err(e) => {
                    warn!(error = %e, "raw sched_process_fork not attached — using the tracepoint");
                    false
                }
            },
            None => false,
        };
    if attached {
        crate::telemetry::coverage::update(|c| {
            c.ebpf_telemetry_programs
                .insert("sched/sched_process_fork".into(), true);
        });
    }
    attached
}

/// Build the fixed-size, NUL-padded `HONEYTOKEN_PATHS` key for an absolute
/// path. Must mirror how the kernel reads the path into a zeroed buffer.
fn path_key(path: &str) -> [u8; PATH_LEN] {
    let mut key = [0u8; PATH_LEN];
    let b = path.as_bytes();
    // Leave at least one trailing NUL, matching the kernel's str read.
    let n = b.len().min(PATH_LEN - 1);
    key[..n].copy_from_slice(&b[..n]);
    key
}

/// What the BPF tables should hold, read from the register and the disk.
#[derive(Default)]
struct DesiredTokens {
    paths: StdHashMap<[u8; PATH_LEN], u64>,
    dirs: StdHashMap<[u8; PATH_LEN], u64>,
    inodes: StdHashMap<[u64; 2], u64>,
    index: StdHashMap<u64, (String, String, String)>,
}

/// Blocking part of a reconcile: load the register and `lstat` every token.
/// Runs on the blocking pool (tokens may live on a slow or hung network
/// home directory). `None`: the register exists but is unreadable — keep
/// what is armed.
fn desired_tokens(enabled: bool) -> Option<DesiredTokens> {
    let mut want = DesiredTokens::default();
    let DesiredTokens {
        paths: desired,
        dirs: desired_dirs,
        inodes: desired_inodes,
        index,
    } = &mut want;

    if enabled {
        // A register that exists but cannot be read right now (fd exhaustion,
        // I/O error, a parse failure) says nothing about which tokens are
        // deployed. Keep what is armed instead of disarming every token until
        // the next tick, which silently blinded the path-based gates.
        let store = match crate::deception::HoneytokenStore::try_load() {
            Ok(store) => store,
            Err(e) => {
                warn!(error = %e, "honeytoken register unreadable — keeping the armed set");
                return None;
            }
        };
        for rec in store.list() {
            let key = path_key(&rec.path);
            let tid = honeytoken::token_id_u64(&rec.id);
            desired.insert(key, tid);
            index.insert(
                tid,
                (rec.id.to_string(), rec.path.clone(), rec.kind.clone()),
            );
            // Arm the token's parent directory for getdents (directory) recon.
            if let Some(parent) = std::path::Path::new(&rec.path)
                .parent()
                .and_then(|p| p.to_str())
            {
                desired_dirs.entry(path_key(parent)).or_insert(tid);
            }
            // Arm the token's inode for the vfs_open content-read detector. The
            // token must exist on disk to learn its inode; a vanished token is
            // simply not armed here (and surfaces as a tamper signal elsewhere).
            // `symlink_metadata` + a regular file (see `armable_token_metadata`
            // for hard links): a user who owns the token's directory could
            // otherwise swap the token for a symlink and aim the Critical
            // content-read alarm at any system file.
            if let Some(meta) = armable_token_metadata(&rec.path) {
                desired_inodes.insert(
                    super::honeytoken_layout::inode_key(meta.dev(), meta.ino()),
                    tid,
                );
            }
        }
    }
    Some(want)
}

/// Bring the in-kernel honeytoken tables in line with the on-disk register:
/// arm newly-deployed tokens (by path, by parent directory, and by inode), drop
/// revoked ones, and rebuild the `token_id → (uuid, path, kind)` index used to
/// enrich access events. When detection is disabled every table is cleared so
/// nothing is armed.
///
/// Three kernel tables, each gating a different mechanism:
///   * `HONEYTOKEN_PATHS` (by path) — recon/tamper/linkat gates + open-time fd
///     stash for mmap/getdents;
///   * `HONEYTOKEN_DIRS` (by parent dir) — getdents directory recon;
///   * `HONEYTOKEN_INODES` (by filesystem and inode) — the `vfs_open` content-read detector,
///     robust against symlinks/relative/hardlinks.
///
/// Map updates only, no file I/O: [`desired_tokens`] reads the disk.
#[allow(clippy::too_many_arguments)]
fn apply_honeytokens(
    want: DesiredTokens,
    map: &mut BpfHashMap<MapData, [u8; PATH_LEN], u64>,
    mut dirs_map: Option<&mut BpfHashMap<MapData, [u8; PATH_LEN], u64>>,
    mut inodes_map: Option<&mut BpfHashMap<MapData, [u64; 2], u64>>,
    token_index: &TokenIndex,
    armed: &mut HashSet<[u8; PATH_LEN]>,
    armed_dirs: &mut HashSet<[u8; PATH_LEN]>,
    armed_inodes: &mut HashSet<[u64; 2]>,
) {
    let DesiredTokens {
        paths: desired,
        dirs: desired_dirs,
        inodes: desired_inodes,
        index,
    } = want;

    // Arm newly-desired paths.
    for (key, tid) in &desired {
        if !armed.contains(key) && map.insert(key, tid, 0).is_ok() {
            armed.insert(*key);
        }
    }
    // Disarm paths no longer desired (revoked, or detection turned off).
    let stale: Vec<[u8; PATH_LEN]> = armed
        .iter()
        .filter(|k| !desired.contains_key(*k))
        .copied()
        .collect();
    for key in stale {
        let _ = map.remove(&key);
        armed.remove(&key);
    }

    // Same arm/disarm dance for the parent-directory table, when present.
    if let Some(dirs) = dirs_map.as_mut() {
        for (key, tid) in &desired_dirs {
            if !armed_dirs.contains(key) && dirs.insert(key, tid, 0).is_ok() {
                armed_dirs.insert(*key);
            }
        }
        let stale_dirs: Vec<[u8; PATH_LEN]> = armed_dirs
            .iter()
            .filter(|k| !desired_dirs.contains_key(*k))
            .copied()
            .collect();
        for key in stale_dirs {
            let _ = dirs.remove(&key);
            armed_dirs.remove(&key);
        }
    }

    // Same arm/disarm dance for the inode table, when present.
    if let Some(inodes) = inodes_map.as_mut() {
        for (ino, tid) in &desired_inodes {
            if !armed_inodes.contains(ino) && inodes.insert(ino, tid, 0).is_ok() {
                armed_inodes.insert(*ino);
            }
        }
        let stale_inodes: Vec<[u64; 2]> = armed_inodes
            .iter()
            .filter(|k| !desired_inodes.contains_key(*k))
            .copied()
            .collect();
        for ino in stale_inodes {
            let _ = inodes.remove(&ino);
            armed_inodes.remove(&ino);
        }
    }

    if let Ok(mut guard) = token_index.write() {
        *guard = index;
    }
}

fn format_ipv4(addr: &[u8; 16]) -> String {
    Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string()
}

fn format_ipv6(addr: &[u8; 16]) -> String {
    use std::net::Ipv6Addr;
    let a = u16::from_be_bytes([addr[0], addr[1]]);
    let b = u16::from_be_bytes([addr[2], addr[3]]);
    let c = u16::from_be_bytes([addr[4], addr[5]]);
    let d = u16::from_be_bytes([addr[6], addr[7]]);
    let e = u16::from_be_bytes([addr[8], addr[9]]);
    let f = u16::from_be_bytes([addr[10], addr[11]]);
    let g = u16::from_be_bytes([addr[12], addr[13]]);
    let h = u16::from_be_bytes([addr[14], addr[15]]);
    Ipv6Addr::new(a, b, c, d, e, f, g, h).to_string()
}

/// Only IP families carry an address. Anything else (an accept(2) seen at
/// sys_enter, before the kernel knows the peer, reports family 0) gets an
/// empty address rather than a made-up one that consumers could mistake for
/// a remote endpoint.
fn format_addr(family: u16, addr: &[u8; 16]) -> String {
    match family {
        2 => format_ipv4(addr),
        10 => format_ipv6(addr),
        _ => String::new(),
    }
}

/// Family label for socket events. accept(2) is recorded at sys_enter, so its
/// family is 0 and stays "unknown": it may be a unix or an IP socket.
fn family_str(family: u16) -> &'static str {
    match family {
        1 => "unix",
        2 => "ipv4",
        10 => "ipv6",
        _ => "unknown",
    }
}

/// The guard asks its own socket for a connection every second. An accept seen
/// at sys_enter carries neither peer nor port, so each one says nothing, and on
/// a quiet host they were most of the telemetry. Only the pid verified over the
/// guard channel counts, and only for accept: what else that process does on the
/// network is reported.
fn is_guard_poll(op: u8, pid: u32, guard: Option<u32>) -> bool {
    op == 2 && guard == Some(pid)
}

fn net_op_str(op: u8) -> &'static str {
    match op {
        0 => "connect",
        1 => "bind",
        2 => "accept",
        _ => "unknown",
    }
}

fn ns_flags_to_string(flags: u64) -> String {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const CLONE_NEWPID: u64 = 0x2000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const CLONE_NEWUTS: u64 = 0x0400_0000;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWIPC: u64 = 0x0800_0000;

    let mut parts: Vec<&str> = Vec::new();
    if flags & CLONE_NEWPID != 0 {
        parts.push("pid");
    }
    if flags & CLONE_NEWNET != 0 {
        parts.push("net");
    }
    if flags & CLONE_NEWNS != 0 {
        parts.push("mnt");
    }
    if flags & CLONE_NEWUTS != 0 {
        parts.push("uts");
    }
    if flags & CLONE_NEWUSER != 0 {
        parts.push("user");
    }
    if flags & CLONE_NEWIPC != 0 {
        parts.push("ipc");
    }
    if parts.is_empty() {
        format!("0x{flags:x}")
    } else {
        parts.join(",")
    }
}

fn mmap_description(prot: u32, flags: u32) -> String {
    const PROT_WRITE: u32 = 0x2;
    const PROT_EXEC: u32 = 0x4;
    const MAP_ANONYMOUS: u32 = 0x20;

    let anon = flags & MAP_ANONYMOUS != 0;
    let exec = prot & PROT_EXEC != 0;
    let write = prot & PROT_WRITE != 0;

    match (anon && exec, write && exec) {
        (true, true) => "anon|rwx".to_string(),
        (true, false) => "anon|exec".to_string(),
        (false, true) => "rwx".to_string(),
        _ => format!("prot=0x{prot:x}|flags=0x{flags:x}"),
    }
}

// ── safe read helper ──────────────────────────────────────────────────────────

/// Upper bound for a plausible PID. The kernel caps PIDs at
/// `/proc/sys/kernel/pid_max`, which itself cannot exceed 2^22 (4194304) on
/// 64-bit Linux. A value of 0 or above this bound after casting a ring-buffer
/// record indicates the kernel/userspace struct layouts have drifted (an ABI
/// change, a padding difference, or a partial-update deployment), so the bytes
/// are semantically garbage and the event must be dropped rather than shipped.
const PID_MAX: u32 = 4_194_304;

/// Implemented by every `Raw*Event` so [`read_raw`] can sanity-check a defining
/// field after the unaligned cast. We validate the primary PID field because it
/// is present in every event and its plausible range is tightly bounded, making
/// it a reliable canary for struct-layout mismatch.
trait RawEbpfEvent {
    fn primary_pid(&self) -> u32;
}

#[inline]
/// The process start time a kernel record carries right after its fixed part
/// (`fixed` bytes), as `/proc` start ticks. `None` for the shorter record of
/// an older eBPF object and when the kernel side could not read it.
fn start_time_after(pid: u32, bytes: &[u8], fixed: usize) -> Option<u64> {
    let ns = u64::from_ne_bytes(bytes.get(fixed..fixed + 8)?.try_into().ok()?);
    super::recent_exec::start_ticks(pid as i32, ns)
}

// What `ForkEvent` appends to the fixed part, as indices of `tail_u64`.
const FORK_CHILD_START: usize = 0;
const FORK_PARENT_START: usize = 1;
const FORK_NS: usize = 2;
const FORK_KIND: usize = 3;
/// `KIND_*` in trapd-agent-ebpf/src/fork.rs.
const FORK_KIND_PROCESS: u64 = 1;
const FORK_KIND_THREAD: u64 = 2;

/// The payload of a fork record. `tail` is what follows the fixed part, `None`
/// or empty from an older eBPF object. `ticks` converts a kernel start time and
/// answers `None` where it does not name one process.
fn fork_data(
    ev: &RawForkEvent,
    tail: Option<&[u8]>,
    ticks: impl Fn(i32, u64) -> Option<u64>,
) -> ForkData {
    let field = |index| super::recent_exec::tail_u64(tail, index);
    let thread = match field(FORK_KIND) {
        Some(FORK_KIND_PROCESS) => Some(false),
        Some(FORK_KIND_THREAD) => Some(true),
        _ => None,
    };
    let (parent_pid, child_pid) = (ev.parent_pid as i32, ev.child_pid as i32);
    ForkData {
        parent_pid,
        child_pid,
        parent_comm: cstr(&ev.parent_comm).to_string(),
        child_comm: cstr(&ev.child_comm).to_string(),
        // A thread id is no process: a start time next to it would claim one.
        process_start_time: field(FORK_CHILD_START)
            .filter(|_| thread == Some(false))
            .and_then(|ns| ticks(child_pid, ns)),
        parent_start_time: field(FORK_PARENT_START).and_then(|ns| ticks(parent_pid, ns)),
        thread,
        suppressed_repeats: None,
    }
}

/// Remember who forked the child, for the `/proc` poller: by its next poll the
/// child may have been adopted. Nothing without a proven child identity.
fn note_creator(fork: &ForkData) {
    if let Some(start) = fork.process_start_time {
        crate::telemetry::generation::forked_by(
            fork.child_pid,
            start,
            crate::telemetry::generation::Creator {
                pid: fork.parent_pid,
                start_time: fork.parent_start_time,
            },
        );
    }
}

/// `dirfd` arguments of a path record and the time of the call, which follow
/// the program file (16 bytes) after the start time at `fixed`. `None` for the
/// shorter record of an older eBPF object.
fn call_details<const N: usize>(bytes: &[u8], fixed: usize) -> Option<([i32; N], SystemTime)> {
    let at = fixed + 8 + 16;
    let mut dirfds = [0; N];
    for (i, fd) in dirfds.iter_mut().enumerate() {
        *fd = i32::from_ne_bytes(bytes.get(at + 4 * i..at + 4 * i + 4)?.try_into().ok()?);
    }
    let ns = u64::from_ne_bytes(bytes.get(at + 4 * N..at + 4 * N + 8)?.try_into().ok()?);
    Some((dirfds, file_encryption::wall_time(ns)?))
}

/// The caller's root directory, which follows what [`call_details`] reads.
fn root_after<const N: usize>(bytes: &[u8], fixed: usize) -> RootMount {
    super::mount_view::root_at(bytes, fixed + 8 + 16 + 4 * N + 8)
}

/// Where the `index`-th path of a record starts, which follows [`root_after`].
fn start_after<const N: usize>(bytes: &[u8], fixed: usize, index: usize) -> Option<StartDir> {
    let at = fixed + 8 + 16 + 4 * N + 8 + 8;
    watched_dirs::start_at(bytes, at + index * watched_dirs::START_LEN)
}

/// A path that fills the buffer may be cut off and name another file.
fn whole_path(path: &str) -> Option<String> {
    (!path.is_empty() && path.len() < PATH_LEN - 1).then(|| path.to_string())
}

/// Where the fixed part of a file-open record ends: after `filename_len`, not
/// at the padded size of the struct.
const FILE_OPEN_FIXED: usize = std::mem::offset_of!(RawFileOpenEvent, filename_len) + 4;

fn plausible_pid(pid: u32) -> bool {
    (1..=PID_MAX).contains(&pid)
}

/// Cast `bytes` into a `repr(C)` `Raw*Event`, then validate it. Returns `None`
/// when the buffer is too short *or* the decoded event fails its sanity check,
/// so a layout mismatch surfaces as a dropped event instead of garbage —
/// including potentially uninitialised kernel bytes — reaching the backend.
unsafe fn read_raw<T: RawEbpfEvent>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < std::mem::size_of::<T>() {
        crate::telemetry::metrics::metrics()
            .event_dropped(crate::telemetry::DropReason::InternalError);
        return None;
    }
    let ev: T = std::ptr::read_unaligned(bytes.as_ptr() as *const T);
    if !plausible_pid(ev.primary_pid()) {
        crate::telemetry::metrics::metrics()
            .event_dropped(crate::telemetry::DropReason::InternalError);
        return None;
    }
    Some(ev)
}

// ── Collector impl ────────────────────────────────────────────────────────────

#[async_trait]
impl Collector for EbpfSyscallCollector {
    fn name(&self) -> &'static str {
        "EbpfSyscallCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        self.run_ebpf(tx, agent_id, hostname)
            .await
            .map_err(super::host_limits::ebpf_error)
    }
}

impl EbpfSyscallCollector {
    /// One attachment. Everything it creates ends with the returned future:
    /// programs, links and maps with `bpf` and the maps taken out of it, the
    /// tasks with `coverage_guard`, the encryption worker with its feed.
    async fn run_ebpf(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let mut coverage_guard = HoneytokenCoverageGuard::default();
        let path = self
            .ebpf_path
            .as_deref()
            .context("eBPF binary not found — run `cargo xtask build-ebpf --release`")?;

        let bytes = fs::read(path).with_context(|| format!("cannot read eBPF binary: {path}"))?;

        // The large maps of the proof must not cost the other sensors their start.
        let mut with_proof = None;
        if self.proves_writers {
            match super::tracepoint_layout::load_with_proof(&bytes) {
                Ok(bpf) => with_proof = Some(bpf),
                Err(e) => {
                    warn!(error = %e, "no room to prove who writes files — encryption is only reported");
                }
            }
        }
        let proves_writers = with_proof.is_some();
        let mut bpf = match with_proof {
            Some(bpf) => bpf,
            None => super::tracepoint_layout::load(&bytes)
                .context("failed to load eBPF program (requires Linux ≥ 5.8 and CAP_BPF)")?,
        };

        // ── Attach tracepoints ────────────────────────────────────────────────
        macro_rules! attach_tp {
            ($cat:expr, $name:expr) => {{
                let prog: &mut TracePoint = bpf
                    .program_mut($name)
                    .with_context(|| format!("program '{}' not found in eBPF binary", $name))?
                    .try_into()
                    .with_context(|| format!("'{}' is not a TracePoint", $name))?;
                prog.load()
                    .with_context(|| format!("BPF verifier rejected '{}'", $name))?;
                prog.attach($cat, $name)
                    .with_context(|| format!("failed to attach {}/{}", $cat, $name))?;
            }};
        }

        // Best-effort attach: the program is loaded and attached, but a failure
        // (e.g. the tracepoint does not exist on this arch/kernel, or the eBPF
        // binary predates the program) is logged and tolerated instead of
        // aborting the whole collector. Used for the honeytoken-coverage
        // tracepoints, several of which are arch- or version-specific:
        // `open` is absent on arm64, `openat2` needs ≥ 5.6, `statx` needs ≥ 4.11.
        macro_rules! attach_tp_optional {
            ($cat:expr, $name:expr) => {{
                crate::telemetry::coverage::update(|c| { c.ebpf_honeytoken_programs.insert($name.into(), false); });
                match bpf
                    .program_mut($name)
                    .and_then(|p| TryInto::<&mut TracePoint>::try_into(p).ok())
                {
                    Some(prog) => match prog.load().and_then(|_| prog.attach($cat, $name)) {
                        Ok(_) => { crate::telemetry::coverage::update(|c| { c.ebpf_honeytoken_programs.insert($name.into(), true); }); }
                        Err(e) => warn!(
                            tracepoint = format!("{}/{}", $cat, $name),
                            error = %e,
                            "optional honeytoken tracepoint not attached — coverage reduced"
                        ),
                    },
                    None => info!(
                        tracepoint = format!("{}/{}", $cat, $name),
                        "optional honeytoken tracepoint absent in eBPF binary — skipping"
                    ),
                }
            }};
        }

        // Telemetry hooks that depend on the kernel's configuration
        // (`module_load` needs CONFIG_MODULES, `shm*` CONFIG_SYSVIPC, the
        // `udp_sendmsg` kprobe CONFIG_KPROBES). A missing one costs its own
        // events only: aborting here would take every other hook with it.
        // Attachment results go to the heartbeat's coverage record.
        macro_rules! attach_tp_telemetry {
            ($cat:expr, $name:expr) => {{
                let attached = match bpf
                    .program_mut($name)
                    .and_then(|p| TryInto::<&mut TracePoint>::try_into(p).ok())
                {
                    Some(prog) => match prog.load().and_then(|_| prog.attach($cat, $name)) {
                        Ok(_) => true,
                        Err(e) => {
                            warn!(
                                tracepoint = format!("{}/{}", $cat, $name),
                                error = %e,
                                "telemetry tracepoint not attached — its events are unavailable on this host"
                            );
                            false
                        }
                    },
                    None => {
                        warn!(
                            tracepoint = format!("{}/{}", $cat, $name),
                            "telemetry program absent in eBPF binary — skipping"
                        );
                        false
                    }
                };
                crate::telemetry::coverage::update(|c| {
                    c.ebpf_telemetry_programs
                        .insert(format!("{}/{}", $cat, $name), attached);
                });
            }};
        }

        // Syscalls with path arguments go on raw_syscalls:sys_enter when
        // possible (see `attach_raw_sys_enter` for why the per-syscall
        // tracepoints are not reliable for them on current kernels); the
        // per-syscall programs it replaces are then not attached.
        let raw_sys_enter = attach_raw_sys_enter(&mut bpf);
        if !raw_sys_enter {
            attach_tp!("syscalls", "sys_enter_openat");
            // ── Honeytoken coverage: additional access paths (issue #32, point 1) ──
            // open/openat2 round out file-open coverage; the stat/statx/readlink
            // tracepoints catch metadata recon; linkat catches hardlink evasion.
            attach_tp_optional!("syscalls", "sys_enter_open");
            attach_tp_optional!("syscalls", "sys_enter_openat2");
            attach_tp_optional!("syscalls", "sys_enter_newfstatat");
            attach_tp_optional!("syscalls", "sys_enter_statx");
            attach_tp_optional!("syscalls", "sys_enter_readlinkat");
            attach_tp_optional!("syscalls", "sys_enter_linkat");
        }
        // fd correlation for mmap (content read) + getdents64 (directory recon):
        // the exit hooks bind a token open's returned fd, close prunes it.
        attach_tp!("syscalls", "sys_exit_openat");
        crate::telemetry::coverage::update(|c| {
            c.ebpf_honeytoken_programs
                .insert("sys_exit_openat".into(), true);
        });
        attach_tp_optional!("syscalls", "sys_exit_open");
        attach_tp_optional!("syscalls", "sys_exit_openat2");
        attach_tp_optional!("syscalls", "sys_exit_mmap");
        attach_tp_optional!("syscalls", "sys_enter_getdents64");
        attach_tp_optional!("syscalls", "sys_enter_close");
        attach_tp_telemetry!("syscalls", "sys_enter_connect");
        attach_tp_telemetry!("syscalls", "sys_enter_bind");
        attach_tp_telemetry!("syscalls", "sys_enter_accept4");
        if !attach_raw_fork(&mut bpf) {
            attach_tp_telemetry!("sched", "sched_process_fork");
            // Its record can have a shape the program cannot read; then the
            // sensor is attached and delivers nothing.
            let usable = super::tracepoint_layout::fork_record_usable();
            warn!(
                usable,
                "fork events come from the classic tracepoint: no start times, and parents by thread id"
            );
            if !usable {
                crate::telemetry::coverage::update(|c| {
                    c.ebpf_telemetry_programs
                        .insert("sched/sched_process_fork".into(), false);
                });
            }
        }
        if !raw_sys_enter {
            attach_tp_telemetry!("syscalls", "sys_enter_unlinkat");
            attach_tp_telemetry!("syscalls", "sys_enter_renameat2");
            attach_tp_telemetry!("syscalls", "sys_enter_fchmodat");
            attach_tp_telemetry!("syscalls", "sys_enter_fchownat");
        }
        attach_tp_telemetry!("syscalls", "sys_enter_mmap");
        attach_tp_telemetry!("syscalls", "sys_enter_ptrace");
        attach_tp_telemetry!("syscalls", "sys_enter_process_vm_writev");
        attach_tp_telemetry!("module", "module_load");
        attach_tp_telemetry!("syscalls", "sys_enter_shmget");
        attach_tp_telemetry!("syscalls", "sys_enter_shmat");
        attach_tp_telemetry!("syscalls", "sys_enter_unshare");
        attach_tp_telemetry!("syscalls", "sys_enter_setns");
        attach_tp_telemetry!("syscalls", "sys_enter_write");
        attach_tp_telemetry!("syscalls", "sys_enter_kill");
        attach_tp_telemetry!("syscalls", "sys_enter_tkill");
        attach_tp_telemetry!("syscalls", "sys_enter_tgkill");
        attach_tp_telemetry!("syscalls", "sys_enter_setuid");
        attach_tp_telemetry!("syscalls", "sys_enter_setreuid");
        attach_tp_telemetry!("syscalls", "sys_enter_setresuid");
        attach_tp_telemetry!("syscalls", "sys_enter_memfd_create");

        // ── Attach kprobe ─────────────────────────────────────────────────────
        {
            let attached = match bpf
                .program_mut("kprobe__udp_sendmsg")
                .and_then(|p| TryInto::<&mut KProbe>::try_into(p).ok())
            {
                Some(prog) => match prog.load().and_then(|_| prog.attach("udp_sendmsg", 0)) {
                    Ok(_) => true,
                    Err(e) => {
                        warn!(error = %e, "kprobe udp_sendmsg not attached — UDP DNS telemetry unavailable");
                        false
                    }
                },
                None => false,
            };
            crate::telemetry::coverage::update(|c| {
                c.ebpf_telemetry_programs
                    .insert("kprobe/udp_sendmsg".into(), attached);
            });
        }

        // These hooks use this object's token maps, unlike the separate exec collector.
        for (program, category, hook) in [
            ("honeytoken_enter_exec", "syscalls", "sys_enter_execve"),
            ("honeytoken_enter_exec", "syscalls", "sys_enter_execveat"),
            ("honeytoken_exit_exec", "syscalls", "sys_exit_execve"),
            ("honeytoken_exit_exec", "syscalls", "sys_exit_execveat"),
            ("honeytoken_process_exit", "sched", "sched_process_exit"),
            ("honeytoken_process_exec", "sched", "sched_process_exec"),
        ] {
            let attached = bpf
                .program_mut(program)
                .and_then(|p| TryInto::<&mut TracePoint>::try_into(p).ok())
                .is_some_and(|p| {
                    // The same enter program is attached to two syscall hooks.
                    let loaded = p.fd().is_ok() || p.load().is_ok();
                    loaded && p.attach(category, hook).is_ok()
                });
            crate::telemetry::coverage::update(|c| {
                c.ebpf_honeytoken_programs
                    .insert(format!("{program}:{hook}"), attached);
            });
            if !attached {
                warn!(
                    program,
                    hook, "honeytoken exec hook unavailable — coverage reduced"
                );
            }
        }

        // ── Attach honeytoken inode kprobe (best-effort) ──────────────────────
        // The vfs_open kprobe is the canonical content-read detector (matches by
        // inode, robust against symlinks/relative/hardlinks). It is present only
        // in newer eBPF binaries and its failure must never take down the rest of
        // the telemetry, so we log and continue rather than bail.
        crate::telemetry::coverage::update(|c| {
            c.ebpf_honeytoken_inode = Some(false);
            c.ebpf_honeytoken_programs
                .insert("sys_enter_openat".into(), true);
        });
        if !super::task_layout::enable_start_time(&mut bpf) {
            warn!("kernel BTF layout for the task start time unavailable; exited decoy readers stay unattributed");
        }
        // Old objects or missing BTF must never run a guessed inode walk.
        let layout_ready = super::honeytoken_layout::running_offsets().is_some_and(|offsets| {
            bpf.map_mut("HONEYTOKEN_LAYOUT")
                .and_then(|m| aya::maps::Array::<_, u32>::try_from(m).ok())
                .is_some_and(|mut layout| {
                    offsets
                        .iter()
                        .enumerate()
                        .all(|(i, offset)| layout.set(i as u32, *offset, 0).is_ok())
                })
        });
        if !layout_ready {
            warn!("kernel BTF layout unavailable; honeytoken reads use successful path opens only");
        }
        match bpf.program_mut("vfs_open").filter(|_| layout_ready) {
            Some(prog) => {
                let attached = (|| -> Result<()> {
                    let prog: &mut KProbe = prog.try_into().context("vfs_open is not a KProbe")?;
                    prog.load().context("BPF verifier rejected vfs_open")?;
                    prog.attach("vfs_open", 0)
                        .context("failed to attach kprobe on vfs_open")?;
                    Ok(())
                })();
                match attached {
                    Ok(()) => {
                        let active = bpf
                            .map_mut("HONEYTOKEN_LAYOUT")
                            .and_then(|m| aya::maps::Array::<_, u32>::try_from(m).ok())
                            .is_some_and(|mut layout| layout.set(6, 1, 0).is_ok());
                        crate::telemetry::coverage::update(|c| {
                            c.ebpf_honeytoken_inode = Some(active)
                        });
                        if active {
                            info!("eBPF honeytoken inode kprobe attached with verified kernel BTF");
                        } else {
                            warn!("inode probe attached but activation failed; path fallback remains enabled");
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "honeytoken vfs_open kprobe unavailable — inode content-read detection disabled")
                    }
                }
            }
            None => info!(
                "eBPF binary has no vfs_open program — honeytoken inode detection unavailable"
            ),
        }

        // ── Open ring buffer maps ─────────────────────────────────────────────
        // Use take_map (aya 0.13+) to get *owned* MapData rather than &mut MapData.
        // Owned ring buffers do not borrow from `bpf`, so we can hold all of them
        // simultaneously without running into the multiple-mutable-borrow limit.
        macro_rules! open_rb {
            ($name:expr) => {{
                let map = bpf
                    .take_map($name)
                    .with_context(|| format!("map '{}' not found in eBPF binary", $name))?;
                let rb: RingBuf<MapData> = RingBuf::try_from(map)
                    .with_context(|| format!("failed to open ring buffer '{}'", $name))?;
                AsyncFd::new(rb)
                    .with_context(|| format!("failed to create AsyncFd for '{}'", $name))?
            }};
        }

        let mut afd_file_open = open_rb!("FILE_OPEN_EVENTS");
        let mut afd_net = open_rb!("NET_EVENTS");
        let mut afd_fork = open_rb!("FORK_EVENTS");
        let mut afd_unlink = open_rb!("UNLINK_EVENTS");
        let mut afd_rename = open_rb!("RENAME_EVENTS");
        let mut afd_chmod = open_rb!("CHMOD_EVENTS");
        let mut afd_chown = open_rb!("CHOWN_EVENTS");
        let mut afd_mmap = open_rb!("MMAP_EVENTS");
        let mut afd_ptrace = open_rb!("PTRACE_EVENTS");
        let mut afd_module = open_rb!("MODULE_LOAD_EVENTS");
        let mut afd_shm = open_rb!("SHM_EVENTS");
        let mut afd_ns = open_rb!("NS_CHANGE_EVENTS");
        let mut afd_dns = open_rb!("DNS_EVENTS");
        let mut afd_write_rate = open_rb!("WRITE_RATE_EVENTS");
        let mut afd_kill = open_rb!("KILL_SIGNAL_EVENTS");
        let mut afd_setuid = open_rb!("SETUID_EVENTS");
        let mut afd_memfd = open_rb!("MEMFD_EVENTS");

        // ── Write protected PID into the PROTECTED_PID eBPF array map ────────
        // The kill-detection tracepoints use this to filter events to only those
        // targeting the agent itself.
        {
            use aya::maps::Array;
            let map = bpf
                .map_mut("PROTECTED_PID")
                .context("PROTECTED_PID map not found in eBPF binary")?;
            let mut pid_map: Array<_, u32> = map
                .try_into()
                .context("PROTECTED_PID is not an Array map")?;
            pid_map
                .set(0, std::process::id(), 0)
                .context("Failed to write agent PID into PROTECTED_PID eBPF map")?;
            info!(
                agent_pid = std::process::id(),
                "eBPF kill-shield: agent PID registered in PROTECTED_PID map"
            );
        }

        // ── Honeytoken detection (step 2; optional) ─────────────────────────
        // Arms the HONEYTOKEN_PATHS match table from the on-disk register and
        // consumes HONEYTOKEN_ACCESS_EVENTS. Runs in its own tasks so the main
        // ring-buffer loop below is untouched; gracefully no-ops on an older
        // eBPF binary that lacks these maps.
        self.spawn_honeytoken_tasks(
            &mut bpf,
            tx.clone(),
            agent_id.clone(),
            hostname.clone(),
            &mut coverage_guard,
        );
        watch_refused_opens(&mut bpf, &mut coverage_guard);

        // Sensitive credential-file reads reuse the vfs_open inode gate; they
        // are only meaningful when that probe is active with verified BTF.
        let sensitive_active =
            crate::telemetry::coverage::snapshot().ebpf_honeytoken_inode == Some(true);
        let sensitive_tasks = super::sensitive_files::spawn(
            &mut bpf,
            sensitive_active,
            self.cfg.clone(),
            tx.clone(),
            agent_id.clone(),
            hostname.clone(),
        );
        coverage_guard.tasks.extend(sensitive_tasks);

        info!(
            "eBPF syscall tracer attached: 24 core tracepoints + 1 kprobe + \
             up to 6 best-effort honeytoken-coverage tracepoints"
        );

        // Our own PID, used to drop the agent's self-generated file opens (see
        // the FILE_OPEN_EVENTS arm below) and break the events.ndjson loop.
        let agent_pid = std::process::id();
        let mut process_access = crate::selfprotect::process_access::Tracker::default();
        let priv_tracker = Arc::new(std::sync::Mutex::new(privilege_change::Tracker::new()));

        // ── eBPF ring-buffer drop counters (issue #52) ──────────────────────
        // The kernel side bumps a per-program counter in the shared `DROPPED`
        // per-CPU map whenever a ring buffer is full and an event is dropped.
        // Poll it on an interval, log sustained drops and export them as an
        // event. Gracefully no-ops on an older eBPF binary that lacks the map.
        let proof = proves_writers
            .then(|| file_encryption::Source::attach(&mut bpf))
            .and_then(|proof| {
                proof
                    .inspect_err(|e| warn!(error = %format!("{e:#}"), "writers of files are not proven — encryption is only reported"))
                    .ok()
            });
        // Not wanted is no gap in the coverage.
        if self.proves_writers {
            crate::telemetry::coverage::update(|c| {
                c.ebpf_telemetry_programs
                    .insert("file_encryption/proof".into(), proof.is_some());
            });
        }
        let encryption =
            file_encryption::spawn(proof, tx.clone(), agent_id.clone(), hostname.clone())
                .map(Arc::new);
        macro_rules! watch_encryption {
            ($record:expr) => {
                if let Some(feed) = &encryption {
                    // A record without process start time names no process.
                    if let Some(record) = (|| $record)() {
                        feed.send(record);
                    }
                }
            };
        }
        let mut drop_monitor = match bpf.take_map("DROPPED") {
            Some(map) => match PerCpuArray::<_, u64>::try_from(map) {
                Ok(arr) => Some(DropMonitor::new(arr)),
                Err(e) => {
                    warn!(error = %e, "DROPPED map not usable — eBPF drop metrics disabled");
                    None
                }
            },
            None => {
                info!("eBPF binary has no DROPPED map — ring-buffer drop metrics unavailable");
                None
            }
        };
        // Paths of the programs behind file events (issue #306).
        let image_names = writer_image::ImageNames::spawn();
        let mut mount_views = MountViews::new();
        let mut drop_ticker = interval(DROP_POLL_INTERVAL);
        // Don't burst-catch-up missed ticks (e.g. after the loop was busy); a
        // single delayed poll is enough since the counters are cumulative.
        drop_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // Envelope + send shared by every ring-buffer arm below: wraps `data`
        // in an `AgentEvent` and emits it, returning when the pipeline closed.
        macro_rules! emit {
            ($class:expr, $action:expr, $sev:expr, $data:expr) => {{
                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    $class,
                    $action,
                    $sev,
                    $data,
                );
                if !crate::pipeline::try_emit(&tx, event, "ebpf_syscalls") && tx.is_closed() {
                    return Ok(());
                }
            }};
        }

        // Anti-forensics / shell-persistence file rules (fs_rules). The central
        // sensor policy sets the final severity and mode from the rule catalog;
        // the event severity here is a placeholder it overrides.
        macro_rules! emit_fs_rule {
            ($path:expr, $change:expr, $exe:expr, $uid:expr, $pid:expr, $start:expr) => {{
                if let Some(hit) = trapd_detection::fs_rules::classify($path, $change, $exe) {
                    emit!(
                        EventClass::Detection,
                        EventAction::Detected,
                        Severity::Medium,
                        EventData::Detection(Box::new(trapd_schema::DetectionData {
                            rule_id: hit.rule_id.to_string(),
                            title: hit.title.to_string(),
                            category: hit.category.to_string(),
                            mitre_tactic: Some(hit.tactic.to_string()),
                            mitre_technique: Some(hit.technique.to_string()),
                            confidence: hit.confidence,
                            subject: $path.to_string(),
                            detail: hit.detail,
                            evidence: serde_json::json!({
                                "path": $path,
                                "writer_exe": $exe,
                                "uid": $uid,
                                "pid": $pid,
                                "process_start_time": $start,
                            }),
                            ..Default::default()
                        }))
                    );
                }
            }};
        }
        // Drains up to 64 records of `$raw` from a readable ring buffer, runs
        // `$body` per decoded record (`continue` skips one), and clears
        // readiness only once the buffer is empty.
        macro_rules! drain {
            ($guard:ident, $raw:ty, |$item:ident, $ev:ident| $body:block) => {{
                let rb = $guard.get_inner_mut();
                let mut drained = false;
                for _ in 0..64 {
                    let Some($item) = rb.next() else { drained = true; break; };
                    if let Some($ev) = unsafe { read_raw::<$raw>(&$item) } $body
                }
                if drained { $guard.clear_ready(); }
            }};
        }

        loop {
            tokio::select! {
                                   _ = tx.closed() => {
                                       return Ok(());
                                   }

                                   // Periodic eBPF ring-buffer drop report (issue #52). Emits an
                                   // event only when new drops occurred since the last poll.
                                   _ = drop_ticker.tick() => {
                                       if let Some(data) = drop_monitor.as_mut().and_then(DropMonitor::poll) {
                                           emit!(EventClass::System, EventAction::EbpfDrops, Severity::Medium, EventData::EbpfDrops(data));
                                       }
                                   }

                                   Ok(mut guard) = afd_file_open.readable_mut() => drain!(guard, RawFileOpenEvent, |item, ev| {
                                       // Self-exclusion: the agent's own file opens are pure
                                       // monitor noise and, for its telemetry sink
                                       // (`/var/log/trapd/events.ndjson`), a runaway feedback
                                       // loop — every append opens the file, which emits an
                                       // open event, which is appended to the file, which
                                       // opens it again. Drop opens by our own process; this
                                       // mirrors the honeytoken `Allowlist` self-exclusion.
                                       if ev.pid == agent_pid {
                                           continue;
                                       }
                                       if let Some(event) = process_access_event(
                                           &mut process_access, &agent_id, &hostname,
                                           ev.pid, ev.uid, &ev.comm,
                                           proc_mem_write_target(cstr(&ev.filename), ev.flags),
                                           pa::Technique::ProcMemWrite,
                                       ) {
                                           if !crate::pipeline::try_emit(&tx, event, "ebpf_syscalls") && tx.is_closed() { return Ok(()); }
                                       }
                                       // A name observed below the directory listing: the
                                       // rootkit sweep looks it up directly, which is how
                                       // a file filtered out of getdents is still found.
                                       crate::rootkit::kernel_view::kernel_view()
                                           .record_path(cstr(&ev.filename), cstr(&ev.comm), "write");
                                       let username = proc_username(ev.uid);
                                       watch_encryption!({
                                           let start = start_time_after(ev.pid, &item, FILE_OPEN_FIXED)?;
                                           let ([dirfd], at) = call_details(&item, FILE_OPEN_FIXED)?;
                                           Some(file_encryption::Record::Open {
                                               who: file_encryption::Key { pid: ev.pid as i32, start },
                                               path: whole_path(cstr(&ev.filename))?,
                                               dirfd,
                                               flags: ev.flags,
                                               at,
                                           })
                                       });
                                       stamp_writer(&mut mount_views, crate::detection::file_actor::WriteOp::Open, cstr(&ev.filename), start_after::<1>(&item, FILE_OPEN_FIXED, 0), &Writer { pid: ev.pid, uid: ev.uid, gid: ev.gid, username: &username, comm: cstr(&ev.comm), process_start_time: start_time_after(ev.pid, &item, FILE_OPEN_FIXED), root: root_after::<1>(&item, FILE_OPEN_FIXED) });
                                       let path = cstr(&ev.filename).to_string();
                                       let exe = match writer_image::image_at(&item, FILE_OPEN_FIXED + 8) { Some(image) => image_names.name(ev.pid, image), None => None };
                                       if let Some(change) = trapd_detection::fs_rules::change_from_open_flags(ev.flags) {
                                           emit_fs_rule!(&path, change, exe.as_deref(), ev.uid, ev.pid, start_time_after(ev.pid, &item, FILE_OPEN_FIXED));
                                       }
                                       emit!(EventClass::Filesystem, EventAction::Open, Severity::Info, EventData::FileOpen(FileOpenData {
                                               pid: ev.pid as i32,
                                               uid: ev.uid,
                                               gid: ev.gid,
                                               username,
                                               comm: cstr(&ev.comm).to_string(),
                                               path,
                                               flags: ev.flags,
            exe,
            process_start_time: start_time_after(ev.pid, &item, FILE_OPEN_FIXED),
            cmdline: None,
            cmdline_evidence: None,
            argv_sha256: None,
            truncated_fields: None,
            ppid: None,
            parent_exe: None,
            sensitive_class: None,
            suppressed_repeats: None,
                                           }));
                                   }),

                                   Ok(mut guard) = afd_net.readable_mut() => drain!(guard, RawNetEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion (own uploads to backend)
                                       if is_guard_poll(ev.op, ev.pid, crate::selfprotect::guard::agent_link::verified_guard_pid()) { continue; }
                                       // A bind seen at the syscall layer, below both
                                       // /proc/net and netlink: the rootkit sweep uses it
                                       // to spot a listener neither view admits to.
                                       if ev.op == 1 {
                                           crate::rootkit::kernel_view::kernel_view()
                                               .record_bind(ev.pid as i32, ev.port, cstr(&ev.comm));
                                       }
                                       let username = proc_username(ev.uid);
                                       let (action, severity) = match ev.op {
                                           0 => (EventAction::Connection, Severity::Info),
                                           1 => (EventAction::Bind,       Severity::Info),
                                           _ => (EventAction::Accept,     Severity::Info),
                                       };
                                       emit!(EventClass::Network, action, severity, EventData::NetworkSocket(NetworkSocketData {
                                               pid:    ev.pid as i32,
                                               uid:    ev.uid,
                                               gid:    ev.gid,
                                               username,
                                               comm:   cstr(&ev.comm).to_string(),
                                               op:     net_op_str(ev.op).to_string(),
                                               family: family_str(ev.family).to_string(),
                                               addr:   format_addr(ev.family, &ev.addr),
                                               port:   ev.port,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawNetEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_fork.readable_mut() => drain!(guard, RawForkEvent, |item, ev| {
                                       if ev.parent_pid == agent_pid || ev.child_pid == agent_pid { continue; } // self-exclusion
                                       crate::rootkit::kernel_view::kernel_view()
                                           .record_process(ev.child_pid as i32, cstr(&ev.child_comm));
                                       let tail = item.get(std::mem::size_of::<RawForkEvent>()..);
                                       let fork = fork_data(&ev, tail, super::recent_exec::start_ticks);
                                       note_creator(&fork);
                                       watch_encryption!(Some(file_encryption::Record::Fork {
                                           child: file_encryption::Key { pid: fork.child_pid, start: fork.process_start_time? },
                                           parent: file_encryption::Key { pid: fork.parent_pid, start: fork.parent_start_time? },
                                       }));
                                       let event = AgentEvent::new(
                                           agent_id.clone(),
                                           hostname.clone(),
                                           EventClass::Process,
                                           EventAction::Fork,
                                           Severity::Info,
                                           EventData::Fork(fork),
                                       )
                                       .observed_at(super::recent_exec::tail_u64(tail, FORK_NS).and_then(trapd_platform::procstart::own_monotonic_ns));
                                       if !crate::pipeline::try_emit(&tx, event, "ebpf_syscalls") && tx.is_closed() { return Ok(()); }
                                   }),

                                   Ok(mut guard) = afd_unlink.readable_mut() => drain!(guard, RawFileUnlinkEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       crate::rootkit::kernel_view::kernel_view()
                                           .record_path(cstr(&ev.path), cstr(&ev.comm), "unlink");
                                       let username = proc_username(ev.uid);
                                       watch_encryption!({
                                           let fixed = std::mem::size_of::<RawFileUnlinkEvent>();
                                           let start = start_time_after(ev.pid, &item, fixed)?;
                                           let ([dirfd], _) = call_details(&item, fixed)?;
                                           Some(file_encryption::Record::Unlink {
                                               who: file_encryption::Key { pid: ev.pid as i32, start },
                                               path: whole_path(cstr(&ev.path))?,
                                               dirfd,
                                           })
                                       });
                                       stamp_writer(&mut mount_views, crate::detection::file_actor::WriteOp::Unlink, cstr(&ev.path), start_after::<1>(&item, std::mem::size_of::<RawFileUnlinkEvent>(), 0), &Writer { pid: ev.pid, uid: ev.uid, gid: ev.gid, username: &username, comm: cstr(&ev.comm), process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawFileUnlinkEvent>()), root: root_after::<1>(&item, std::mem::size_of::<RawFileUnlinkEvent>()) });
                                       record_rotated_log_unlink(&ev, &item);
                                       let path = cstr(&ev.path).to_string();
                                       let exe = match writer_image::image_at(&item, std::mem::size_of::<RawFileUnlinkEvent>() + 8) { Some(image) => image_names.name(ev.pid, image), None => None };
                                       emit_fs_rule!(&path, trapd_detection::fs_rules::FileChange::Unlink, exe.as_deref(), ev.uid, ev.pid, start_time_after(ev.pid, &item, std::mem::size_of::<RawFileUnlinkEvent>()));
                                       emit!(EventClass::Filesystem, EventAction::Unlink, Severity::Low, EventData::FileUnlink(FileUnlinkData {
                                               pid: ev.pid as i32,
                                               uid: ev.uid,
                                               gid: ev.gid,
                                               username,
                                               comm: cstr(&ev.comm).to_string(),
                                               path,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawFileUnlinkEvent>()),
                                               exe,
                                           }));
                                   }),

                                   Ok(mut guard) = afd_rename.readable_mut() => drain!(guard, RawFileRenameEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let view = crate::rootkit::kernel_view::kernel_view();
                                       view.record_path(cstr(&ev.old_path), cstr(&ev.comm), "rename");
                                       view.record_path(cstr(&ev.new_path), cstr(&ev.comm), "rename");
                                       let username = proc_username(ev.uid);
                                       let start = start_time_after(ev.pid, &item, std::mem::size_of::<RawFileRenameEvent>());
                                       watch_encryption!({
                                           let fixed = std::mem::size_of::<RawFileRenameEvent>();
                                           let ([old_dirfd, new_dirfd], _) = call_details(&item, fixed)?;
                                           Some(file_encryption::Record::Rename {
                                               who: file_encryption::Key { pid: ev.pid as i32, start: start? },
                                               old: whole_path(cstr(&ev.old_path))?,
                                               old_dirfd,
                                               new: whole_path(cstr(&ev.new_path))?,
                                               new_dirfd,
                                           })
                                       });
                                       let writer = Writer { pid: ev.pid, uid: ev.uid, gid: ev.gid, username: &username, comm: cstr(&ev.comm), process_start_time: start, root: root_after::<2>(&item, std::mem::size_of::<RawFileRenameEvent>()) };
                                       stamp_writer(&mut mount_views, crate::detection::file_actor::WriteOp::Rename, cstr(&ev.old_path), start_after::<2>(&item, std::mem::size_of::<RawFileRenameEvent>(), 0), &writer);
                                       stamp_writer(&mut mount_views, crate::detection::file_actor::WriteOp::Rename, cstr(&ev.new_path), start_after::<2>(&item, std::mem::size_of::<RawFileRenameEvent>(), 1), &writer);
                                       emit!(EventClass::Filesystem, EventAction::Rename, Severity::Info, EventData::FileRename(FileRenameData {
                                               pid:      ev.pid as i32,
                                               uid:      ev.uid,
                                               gid:      ev.gid,
                                               username,
                                               comm:     cstr(&ev.comm).to_string(),
                                               old_path: cstr(&ev.old_path).to_string(),
                                               new_path: cstr(&ev.new_path).to_string(),
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawFileRenameEvent>()),
                                               exe: match writer_image::image_at(&item, std::mem::size_of::<RawFileRenameEvent>() + 8) { Some(image) => image_names.name(ev.pid, image), None => None },
                                           }));
                                   }),

                                   Ok(mut guard) = afd_chmod.readable_mut() => drain!(guard, RawFileChmodEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Filesystem, EventAction::Chmod, Severity::Info, EventData::FileChmod(FileChmodData {
                                               pid:  ev.pid as i32,
                                               uid:  ev.uid,
                                               gid:  ev.gid,
                                               username,
                                               comm: cstr(&ev.comm).to_string(),
                                               path: cstr(&ev.path).to_string(),
                                               mode: ev.mode,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawFileChmodEvent>()),
                                               exe: match writer_image::image_at(&item, std::mem::size_of::<RawFileChmodEvent>() + 8) { Some(image) => image_names.name(ev.pid, image), None => None },
                                           }));
                                   }),

                                   Ok(mut guard) = afd_chown.readable_mut() => drain!(guard, RawFileChownEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Filesystem, EventAction::Chown, Severity::Info, EventData::FileChown(FileChownData {
                                               pid:     ev.pid as i32,
                                               uid:     ev.uid,
                                               gid:     ev.gid,
                                               username,
                                               comm:    cstr(&ev.comm).to_string(),
                                               path:    cstr(&ev.path).to_string(),
                                               new_uid: ev.new_uid,
                                               new_gid: ev.new_gid,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawFileChownEvent>()),
                                               exe: match writer_image::image_at(&item, std::mem::size_of::<RawFileChownEvent>() + 8) { Some(image) => image_names.name(ev.pid, image), None => None },
                                           }));
                                   }),

                                   Ok(mut guard) = afd_mmap.readable_mut() => drain!(guard, RawMmapEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let username = proc_username(ev.uid);
                                       let desc = mmap_description(ev.prot, ev.flags);
                                       emit!(EventClass::Memory, EventAction::Mmap, Severity::Medium, EventData::Mmap(MmapData {
                                               pid:         ev.pid as i32,
                                               uid:         ev.uid,
                                               gid:         ev.gid,
                                               username,
                                               comm:        cstr(&ev.comm).to_string(),
                                               addr:        ev.addr,
                                               len:         ev.len,
                                               prot:        ev.prot,
                                               flags:       ev.flags,
                                               description: desc,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawMmapEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_ptrace.readable_mut() => drain!(guard, RawPtraceEvent, |item, ev| {
                                       // self-exclusion for the agent AS tracer; an attacker
                                       // ptracing the agent (target_pid == us) still reports.
                                       if ev.pid == agent_pid { continue; }
                                       if let Some(technique) = pa::classify_request(ev.request) {
                                           if let Some(event) = process_access_event(
                                               &mut process_access, &agent_id, &hostname,
                                               ev.pid, ev.uid, &ev.comm,
                                               Some(ev.target_pid), technique,
                                           ) {
                                               if !crate::pipeline::try_emit(&tx, event, "ebpf_syscalls") && tx.is_closed() { return Ok(()); }
                                           }
                                       }
                                       // process_vm_writev shares the ring; it is only
                                       // reported when it targets the agent (above).
                                       if ev.request == pa::PROCESS_VM_WRITEV_REQUEST { continue; }
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Process, EventAction::Ptrace, Severity::High, EventData::Ptrace(PtraceData {
                                               pid:        ev.pid as i32,
                                               uid:        ev.uid,
                                               gid:        ev.gid,
                                               username,
                                               comm:       cstr(&ev.comm).to_string(),
                                               request:    ev.request,
                                               target_pid: ev.target_pid as i32,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawPtraceEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_module.readable_mut() => drain!(guard, RawModuleLoadEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       // Recorded so a module that removes itself from
                                       // /proc/modules and /sys/module can still be named.
                                       crate::rootkit::kernel_view::kernel_view()
                                           .record_module_load(cstr(&ev.name));
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Kernel, EventAction::ModuleLoad, Severity::High, EventData::ModuleLoad(ModuleLoadData {
                                               pid:      ev.pid as i32,
                                               uid:      ev.uid,
                                               gid:      ev.gid,
                                               username,
                                               name:     cstr(&ev.name).to_string(),
                                               taints:   ev.taints,
                                               path: None,
                                               process_exe: None,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawModuleLoadEvent>()),
                                               sha256: None,
                                               hash_error: None,
                                               signature: None,
                                               image_size: None,
                                           }));
                                   }),

                                   Ok(mut guard) = afd_shm.readable_mut() => drain!(guard, RawShmEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let username = proc_username(ev.uid);
                                       let (action, op_str) = if ev.op == 0 {
                                           (EventAction::Shmget, "shmget")
                                       } else {
                                           (EventAction::Shmat, "shmat")
                                       };
                                       emit!(EventClass::Ipc, action, Severity::Low, EventData::Shm(ShmData {
                                               pid:      ev.pid as i32,
                                               uid:      ev.uid,
                                               gid:      ev.gid,
                                               username,
                                               comm:     cstr(&ev.comm).to_string(),
                                               op:       op_str.to_string(),
                                               key:      ev.key,
                                               size:     ev.size,
                                               flags:    ev.flags,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawShmEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_ns.readable_mut() => drain!(guard, RawNsChangeEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       let username = proc_username(ev.uid);
                                       let op_str = if ev.op == 0 { "unshare" } else { "setns" };
                                       let namespaces = ns_flags_to_string(ev.flags);
                                       emit!(EventClass::Process, EventAction::NsChange, Severity::Medium, EventData::NsChange(NsChangeData {
                                               pid:        ev.pid as i32,
                                               uid:        ev.uid,
                                               gid:        ev.gid,
                                               username,
                                               comm:       cstr(&ev.comm).to_string(),
                                               op:         op_str.to_string(),
                                               namespaces,
                                               flags:      ev.flags,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawNsChangeEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_dns.readable_mut() => drain!(guard, RawDnsEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion (own backend lookups)
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Network, EventAction::DnsQuery, Severity::Info, EventData::Dns(DnsData {
                                               pid:      ev.pid as i32,
                                               uid:      ev.uid,
                                               gid:      ev.gid,
                                               username,
                                               comm:     cstr(&ev.comm).to_string(),
                                               dst_addr: format_addr(ev.family, &ev.dst_addr),
                                               dst_port: ev.dst_port,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawDnsEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_write_rate.readable_mut() => drain!(guard, RawWriteRateEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion (own NDJSON log writes)
                                       let username = proc_username(ev.uid);
                                       emit!(EventClass::Filesystem, EventAction::WriteRateAnomaly, Severity::High, EventData::WriteRateAnomaly(WriteRateAnomalyData {
                                               pid:             ev.pid as i32,
                                               uid:             ev.uid,
                                               gid:             ev.gid,
                                               username,
                                               comm:            cstr(&ev.comm).to_string(),
                                               write_count:     ev.write_count,
                                               burst_threshold: ev.burst_threshold,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawWriteRateEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_kill.readable_mut() => drain!(guard, RawKillSignalEvent, |item, ev| {
                                       let sender_comm = cstr(&ev.comm).to_string();
                                       let signal_name = match ev.signal {
                                           9  => "SIGKILL",
                                           15 => "SIGTERM",
                                           _  => "SIG?",
                                       };
                                       tracing::warn!(
                                           sender_pid  = ev.sender_pid,
                                           sender_uid  = ev.sender_uid,
                                           sender_comm = %sender_comm,
                                           target_pid  = ev.target_pid,
                                           signal      = ev.signal,
                                           signal_name = signal_name,
                                           "KILL-SHIELD: kill signal detected targeting the agent"
                                       );
                                       emit!(EventClass::Process, EventAction::KillAttempt, Severity::Critical, EventData::KillAttempt(KillAttemptData {
                                               sender_pid:  ev.sender_pid,
                                               sender_uid:  ev.sender_uid,
                                               sender_gid:  ev.sender_gid,
                                               sender_comm,
                                               target_pid:  ev.target_pid,
                                               signal:      ev.signal,
                                               signal_name: signal_name.to_string(),
                                               process_start_time: start_time_after(ev.sender_pid, &item, std::mem::size_of::<RawKillSignalEvent>()),
                                           }));
                                   }),

                                   Ok(mut guard) = afd_setuid.readable_mut() => drain!(guard, RawSetuidEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       emit!(EventClass::Process, EventAction::Setuid, Severity::Info, EventData::Setuid(SetuidData {
                                               pid:     ev.pid as i32,
                                               old_uid: ev.old_uid,
                                               new_uid: ev.new_uid,
                                               comm:    cstr(&ev.comm).to_string(),
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawSetuidEvent>()),
                                           }));
                                       if privilege_change::is_candidate(ev.old_uid, ev.new_uid) {
                                           // start_ns, program file (16 bytes), setuid_root
                                           let fixed = std::mem::size_of::<RawSetuidEvent>();
                                           let image = writer_image::image_at(&item, fixed + 8);
                                           let caller = privilege_change::Caller {
                                               exe: image.and_then(|image| image_names.name(ev.pid, image)),
                                               setuid_root: privilege_change::setuid_root_at(&item, fixed + 24),
                                           };
                                           spawn_privilege_check(
                                               &priv_tracker, tx.clone(), agent_id.clone(),
                                               hostname.clone(),
                                               SetuidCall {
                                                   pid: ev.pid as i32,
                                                   old_uid: ev.old_uid,
                                                   comm: cstr(&ev.comm).to_string(),
                                                   caller,
                                               },
                                               image.map(|image| (image_names.clone(), image)),
                                           );
                                       }
                                   }),

                                   Ok(mut guard) = afd_memfd.readable_mut() => drain!(guard, RawMemfdEvent, |item, ev| {
                                       if ev.pid == agent_pid { continue; } // self-exclusion
                                       emit!(EventClass::Memory, EventAction::MemfdCreate, Severity::High, EventData::MemfdCreate(MemfdCreateData {
                                               pid:   ev.pid as i32,
                                               comm:  cstr(&ev.comm).to_string(),
                                               name:  cstr(&ev.name).to_string(),
                                               flags: ev.flags,
                                               process_start_time: start_time_after(ev.pid, &item, std::mem::size_of::<RawMemfdEvent>()),
                                           }));
                                   }),
                               }
        }
    }
}

#[cfg(test)]
mod socket_label_tests {
    use super::*;

    #[test]
    fn ip_families_format_their_address() {
        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(format_addr(2, &v4), "203.0.113.9");
        assert_eq!(family_str(2), "ipv4");
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        assert_eq!(format_addr(10, &v6), "::1");
        assert_eq!(family_str(10), "ipv6");
    }

    #[test]
    fn only_the_verified_guards_accept_is_left_out() {
        assert!(is_guard_poll(2, 700, Some(700)));
        assert!(!is_guard_poll(2, 701, Some(700)), "another process");
        assert!(!is_guard_poll(2, 700, None), "guard not verified");
        assert!(!is_guard_poll(0, 700, Some(700)), "connect");
        assert!(!is_guard_poll(1, 700, Some(700)), "bind");
    }

    #[test]
    fn non_ip_families_carry_no_address() {
        // Regression (Linux test VM 2026-11-30): accept(2) on unix sockets
        // was reported as addr "unknown-family-0" and matched an "outbound
        // connection" rule stage.
        for family in [0u16, 1, 16, 17] {
            assert_eq!(format_addr(family, &[0u8; 16]), "", "family {family}");
        }
        assert_eq!(family_str(0), "unknown");
        assert_eq!(family_str(1), "unix");
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn passwd_table_keeps_the_first_name_per_uid_and_skips_bad_lines() {
        let t = parse_passwd("root:x:0:0::/root:/bin/sh\nbad\ntoor:x:0:0::/:/bin/sh\nbob:x:1000:1000::/h:/s\nx:x:nan:0\n");
        assert_eq!(t.get(&0).map(String::as_str), Some("root"));
        assert_eq!(t.get(&1000).map(String::as_str), Some("bob"));
        assert_eq!(t.len(), 2);
        assert_eq!(proc_username(u32::MAX - 7), format!("uid:{}", u32::MAX - 7));
    }

    #[test]
    fn honeytoken_timestamp_extension_is_backward_compatible() {
        let mut old = vec![0_u8; std::mem::size_of::<RawHoneytokenAccessEvent>()];
        old[..4].copy_from_slice(&123_u32.to_ne_bytes());
        assert!(unsafe { read_raw::<RawHoneytokenAccessEvent>(&old) }.is_some());
        assert_eq!(honeytoken_observed_ns(&old), None);
        let mut current = old.clone();
        current.extend_from_slice(&42_000_000_u64.to_ne_bytes());
        assert_eq!(honeytoken_observed_ns(&current), Some(42_000_000));
        assert_eq!(
            unsafe { read_raw::<RawHoneytokenAccessEvent>(&current) }
                .unwrap()
                .pid,
            123
        );
        assert_eq!(honeytoken_start_ns(&current), None);
        current.extend_from_slice(&7_000_000_u64.to_ne_bytes());
        assert_eq!(honeytoken_observed_ns(&current), Some(42_000_000));
        assert_eq!(honeytoken_start_ns(&current), Some(7_000_000));
        old.extend_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(honeytoken_observed_ns(&old), None);
        old.extend_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(honeytoken_start_ns(&old), None);
    }

    #[tokio::test]
    async fn honeytoken_tasks_are_cancelled_with_their_collector() {
        let mut owner = HoneytokenCoverageGuard::default();
        let active = Arc::clone(&owner.active);
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&writes);
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                let guard = active.lock().unwrap();
                if !*guard {
                    return;
                }
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        owner.tasks.push(task.abort_handle());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(writes.load(std::sync::atomic::Ordering::SeqCst) > 0);
        drop(owner);
        let after = writes.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(after, writes.load(std::sync::atomic::Ordering::SeqCst));
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

#[cfg(test)]
mod f26_tests {
    use super::*;

    #[test]
    fn f26_symlinked_tokens_are_never_armed_hardlinks_depend_on_kernel_guard() {
        let dir = std::env::temp_dir().join(format!("trapd-f26-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let token = dir.join("id_rsa_backup");
        fs::write(&token, b"bait").unwrap();
        assert!(armable_token_metadata(token.to_str().unwrap()).is_some());
        let link = dir.join("swapped");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(armable_token_metadata(link.to_str().unwrap()).is_none());
        assert!(armable_with(link.to_str().unwrap(), true).is_none());
        let hard = dir.join("hard");
        fs::hard_link(&token, &hard).unwrap();
        let t = token.to_str().unwrap();
        // Without the kernel guard a multi-link token may alias a foreign file.
        assert!(armable_with(t, false).is_none());
        // With it, a hard link cannot disarm the decoy.
        assert!(armable_with(t, true).is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod start_time_tests {
    use super::*;

    #[test]
    fn the_start_time_follows_the_fixed_part_of_a_record() {
        let fixed = std::mem::size_of::<RawFileUnlinkEvent>();
        let mut bytes = vec![0u8; fixed];
        // The shorter record of an older eBPF object, then one the kernel
        // side could not fill.
        assert_eq!(start_time_after(PID_MAX - 1, &bytes, fixed), None);
        bytes.extend_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(start_time_after(PID_MAX - 1, &bytes, fixed), None);
        bytes.truncate(fixed);
        bytes.extend_from_slice(&90_000_000_000_u64.to_ne_bytes());
        assert_eq!(
            start_time_after(PID_MAX - 1, &bytes, fixed),
            trapd_platform::procstart::start_time_units_per_second().map(|hz| 90 * hz)
        );
        // The kernel appends bytes, so nothing is padded in between: the
        // fixed part of a file open ends before the struct's padded size.
        assert_eq!(FILE_OPEN_FIXED, 300);
        assert_eq!(std::mem::size_of::<RawFileOpenEvent>(), 304);
        assert_eq!(std::mem::size_of::<RawNetEvent>(), 56);
        assert_eq!(std::mem::size_of::<RawFileUnlinkEvent>() % 4, 0);
    }
}

#[cfg(test)]
mod fork_tests {
    use super::*;

    const TICK: u64 = 10_000_000;

    fn raw(parent_pid: u32, child_pid: u32) -> RawForkEvent {
        RawForkEvent {
            parent_pid,
            child_pid,
            parent_comm: *b"systemd\0\0\0\0\0\0\0\0\0",
            child_comm: *b"systemd\0\0\0\0\0\0\0\0\0",
        }
    }

    fn tail(child_ns: u64, parent_ns: u64, kind: u64) -> Vec<u8> {
        [child_ns, parent_ns, 1, kind]
            .iter()
            .flat_map(|v| v.to_ne_bytes())
            .collect()
    }

    fn ticks(_: i32, ns: u64) -> Option<u64> {
        (ns > 0).then_some(ns / TICK)
    }

    #[test]
    fn a_fork_names_child_and_parent_by_their_kernel_start_times() {
        let t = tail(5_000 * TICK + 7, 100 * TICK, FORK_KIND_PROCESS);
        let d = fork_data(&raw(1, 4242), Some(&t), ticks);
        assert_eq!((d.parent_pid, d.child_pid), (1, 4242));
        assert_eq!(d.process_start_time, Some(5_000));
        assert_eq!(d.parent_start_time, Some(100));
        assert_eq!(d.thread, Some(false));
    }

    #[test]
    fn fork_and_exec_of_one_process_carry_the_same_start_time() {
        // The unit where the two events could drift apart: both go through
        // `start_ticks`, however long after the fork the exec comes.
        let pid = 3_900_001;
        let start_ns = 700_000 * TICK + 1_234;
        let t = tail(start_ns, 0, FORK_KIND_PROCESS);
        let start_ticks = crate::collectors::linux::recent_exec::start_ticks;
        let fork = fork_data(&raw(1, pid), Some(&t), start_ticks);
        assert!(fork.process_start_time.is_some());
        for _exec in 0..2 {
            // First exec, and the re-exec of the same process.
            assert_eq!(start_ticks(pid as i32, start_ns), fork.process_start_time);
        }
    }

    #[test]
    fn a_reused_pid_gets_another_identity_or_none() {
        let pid = 3_900_002;
        let start_ticks = crate::collectors::linux::recent_exec::start_ticks;
        let start = |ns| {
            let t = tail(ns, 0, FORK_KIND_PROCESS);
            fork_data(&raw(1, pid), Some(&t), start_ticks).process_start_time
        };
        let first = start(800_000 * TICK);
        let second = start(800_100 * TICK);
        assert!(first.is_some() && second.is_some() && first != second);
        // A third process in the tick of the second: the key would name both.
        assert_eq!(start(800_100 * TICK + 5), None);
    }

    #[test]
    fn the_creator_is_remembered_for_processes_only() {
        use crate::telemetry::generation::{creator, Creator};
        let start_ticks = crate::collectors::linux::recent_exec::start_ticks;
        let fork = |pid, kind| {
            let t = tail(900_000 * TICK, 600_000 * TICK, kind);
            let fork = fork_data(&raw(3_900_003, pid), Some(&t), start_ticks);
            note_creator(&fork);
            fork
        };
        let child = fork(3_900_004, FORK_KIND_PROCESS);
        assert!(child.parent_start_time.is_some());
        assert_eq!(
            creator(3_900_004, child.process_start_time.unwrap()),
            Some(Creator {
                pid: 3_900_003,
                start_time: child.parent_start_time,
            })
        );
        fork(3_900_005, FORK_KIND_THREAD);
        let ticks = child.process_start_time.unwrap();
        assert_eq!(creator(3_900_005, ticks), None);
    }

    #[test]
    fn a_thread_is_marked_and_has_no_process_start_time() {
        let t = tail(5_000 * TICK, 100 * TICK, FORK_KIND_THREAD);
        let d = fork_data(&raw(900, 901), Some(&t), ticks);
        assert_eq!(d.thread, Some(true));
        assert_eq!(d.process_start_time, None);
        assert_eq!(d.parent_start_time, Some(100));
    }

    #[test]
    fn unknown_stays_absent() {
        // No tail (older object), a cut one, zeros, and an unknown kind.
        let zeros = tail(0, 0, 0);
        let odd = tail(5_000 * TICK, 0, 99);
        for t in [
            None,
            Some(&[][..]),
            Some(&zeros[..5]),
            Some(&zeros[..]),
            Some(&odd[..]),
        ] {
            let d = fork_data(&raw(1, 2), t, ticks);
            assert_eq!(
                (d.process_start_time, d.parent_start_time, d.thread),
                (None, None, None),
                "{t:?}"
            );
            let json = serde_json::to_value(&d).unwrap();
            assert_eq!(json.as_object().unwrap().len(), 4, "old wire form: {json}");
        }
    }

    #[test]
    fn the_root_follows_the_call_details_of_a_record() {
        use super::{root_after, RootMount};
        const FIXED: usize = 36;
        let mut record = vec![0u8; FIXED + 8 + 16 + 4 + 8];
        assert_eq!(root_after::<1>(&record, FIXED), RootMount::Unknown);
        record.extend(30u64.to_ne_bytes());
        assert_eq!(root_after::<1>(&record, FIXED), RootMount::Top(30));
        // A rename has two directory descriptors.
        let mut record = vec![0u8; FIXED + 8 + 16 + 8 + 8];
        record.extend(u64::MAX.to_ne_bytes());
        assert_eq!(root_after::<2>(&record, FIXED), RootMount::Inside);
    }

    #[test]
    fn only_components_that_change_nothing_are_taken_out_of_a_path() {
        use super::plain_absolute;
        let plain = |path| plain_absolute(path).map(|p| p.into_owned());
        assert_eq!(plain("/etc/x").as_deref(), Some("/etc/x"));
        assert_eq!(plain("/./etc//x").as_deref(), Some("/etc/x"));
        assert_eq!(plain("//etc/./x/").as_deref(), Some("/etc/x"));
        for path in ["", "x", "./x", "/", "/.", "/etc/../x", "/link/.."] {
            assert_eq!(plain(path), None, "{path}");
        }
    }

    /// The kernel structs append `start_ns` right after the fields the agent
    /// decodes; padding at the end of a `Raw*Event` would move it.
    #[test]
    fn appended_start_times_follow_the_fixed_part() {
        for (size, fixed) in [
            (std::mem::size_of::<RawForkEvent>(), 40),
            (std::mem::size_of::<RawSetuidEvent>(), 32),
            (std::mem::size_of::<RawKillSignalEvent>(), 36),
            (std::mem::size_of::<RawMemfdEvent>(), 96),
            (std::mem::size_of::<RawMmapEvent>(), 56),
            (std::mem::size_of::<RawPtraceEvent>(), 40),
            (std::mem::size_of::<RawShmEvent>(), 56),
            (std::mem::size_of::<RawNsChangeEvent>(), 48),
            (std::mem::size_of::<RawDnsEvent>(), 48),
            (std::mem::size_of::<RawWriteRateEvent>(), 48),
            (std::mem::size_of::<RawModuleLoadEvent>(), 84),
        ] {
            assert_eq!(size, fixed);
        }
        let mut record = vec![0u8; 36];
        assert_eq!(
            start_time_after(3_900_003, &record, 36),
            None,
            "older object"
        );
        record.extend((900_000 * TICK).to_ne_bytes());
        assert!(start_time_after(3_900_003, &record, 36).is_some());
    }
}

#[cfg(test)]
mod tests {
    /// sudo becomes root and execs the command at once; the event must name
    /// sudo, not the command:
    ///   systemd-run --pipe --wait -E TRAPD_EBPF_PATH=... \
    ///     <test binary> --ignored --nocapture setuid_programs_are_told_apart
    // The commands below block a thread; the collector needs another one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs root, eBPF and sudo without a password for TRAPD_TEST_USER"]
    async fn setuid_programs_are_told_apart() {
        use crate::collectors::Collector;
        use crate::schema::EventData;
        const CALLS: usize = 20;
        let user = std::env::var("TRAPD_TEST_USER").expect("TRAPD_TEST_USER");
        let (tx, mut rx) = tokio::sync::mpsc::channel(65_536);
        tokio::spawn(async move {
            super::EbpfSyscallCollector::new()
                .run(tx, "agent".into(), "host".into())
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        for _ in 0..CALLS {
            let status = std::process::Command::new("runuser")
                .args(["-u", &user, "--", "sudo", "-n", "sleep", "0.3"])
                .status()
                .unwrap();
            assert!(status.success());
        }
        let mut wrong = Vec::new();
        let mut seen = 0;
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
            if let EventData::PrivilegeChange(change) = event.data {
                println!("{change:?}");
                seen += 1;
                if !change.setuid_binary {
                    wrong.push(change);
                }
            }
        }
        println!(
            "{seen} privilege changes, {} without a setuid program",
            wrong.len()
        );
        assert!(seen >= CALLS, "{seen} privilege changes seen");
        assert!(wrong.is_empty(), "sudo is a setuid program: {wrong:?}");
    }

    /// A program that only reads a credential file is reported with its name
    /// and PID; a read of an ordinary file is not:
    ///   sudo TRAPD_EBPF_PATH=... \
    ///     <test binary> --ignored --nocapture reads_of_credential_files_are_reported
    // The commands below block a thread; the collector needs another one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs root and eBPF"]
    async fn reads_of_credential_files_are_reported() {
        use crate::collectors::Collector;
        use crate::schema::EventData;
        let (tx, mut rx) = tokio::sync::mpsc::channel(65_536);
        // As in the service: the exec sensor knows the program of a reader that
        // is gone before /proc is read.
        let execs = tx.clone();
        tokio::spawn(async move {
            crate::collectors::linux::ebpf_exec::EbpfExecCollector::new()
                .run(execs, "agent".into(), "host".into())
                .await
                .unwrap()
        });
        tokio::spawn(async move {
            super::EbpfSyscallCollector::new()
                .run(tx, "agent".into(), "host".into())
                .await
                .unwrap()
        });
        // The files are looked up after the programs are attached.
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        let read = |path: &str| {
            let mut child = std::process::Command::new("cat")
                .arg(path)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id() as i32;
            assert!(child.wait().unwrap().success(), "{path}");
            pid
        };
        let credentials = ["/etc/shadow", "/etc/gshadow"].map(|path| (path, read(path)));
        let ordinary = read("/etc/passwd");

        let mut opens = Vec::new();
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
            if let EventData::FileOpen(open) = event.data {
                opens.push(open);
            }
        }
        for (path, pid) in credentials {
            let found: Vec<_> = opens.iter().filter(|o| o.pid == pid).collect();
            assert_eq!(found.len(), 1, "{path}: {found:?}");
            assert_eq!(found[0].path, path);
            assert!(
                found[0].exe.as_deref().is_some_and(|e| e.ends_with("/cat")),
                "{found:?}"
            );
        }
        assert!(opens.iter().all(|o| o.pid != ordinary), "{opens:?}");
    }
}
