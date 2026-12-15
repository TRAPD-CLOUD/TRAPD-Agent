//! Per-CPU path buffers for the path-syscall handlers (issue #306).
//!
//! A 256-byte path does not fit on the stack next to everything else the raw
//! `sys_enter` dispatcher inlines (the verifier allows 512 bytes for a call
//! chain, each frame rounded up to 32). The buffers live in per-CPU array maps
//! instead, one map per program, so two programs never share a buffer.
//!
//! Non-sleepable programs run with migration disabled, not preemption: a task
//! preempted inside a program can let the same program run on that CPU for
//! another task, and a program can nest (e.g. a tracepoint hit inside an
//! interrupt). Each buffer therefore carries an in-use flag; an entry that
//! finds it set gives up (counted as `scratch_busy` drop) instead of writing
//! into a buffer another run is still reading.

use aya_ebpf::{macros::map, maps::PerCpuArray};

use crate::PATH_LEN;

#[repr(C)]
pub struct PathScratch {
    /// 1 while a program run uses `path`.
    pub busy: u64,
    pub path: [u8; PATH_LEN],
}

pub(crate) type Scratch = PerCpuArray<PathScratch>;

macro_rules! scratch {
    ($($name:ident),* $(,)?) => {
        $(
            #[map]
            pub(crate) static $name: Scratch = PerCpuArray::with_max_entries(1, 0);
        )*
    };
}

scratch!(
    SCRATCH_RAW_SYS_ENTER,
    SCRATCH_OPENAT,
    SCRATCH_OPEN,
    SCRATCH_OPENAT2,
    SCRATCH_NEWFSTATAT,
    SCRATCH_STATX,
    SCRATCH_READLINKAT,
    SCRATCH_LINKAT,
    SCRATCH_UNLINKAT,
    SCRATCH_RENAMEAT2,
);

/// A claimed buffer; released when dropped.
pub(crate) struct Claimed(*mut PathScratch);

impl Claimed {
    /// The zeroed path buffer.
    #[inline(always)]
    pub(crate) fn path(&mut self) -> &mut [u8; PATH_LEN] {
        // SAFETY: the slot is this CPU's and claimed by this run.
        unsafe { &mut (*self.0).path }
    }
}

impl Drop for Claimed {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: see `path`.
        unsafe { core::ptr::write_volatile(&mut (*self.0).busy, 0) };
    }
}

/// This CPU's buffer of `map`, zeroed, or `None` (counted) while another run
/// holds it.
#[inline(always)]
pub(crate) fn claim(map: &Scratch) -> Option<Claimed> {
    let slot = map.get_ptr_mut(0)?;
    // SAFETY: a per-CPU map value of this CPU. A run that nests between the
    // check and the store finishes (and releases) before this one resumes.
    unsafe {
        if core::ptr::read_volatile(&(*slot).busy) != 0 {
            crate::dropcount::record_drop(crate::dropcount::SLOT_SCRATCH_BUSY);
            return None;
        }
        core::ptr::write_volatile(&mut (*slot).busy, 1);
        (*slot).path = [0u8; PATH_LEN];
    }
    Some(Claimed(slot))
}
