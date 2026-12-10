//! Proven Coverage: built-in detection validation.
//!
//! The agent runs harmless, catalogued attack simulations (`trapd-validation`)
//! and marks exactly the telemetry those simulations produce, so the backend
//! can prove which detections fire end to end and where a chain broke.
//!
//! * [`registry`] decides which events carry the validation mark. It is the
//!   only place a mark is ever set; marks arriving from anywhere else are
//!   stripped.
//! * [`fate`] records what the pipeline did with each marked event
//!   (queued, acked, dropped and why).
//!
//! Running scenarios is Linux-only for now; on other platforms the module is
//! compiled (shared types, refusals) but most of it is unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

pub mod cli;
pub mod fate;
pub mod journal;
pub mod registry;
pub mod run;
pub mod runner;
pub mod service;

use std::collections::VecDeque;
use std::sync::Mutex;

/// Pids local prevention killed recently (bounded). Lets the runner tell
/// "our own policy blocked the simulation" from "something else killed it".
static POLICY_KILLS: Mutex<VecDeque<i32>> = Mutex::new(VecDeque::new());

/// Prevention killed `pid` because of a policy decision.
pub fn note_policy_kill(pid: i32) {
    let mut q = POLICY_KILLS.lock().unwrap_or_else(|e| e.into_inner());
    q.push_back(pid);
    while q.len() > 256 {
        q.pop_front();
    }
}

/// Whether prevention reported killing `pid`.
pub fn policy_killed(pid: i32) -> bool {
    POLICY_KILLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&pid)
}

/// What the kernel exec blocker currently kills: comm keys and inodes.
#[cfg(target_os = "linux")]
pub type KernelBlocks = (
    std::collections::BTreeSet<[u8; 16]>,
    std::collections::BTreeSet<u64>,
);

/// The sets as last armed by `prevention::lsm_loader`. Its kills reach no
/// userspace code, so the runner checks a SIGKILLed child against this.
#[cfg(target_os = "linux")]
static KERNEL_BLOCKS: Mutex<Option<KernelBlocks>> = Mutex::new(None);

/// The kernel blocker armed these sets (`None`: detached or not loaded).
#[cfg(target_os = "linux")]
pub fn set_kernel_blocks(blocks: Option<KernelBlocks>) {
    *KERNEL_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()) = blocks;
}

/// Whether the kernel blocker would kill an exec of `program`: its comm
/// (basename, first 15 bytes) or, for a path, its inode is armed.
#[cfg(target_os = "linux")]
pub fn kernel_blocks(program: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let guard = KERNEL_BLOCKS.lock().unwrap_or_else(|e| e.into_inner());
    let Some((comms, inodes)) = guard.as_ref() else {
        return false;
    };
    let base = program.rsplit('/').next().unwrap_or(program).as_bytes();
    let mut key = [0u8; 16];
    let n = base.len().min(15);
    key[..n].copy_from_slice(&base[..n]);
    if comms.contains(&key) {
        return true;
    }
    program.contains('/') && std::fs::metadata(program).is_ok_and(|m| inodes.contains(&m.ino()))
}

static SIEM_FORWARD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether validation-marked events go to the agent's own SIEM sinks
/// (`validation.siem_forward` of the signed config; off by default).
pub fn siem_forward() -> bool {
    SIEM_FORWARD.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_siem_forward(on: bool) {
    SIEM_FORWARD.store(on, std::sync::atomic::Ordering::Relaxed);
}
