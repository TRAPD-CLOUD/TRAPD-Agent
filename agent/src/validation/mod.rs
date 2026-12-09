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

static SIEM_FORWARD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether validation-marked events go to the agent's own SIEM sinks
/// (`validation.siem_forward` of the signed config; off by default).
pub fn siem_forward() -> bool {
    SIEM_FORWARD.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_siem_forward(on: bool) {
    SIEM_FORWARD.store(on, std::sync::atomic::Ordering::Relaxed);
}
