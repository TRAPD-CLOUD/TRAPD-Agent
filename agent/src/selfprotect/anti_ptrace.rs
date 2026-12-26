//! Userspace ptrace self-detection.
//!
//! Every `CHECK_INTERVAL_SECS` seconds the monitor reads `/proc/self/status`
//! and checks the `TracerPid` field.  A non-zero value indicates that another
//! process has attached to the agent via ptrace(2) — a strong indicator of
//! live debugging or memory-inspection attempts.
//!
//! When a new tracer is detected a `severity: critical` `AgentTamper` event
//! is emitted and a warning is logged.  The event is NOT deduplicated across
//! polls so that every new attachment produces a fresh alert.
//!
//! Note: kernel-level ptrace DETECTION via eBPF tracepoint is handled by
//! `EbpfSyscallCollector` (sys_enter_ptrace).  This module provides a
//! defence-in-depth fallback that works even when eBPF is unavailable.

use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;
use tokio::time::interval;
use tracing::warn;

use crate::collectors::Collector;
use crate::schema::{AgentEvent, AgentTamperData, EventAction, EventClass, EventData, Severity};

const CHECK_INTERVAL_SECS: u64 = 10;

/// Polls `/proc/self/status` until the pipeline closes.
#[derive(Default)]
pub struct AntiPtraceMonitor {
    /// Kept across a restart: a tracer still attached is not a new one.
    prev_tracer: u32,
}

#[async_trait]
impl Collector for AntiPtraceMonitor {
    fn name(&self) -> &'static str {
        "AntiPtraceMonitor"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let mut ticker = interval(Duration::from_secs(CHECK_INTERVAL_SECS));

        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticker.tick() => {}
            }

            let tracer = read_tracer_pid();

            let is_new = tracer != 0 && tracer != self.prev_tracer;
            self.prev_tracer = tracer;
            if is_new {
                warn!(
                    tracer_pid = tracer,
                    agent_pid = std::process::id(),
                    "ANTI-TAMPER: ptrace attachment detected on agent process"
                );

                let ev = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Process,
                    EventAction::AgentTamper,
                    Severity::Critical,
                    EventData::AgentTamper(AgentTamperData {
                        path: format!("/proc/{}/status [TracerPid={}]", std::process::id(), tracer),
                        action: "ptrace_attach_detected".to_string(),
                    }),
                );
                if tx.send(ev).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

/// Read `TracerPid` from `/proc/self/status`.
/// Returns 0 if the field is absent or the file cannot be read.
fn read_tracer_pid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("TracerPid:")
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_monitor_ends_with_the_pipeline() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(async move {
            AntiPtraceMonitor::default()
                .run(tx, "a".into(), "h".into())
                .await
        });
        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("kept a sender of the closed pipeline")
            .unwrap()
            .unwrap();
    }
}
