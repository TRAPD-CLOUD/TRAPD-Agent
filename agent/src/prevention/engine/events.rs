//! Event loop: tee'd telemetry drives enforcement and auto-response.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::Receiver;

use crate::detection::is_historical_windows_record;
use crate::prevention::process;
use crate::schema::{AgentEvent, EventAction, EventData};

use super::Engine;

/// Whether a `ProcessCreate` event runs exec-policy enforcement: never for the
/// start-up baseline; on Linux only while no eBPF `ProcessExec` has been seen.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(super) fn creation_drives_exec_enforcement(
    action: &EventAction,
    exec_events_seen: bool,
) -> bool {
    !matches!(action, EventAction::Snapshot) && (cfg!(windows) || !exec_events_seen)
}

impl Engine {
    /// Spawn the event-enforcement loop. Consumes the receiver.
    pub fn spawn_event_loop(self: Arc<Self>, mut rx: Receiver<AgentEvent>) {
        tokio::spawn(async move {
            let mut config_tick = tokio::time::interval(Duration::from_millis(100));
            let mut last_enabled = None;
            loop {
                let event = tokio::select! {
                    _ = config_tick.tick() => {
                        let enabled = self.prevention_enabled();
                        if last_enabled != Some(enabled) {
                            self.sync_kernel_prevention().await;
                            last_enabled = Some(enabled);
                        }
                        continue;
                    }
                    event = rx.recv() => match event {
                        Some(event) => event,
                        None => break,
                    },
                };
                // Flight recorder (issue #32, point 5): every event feeds the
                // bounded ring so a later honeytoken hit can ship the session's
                // pre-history. Cheap and lock-poison-tolerant.
                self.recorder.record(&event);
                if is_historical_windows_record(&event) {
                    continue;
                }
                if !self.prevention_enabled() {
                    self.kernel_blocker.set_enabled(false).await;
                    continue;
                }
                // Validation-marked telemetry (spec §7.5): exec policy still
                // applies (the run reports `killed_by_policy`), but nothing a
                // simulation does may trigger an automatic response: no
                // isolation, no network blocks, no honeytoken escalation.
                if event.validation.is_some()
                    && !matches!(
                        event.data,
                        EventData::ProcessExec(_) | EventData::ProcessCreate(_)
                    )
                {
                    continue;
                }
                match &event.data {
                    EventData::ProcessExec(exec) => {
                        self.exec_events_seen
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        let _ = process::enforce_exec(
                            exec,
                            &self.policy,
                            (self.time_trust)(),
                            &self.audit,
                        );
                    }
                    // Windows has no exec-time kernel event; the process sensor
                    // (ETW, or the poller) reports creation. The Linux poller
                    // also emits `ProcessCreate`; it is enforced there only
                    // while no eBPF `ProcessExec` has ever been seen (kernel
                    // < 5.8 or a failed eBPF load), so a host without the exec
                    // tracer still enforces exec rules post-exec (F78), and one
                    // with it does not act twice.
                    // The start-up baseline (`Snapshot`) describes processes that
                    // already ran; it must never trigger exec enforcement.
                    #[cfg(any(windows, target_os = "linux"))]
                    EventData::ProcessCreate(create)
                        if creation_drives_exec_enforcement(
                            &event.action,
                            self.exec_events_seen
                                .load(std::sync::atomic::Ordering::Relaxed),
                        ) && self.policy.read().has_exec_rules() =>
                    {
                        // No exec rule: skip building the exec view (five
                        // string clones per process start).
                        let exec = process::exec_from_create(create);
                        let _ = process::enforce_exec(
                            &exec,
                            &self.policy,
                            (self.time_trust)(),
                            &self.audit,
                        );
                    }
                    // Inline IoC enforcement on the network plane (Phase 0): a
                    // Ip/Cidr/Port/Domain rule that may block drops the destination
                    // and kills the connecting process, not just alerts. Closes the "detect-but-don't-prevent" gap for C2.
                    EventData::NetworkConnection(net) => {
                        self.enforce_network(net).await;
                    }
                    EventData::DnsResolution(dns) => {
                        self.enforce_dns_resolution(dns).await;
                    }
                    EventData::HoneytokenAccess(data) => {
                        self.respond_honeytoken(data).await;
                    }
                    // Policy-driven auto-response to the local detection stream
                    // (opt-in; off by default). Honeytoken hits are handled
                    // above by their own escalation, so they are not double-acted.
                    EventData::Detection(det) => {
                        self.auto_respond_detection(&event, det).await;
                    }
                    EventData::RansomwareIndicator(r) => {
                        self.auto_respond_ransomware(&event, r).await;
                    }
                    _ => {}
                }
            }
        });
    }

    pub(super) async fn sync_kernel_prevention(&self) {
        let enabled = self.prevention_enabled();
        self.kernel_blocker.set_enabled(enabled).await;
        if enabled {
            // Configuration can change while the program is being loaded.
            if self.prevention_enabled() {
                self.kernel_blocker
                    .sync(&self.policy, (self.time_trust)())
                    .await;
            } else {
                self.kernel_blocker.set_enabled(false).await;
            }
        }
    }
}
