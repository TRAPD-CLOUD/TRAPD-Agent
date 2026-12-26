//! Generic collector supervision: restart a collector that exits with an error
//! or panics, using capped exponential backoff, and surface the failure in
//! coverage and metrics so a dead sensor is visible instead of silently missing.
//!
//! A collector that returns `Ok(())` finished on purpose (disabled by policy,
//! pipeline closed) and is not restarted. Neither is one whose error carries
//! [`Permanent`]: what it needs cannot appear while this process runs, so a
//! retry would only repeat the message. It stays reported as failed.
//!
//! `run()` is called again on the same collector, so what must survive a
//! restart (a baseline, what was already reported) belongs in `self` and has to
//! be back there whenever `run()` can fail or panic.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::task::Poll;
use std::time::Duration;

use tokio::sync::mpsc::Sender;
use tracing::{error, info, warn};

use super::Collector;
use crate::schema::AgentEvent;

#[derive(Debug, Clone, Copy)]
pub struct RestartPolicy {
    pub initial_delay: Duration,
    pub max_delay: Duration,
    /// A run that lasts this long counts as healthy: backoff and the failed
    /// marker are reset.
    pub stable_after: Duration,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_secs(5),
            max_delay: Duration::from_secs(300),
            stable_after: Duration::from_secs(120),
        }
    }
}

impl RestartPolicy {
    /// Delay before restart number `consecutive_failures` (1-based).
    pub fn delay(&self, consecutive_failures: u32) -> Duration {
        let exp = consecutive_failures.saturating_sub(1).min(16);
        self.initial_delay
            .saturating_mul(1u32 << exp)
            .min(self.max_delay)
    }

    /// Failure streak after a run that lasted `ran_for` and then failed.
    pub fn next_streak(&self, previous: u32, ran_for: Duration) -> u32 {
        if ran_for >= self.stable_after {
            1
        } else {
            previous.saturating_add(1)
        }
    }
}

/// Marks an error (as its context) that a restart cannot cure while the agent
/// runs: a missing capability, a kernel without the interface. Holds the cause
/// reported for the detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permanent(pub &'static str);

impl std::fmt::Display for Permanent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not possible on this host ({})", self.0)
    }
}

/// The result of `future`, or `None` if it panicked. The panic hook has then
/// logged message and location. The future is not polled again.
async fn unless_panicked<F: Future>(future: F) -> Option<F::Output> {
    tokio::pin!(future);
    std::future::poll_fn(|cx| {
        // Unwind safety: the collector is the only state that survives, and
        // `run()` starts over on it.
        match std::panic::catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(output)) => Poll::Ready(Some(output)),
            Err(_) => Poll::Ready(None),
        }
    })
    .await
}

/// Run `collector` until it finishes on purpose, cannot work on this host, or
/// the pipeline closes, restarting it after errors and panics. With
/// `restart == false` a failure is only reported (used for collectors that own
/// their restart logic). Cancelling this future stops the collector, also
/// while it waits for a restart.
pub async fn supervise<C: Collector>(
    mut collector: C,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
    policy: RestartPolicy,
    restart: bool,
) {
    let name = collector.name();
    let mut streak = 0u32;
    loop {
        let started = tokio::time::Instant::now();
        crate::telemetry::detectors::started(name);
        let outcome = {
            let run =
                unless_panicked(collector.run(tx.clone(), agent_id.clone(), hostname.clone()));
            tokio::pin!(run);
            let stable = tokio::time::sleep(policy.stable_after);
            tokio::pin!(stable);
            let mut recovered = streak == 0;
            loop {
                tokio::select! {
                    result = &mut run => break result,
                    _ = &mut stable, if !recovered => {
                        recovered = true;
                        crate::telemetry::coverage::set_collector_failed(name, false);
                        if streak > 0 {
                            info!(collector = name, "collector is stable again");
                        }
                    }
                }
            }
        };
        match outcome {
            Some(Ok(())) => {
                crate::telemetry::coverage::set_collector_failed(name, false);
                crate::telemetry::detectors::finished(name);
                return;
            }
            Some(Err(e)) => {
                if let Some(Permanent(cause)) = e.downcast_ref::<Permanent>() {
                    super::report_failure_with(name, cause);
                    error!("{name} stays off until the agent restarts: {e:#}");
                    return;
                }
                super::report_failure_with(name, "exited_with_error");
                error!("{name} exited with error: {e:#}");
            }
            None => {
                super::report_failure_with(name, "panicked");
                error!("{name} panicked");
            }
        }
        if !restart || tx.is_closed() {
            return;
        }
        streak = policy.next_streak(streak, started.elapsed());
        let delay = policy.delay(streak);
        warn!(
            collector = name,
            attempt = streak,
            delay_s = delay.as_secs(),
            "restarting collector"
        );
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = tx.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{anyhow, Result};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[test]
    fn backoff_doubles_and_is_capped() {
        let p = RestartPolicy::default();
        assert_eq!(p.delay(1), Duration::from_secs(5));
        assert_eq!(p.delay(2), Duration::from_secs(10));
        assert_eq!(p.delay(3), Duration::from_secs(20));
        assert_eq!(p.delay(7), Duration::from_secs(300));
        assert_eq!(p.delay(u32::MAX), Duration::from_secs(300));
    }

    #[test]
    fn stable_run_resets_the_streak() {
        let p = RestartPolicy::default();
        assert_eq!(p.next_streak(4, Duration::from_secs(3)), 5);
        assert_eq!(p.next_streak(4, Duration::from_secs(121)), 1);
    }

    struct Flaky {
        runs: Arc<AtomicU32>,
        fail_times: u32,
        restartable_marker: &'static str,
    }

    #[async_trait]
    impl Collector for Flaky {
        fn name(&self) -> &'static str {
            self.restartable_marker
        }
        async fn run(&mut self, _: Sender<AgentEvent>, _: String, _: String) -> Result<()> {
            let n = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= self.fail_times {
                Err(anyhow!("boom {n}"))
            } else {
                Ok(())
            }
        }
    }

    fn fast() -> RestartPolicy {
        RestartPolicy {
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(4),
            stable_after: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn failing_collector_is_restarted_until_it_finishes() {
        let runs = Arc::new(AtomicU32::new(0));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let c = Flaky {
            runs: Arc::clone(&runs),
            fail_times: 3,
            restartable_marker: "SupervisorTestRestart",
        };
        supervise(c, tx, "a".into(), "h".into(), fast(), true).await;
        assert_eq!(runs.load(Ordering::SeqCst), 4);
        assert!(!crate::telemetry::coverage::snapshot()
            .failed_collectors
            .contains(&"SupervisorTestRestart".to_string()));
    }

    #[tokio::test]
    async fn unrestarted_collector_stays_marked_failed() {
        let runs = Arc::new(AtomicU32::new(0));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let c = Flaky {
            runs: Arc::clone(&runs),
            fail_times: 10,
            restartable_marker: "SupervisorTestOnce",
        };
        supervise(c, tx, "a".into(), "h".into(), fast(), false).await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(crate::telemetry::coverage::snapshot()
            .failed_collectors
            .contains(&"SupervisorTestOnce".to_string()));
    }

    /// B-0030 / #414: stopping a collector changes its capability state in
    /// the next heartbeat's `detectors` block.
    #[tokio::test]
    async fn stopping_a_collector_changes_its_capability_state() {
        use crate::telemetry::detectors::{CapabilityState, DetectorState};
        struct Gated {
            stop: Arc<tokio::sync::Notify>,
            fail: bool,
        }
        #[async_trait]
        impl Collector for Gated {
            fn name(&self) -> &'static str {
                // Its capability (`container_activity`) has no other
                // detector in the test process.
                "ContainerWatchCollector"
            }
            async fn run(&mut self, _: Sender<AgentEvent>, _: String, _: String) -> Result<()> {
                self.stop.notified().await;
                if self.fail {
                    Err(anyhow!("collector stopped"))
                } else {
                    Ok(())
                }
            }
        }
        let beat = || {
            let block =
                crate::telemetry::detectors::snapshot(&crate::telemetry::coverage::snapshot());
            let json = serde_json::to_value(&block).unwrap();
            (block, json)
        };

        let stop = Arc::new(tokio::sync::Notify::new());
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(supervise(
            Gated {
                stop: Arc::clone(&stop),
                fail: true,
            },
            tx,
            "a".into(),
            "h".into(),
            fast(),
            false,
        ));
        tokio::task::yield_now().await;
        for _ in 0..100 {
            if beat().0.capabilities.contains_key("container_activity") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (before, json) = beat();
        assert_eq!(
            before.capabilities["container_activity"].state,
            CapabilityState::Running
        );
        assert_eq!(
            json["capabilities"]["container_activity"]["state"],
            "running"
        );

        stop.notify_one();
        task.await.unwrap();
        let (after, json) = beat();
        let d = after
            .detectors
            .iter()
            .find(|d| d.id == "ContainerWatchCollector")
            .unwrap();
        assert_eq!(d.state, DetectorState::DisabledFault);
        assert_eq!(d.counters.get("faults"), Some(&1));
        assert_eq!(
            after.capabilities["container_activity"].state,
            CapabilityState::Unavailable
        );
        assert_eq!(
            json["capabilities"]["container_activity"]["state"],
            "unavailable"
        );
        crate::telemetry::coverage::set_collector_failed("ContainerWatchCollector", false);
    }

    /// What a test collector does in one run.
    type Step = fn(u32) -> Result<()>;

    /// Runs `step` with the number of the run, counted in the collector itself.
    struct Scripted {
        name: &'static str,
        run: u32,
        runs: Arc<AtomicU32>,
        step: Step,
    }

    impl Scripted {
        fn new(name: &'static str, step: Step) -> (Self, Arc<AtomicU32>) {
            let runs = Arc::new(AtomicU32::new(0));
            let collector = Self {
                name,
                run: 0,
                runs: Arc::clone(&runs),
                step,
            };
            (collector, runs)
        }
    }

    #[async_trait]
    impl Collector for Scripted {
        fn name(&self) -> &'static str {
            self.name
        }
        async fn run(&mut self, _: Sender<AgentEvent>, _: String, _: String) -> Result<()> {
            self.run += 1;
            self.runs.store(self.run, Ordering::SeqCst);
            // The panic must be caught in a later poll as well.
            tokio::task::yield_now().await;
            (self.step)(self.run)
        }
    }

    fn detector(name: &str) -> crate::telemetry::detectors::Detector {
        crate::telemetry::detectors::snapshot(&crate::telemetry::coverage::snapshot())
            .detectors
            .into_iter()
            .find(|d| d.id == name)
            .unwrap()
    }

    fn is_marked_failed(name: &str) -> bool {
        crate::telemetry::coverage::snapshot()
            .failed_collectors
            .iter()
            .any(|n| n == name)
    }

    #[tokio::test]
    async fn a_panic_is_a_failure_and_the_collector_runs_again_with_its_state() {
        let (c, runs) = Scripted::new("SupervisorTestPanic", |run| match run {
            1 | 2 => panic!("simulated collector failure"),
            _ => Ok(()),
        });
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        supervise(c, tx, "a".into(), "h".into(), fast(), true).await;
        // The count lives in the collector, so 3 also says it was kept.
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        let d = detector("SupervisorTestPanic");
        assert_eq!(d.counters.get("faults"), Some(&2));
        assert_eq!(d.counters.get("starts"), Some(&3));
        assert!(!is_marked_failed("SupervisorTestPanic"));
    }

    #[tokio::test]
    async fn a_panicked_collector_is_reported_with_its_cause() {
        let (c, _) = Scripted::new("SupervisorTestPanicked", |_| panic!("simulated"));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        supervise(c, tx, "a".into(), "h".into(), fast(), false).await;
        let d = detector("SupervisorTestPanicked");
        assert_eq!(
            d.state,
            crate::telemetry::detectors::DetectorState::DisabledFault
        );
        assert_eq!(d.cause.as_deref(), Some("panicked"));
        assert!(is_marked_failed("SupervisorTestPanicked"));
        crate::telemetry::coverage::set_collector_failed("SupervisorTestPanicked", false);
    }

    #[tokio::test]
    async fn a_permanent_failure_is_not_retried_and_stays_reported() {
        let (c, runs) = Scripted::new("SupervisorTestPermanent", |_| {
            Err(anyhow!("EPERM")
                .context(Permanent("permission_denied"))
                .context("open the sensor"))
        });
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        tokio::time::timeout(
            Duration::from_secs(5),
            supervise(c, tx, "a".into(), "h".into(), fast(), true),
        )
        .await
        .expect("a permanent failure must end the supervision");
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        let d = detector("SupervisorTestPermanent");
        assert_eq!(
            d.state,
            crate::telemetry::detectors::DetectorState::DisabledFault
        );
        assert_eq!(d.cause.as_deref(), Some("permission_denied"));
        assert!(is_marked_failed("SupervisorTestPermanent"));
        crate::telemetry::coverage::set_collector_failed("SupervisorTestPermanent", false);
    }

    /// Both ways the agent stops: the pipeline closes, or the task is aborted.
    #[tokio::test]
    async fn the_wait_for_a_restart_does_not_hold_up_the_shutdown() {
        let waits = RestartPolicy {
            initial_delay: Duration::from_secs(3600),
            max_delay: Duration::from_secs(3600),
            stable_after: Duration::from_secs(60),
        };
        for abort in [false, true] {
            let (c, runs) = Scripted::new("SupervisorTestShutdown", |_| Err(anyhow!("boom")));
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(supervise(c, tx, "a".into(), "h".into(), waits, true));
            while runs.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!task.is_finished());
            if abort {
                task.abort();
                // The consumer sees the end only when every sender is gone.
                let end = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
                assert!(end.expect("a sender survived the abort").is_none());
            } else {
                drop(rx);
                tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .expect("the supervisor kept waiting for the restart")
                    .unwrap();
            }
            assert_eq!(runs.load(Ordering::SeqCst), 1);
        }
        crate::telemetry::coverage::set_collector_failed("SupervisorTestShutdown", false);
    }

    /// A restarted collector is reported as restarting until it was stable.
    #[tokio::test]
    async fn the_failed_mark_goes_once_the_restarted_collector_is_stable() {
        struct Recovers {
            failed: bool,
        }
        #[async_trait]
        impl Collector for Recovers {
            fn name(&self) -> &'static str {
                "SupervisorTestRecovers"
            }
            async fn run(&mut self, tx: Sender<AgentEvent>, _: String, _: String) -> Result<()> {
                if !std::mem::replace(&mut self.failed, true) {
                    return Err(anyhow!("boom"));
                }
                tx.closed().await;
                Ok(())
            }
        }
        let policy = RestartPolicy {
            stable_after: Duration::from_millis(300),
            ..fast()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let c = Recovers { failed: false };
        let task = tokio::spawn(supervise(c, tx, "a".into(), "h".into(), policy, true));
        let name = "SupervisorTestRecovers";
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(detector(name).cause.as_deref(), Some("restarting"));
        for _ in 0..500 {
            if !is_marked_failed(name) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!is_marked_failed(name));
        assert_eq!(
            detector(name).state,
            crate::telemetry::detectors::DetectorState::Enabled
        );
        drop(rx);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn closed_pipeline_stops_restarts() {
        let runs = Arc::new(AtomicU32::new(0));
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let c = Flaky {
            runs: Arc::clone(&runs),
            fail_times: 10,
            restartable_marker: "SupervisorTestClosed",
        };
        supervise(c, tx, "a".into(), "h".into(), fast(), true).await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }
}
