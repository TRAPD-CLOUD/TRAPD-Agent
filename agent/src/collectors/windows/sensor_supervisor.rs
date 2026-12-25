//! Run ETW independently of its supervised process and network polling fallbacks.
use crate::{collectors::Collector, config::AgentConfig, schema::AgentEvent};
use anyhow::Result;
use async_trait::async_trait;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc::Sender;

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct SensorSupervisor {
    config: Arc<RwLock<AgentConfig>>,
}
impl SensorSupervisor {
    pub fn new(config: Arc<RwLock<AgentConfig>>) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Collector for SensorSupervisor {
    fn name(&self) -> &'static str {
        "WindowsSensorSupervisor"
    }
    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        // Separate session and restart loop: losing it must not take the
        // process/network sensors down. Aborted when this collector ends.
        // It also emits the dump/hive file events (G17), so it gets the real
        // event channel.
        let _file_actor = super::etw::file_actor_enabled().then(|| {
            let (tx, agent_id, hostname) = (tx.clone(), agent_id.clone(), hostname.clone());
            AbortOnDrop(tokio::spawn(async move {
                loop {
                    const NAME: &str = "WindowsEtwFileActorCollector";
                    let mut c = super::etw::EtwFileActorCollector;
                    crate::telemetry::detectors::started(NAME);
                    match c.run(tx.clone(), agent_id.clone(), hostname.clone()).await {
                        Err(error) => {
                            crate::telemetry::detectors::faulted(NAME, "session_failed");
                            tracing::warn!(%error, "file-actor ETW sensor unavailable; retrying");
                        }
                        Ok(()) => crate::telemetry::detectors::finished(NAME),
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }))
        });
        // Registry writer attribution: own session, own switch in the signed
        // config, own restart loop. The registry watcher works without it.
        let _registry_writer = AbortOnDrop(tokio::spawn(super::regwriter::supervise(Arc::clone(
            &self.config,
        ))));
        // Process access and remote threads (#302): own session, off unless
        // switched on in agent.env.
        let _process_access = AbortOnDrop(tokio::spawn(super::procaccess::supervise(
            Arc::clone(&self.config),
            tx.clone(),
            agent_id.clone(),
            hostname.clone(),
        )));
        loop {
            const ETW: &str = "WindowsEtwCollector";
            let enabled = self.config.read().map(|c| c.etw_enabled).unwrap_or(false);
            if !enabled {
                crate::telemetry::detectors::set_policy_enabled(ETW, false);
            }
            if enabled {
                crate::telemetry::detectors::started(ETW);
                let mut etw = super::etw::EtwCollector::new(self.config.clone());
                let attempt = etw.run(tx.clone(), agent_id.clone(), hostname.clone());
                tokio::pin!(attempt);
                loop {
                    tokio::select! {
                        result = &mut attempt => {
                            match result {
                                Err(error) => {
                                    crate::telemetry::detectors::faulted(ETW, "session_failed");
                                    tracing::warn!(%error, "ETW unavailable; polling remains active");
                                }
                                Ok(()) => crate::telemetry::detectors::finished(ETW),
                            }
                            break;
                        }
                        _ = tx.closed() => return Ok(()),
                        _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                            if !self.config.read().map(|c| c.etw_enabled).unwrap_or(false) {
                                crate::telemetry::detectors::set_policy_enabled(ETW, false);
                                break;
                            }
                        }
                    }
                }
            }
            crate::telemetry::coverage::update(|c| {
                c.etw_session = Some(false);
                c.process_sensor = Some(c.polling_label().into());
            });
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        }
    }
}
