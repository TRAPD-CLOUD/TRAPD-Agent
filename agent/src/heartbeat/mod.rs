//! Liveness + live resource metrics heartbeat.
//!
//! `POST /api/v1/agents/{agent_id}/heartbeat` every [`HEARTBEAT_INTERVAL`].
//!
//! Beyond proving the agent is alive, each beat carries the host's current
//! resource utilisation (CPU, memory, swap, root-disk, load average, uptime,
//! process count) so the backend can drive **asset-management dashboards and
//! alerting** without waiting for the slower full inventory snapshot.
//!
//! The metrics struct is OS-neutral so the future Windows agent reports the
//! same shape.

pub mod echo;
#[cfg(test)]
mod golden_tests;
pub mod lifecycle;
pub mod process_identity;
pub mod suspend;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use chrono::Utc;
use serde::Serialize;
use sysinfo::{Disks, System};
use tokio::time::Duration;
use tracing::{debug, warn};

use crate::config::AgentConfig;

/// Fallback cadence when the config lock is poisoned.
const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;

#[derive(Serialize)]
struct HeartbeatPayload {
    agent_id: String,
    hostname: String,
    agent_version: String,
    timestamp: chrono::DateTime<Utc>,
    metrics: Metrics,
    /// Seconds since this agent process started (not host uptime).
    agent_uptime_seconds: u64,
    /// RFC 3339 start time of this agent process, i.e. the last (re)start.
    agent_last_restart: String,
    /// How the previous run ended: clean, unclean (killed/crashed) or unknown.
    previous_shutdown: lifecycle::PreviousShutdown,
    /// Set only on the final beat before the host goes quiet on purpose: an
    /// orderly shutdown (reboot, power off) or a suspend (see [`suspend`]).
    /// Tells the backend the coming silence is expected. A hint from an
    /// untrusted source: the backend may only use it to keep its long silence
    /// threshold, never to suppress a finding.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    host_shutdown: bool,
    /// Highest signed-envelope version this agent verifies: `2` once the
    /// envelope-v2 verifier is ready, omitted otherwise (= legacy v1 only).
    /// The backend signs v2 only for agents that report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    sig_envelope: Option<u8>,
    /// Present (`true`) when hybrid Ed25519 + ML-DSA-65 keys are pinned for
    /// every control channel; the backend then signs this agent's control
    /// messages hybrid (plan phase 5.1).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sig_hybrid: bool,
    /// Unit and scope of the process identities in this agent's events (ADR
    /// B-0025 D2). Additive; older backends ignore it.
    process_identity: process_identity::ProcessIdentity,
    /// Delivery accounting since process start, to verify loss after outages.
    pipeline: PipelineCounters,
    /// What the sensors can currently see (empty object when unknown).
    coverage: crate::telemetry::coverage::Coverage,
    /// Per-detector state and per-capability roll-up (ADR B-0030 D4).
    /// Additive; older backends ignore it.
    detectors: crate::telemetry::detectors::DetectorsBlock,
    /// Findings of shadow-mode rules since the last accepted beat.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    shadow_hits: std::collections::BTreeMap<String, u64>,
    /// Latest platform posture snapshot and boot id (L5); absent until the
    /// first snapshot exists or when posture checks are disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    platform_posture: Option<crate::selfprotect::posture::PostureReport>,
    /// Detection validation state; present once the agent can validate, so
    /// the console can tell capable agents apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    validation: Option<crate::validation::service::Status>,
    /// `1` when this install can honour signed policy statements, i.e. its
    /// protected trust record works (B-0041).
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_statement: Option<u8>,
    /// The accepted policy and trust counters; absent before the first one.
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_state: Option<trapd_command::trust::protocol::TrustReport>,
    /// The detector classes this build could let act locally, their declared
    /// actions here and how far each is released (TRAPD ADR B-0028). Additive;
    /// its presence also says that the agent reads `local_prevention` settings.
    local_prevention: serde_json::Value,
    /// Asks for a signed time (`signed_time` in the response); single use.
    #[serde(skip_serializing_if = "Option::is_none")]
    time_nonce: Option<String>,
    /// Which command keys this agent trusts now, durably (B-0020). It is the
    /// acknowledgement of a rotation; a non-empty `root_key_ids` also says that
    /// the agent reads `control_delegation` in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    control_keys: Option<trapd_command::trust::control_keys::ControlKeysReport>,
    /// Running program and its release signature; absent until first checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_binary: Option<crate::selfprotect::binary_report::BinaryReport>,
}

fn local_prevention() -> serde_json::Value {
    use crate::prevention::local_prevention::{release_state, Os, CLASSES, RELEASED};
    let classes: Vec<_> = CLASSES
        .iter()
        .map(|class| {
            let actions: serde_json::Map<_, _> = class
                .actions
                .iter()
                .filter(|(_, systems)| systems.contains(&Os::CURRENT))
                .map(|(action, _)| {
                    let state = release_state(class, RELEASED, *action, Os::CURRENT);
                    (action.as_str().to_string(), state.into())
                })
                .collect();
            serde_json::json!({ "class": class.id, "revision": class.revision, "actions": actions })
        })
        .collect();
    // `exceptions`: this build reads them. The console sends no `prevent` that has
    // some to an agent that does not say so.
    serde_json::json!({ "v": 1, "exceptions": true, "classes": classes })
}

/// Process-local event accounting; recovered records belong to the previous
/// process and are added via `replayed_from_disk`, not `produced` or `spooled`.
/// For a quiescent queue, the delivery-cohort balance is:
/// `spooled + replayed_from_disk == acked + queued + queue_drops`, where
/// `queue_drops` includes only `persistent_queue_full` and `backend_rejected`.
/// `dropped_total` also includes pre-queue losses and unreadable/unsupported
/// journal records, so it cannot be subtracted from this cohort's inputs.
/// Snapshots read independent counters during live collection; a single beat
/// is not an atomic balance check. Counters reset on restart, identified by
/// `agent_last_restart`.
#[derive(Serialize, Debug, PartialEq, Eq)]
struct PipelineCounters {
    /// Identity of the run these counters belong to: the same `boot_id` and
    /// `run_id` every event of this process carries in `origin`, so the
    /// backend can join sequence gaps to these counters. Additive.
    boot_id: String,
    run_id: String,
    /// Events accepted by the pipeline.
    produced: u64,
    /// Per-sensor split of `produced`, keyed by event class.
    produced_by_class: BTreeMap<String, u64>,
    /// Events accepted into the delivery queue.
    spooled: u64,
    /// Events put on the wire (attempts; a retry counts again).
    sent: u64,
    /// Events the backend confirmed durable.
    acked: u64,
    /// Events discarded, all reasons.
    dropped_total: u64,
    dropped_by_reason: BTreeMap<String, u64>,
    /// Subset of `dropped_total`: events that were not bulk telemetry and were
    /// lost because the channel or the queue was full. Above zero the agent
    /// was overloaded beyond what it can shed as noise, and an attack in that
    /// time can be missing. Additive; older backends ignore it.
    security_dropped: u64,
    /// Generic file events withheld on purpose (noise class or repeat inside
    /// the coalescing window), keyed `reason:class:action`. Not loss. Also
    /// holds the numbered events withheld on purpose, see
    /// [`crate::telemetry::metrics::Withheld`].
    filtered_by_reason: BTreeMap<String, u64>,
    /// Detection/prevention events lost to queue overflow (subset of dropped).
    priority_evicted: u64,
    /// Cache entries evicted or refused when a tracker reached capacity.
    local_mirror_misses_total: u64,
    siem_delivery_misses_total: u64,
    state_capacity_drops_total: u64,
    /// Valid records replayed at startup, including those evicted by recovery
    /// capacity limits. Corrupt/unsupported records are excluded.
    replayed_from_disk: u64,
    /// Journal backing failed; queued events are still available in memory.
    durability_lost: bool,
    /// Emergency disk reserve of the journal: `armed`, `in_use`, `unavailable`
    /// or `disabled`. Additive; older backends ignore it.
    spool_reserve_state: crate::telemetry::metrics::ReserveState,
    /// Times the reserve was released to survive a full disk.
    spool_reserve_consumed: u64,
    /// Events re-queued for another attempt after a failed send.
    retried: u64,
    /// Current queue depth / bytes / age of the oldest queued event.
    queued: u64,
    queued_bytes: u64,
    oldest_queued_age_ms: u64,
    /// Findings an alert suppression marked `suppressed` and shipped as
    /// context signals (#400), and their serialized size: the transfer volume
    /// shipping them adds. Additive; older backends ignore them.
    detections_suppressed: u64,
    detections_suppressed_bytes: u64,
}

impl PipelineCounters {
    fn from_snapshot(s: &crate::telemetry::metrics::MetricsSnapshot) -> Self {
        Self {
            boot_id: trapd_schema::runtime::runtime().boot_id(),
            run_id: trapd_schema::runtime::run_id().to_string(),
            produced: s.collector_events_received_total,
            produced_by_class: s.events_by_class.clone(),
            spooled: s.spool_accepted_total,
            sent: s.transport_events_sent_total,
            acked: s.transport_events_acknowledged_total,
            dropped_total: s.collector_events_dropped_total,
            dropped_by_reason: s.collector_events_dropped_by_reason.clone(),
            security_dropped: s.security_events_dropped_total,
            filtered_by_reason: s.fs_events_filtered_by_reason.clone(),
            priority_evicted: s.spool_priority_evicted_total,
            local_mirror_misses_total: s.local_mirror_misses_total,
            siem_delivery_misses_total: s.siem_delivery_misses_total,
            state_capacity_drops_total: s.state_capacity_drops_total,
            replayed_from_disk: s.spool_recovered_records_total,
            durability_lost: s.spool_durability_lost,
            spool_reserve_state: s.spool_reserve_state,
            spool_reserve_consumed: s.spool_reserve_consumed_total,
            retried: s.transport_events_retried_total,
            queued: s.spool_events,
            queued_bytes: s.spool_bytes,
            oldest_queued_age_ms: s.spool_oldest_event_age_ms,
            detections_suppressed: s.detections_suppressed_total,
            detections_suppressed_bytes: s.detections_suppressed_bytes_total,
        }
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn heartbeat_run_identity_matches_event_origin() {
        let snapshot = crate::telemetry::metrics::MetricsSnapshot::default();
        let counters = serde_json::to_value(PipelineCounters::from_snapshot(&snapshot)).unwrap();
        let origin = trapd_schema::EventOrigin::new("test");
        assert_eq!(counters["boot_id"], origin.boot_id);
        assert_eq!(counters["run_id"].as_str(), origin.run_id.as_deref());
    }

    #[test]
    fn heartbeat_surfaces_durability_loss_without_claiming_event_loss() {
        let mut value =
            serde_json::to_value(crate::telemetry::metrics::MetricsSnapshot::default()).unwrap();
        value["spool_durability_lost"] = serde_json::json!(true);
        let snapshot = serde_json::from_value(value).unwrap();
        let counters = serde_json::to_value(PipelineCounters::from_snapshot(&snapshot)).unwrap();
        assert_eq!(counters["durability_lost"], true);
        assert_eq!(counters["dropped_total"], 0);
    }

    #[test]
    fn heartbeat_reports_locally_suppressed_detections_apart_from_drops() {
        let mut value =
            serde_json::to_value(crate::telemetry::metrics::MetricsSnapshot::default()).unwrap();
        value["detections_suppressed_total"] = serde_json::json!(7);
        value["detections_suppressed_bytes_total"] = serde_json::json!(4096);
        let snapshot = serde_json::from_value(value).unwrap();
        let counters = serde_json::to_value(PipelineCounters::from_snapshot(&snapshot)).unwrap();
        assert_eq!(counters["detections_suppressed"], 7);
        assert_eq!(counters["detections_suppressed_bytes"], 4096);
        assert_eq!(counters["dropped_total"], 0);
    }

    #[test]
    fn heartbeat_reports_reserve_state_and_consumption() {
        let mut value =
            serde_json::to_value(crate::telemetry::metrics::MetricsSnapshot::default()).unwrap();
        value["spool_reserve_state"] = serde_json::json!("in_use");
        value["spool_reserve_consumed_total"] = serde_json::json!(2);
        let snapshot = serde_json::from_value(value).unwrap();
        let counters = serde_json::to_value(PipelineCounters::from_snapshot(&snapshot)).unwrap();
        assert_eq!(counters["spool_reserve_state"], "in_use");
        assert_eq!(counters["spool_reserve_consumed"], 2);
        // A snapshot from an older agent has neither field.
        let default = serde_json::to_value(PipelineCounters::from_snapshot(
            &crate::telemetry::metrics::MetricsSnapshot::default(),
        ))
        .unwrap();
        assert_eq!(default["spool_reserve_state"], "disabled");
    }

    #[test]
    fn agent_cpu_is_normalised_to_the_whole_machine() {
        assert_eq!(normalise_cpu(200.0, 4), 50.0);
        assert_eq!(normalise_cpu(12.0, 0), 12.0, "unknown core count");
        assert_eq!(normalise_cpu(-1.0, 2), 0.0);
        assert_eq!(normalise_cpu(900.0, 4), 100.0);
    }

    #[test]
    fn agent_self_usage_reports_this_process() {
        let mut sys = System::new();
        let (cpu, rss) = agent_self_usage(&mut sys, 1);
        assert!(rss > 0, "the test process has resident memory");
        assert!((0.0..=100.0).contains(&cpu));
    }
}

/// Live host resource utilisation sampled at beat time.
#[derive(Serialize, Default, Clone)]
struct Metrics {
    cpu_usage_pct: f32,
    cpu_logical_cores: usize,
    memory_total_mb: u64,
    memory_used_mb: u64,
    memory_used_pct: f32,
    swap_total_mb: u64,
    swap_used_mb: u64,
    disk_total_mb: u64,
    disk_used_mb: u64,
    disk_used_pct: f32,
    load_avg: [f64; 3],
    uptime_secs: u64,
    process_count: usize,
    /// CPU used by the agent process itself since the previous beat, as a share
    /// of the whole machine (0–100, like `cpu_usage_pct`). Lets a fleet view
    /// show the agent's own cost and whether a performance change helped.
    agent_cpu_pct: f32,
    /// Resident memory of the agent process itself.
    agent_rss_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_guard_capacity_sample: Option<crate::telemetry::snapshot::GuardCapacitySample>,
}

/// Serializes beats of all `Heartbeat` instances (regular loop, suspend announcement, stop
/// announcement); see [`Heartbeat::send_beat`].
static BEAT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Heartbeat {
    client: crate::http::BackendClient,
    heartbeat_url: String,
    tokens: Arc<crate::identity::SessionTokens>,
    agent_id: String,
    hostname: String,
    /// Live agent config; `heartbeat_interval_secs` is re-read every beat so a
    /// backend-delivered change takes effect without a restart.
    config: Arc<RwLock<AgentConfig>>,
    /// `System` is reused across beats so CPU deltas are meaningful.
    sys: Arc<Mutex<System>>,
    /// Answers liveness challenges in heartbeat responses through the event
    /// pipeline. Only the periodic beat has one; the final host-shutdown beat
    /// does not need it.
    echo: Option<echo::LivenessEcho>,
}

impl Heartbeat {
    pub fn new(
        backend_url: &str,
        agent_id: String,
        tokens: Arc<crate::identity::SessionTokens>,
        hostname: String,
        config: Arc<RwLock<AgentConfig>>,
    ) -> anyhow::Result<Self> {
        let base = crate::http::normalize_base_url(backend_url);
        // Idempotent; guarantees the start time exists even if the caller
        // forgot to record it earlier.
        lifecycle::begin_process();
        Ok(Self {
            client: crate::http::control_client()?,
            heartbeat_url: format!("{base}/api/v1/agents/{agent_id}/heartbeat"),
            tokens,
            agent_id,
            hostname,
            config,
            sys: Arc::new(Mutex::new(System::new())),
            echo: None,
        })
    }

    /// Answer backend liveness challenges with `agent.liveness_echo` events
    /// sent through `tx`, the normal telemetry channel (not the heartbeat).
    pub fn with_liveness_echo(
        mut self,
        tx: tokio::sync::mpsc::WeakSender<trapd_schema::AgentEvent>,
    ) -> Self {
        self.echo = Some(echo::LivenessEcho::new(
            self.agent_id.clone(),
            self.hostname.clone(),
            tx,
        ));
        self
    }

    pub async fn run(self) {
        // Beat immediately on startup, then on the configured cadence (floored
        // at 5s so a bad config cannot flood the backend).
        loop {
            self.send_beat(false).await;
            let secs = self
                .config
                .read()
                .map(|c| c.heartbeat_interval_secs)
                .unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_SECS)
                .max(5);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                // A command waits for a signed time newer than its issue.
                _ = crate::trust::time_wanted() => {}
            }
        }
    }

    /// Final beat before a host shutdown or suspend. Returns whether the
    /// backend accepted it.
    pub async fn send_host_shutdown(&self) -> bool {
        // Hold regular beats first, so none can follow the announcement and become the last word.
        suspend::hold();
        self.send_beat(true).await
    }

    async fn send_beat(&self, host_shutdown: bool) -> bool {
        // One beat at a time, across every Heartbeat instance of the process: the announcement then
        // waits for a regular beat that is already in flight (which would otherwise land after it),
        // and a regular beat that was waiting sees the hold and stays quiet.
        // The power hook must not wait for an unavailable mount. The periodic
        // task is the only sampling producer and waits for its one blocking job.
        static LAST_SAMPLE: std::sync::OnceLock<Mutex<Metrics>> = std::sync::OnceLock::new();
        let cache = LAST_SAMPLE.get_or_init(Mutex::default);
        let metrics = if host_shutdown {
            cache.lock().map(|m| m.clone()).unwrap_or_default()
        } else {
            let sys = Arc::clone(&self.sys);
            let sample = tokio::task::spawn_blocking(move || {
                crate::selfprotect::binary_report::refresh();
                Self::sample_metrics(&sys)
            })
            .await
            .unwrap_or_default();
            if let Ok(mut last) = cache.lock() {
                *last = sample.clone();
            }
            sample
        };
        let _serial = BEAT_LOCK.lock().await;
        if !host_shutdown && suspend::holding() {
            debug!("Heartbeat held back: a host suspend was announced");
            return false;
        }
        let life = lifecycle::begin_process();
        let trust = crate::trust::beat();
        let coverage = crate::telemetry::coverage::snapshot();
        let detectors = {
            let cfg = self.config.read().ok();
            crate::telemetry::detectors::snapshot_with_policy(&coverage, cfg.as_deref())
        };
        let payload = HeartbeatPayload {
            agent_id: self.agent_id.clone(),
            hostname: self.hostname.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: Utc::now(),
            metrics,
            agent_uptime_seconds: life.uptime_seconds(),
            agent_last_restart: life.last_restart(),
            previous_shutdown: life.previous_shutdown(),
            host_shutdown,
            sig_envelope: crate::sigv2::get().map(|_| trapd_sig::ENVELOPE_VERSION as u8),
            sig_hybrid: crate::sigv2::hybrid_ready(),
            process_identity: process_identity::ProcessIdentity::current(),
            pipeline: PipelineCounters::from_snapshot(
                &crate::telemetry::metrics::metrics().snapshot(),
            ),
            coverage,
            detectors,
            shadow_hits: crate::telemetry::coverage::take_shadow_hits(),
            platform_posture: crate::selfprotect::posture::heartbeat_report(),
            validation: crate::validation::service::heartbeat_status(),
            policy_statement: trust.capable.then_some(1),
            trust_state: trust.report,
            local_prevention: local_prevention(),
            time_nonce: trust.time_nonce,
            control_keys: trust.control_keys,
            agent_binary: crate::selfprotect::binary_report::current(),
        };
        let bearer = self.tokens.current().await;
        match self
            .client
            .post(&self.heartbeat_url)
            .bearer_auth(&bearer)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                debug!("Heartbeat sent successfully");
                crate::update::confirm_healthy();
                let delegable = payload
                    .control_keys
                    .as_ref()
                    .is_some_and(|c| !c.root_key_ids.is_empty());
                if self.echo.is_some() || payload.time_nonce.is_some() || delegable {
                    // Bounded read: an oversized (or chunked) body is abandoned, not buffered.
                    if let Ok(body) =
                        crate::http::bounded_body(resp, echo::MAX_RESPONSE_BYTES).await
                    {
                        if payload.time_nonce.is_some() {
                            crate::trust::accept_signed_time(&body);
                        }
                        if delegable {
                            crate::trust::accept_control_delegation(&body);
                        }
                        if let Some(echo) = &self.echo {
                            echo.handle(&body);
                        }
                    }
                }
                return true;
            }
            Ok(resp) => {
                if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                    self.tokens.report_unauthorized(&bearer).await;
                }
                warn!("Heartbeat rejected by backend: HTTP {}", resp.status());
            }
            Err(e) => warn!("Heartbeat request failed: {e}"),
        }
        crate::telemetry::coverage::restore_shadow_hits(payload.shadow_hits);
        false
    }

    fn sample_metrics(sys: &Mutex<System>) -> Metrics {
        let Ok(mut sys) = sys.lock() else {
            return Metrics::default();
        };

        sys.refresh_cpu();
        sys.refresh_memory();

        let cpu_usage = sys.global_cpu_info().cpu_usage();
        let cpu_cores = sys.cpus().len();

        let mem_total = sys.total_memory();
        let mem_used = sys.used_memory();
        let swap_total = sys.total_swap();
        let swap_used = sys.used_swap();
        let proc_count = count_processes();

        // Root filesystem usage (the disk backing "/").
        let (disk_total, disk_avail) = root_disk_bytes();
        let disk_used = disk_total.saturating_sub(disk_avail);

        let load = System::load_average();
        let (agent_cpu_pct, agent_rss_mb) = agent_self_usage(&mut sys, cpu_cores);

        Metrics {
            cpu_usage_pct: cpu_usage,
            cpu_logical_cores: cpu_cores,
            memory_total_mb: mem_total / 1024 / 1024,
            memory_used_mb: mem_used / 1024 / 1024,
            memory_used_pct: pct(mem_used, mem_total),
            swap_total_mb: swap_total / 1024 / 1024,
            swap_used_mb: swap_used / 1024 / 1024,
            disk_total_mb: disk_total / 1024 / 1024,
            disk_used_mb: disk_used / 1024 / 1024,
            disk_used_pct: pct(disk_used, disk_total),
            load_avg: [load.one, load.five, load.fifteen],
            uptime_secs: System::uptime(),
            process_count: proc_count,
            agent_cpu_pct,
            agent_rss_mb,
            last_guard_capacity_sample: crate::telemetry::snapshot::GuardCapacitySample::read(
                crate::paths::state_dir(),
            ),
        }
    }
}

/// Total + available bytes of the filesystem backing the OS — `/` on unix,
/// the system drive (`C:\` unless relocated) on Windows.
fn root_disk_bytes() -> (u64, u64) {
    #[cfg(windows)]
    let root = std::env::var("SystemDrive")
        .map(|d| format!("{d}\\"))
        .unwrap_or_else(|_| "C:\\".to_string());
    #[cfg(not(windows))]
    let root = "/".to_string();

    // Re-enumerating mounts every beat is wasteful: keep the disk list and
    // re-enumerate it every `DISK_LIST_TTL`, refreshing only the space
    // figures in between so reported usage stays current each beat.
    const DISK_LIST_TTL: std::time::Duration = std::time::Duration::from_secs(300);
    static CACHE: Mutex<Option<(std::time::Instant, Disks)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match cache.as_mut() {
        Some((listed, disks)) if listed.elapsed() < DISK_LIST_TTL => disks.refresh(),
        _ => *cache = Some((std::time::Instant::now(), Disks::new_with_refreshed_list())),
    }
    let Some((_, disks)) = cache.as_ref() else {
        return (0, 0);
    };
    disks
        .iter()
        .find(|d| d.mount_point().to_string_lossy() == root)
        .map(|d| (d.total_space(), d.available_space()))
        .unwrap_or((0, 0))
}

/// The agent's own CPU share and resident memory. `sys` is reused across
/// beats, so sysinfo's per-process CPU is the delta since the previous beat;
/// the very first beat reports 0 CPU. sysinfo reports CPU per core (a busy
/// process on 4 cores can show 400 %), so it is normalised to the machine.
fn agent_self_usage(sys: &mut System, cores: usize) -> (f32, u64) {
    let Ok(pid) = sysinfo::get_current_pid() else {
        return (0.0, 0);
    };
    if !sys.refresh_process(pid) {
        return (0.0, 0);
    }
    sys.process(pid).map_or((0.0, 0), |p| {
        (
            normalise_cpu(p.cpu_usage(), cores),
            p.memory() / 1024 / 1024,
        )
    })
}

fn normalise_cpu(per_core_pct: f32, cores: usize) -> f32 {
    (per_core_pct / cores.max(1) as f32).clamp(0.0, 100.0)
}

fn pct(used: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (used as f64 / total as f64 * 100.0) as f32
    }
}

/// Count running processes by enumerating numeric entries in `/proc`.
/// Cheap and avoids a full sysinfo process refresh on every beat.
#[cfg(target_os = "linux")]
fn count_processes() -> usize {
    std::fs::read_dir("/proc").map_or(0, |rd| {
        rd.flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
            })
            .count()
    })
}

/// No `/proc` here — take a one-shot sysinfo process refresh instead.
#[cfg(not(target_os = "linux"))]
fn count_processes() -> usize {
    use sysinfo::{ProcessRefreshKind, RefreshKind};
    System::new_with_specifics(RefreshKind::new().with_processes(ProcessRefreshKind::new()))
        .processes()
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One-shot HTTP server answering with a chunked body (no Content-Length).
    async fn chunked_response(chunks: Vec<Vec<u8>>) -> reqwest::Response {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            for c in chunks {
                let _ = sock
                    .write_all(format!("{:x}\r\n", c.len()).as_bytes())
                    .await;
                let _ = sock.write_all(&c).await;
                let _ = sock.write_all(b"\r\n").await;
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        });
        crate::http::test_plain_client()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_chunked_body_is_cut_off_at_the_limit_not_buffered_whole() {
        let big = chunked_response(vec![vec![b'x'; 3000], vec![b'y'; 3000]]).await;
        assert_eq!(crate::http::bounded_body(big, 4096).await.ok(), None);
        let small = chunked_response(vec![b"{\"ok\":".to_vec(), b"true}".to_vec()]).await;
        assert_eq!(
            crate::http::bounded_body(small, 4096).await.ok().as_deref(),
            Some(&b"{\"ok\":true}"[..])
        );
    }
    use crate::telemetry::metrics::MetricsSnapshot;

    #[test]
    fn pipeline_counters_mirror_the_metrics_snapshot() {
        let snap = MetricsSnapshot {
            collector_events_received_total: 10,
            events_by_class: BTreeMap::from([
                ("process".to_string(), 7),
                ("network".to_string(), 3),
            ]),
            spool_accepted_total: 10,
            transport_events_sent_total: 8,
            transport_events_acknowledged_total: 6,
            collector_events_dropped_total: 1,
            collector_events_dropped_by_reason: BTreeMap::from([(
                "persistent_queue_full".to_string(),
                1,
            )]),
            spool_recovered_records_total: 4,
            spool_events: 7,
            fs_events_filtered_by_reason: BTreeMap::from([("noisy:tmp:create".to_string(), 2)]),
            ..Default::default()
        };
        let c = PipelineCounters::from_snapshot(&snap);
        // Additive wire field: filtered events are reported apart from drops.
        let wire = serde_json::to_value(&c).unwrap();
        assert_eq!(wire["filtered_by_reason"]["noisy:tmp:create"], 2);
        assert_eq!(c.dropped_total, 1, "filtering is not loss");
        assert_eq!(c.produced, 10);
        assert_eq!(c.produced_by_class["process"], 7);
        assert_eq!((c.spooled, c.sent, c.acked, c.queued), (10, 8, 6, 7));
        assert_eq!(c.dropped_by_reason["persistent_queue_full"], 1);
        assert_eq!(c.replayed_from_disk, 4);
        // The queue cohort includes valid replayed events after a restart.
        assert_eq!(
            c.spooled + c.replayed_from_disk,
            c.acked + c.queued + c.dropped_by_reason["persistent_queue_full"],
        );
    }

    #[test]
    fn every_beat_states_unit_and_scope_of_process_identities() {
        let beat = beat_with(false, None);
        let block = beat["process_identity"].as_object().unwrap();
        assert_eq!(block.len(), 4);
        assert_eq!(
            block["start_time_unit"],
            if cfg!(windows) {
                "filetime_100ns"
            } else {
                "clock_ticks"
            }
        );
    }

    #[test]
    fn host_shutdown_is_only_on_the_wire_when_set() {
        let beat = |flag: bool| beat_with(flag, None);
        assert!(beat(false).get("host_shutdown").is_none());
        assert_eq!(beat(true)["host_shutdown"], true);
    }

    #[test]
    fn envelope_capability_is_only_on_the_wire_when_v2_is_ready() {
        // Omitted = legacy v1 only; the backend keeps signing v1 for this agent.
        assert!(beat_with(false, None).get("sig_envelope").is_none());
        assert_eq!(beat_with(false, Some(2))["sig_envelope"], 2);
        assert!(beat_with(false, Some(2)).get("sig_hybrid").is_none());
        assert_eq!(beat_with(true, Some(2))["sig_hybrid"], true);
    }

    fn beat_with(flag: bool, sig_envelope: Option<u8>) -> serde_json::Value {
        {
            serde_json::to_value(HeartbeatPayload {
                agent_id: "a".into(),
                hostname: "h".into(),
                agent_version: "0".into(),
                timestamp: Utc::now(),
                metrics: Metrics::default(),
                agent_uptime_seconds: 1,
                agent_last_restart: String::new(),
                previous_shutdown: lifecycle::PreviousShutdown::Clean,
                host_shutdown: flag,
                sig_envelope,
                sig_hybrid: sig_envelope.is_some() && flag,
                process_identity: process_identity::ProcessIdentity::current(),
                pipeline: PipelineCounters::from_snapshot(&MetricsSnapshot::default()),
                coverage: Default::default(),
                detectors: crate::telemetry::detectors::snapshot(&Default::default()),
                shadow_hits: Default::default(),
                platform_posture: None,
                validation: None,
                policy_statement: None,
                trust_state: None,
                local_prevention: local_prevention(),
                time_nonce: None,
                control_keys: None,
                agent_binary: None,
            })
            .unwrap()
        }
    }

    #[test]
    fn beat_always_carries_the_detectors_block() {
        // B-0030 D4: an agent without the block is Unknown, so it is never
        // skipped, even when no detector registered yet.
        let beat = beat_with(false, None);
        assert_eq!(
            beat["detectors"]["catalog_version"],
            crate::telemetry::detectors::CATALOG_VERSION
        );
        assert!(beat["detectors"]["detectors"].is_array());
        assert!(beat["detectors"]["capabilities"].is_object());
    }

    #[test]
    fn beat_names_the_classes_and_that_none_is_released() {
        let block = &beat_with(false, None)["local_prevention"];
        assert_eq!(block["v"], 1);
        assert_eq!(block["exceptions"], true);
        let classes = block["classes"].as_array().unwrap();
        assert_eq!(classes[0]["class"], "ransomware");
        assert_eq!(classes[0]["revision"], 3);
        for class in classes {
            for (action, state) in class["actions"].as_object().unwrap() {
                assert_eq!(state, "none", "{action}");
            }
        }
    }

    #[test]
    fn payload_carries_the_agent_lifecycle_fields() {
        let json =
            serde_json::to_value(PipelineCounters::from_snapshot(&MetricsSnapshot::default()))
                .unwrap();
        for k in [
            "produced",
            "spooled",
            "sent",
            "acked",
            "dropped_total",
            "security_dropped",
            "replayed_from_disk",
            "queued",
        ] {
            assert!(json.get(k).is_some(), "missing {k}");
        }
        assert_eq!(
            serde_json::to_value(lifecycle::PreviousShutdown::Unclean).unwrap(),
            "unclean"
        );
    }
}
