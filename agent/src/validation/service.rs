//! The validation service of a connected agent: starts runs (on command, on
//! schedule, on local triggers), announces each run to the console before
//! anything executes, and delivers the run report through a durable outbox.
//!
//! Fail closed: without a `2xx` answer to the announcement nothing runs, so
//! the backend never sees marked telemetry it was not told about (spec §6.6,
//! ADR B-0010).

use super::{journal, run, runner};
use crate::config::{AgentConfig, ValidationConfig};
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use trapd_validation::report::{RunFinish, RunMessage, RunStart, SensorView};
use trapd_validation::Trigger;
use uuid::Uuid;

const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// How long after the last scenario the run waits for marked events to be
/// acknowledged before the report is written.
const SETTLE: Duration = Duration::from_secs(20);
/// eBPF delivers within a few seconds; polling sensors see the carrier during
/// its keep-alive anyway.
const OBSERVE: Duration = Duration::from_secs(5);
/// Most reports kept in the outbox (oldest dropped first).
const OUTBOX_MAX: usize = 16;

static SERVICE: OnceLock<Arc<Service>> = OnceLock::new();

/// What the heartbeat tells the console about this agent's validation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub catalog_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_id: Option<Uuid>,
}

static STATUS: std::sync::Mutex<Option<Status>> = std::sync::Mutex::new(None);

/// The heartbeat's `validation` field: present once the agent can validate
/// (connected Linux agent), so the console can tell capable agents apart.
pub fn heartbeat_status() -> Option<Status> {
    STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn set_last_run(at: DateTime<Utc>, id: Uuid) {
    let mut s = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(st) = s.as_mut() {
        st.last_run_at = Some(at);
        st.last_run_id = Some(id);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The signed config does not enable validation.
    Disabled,
    /// Another run is in progress.
    Busy,
    /// More than [`run::MAX_RUNS_PER_HOUR`] runs in the last hour.
    RateLimited,
    /// No scenario of the request exists for this platform.
    NothingToRun,
    /// The console did not accept the announcement.
    NotAnnounced(String),
}

impl Refusal {
    pub fn as_str(&self) -> String {
        match self {
            Self::Disabled => "validation_disabled".into(),
            Self::Busy => "validation_busy".into(),
            Self::RateLimited => "validation_rate_limited".into(),
            Self::NothingToRun => "validation_no_scenarios".into(),
            Self::NotAnnounced(r) => format!("validation_not_announced: {r}"),
        }
    }
}

pub struct Service {
    client: crate::http::BackendClient,
    url: String,
    agent_id: String,
    tokens: Arc<crate::identity::SessionTokens>,
    cfg: Arc<RwLock<AgentConfig>>,
    state: PathBuf,
    busy: Arc<tokio::sync::Mutex<()>>,
    starts: std::sync::Mutex<VecDeque<Instant>>,
    outbox_changed: tokio::sync::Notify,
    /// Serializes every load-modify-store of the outbox file. Never held
    /// across an `await`.
    outbox_lock: std::sync::Mutex<()>,
    /// Finish reports the outbox could not store (disk full, I/O error);
    /// retried before every delivery. No run starts while one is here.
    pending: std::sync::Mutex<Vec<RunFinish>>,
}

/// Start the service of a connected agent: recover an interrupted run, then
/// run the outbox and the scheduler in the background.
pub fn install(
    backend_url: &str,
    agent_id: &str,
    tokens: Arc<crate::identity::SessionTokens>,
    cfg: Arc<RwLock<AgentConfig>>,
) -> anyhow::Result<Arc<Service>> {
    let base = crate::http::normalize_base_url(backend_url);
    let svc = Arc::new(Service {
        client: crate::http::control_client()?,
        url: format!("{base}/api/v1/agents/{agent_id}/validation/runs"),
        agent_id: agent_id.to_string(),
        tokens,
        cfg,
        state: trapd_platform::paths::state_dir().to_path_buf(),
        busy: Arc::new(tokio::sync::Mutex::new(())),
        starts: std::sync::Mutex::new(VecDeque::new()),
        outbox_changed: tokio::sync::Notify::new(),
        outbox_lock: std::sync::Mutex::new(()),
        pending: std::sync::Mutex::new(Vec::new()),
    });
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(Status {
        catalog_version: trapd_validation::catalog().catalog_version,
        ..Status::default()
    });
    svc.recover_interrupted();
    let _ = SERVICE.set(Arc::clone(&svc));
    let outbox = Arc::clone(&svc);
    tokio::spawn(async move { outbox.run_outbox().await });
    let sched = Arc::clone(&svc);
    tokio::spawn(async move { sched.run_scheduler().await });
    Ok(svc)
}

pub fn get() -> Option<Arc<Service>> {
    SERVICE.get().cloned()
}

/// The effective validation settings, `None` while the feature is off.
fn settings(cfg: &RwLock<AgentConfig>) -> Option<ValidationConfig> {
    cfg.read()
        .ok()
        .and_then(|c| c.validation.as_ref().map(ValidationConfig::effective))
}

pub fn sensor_view() -> SensorView {
    let cov = crate::telemetry::coverage::snapshot();
    let coverage = match serde_json::to_value(&cov) {
        Ok(serde_json::Value::Object(m)) => m.into_iter().collect(),
        _ => Default::default(),
    };
    SensorView {
        collector_mode: cov
            .process_sensor
            .clone()
            .unwrap_or_else(|| "unknown".into()),
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string()),
        coverage,
    }
}

impl Service {
    /// Announce and start a run. Returns once the console accepted the
    /// announcement; the run itself continues in the background.
    pub async fn start(
        self: &Arc<Self>,
        run_id: Uuid,
        trigger: Trigger,
        requested: &[String],
        command_id: Option<Uuid>,
    ) -> Result<Uuid, Refusal> {
        let Some(settings) = settings(&self.cfg) else {
            return Err(Refusal::Disabled);
        };
        // The memfd scenario has to outlive one memory sweep.
        let memory_scan = {
            let c = self.cfg.read().unwrap_or_else(|e| e.into_inner());
            c.memory_scan_enabled
                .then(|| Duration::from_secs(c.memory_scan_interval_secs))
        };
        let guard = Arc::clone(&self.busy)
            .try_lock_owned()
            .map_err(|_| Refusal::Busy)?;
        // A report not stored yet still needs the journal a new run would
        // overwrite.
        if !self.lock_pending().is_empty() {
            return Err(Refusal::Busy);
        }
        {
            let mut starts = self.starts.lock().unwrap_or_else(|e| e.into_inner());
            let hour_ago = Instant::now().checked_sub(Duration::from_secs(3600));
            while starts
                .front()
                .is_some_and(|t| hour_ago.is_some_and(|h| *t < h))
            {
                starts.pop_front();
            }
            // Only announced runs count (recorded below); `busy` keeps
            // this check and the record together.
            if starts.len() >= run::MAX_RUNS_PER_HOUR {
                return Err(Refusal::RateLimited);
            }
        }
        let (scenarios, unknown) = run::select(requested);
        if !unknown.is_empty() {
            debug!(
                ?unknown,
                "validation request names scenarios this agent lacks"
            );
        }
        if scenarios.is_empty() {
            return Err(Refusal::NothingToRun);
        }
        let start = RunStart {
            run_id,
            trigger,
            scenarios: scenarios.iter().map(|s| s.id.clone()).collect(),
            catalog_version: trapd_validation::catalog().catalog_version,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            boot_id: Some(crate::telemetry::identity::boot_id().to_string()),
            command_id,
            started_at: Utc::now(),
        };
        self.announce(&start).await.map_err(Refusal::NotAnnounced)?;
        self.starts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Instant::now());
        info!(%run_id, trigger = trigger.as_str(), n = scenarios.len(), "validation run started");

        let me = Arc::clone(self);
        let scenarios: Vec<&'static trapd_validation::Scenario> = scenarios;
        tokio::spawn(async move {
            let _guard = guard;
            let state = me.state.clone();
            let results = tokio::task::spawn_blocking(move || {
                let drops = runner::agent_drops;
                let on_result = |r: &trapd_validation::ScenarioResult| {
                    info!(
                        scenario = %r.scenario,
                        status = r.exec_status.as_str(),
                        "validation scenario finished"
                    );
                };
                let opts = run::Options {
                    run_id,
                    trigger,
                    state_dir: Some(&state),
                    env: runner::Env {
                        max_risk: settings.max_risk,
                        disabled: &settings.disabled_scenarios,
                        observe: OBSERVE,
                        drops: &drops,
                        exists: &runner::path_exists,
                        memory_scan,
                    },
                    settle: SETTLE,
                    on_result: &on_result,
                };
                run::execute(&opts, &scenarios)
            })
            .await
            .unwrap_or_default();
            let finished_at = Utc::now();
            set_last_run(finished_at, run_id);
            me.hand_over(RunFinish {
                run_id,
                finished_at,
                sensor: sensor_view(),
                results,
            });
        });
        Ok(run_id)
    }

    async fn announce(&self, start: &RunStart) -> Result<(), String> {
        let body = RunMessage::Start(start.clone());
        for attempt in 0..2 {
            let bearer = self.tokens.current().await;
            let sent = tokio::time::timeout(
                ANNOUNCE_TIMEOUT,
                self.client
                    .post(&self.url)
                    .bearer_auth(&bearer)
                    .json(&body)
                    .send(),
            )
            .await;
            let status = match sent {
                Err(_) => return Err("timeout".into()),
                Ok(Err(e)) => return Err(format!("transport: {e}")),
                Ok(Ok(resp)) => resp.status(),
            };
            match status.as_u16() {
                200..=299 => return Ok(()),
                401 if attempt == 0 => self.tokens.report_unauthorized(&bearer).await,
                code => return Err(format!("status {code}")),
            }
        }
        Err("unauthorized".into())
    }

    fn outbox_path(&self) -> PathBuf {
        journal::dir(&self.state).join("outbox.json")
    }

    fn load_outbox(&self) -> Vec<RunFinish> {
        std::fs::read(self.outbox_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn store_outbox(&self, items: &[RunFinish]) -> std::io::Result<()> {
        let path = self.outbox_path();
        if items.is_empty() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(journal::dir(&self.state))?;
            let tmp = path.with_extension("json.tmp");
            let body = serde_json::to_vec(items).map_err(std::io::Error::other)?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            let mut f = opts.open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        write()
    }

    fn lock_outbox(&self) -> std::sync::MutexGuard<'_, ()> {
        self.outbox_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// At start-up: reports the run a previous process left unfinished. A
    /// stop between storing the finish report and removing the journal
    /// leaves both; the stored report is the complete one and stays.
    fn recover_interrupted(&self) {
        let Some(j) = journal::recover(&self.state) else {
            return;
        };
        let stored = {
            let _outbox = self.lock_outbox();
            self.load_outbox().iter().any(|f| f.run_id == j.run_id)
        };
        if stored {
            journal::clear_run(&self.state, j.run_id);
            return;
        }
        warn!(run_id = %j.run_id, "validation run was interrupted by an agent restart");
        self.hand_over(RunFinish {
            run_id: j.run_id,
            finished_at: Utc::now(),
            sensor: sensor_view(),
            results: run::interrupted_results(&j),
        });
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Vec<RunFinish>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores a finish report in the outbox file (durably: written, synced,
    /// renamed into place).
    fn push_outbox(&self, finish: RunFinish) -> std::io::Result<()> {
        let _outbox = self.lock_outbox();
        let mut items = self.load_outbox();
        items.retain(|f| f.run_id != finish.run_id);
        items.push(finish);
        while items.len() > OUTBOX_MAX {
            items.remove(0);
        }
        self.store_outbox(&items)?;
        drop(_outbox);
        self.outbox_changed.notify_one();
        Ok(())
    }

    /// Hands a run's finish report to the outbox. Only once it is stored is
    /// the run's crash journal removed; until then a restart recovers the run
    /// from the journal, and a failed write keeps the report in memory and
    /// retries it.
    fn hand_over(&self, finish: RunFinish) {
        let run_id = finish.run_id;
        match self.push_outbox(finish.clone()) {
            Ok(()) => journal::clear_run(&self.state, run_id),
            Err(e) => {
                warn!(%run_id, error = %e, "validation report not stored; kept in memory and retried");
                self.lock_pending().push(finish);
            }
        }
    }

    /// Retries the reports the outbox could not store. A report leaves
    /// `pending` only once it is stored and its journal is gone, so `start`
    /// keeps refusing new runs for the whole retry.
    fn retry_pending(&self) {
        let items = self.lock_pending().clone();
        for finish in items {
            let run_id = finish.run_id;
            match self.push_outbox(finish) {
                Ok(()) => {
                    journal::clear_run(&self.state, run_id);
                    self.lock_pending().retain(|f| f.run_id != run_id);
                }
                Err(e) => {
                    warn!(%run_id, error = %e, "validation report still not stored; retried later");
                }
            }
        }
    }

    async fn run_outbox(self: Arc<Self>) {
        loop {
            self.retry_pending();
            self.flush().await;
            tokio::select! {
                _ = self.outbox_changed.notified() => {}
                _ = tokio::time::sleep(RETRY_INTERVAL) => {}
            }
        }
    }

    /// Deliver the outbox, oldest report first. The file is re-read for every
    /// report and, once one is delivered (or refused for good), exactly that
    /// report is removed from what is on disk then: a report pushed while the
    /// request was in flight stays.
    async fn flush(&self) {
        loop {
            let first = {
                let _outbox = self.lock_outbox();
                self.load_outbox().into_iter().next()
            };
            let Some(first) = first else { return };
            let bearer = self.tokens.current().await;
            let sent = self
                .client
                .post(&self.url)
                .bearer_auth(&bearer)
                .json(&RunMessage::Finish(first.clone()))
                .send()
                .await;
            let status = match sent {
                Ok(r) => r.status().as_u16(),
                Err(e) => {
                    debug!(error = %e, "validation report not delivered; will retry");
                    return;
                }
            };
            match status {
                200..=299 => {}
                401 => {
                    self.tokens.report_unauthorized(&bearer).await;
                    return;
                }
                400 | 404 | 409 | 413 => {
                    warn!(run_id = %first.run_id, status, "console refused validation report for good");
                }
                _ => return,
            }
            let _outbox = self.lock_outbox();
            let mut items = self.load_outbox();
            // Not found: replaced by a newer report of the same run while in
            // flight (that one is still to be delivered), or already gone.
            if let Some(pos) = items.iter().position(|f| *f == first) {
                items.remove(pos);
                if let Err(e) = self.store_outbox(&items) {
                    // Still on disk: sent again at the next retry, and
                    // removed then (accepted as a repeat or refused for
                    // good). Not right away: a disk that stays read-only or
                    // full would send the same report in a loop.
                    warn!(error = %e, "validation outbox not updated after delivery");
                    return;
                }
            }
        }
    }

    async fn run_scheduler(self: Arc<Self>) {
        // Leave the agent time to settle after start (sensors, first config):
        // a run right after boot would test a half-started sensor. A fleet
        // update or a mass reboot restarts many agents at once and every one
        // of them sees a local trigger; a fixed delay would send the whole
        // fleet's marked events within seconds, which the load test showed
        // delays real alerts by minutes. Spread the start per agent.
        tokio::time::sleep(startup_delay(&self.agent_id, Utc::now())).await;
        let mut retry_local_after: Option<Instant> = None;
        // When a local trigger seen while the agent runs may fire (see below).
        let mut local_due: Option<Instant> = None;
        // When a scheduled run whose start was refused may be tried again.
        let mut retry_scheduled_after: Option<Instant> = None;
        let mut first_pass = true;
        // The first scheduled run's due time, once computed (see `scheduled_due`).
        let mut first_due: Option<DateTime<Utc>> = None;
        loop {
            let fresh_start = std::mem::replace(&mut first_pass, false);
            let Some(s) = settings(&self.cfg) else {
                // Off: remember the present so enabling later does not fire
                // a stale local trigger.
                let mut sched = load_schedule(&self.state);
                sched.observe(&current_observation());
                save_schedule(&self.state, &sched);
                tokio::time::sleep(Duration::from_secs(300)).await;
                continue;
            };
            let mut sched = load_schedule(&self.state);

            // Local triggers (spec §6.1): agent update, sensor change, reboot.
            let now_obs = current_observation();
            if retry_local_after.is_none_or(|t| Instant::now() >= t) {
                if let Some(trigger) = sched.local_trigger(&now_obs) {
                    // A change seen while the agent runs (a sensor switch
                    // pushed to the whole fleet by one config change) would
                    // start every agent at once. Wait a per-agent offset
                    // first; a change seen at start was already spread by
                    // `startup_delay`.
                    if !fresh_start {
                        let due = *local_due.get_or_insert_with(|| {
                            Instant::now() + runtime_trigger_delay(&self.agent_id, Utc::now())
                        });
                        let now = Instant::now();
                        if now < due {
                            tokio::time::sleep((due - now).min(Duration::from_secs(60))).await;
                            continue;
                        }
                    }
                    local_due = None;
                    match self.start(Uuid::new_v4(), trigger, &[], None).await {
                        Ok(id) => {
                            info!(run_id = %id, trigger = trigger.as_str(), "validation run on local trigger");
                            sched.observe(&now_obs);
                            save_schedule(&self.state, &sched);
                            retry_local_after = None;
                        }
                        Err(Refusal::Disabled) => {
                            sched.observe(&now_obs);
                            save_schedule(&self.state, &sched);
                        }
                        Err(r) => {
                            info!(reason = %r.as_str(), trigger = trigger.as_str(), "local validation trigger deferred");
                            retry_local_after = Some(Instant::now() + Duration::from_secs(600));
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    continue;
                }
                sched.observe(&now_obs);
                save_schedule(&self.state, &sched);
            }

            let wait = if s.interval_secs > 0 {
                let next = scheduled_due(
                    &self.agent_id,
                    Utc::now(),
                    sched.last_scheduled_run_at,
                    &s,
                    &mut first_due,
                );
                if next <= Utc::now() && retry_scheduled_after.is_none_or(|t| Instant::now() >= t) {
                    let started_at = Utc::now();
                    let result = self
                        .start(Uuid::new_v4(), Trigger::Scheduled, &[], None)
                        .await;
                    match &result {
                        Ok(id) => info!(run_id = %id, "scheduled validation run"),
                        Err(r) => {
                            info!(reason = %r.as_str(), "scheduled validation run not started")
                        }
                    }
                    if advances_schedule(&result) {
                        first_due = None;
                        retry_scheduled_after = None;
                        sched.last_scheduled_run_at = Some(started_at);
                        save_schedule(&self.state, &sched);
                    } else {
                        // Console unreachable, another run busy, rate limit:
                        // the slot is still owed. Try again later in the
                        // window (a window that ends meanwhile is caught up
                        // by the next one).
                        retry_scheduled_after = Some(Instant::now() + SCHEDULED_RETRY);
                    }
                    Duration::from_secs(60)
                } else if next <= Utc::now() {
                    Duration::from_secs(60)
                } else {
                    (next - Utc::now())
                        .to_std()
                        .unwrap_or_default()
                        .min(Duration::from_secs(300))
                }
            } else {
                Duration::from_secs(300)
            };
            tokio::time::sleep(wait).await;
        }
    }
}

fn schedule_path(state: &std::path::Path) -> PathBuf {
    journal::dir(state).join("schedule.json")
}

/// What the local triggers compare between agent starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub agent_version: String,
    pub boot_id: String,
    pub sensor: String,
}

fn current_observation() -> Observation {
    Observation {
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        boot_id: crate::telemetry::identity::boot_id().to_string(),
        sensor: crate::telemetry::coverage::snapshot()
            .process_sensor
            .unwrap_or_default(),
    }
}

/// Persistent scheduler state (`<state>/validation/schedule.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Schedule {
    #[serde(default)]
    pub last_scheduled_run_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<String>,
}

impl Schedule {
    /// The local trigger the change since the last observation calls for, if
    /// any. Nothing fires on the very first observation (fresh install), and
    /// a sensor that is not known yet (empty) never counts as a change. An
    /// agent update usually comes with a restart, not a reboot: the update
    /// wins over the reboot, and one run covers every change.
    pub fn local_trigger(&self, now: &Observation) -> Option<Trigger> {
        let changed = |old: &Option<String>, new: &str| {
            old.as_deref()
                .is_some_and(|o| !o.is_empty() && !new.is_empty() && o != new)
        };
        if changed(&self.agent_version, &now.agent_version) {
            Some(Trigger::AgentUpdate)
        } else if changed(&self.sensor, &now.sensor) {
            Some(Trigger::SensorChange)
        } else if changed(&self.boot_id, &now.boot_id) {
            Some(Trigger::Boot)
        } else {
            None
        }
    }

    pub fn observe(&mut self, now: &Observation) {
        self.agent_version = Some(now.agent_version.clone());
        self.boot_id = Some(now.boot_id.clone());
        if !now.sensor.is_empty() {
            self.sensor = Some(now.sensor.clone());
        }
    }
}

fn load_schedule(state: &std::path::Path) -> Schedule {
    std::fs::read(schedule_path(state))
        .ok()
        .and_then(|raw| serde_json::from_slice::<Schedule>(&raw).ok())
        .unwrap_or_default()
}

fn save_schedule(state: &std::path::Path, sched: &Schedule) {
    let _ = std::fs::create_dir_all(journal::dir(state));
    if let Ok(body) = serde_json::to_vec(sched) {
        let _ = std::fs::write(schedule_path(state), body);
    }
}

/// Pause before a scheduled run whose start was refused is tried again.
const SCHEDULED_RETRY: Duration = Duration::from_secs(600);

/// Whether a scheduled start attempt used up its slot: it ran, or retrying
/// cannot change the answer (validation off, nothing to run on this
/// platform). A refusal that can pass (console unreachable, another run
/// busy, rate limit) leaves the slot owed.
fn advances_schedule(result: &Result<Uuid, Refusal>) -> bool {
    matches!(
        result,
        Ok(_) | Err(Refusal::Disabled) | Err(Refusal::NothingToRun)
    )
}

/// Delay before the scheduler's first look after agent start: 10 minutes
/// to settle plus a per-agent offset of up to 30 minutes.
fn startup_delay(agent_id: &str, now: DateTime<Utc>) -> Duration {
    const SETTLE_SECS: u64 = 600;
    const SPREAD_SECS: i64 = 1800;
    let day = now.timestamp().div_euclid(86_400);
    Duration::from_secs(SETTLE_SECS + spread(agent_id, day, SPREAD_SECS) as u64)
}

/// Delay before a local trigger seen while the agent runs fires: a per-agent
/// offset of up to 30 minutes, so one config push does not start the fleet at
/// once.
fn runtime_trigger_delay(agent_id: &str, now: DateTime<Utc>) -> Duration {
    const SPREAD_SECS: i64 = 1800;
    let day = now.timestamp().div_euclid(86_400);
    // Another key than `startup_delay`, so the two offsets are independent.
    Duration::from_secs(spread(&format!("{agent_id}/runtime"), day, SPREAD_SECS) as u64)
}

/// Deterministic load spreading: maps `(agent_id, day)` to `0..modulo` so a
/// fleet does not run its validation at the same second. Not a security
/// control; the hash only needs to be uniform.
fn spread(agent_id: &str, day: i64, modulo: i64) -> i64 {
    use sha2::{Digest, Sha256};
    if modulo <= 0 {
        return 0;
    }
    let key = format!("{agent_id}/{day}");
    let d = Sha256::digest(key.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    (u64::from_be_bytes(b) % modulo as u64) as i64
}

/// When the next scheduled run is due.
///
/// Daily or longer intervals run once per window: window start (UTC) plus a
/// per-agent, per-day offset, so a fleet spreads evenly over the window. An
/// agent that comes up inside a window it has not run in yet runs at its slot
/// or, if the slot already passed, at once. A window that passed entirely is
/// not caught up outside the window: the next window catches it up, once.
/// The window a run belongs to is the one that started most recently before
/// it, so a run late in a long window does not push the next one out a day.
/// Shorter intervals run every `interval_secs` after the last run; the first
/// one at the agent's next slot on a fixed grid (`k * interval` plus a
/// per-agent offset since the epoch), so it does not move with `now`.
pub fn next_slot(
    agent_id: &str,
    now: DateTime<Utc>,
    last: Option<DateTime<Utc>>,
    s: &ValidationConfig,
) -> DateTime<Utc> {
    let interval = s.interval_secs as i64;
    if interval < 86_400 {
        return match last {
            Some(l) => l + ChronoDuration::seconds(interval),
            None => {
                let interval = interval.max(1);
                let offset = spread(agent_id, 0, interval);
                let t = now.timestamp();
                let mut slot = (t - offset).div_euclid(interval) * interval + offset;
                if slot < t {
                    slot += interval;
                }
                Utc.timestamp_opt(slot, 0).single().unwrap_or(now)
            }
        };
    }
    let days_between = (interval / 86_400).max(1);
    let window = s.window_len_min as i64 * 60;
    let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).expect("epoch");
    let mut day = now.date_naive() - ChronoDuration::days(1);
    loop {
        let midnight = Utc.from_utc_datetime(&day.and_hms_opt(0, 0, 0).expect("midnight"));
        let wstart = midnight + ChronoDuration::minutes(s.window_start_min as i64);
        let wend = wstart + ChronoDuration::seconds(window);
        let n = day.signed_duration_since(epoch).num_days();
        let slot = wstart + ChronoDuration::seconds(spread(agent_id, n, window));
        // The window of the last run is the one that started most recently
        // before it; the next eligible window is `days_between` days later,
        // however late in its window the last run was.
        let too_soon = last.is_some_and(|l| {
            let last_day = (l - ChronoDuration::minutes(s.window_start_min as i64)).date_naive();
            day < last_day + ChronoDuration::days(days_between)
        });
        if !too_soon && now < wend {
            return slot.max(now);
        }
        day += ChronoDuration::days(1);
    }
}

/// When the scheduler's next scheduled run is due. Before the first run the
/// slot is remembered in `first`: the scheduler wakes at the slot and asks
/// again with a later `now`, which must not move the slot past it. A latched
/// slot further away than one interval (the interval was shortened) is
/// recomputed.
fn scheduled_due(
    agent_id: &str,
    now: DateTime<Utc>,
    last: Option<DateTime<Utc>>,
    s: &ValidationConfig,
    first: &mut Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    if last.is_some() || s.interval_secs >= 86_400 {
        *first = None;
        return next_slot(agent_id, now, last, s);
    }
    let interval = ChronoDuration::seconds(s.interval_secs.max(1) as i64);
    match *first {
        Some(due) if due <= now + interval => due,
        _ => *first.insert(next_slot(agent_id, now, None, s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(interval: u64) -> ValidationConfig {
        ValidationConfig {
            interval_secs: interval,
            window_start_min: 60,
            window_len_min: 240,
            max_risk: 0,
            disabled_scenarios: vec![],
            siem_forward: false,
        }
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn daily_slots_fall_in_the_window_and_spread_over_it() {
        let now = at("2026-12-10T00:00:00Z");
        let mut buckets = [0u32; 4];
        for i in 0..1000 {
            let slot = next_slot(
                &format!("agent-{i}"),
                now,
                Some(at("2026-12-09T02:00:00Z")),
                &cfg(86_400),
            );
            assert_eq!(slot.date_naive(), now.date_naive(), "{slot}");
            let min = (slot - at("2026-12-10T01:00:00Z")).num_minutes();
            assert!((0..240).contains(&min), "{slot}");
            buckets[(min / 60) as usize] += 1;
        }
        for b in buckets {
            assert!((200..300).contains(&b), "{buckets:?}");
        }
    }

    #[test]
    fn a_run_today_moves_the_next_to_tomorrow() {
        let s = cfg(86_400);
        let now = at("2026-12-10T06:00:00Z");
        let today = next_slot(
            "a",
            at("2026-12-10T00:00:00Z"),
            Some(at("2026-12-09T03:00:00Z")),
            &s,
        );
        let next = next_slot("a", now, Some(today), &s);
        assert_eq!(
            next.date_naive(),
            at("2026-12-11T00:00:00Z").date_naive(),
            "{next}"
        );
    }

    #[test]
    fn a_missed_window_is_caught_up_in_the_next_window_once() {
        let s = cfg(86_400);
        // Agent was off through today's window (01:00-05:00), back at noon.
        let now = at("2026-12-10T12:00:00Z");
        let next = next_slot("a", now, Some(at("2026-12-08T02:00:00Z")), &s);
        assert_eq!(
            next.date_naive(),
            at("2026-12-11T00:00:00Z").date_naive(),
            "{next}"
        );
        // Coming up inside an unused window after the slot: run at once.
        let inside = at("2026-12-10T04:59:00Z");
        let late = next_slot("a", inside, Some(at("2026-12-09T03:00:00Z")), &s);
        assert!(
            late >= inside && late <= at("2026-12-10T05:00:00Z"),
            "{late}"
        );
        // After that run, nothing more today.
        let after = next_slot("a", inside, Some(inside), &s);
        assert_eq!(
            after.date_naive(),
            at("2026-12-11T00:00:00Z").date_naive(),
            "{after}"
        );
    }

    /// The scheduler sleeps at most 300 s and asks again with a later `now`:
    /// without a previous run the first slot must still arrive, within one
    /// interval, even when every wake-up is a little late.
    #[test]
    fn first_short_interval_run_arrives_despite_recomputation() {
        for interval in [600u64, 3_600, 6 * 3_600] {
            let s = cfg(interval);
            for i in 0..50 {
                let agent = format!("agent-{i}");
                let start = at("2026-12-10T10:00:00.250Z");
                let mut now = start;
                let mut first = None;
                let fired = loop {
                    let due = scheduled_due(&agent, now, None, &s, &mut first);
                    if due <= now {
                        break now;
                    }
                    let wait = (due - now).min(ChronoDuration::seconds(300));
                    now += wait + ChronoDuration::milliseconds(7);
                    assert!(
                        now - start <= ChronoDuration::seconds(interval as i64 + 1),
                        "{agent}/{interval}: never ran"
                    );
                };
                assert!(fired - start <= ChronoDuration::seconds(interval as i64 + 1));
            }
        }
        // The slot itself is stable under recomputation, too.
        let s = cfg(3_600);
        let a = next_slot("a", at("2026-12-10T10:00:00Z"), None, &s);
        let b = next_slot("a", at("2026-12-10T10:00:01Z"), None, &s);
        assert_eq!(a, b);
        assert!(a >= at("2026-12-10T10:00:00Z") && a < at("2026-12-10T11:00:01Z"));
    }

    /// A run late in a long window must not push the next run out a day: the
    /// next window is the one after the window the last run belonged to.
    #[test]
    fn a_run_late_in_a_long_window_does_not_skip_the_next_window() {
        let mut s = cfg(86_400);
        s.window_start_min = 0;
        s.window_len_min = 1440;
        let last = at("2026-12-10T20:00:00Z");
        let next = next_slot("a", at("2026-12-10T21:00:00Z"), Some(last), &s);
        assert_eq!(
            next.date_naive(),
            at("2026-12-11T00:00:00Z").date_naive(),
            "{next}"
        );
        // A window across midnight (23:00-01:00): a run at 00:30 belongs to
        // the window that opened the evening before, so tonight's is next.
        s.window_start_min = 23 * 60;
        s.window_len_min = 120;
        let last = at("2026-12-11T00:30:00Z");
        let next = next_slot("a", at("2026-12-11T00:40:00Z"), Some(last), &s);
        assert!(
            next >= at("2026-12-11T23:00:00Z") && next < at("2026-12-12T01:00:00Z"),
            "{next}"
        );
    }

    /// A scheduled start the console or a busy agent refused still owes its
    /// slot; only a run that started (or cannot ever start) moves it on.
    #[test]
    fn only_a_started_scheduled_run_uses_up_its_slot() {
        assert!(advances_schedule(&Ok(Uuid::new_v4())));
        assert!(advances_schedule(&Err(Refusal::Disabled)));
        assert!(advances_schedule(&Err(Refusal::NothingToRun)));
        assert!(!advances_schedule(&Err(Refusal::Busy)));
        assert!(!advances_schedule(&Err(Refusal::RateLimited)));
        assert!(!advances_schedule(&Err(Refusal::NotAnnounced(
            "timeout".into()
        ))));
    }

    #[test]
    fn weekly_interval_skips_days() {
        let s = cfg(7 * 86_400);
        let last = at("2026-12-10T02:00:00Z");
        let next = next_slot("a", at("2026-12-10T06:00:00Z"), Some(last), &s);
        assert_eq!(
            next.date_naive(),
            at("2026-12-17T00:00:00Z").date_naive(),
            "{next}"
        );
    }

    fn obs(v: &str, b: &str, s: &str) -> Observation {
        Observation {
            agent_version: v.into(),
            boot_id: b.into(),
            sensor: s.into(),
        }
    }

    #[test]
    fn local_triggers_fire_on_change_only_and_prefer_update() {
        let mut sched = Schedule::default();
        // First observation never fires.
        assert_eq!(sched.local_trigger(&obs("0.8.0", "b1", "ebpf")), None);
        sched.observe(&obs("0.8.0", "b1", "ebpf"));
        assert_eq!(sched.local_trigger(&obs("0.8.0", "b1", "ebpf")), None);
        assert_eq!(
            sched.local_trigger(&obs("0.8.0", "b2", "ebpf")),
            Some(Trigger::Boot)
        );
        assert_eq!(
            sched.local_trigger(&obs("0.8.0", "b1", "polling")),
            Some(Trigger::SensorChange)
        );
        assert_eq!(
            sched.local_trigger(&obs("0.8.1", "b2", "polling")),
            Some(Trigger::AgentUpdate)
        );
        // A sensor not yet reported is no change and is not forgotten.
        assert_eq!(sched.local_trigger(&obs("0.8.0", "b1", "")), None);
        sched.observe(&obs("0.8.0", "b1", ""));
        assert_eq!(sched.sensor.as_deref(), Some("ebpf"));
        // Old schedule files (only the timestamp) still load.
        let old: Schedule =
            serde_json::from_str(r#"{"last_scheduled_run_at":"2026-12-09T02:00:00Z"}"#).unwrap();
        assert!(old.last_scheduled_run_at.is_some() && old.agent_version.is_none());
    }

    #[test]
    fn short_intervals_follow_the_last_run() {
        let s = cfg(7200);
        let last = at("2026-12-10T10:00:00Z");
        assert_eq!(
            next_slot("a", at("2026-12-10T10:30:00Z"), Some(last), &s),
            at("2026-12-10T12:00:00Z")
        );
        let first = next_slot("a", last, None, &s);
        assert!(first >= last && first < last + ChronoDuration::hours(2));
    }

    fn finish(run_id: Uuid) -> RunFinish {
        RunFinish {
            run_id,
            finished_at: Utc::now(),
            sensor: SensorView::default(),
            results: Vec::new(),
        }
    }

    /// Reads one HTTP request from `sock` and returns its body.
    async fn read_request(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = sock.read(&mut chunk).await.unwrap();
            assert!(n > 0, "client closed early");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                while buf.len() < pos + 4 + len {
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                return buf[pos + 4..pos + 4 + len].to_vec();
            }
        }
    }

    fn test_service(url: String, state: PathBuf) -> Arc<Service> {
        Arc::new(Service {
            client: crate::http::BackendClient::for_tests(),
            url,
            agent_id: "a".into(),
            tokens: crate::identity::SessionTokens::fixed("t"),
            cfg: Arc::new(RwLock::new(AgentConfig::default())),
            state,
            busy: Arc::new(tokio::sync::Mutex::new(())),
            starts: std::sync::Mutex::new(VecDeque::new()),
            outbox_changed: tokio::sync::Notify::new(),
            outbox_lock: std::sync::Mutex::new(()),
            pending: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// A delivered report that cannot be removed from the outbox (disk full,
    /// read-only) ends the flush: it is sent again at the next retry, not in
    /// a tight loop.
    #[tokio::test]
    async fn a_failed_outbox_update_ends_the_flush() {
        use tokio::io::AsyncWriteExt;
        let state = std::env::temp_dir().join(format!("trapd-val-flush-{}", Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let svc = test_service(
            format!("http://{}/runs", listener.local_addr().unwrap()),
            state.clone(),
        );
        // Two reports: removing the delivered one rewrites the file (a last
        // one would only be deleted).
        let (run_id, other) = (Uuid::new_v4(), Uuid::new_v4());
        svc.push_outbox(finish(run_id)).unwrap();
        svc.push_outbox(finish(other)).unwrap();
        // Readable, but no longer writable: the temp file is a non-empty directory.
        std::fs::create_dir_all(svc.outbox_path().with_extension("json.tmp").join("x")).unwrap();
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = {
            let requests = Arc::clone(&requests);
            tokio::spawn(async move {
                loop {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    read_request(&mut sock).await;
                    requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            })
        };
        tokio::time::timeout(Duration::from_secs(10), svc.flush())
            .await
            .expect("flush kept sending the same report");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            svc.load_outbox()
                .iter()
                .map(|f| f.run_id)
                .collect::<Vec<_>>(),
            vec![run_id, other]
        );
        server.abort();
        let _ = std::fs::remove_dir_all(state);
    }

    /// Refused and unannounced starts do not use up the hourly cap.
    #[tokio::test]
    async fn only_announced_runs_count_toward_the_hourly_cap() {
        let state = std::env::temp_dir().join(format!("trapd-val-cap-{}", Uuid::new_v4()));
        let svc = test_service("http://127.0.0.1:9/runs".into(), state.clone());
        svc.cfg.write().unwrap().validation = Some(cfg(86_400));
        for _ in 0..run::MAX_RUNS_PER_HOUR + 2 {
            let refused = svc.start(Uuid::new_v4(), Trigger::Manual, &[], None).await;
            assert!(
                matches!(refused, Err(Refusal::NotAnnounced(_))),
                "{refused:?}"
            );
        }
        assert!(svc.starts.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(state);
    }

    /// A stop after the report was stored but before the journal went: the
    /// stored report stays, no empty "interrupted" one replaces it.
    #[test]
    fn recovery_keeps_a_report_already_stored() {
        let state = std::env::temp_dir().join(format!("trapd-val-recover-{}", Uuid::new_v4()));
        let svc = test_service("http://127.0.0.1:9/runs".into(), state.clone());
        let run_id = Uuid::new_v4();
        journal::write(
            &state,
            &journal::Journal {
                run_id,
                trigger: Trigger::Manual,
                scenarios: vec!["lnx.a.b".into()],
                done: vec!["lnx.a.b".into()],
                started_at: Utc::now(),
            },
        )
        .unwrap();
        let mut stored = finish(run_id);
        stored.finished_at = Utc::now() - chrono::Duration::minutes(5);
        svc.push_outbox(stored.clone()).unwrap();
        svc.recover_interrupted();
        let outbox = svc.load_outbox();
        assert_eq!(outbox.len(), 1);
        assert_eq!(
            outbox[0].finished_at, stored.finished_at,
            "stored report replaced"
        );
        assert!(journal::recover(&state).is_none(), "journal left behind");
        // Without a stored report the journal still yields an interrupted one.
        let other = Uuid::new_v4();
        journal::write(
            &state,
            &journal::Journal {
                run_id: other,
                trigger: Trigger::Manual,
                scenarios: vec!["lnx.a.b".into()],
                done: Vec::new(),
                started_at: Utc::now(),
            },
        )
        .unwrap();
        svc.recover_interrupted();
        assert!(svc.load_outbox().iter().any(|f| f.run_id == other));
        let _ = std::fs::remove_dir_all(state);
    }

    /// The crash journal goes only once the finish report is stored: a failed
    /// outbox write keeps the journal and the report (in memory, retried), and
    /// no new run starts meanwhile.
    #[tokio::test]
    async fn the_journal_stays_until_the_report_is_stored() {
        let state = std::env::temp_dir().join(format!("trapd-val-handover-{}", Uuid::new_v4()));
        let svc = test_service("http://127.0.0.1:9/runs".into(), state.clone());
        let run_id = Uuid::new_v4();
        let j = journal::Journal {
            run_id,
            trigger: Trigger::Manual,
            scenarios: vec!["lnx.a.b".into()],
            done: vec!["lnx.a.b".into()],
            started_at: Utc::now(),
        };
        journal::write(&state, &j).unwrap();
        // The outbox path is a non-empty directory: the rename into place fails.
        let blocker = svc.outbox_path();
        std::fs::create_dir_all(blocker.join("x")).unwrap();
        svc.hand_over(finish(run_id));
        assert_eq!(journal::recover(&state).map(|j| j.run_id), Some(run_id));
        assert_eq!(svc.lock_pending().len(), 1);
        svc.cfg.write().unwrap().validation = Some(cfg(86_400));
        let refused = svc.start(Uuid::new_v4(), Trigger::Manual, &[], None).await;
        assert!(matches!(refused, Err(Refusal::Busy)), "{refused:?}");
        // Still failing: kept.
        svc.retry_pending();
        assert_eq!(svc.lock_pending().len(), 1);
        // Disk usable again: stored, journal gone.
        std::fs::remove_dir_all(&blocker).unwrap();
        // While the retry waits to store it, the report still counts as
        // pending (a run started then would overwrite the journal).
        std::thread::scope(|scope| {
            let outbox = svc.lock_outbox();
            let retry = scope.spawn(|| svc.retry_pending());
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(
                svc.lock_pending().len(),
                1,
                "pending emptied during the retry"
            );
            drop(outbox);
            retry.join().unwrap();
        });
        assert!(svc.lock_pending().is_empty());
        assert_eq!(
            svc.load_outbox()
                .iter()
                .map(|f| f.run_id)
                .collect::<Vec<_>>(),
            vec![run_id]
        );
        assert!(journal::recover(&state).is_none());
        let _ = std::fs::remove_dir_all(state);
    }

    /// A report pushed while the outbox is delivering another one must not be
    /// lost when the delivery succeeds.
    #[tokio::test]
    async fn a_report_pushed_during_delivery_is_kept() {
        use tokio::io::AsyncWriteExt;
        let state = std::env::temp_dir().join(format!("trapd-val-outbox-{}", Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let svc = test_service(
            format!("http://{}/runs", listener.local_addr().unwrap()),
            state.clone(),
        );
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        svc.push_outbox(finish(first)).unwrap();

        let (in_flight_tx, in_flight_rx) = tokio::sync::oneshot::channel();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            // First request: hold the answer until the test pushed another
            // report, then accept it.
            let (mut sock, _) = listener.accept().await.unwrap();
            let body = read_request(&mut sock).await;
            in_flight_tx.send(body).unwrap();
            reply_rx.await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            // Second request (the pushed report): console unavailable.
            let (mut sock, _) = listener.accept().await.unwrap();
            let body = read_request(&mut sock).await;
            sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            body
        });
        let flusher = {
            let svc = Arc::clone(&svc);
            tokio::spawn(async move { svc.flush().await })
        };
        let sent: RunMessage = serde_json::from_slice(&in_flight_rx.await.unwrap()).unwrap();
        assert!(matches!(sent, RunMessage::Finish(f) if f.run_id == first));
        svc.push_outbox(finish(second)).unwrap();
        reply_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), flusher)
            .await
            .unwrap()
            .unwrap();
        let retried = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the pushed report was never sent")
            .unwrap();
        let retried: RunMessage = serde_json::from_slice(&retried).unwrap();
        assert!(matches!(retried, RunMessage::Finish(f) if f.run_id == second));
        let left: Vec<Uuid> = svc.load_outbox().iter().map(|f| f.run_id).collect();
        assert_eq!(left, vec![second], "delivered report removed, new one kept");
        let _ = std::fs::remove_dir_all(state);
    }

    #[test]
    fn runtime_triggers_spread_a_fleet_over_half_an_hour() {
        let now = Utc::now();
        let delays: Vec<u64> = (0..1000)
            .map(|i| runtime_trigger_delay(&format!("agent-{i}"), now).as_secs())
            .collect();
        assert!(delays.iter().all(|&d| d < 1800));
        // Spread, not clustered: every 5-minute bucket gets agents.
        for bucket in 0..6 {
            assert!(
                delays.iter().any(|&d| d / 300 == bucket),
                "bucket {bucket} empty"
            );
        }
        assert_eq!(
            runtime_trigger_delay("a", now),
            runtime_trigger_delay("a", now)
        );
    }

    #[test]
    fn startup_delay_settles_and_spreads_a_fleet() {
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 3, 0, 0).unwrap();
        let delays: Vec<u64> = (0..1000)
            .map(|i| startup_delay(&format!("agent-{i}"), now).as_secs())
            .collect();
        assert!(delays.iter().all(|d| (600..2400).contains(d)));
        // Spread over the half hour, not bunched: every 5-minute bucket used.
        let mut buckets = [0u32; 6];
        for d in &delays {
            buckets[((d - 600) / 300) as usize] += 1;
        }
        assert!(buckets.iter().all(|b| *b > 100), "{buckets:?}");
        // Deterministic per agent and day.
        assert_eq!(startup_delay("a", now), startup_delay("a", now));
    }
}
