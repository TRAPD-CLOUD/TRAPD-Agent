//! Windows agent runtime.
//!
//! Reuses the shared, platform-neutral building blocks — [`crate::paths`],
//! [`crate::enrollment`], [`crate::http`], [`crate::config`],
//! [`crate::pipeline`], [`crate::transport`], [`crate::heartbeat`],
//! [`crate::output`] — and wires them to the Windows collector set
//! ([`crate::collectors::windows`]). Online/offline semantics match the Linux
//! agent: no `TRAPD_BACKEND_URL` (or `TRAPD_OFFLINE=1`) means local-only
//! telemetry with every backend channel skipped.

use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use tracing::{error, info, warn};

use crate::collectors::system::SystemCollector;
use crate::collectors::windows::honeytokens::HoneytokenCollector;

use crate::collectors::windows::users::UserSessionCollector;
use crate::config::{self, AgentConfig, ConfigPuller};
use crate::heartbeat::Heartbeat;
use crate::output::OutputMode;
use crate::pipeline::{self, create_pipeline, Spool};
use crate::telemetry::rotating_log::{self, RotatingFile};
use crate::transport::Transport;
use crate::{env_truthy, load_or_create_device_id, paths};

// ── Tracing sinks ─────────────────────────────────────────────────────────────

pub fn init_tracing_stderr() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
}

/// A service has no console, so logs go to `<log_dir>\agent.log` (the NDJSON
/// event log is a separate file, written by [`crate::output`]). The file is
/// size-rotated so a long-running service cannot fill the disk.
pub fn init_tracing_file() {
    init_tracing_file_named("agent.log");
}

/// The guard service logs to its own file: two processes must not share one
/// rotating log.
pub fn init_tracing_file_named(name: &str) {
    // Lock down a pre-planted data tree before opening a log file in it, so a
    // log a standard user planted is deleted rather than adopted (F37/F41).
    paths::secure_data_tree();
    let path = paths::log_dir().join(name);
    let _ = std::fs::create_dir_all(paths::log_dir());
    let file = RotatingFile::open(
        &path,
        rotating_log::DEFAULT_MAX_BYTES,
        rotating_log::DEFAULT_KEEP,
    );
    match file {
        Ok(f) => {
            let writer = SharedFile(Arc::new(Mutex::new(f)));
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
                        .unwrap_or_else(|_| "info".into()),
                )
                .init();
        }
        // Nowhere to log *that* logging failed; fall back to (invisible)
        // stderr so `tracing` macros stay safe to call. Fatal service errors
        // still reach the Application event log.
        Err(_) => init_tracing_stderr(),
    }
}

#[derive(Clone)]
struct SharedFile(Arc<Mutex<RotatingFile>>);

impl std::io::Write for SharedFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut f) => f.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut f) => f.flush(),
            Err(_) => Ok(()),
        }
    }
}

// ── Environment file ──────────────────────────────────────────────────────────

/// Load `<config_dir>\agent.env` (KEY=VALUE lines, `#` comments) into the
/// process environment. On Linux systemd's `EnvironmentFile=` does this before
/// the agent starts; the SCM has no equivalent, so the agent reads the same
/// file format itself. Existing process/machine environment wins.
/// Apply `agent.env` and the MSI registry configuration to the process
/// environment.
///
/// `std::env::set_var` is not thread-safe against concurrent environment
/// reads. Call this exactly once, on the entry thread, **before** the Tokio
/// runtime (and any other thread that reads the environment) exists.
pub fn load_config_env() {
    load_env_file();
    load_msi_config();
}

fn load_env_file() {
    crate::paths::load_agent_env_file();
}

/// Drop `TRAPD_ENROLL_TOKEN=` lines from `agent.env` content. Returns the
/// scrubbed text, or `None` when there was nothing to remove.
fn scrub_enroll_token(contents: &str) -> Option<String> {
    let is_token = |line: &str| {
        line.trim()
            .split_once('=')
            .is_some_and(|(k, _)| k.trim() == "TRAPD_ENROLL_TOKEN")
    };
    if !contents.lines().any(is_token) {
        return None;
    }
    let mut out: String = contents
        .lines()
        .filter(|l| !is_token(l))
        .collect::<Vec<_>>()
        .join("\n");
    out.push('\n');
    Some(out)
}

/// A one-time token left in `agent.env` is a standing secret once credentials
/// exist. Rewrite the file without it (temp file + rename in the same, private
/// directory).
fn purge_env_file_enroll_token() {
    let path = paths::config_dir().join("agent.env");
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return;
    };
    let Some(scrubbed) = scrub_enroll_token(&contents) else {
        return;
    };
    let tmp = path.with_extension("env.tmp");
    let result = std::fs::write(&tmp, scrubbed).and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(error) = result {
        let _ = std::fs::remove_file(&tmp);
        warn!(%error, "could not remove the enrollment token from agent.env");
    }
}

/// Remove the MSI-staged enrollment token from HKLM once it is no longer
/// needed (credentials exist). A token left there is a standing secret and the
/// registry value would also be re-read on every start.
fn purge_staged_enroll_token() {
    use crate::collectors::windows::registry;
    use windows_sys::Win32::System::Registry::KEY_WOW64_64KEY;
    purge_env_file_enroll_token();
    if let Err(status) =
        registry::delete_value("SOFTWARE\\TRAPD\\Agent", "EnrollToken", KEY_WOW64_64KEY)
    {
        warn!(
            status,
            "could not delete the staged enrollment token from the registry"
        );
    }
}

fn load_msi_config() {
    use crate::collectors::windows::registry;
    use windows_sys::Win32::System::Registry::RRF_SUBKEY_WOW6464KEY;
    for (value_name, env_name) in [
        ("BackendUrl", "TRAPD_BACKEND_URL"),
        ("AllowSystemRoots", "TRAPD_TLS_ALLOW_SYSTEM_ROOTS"),
    ] {
        if std::env::var_os(env_name).is_none() {
            if let Some(value) =
                registry::string("SOFTWARE\\TRAPD\\Agent", value_name, RRF_SUBKEY_WOW6464KEY)
            {
                if !value.trim().is_empty() {
                    std::env::set_var(env_name, value);
                }
            }
        }
    }
    if std::env::var_os("TRAPD_OUTPUT").is_none() {
        std::env::set_var("TRAPD_OUTPUT", "file");
    }
}

// ── Runtime ───────────────────────────────────────────────────────────────────

async fn reconcile_pending_firewall_expiry() -> Vec<crate::prevention::winfirewall::ExpiredBlock> {
    match tokio::task::spawn_blocking(crate::prevention::winfirewall::expire_due_blocks).await {
        Ok(Ok(expired)) => {
            for block in &expired {
                info!(target = %block.target, "persistent firewall block expired");
            }
            expired
        }
        Ok(Err(error)) => {
            warn!(%error, "firewall expiry reconciliation failed; will retry");
            Vec::new()
        }
        Err(error) => {
            warn!(%error, "firewall expiry task failed; will retry");
            Vec::new()
        }
    }
}

/// Run the agent until `stop` fires (SCM stop/shutdown or Ctrl-C in console
/// mode) or the event pipeline closes.
///
/// `on_ready` runs once start-up is past the self-integrity check (the point
/// where the service may report `SERVICE_RUNNING`). Environment configuration
/// must already be loaded via [`load_config_env`].
pub(super) async fn run_agent(
    mut stop: tokio::sync::mpsc::Receiver<super::StopRequest>,
    suspend: tokio::sync::mpsc::Receiver<crate::heartbeat::suspend::Request>,
    on_ready: impl FnOnce(),
    as_service: bool,
) -> Result<()> {
    paths::init_state_dir();
    // Before anything below creates an event.
    crate::telemetry::identity::establish_boot_identity();
    crate::selfprotect::process_mitigation::apply();
    if as_service {
        crate::selfprotect::process_dacl::apply();
        crate::selfprotect::maintenance::prepare_requests_dir();
    }
    // Include startup recovery and pending enrollment in this process run.
    crate::heartbeat::lifecycle::begin_process();

    // Self-integrity, like the Linux agent: refuse to run a binary that no
    // longer matches its recorded digest (or whose signature fails). An MSI
    // installer resets the baseline in its transaction; startup never trusts
    // a self-reported version to excuse a hash mismatch.
    if let Err(e) = crate::selfprotect::binary_integrity::check() {
        error!("{e:#}");
        // One bounded, best-effort report (rate limited); else kept pending.
        crate::selfprotect::tamper_alert::report(&e).await;
        // Not transient: hold before reporting the failure, so the SCM recovery
        // policy cannot restart-loop every 10 s. A pending service accepts no
        // controls, so report the service as started first: the hold can last
        // 15 minutes and must stay interruptible by Stop and MSI maintenance.
        if let Some(hold) = crate::selfprotect::binary_integrity::hold_duration(&e) {
            on_ready();
            tokio::select! {
                _ = tokio::time::sleep(hold) => {}
                _ = stop.recv() => { crate::heartbeat::lifecycle::mark_clean_shutdown(); }
            }
        }
        return Err(e);
    }
    on_ready();
    // Pair with the guard service before anything that can wait (enrollment).
    crate::selfprotect::guard::agent_link::start(as_service);

    // Expired rules may be what prevents enrollment reaching the backend.
    // Recover before ANY backend request, including pending pairing.
    let mut startup_expired = reconcile_pending_firewall_expiry().await;

    let device_id = load_or_create_device_id()
        .await
        .context("Failed to load/create device_id")?;

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".to_string());

    // Online vs offline — same rules as the Linux agent.
    let backend_configured = std::env::var("TRAPD_BACKEND_URL")
        .map(|u| !u.trim().is_empty())
        .unwrap_or(false);
    let offline = env_truthy("TRAPD_OFFLINE") || !backend_configured;

    let mut backend_change = None;
    let (backend_url, agent_id, tokens) = if offline {
        if !backend_configured {
            warn!(
                "TRAPD_BACKEND_URL is not set — starting in OFFLINE mode. Telemetry is \
                 emitted locally only. Set TRAPD_BACKEND_URL in {}\\agent.env \
                 for a backend-connected agent.",
                paths::config_dir().display()
            );
        } else {
            warn!("TRAPD_OFFLINE set — backend communication disabled (telemetry is local only).");
        }
        (
            String::new(),
            device_id.clone(),
            crate::identity::SessionTokens::fixed(String::new()),
        )
    } else {
        let backend_url = crate::http::normalize_base_url(
            &std::env::var("TRAPD_BACKEND_URL").unwrap_or_default(),
        );
        // Pairing can wait for a person indefinitely. The SCM stop (service
        // stop, MSI upgrade/removal) must still be honoured during that wait,
        // otherwise Windows Installer's ServiceControl hangs on an unpaired
        // agent. Dropping the future cancels pairing and removes pairing.txt.
        let creds = {
            let enrollment = crate::enrollment::load_or_enroll(&backend_url, &device_id, &hostname);
            tokio::pin!(enrollment);
            let mut expiry_tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    creds = &mut enrollment => {
                        let creds = creds.context("Failed to obtain agent credentials")?;
                        purge_staged_enroll_token();
                        break creds;
                    }
                    _ = expiry_tick.tick() => { startup_expired.extend(reconcile_pending_firewall_expiry().await); },
                    _ = stop.recv() => {
                        info!("stop requested before enrollment completed");
                        crate::heartbeat::lifecycle::mark_clean_shutdown();
                        return Ok(());
                    }
                }
            }
        };
        backend_change = crate::selfprotect::backend_binding::check(
            crate::paths::state_dir(),
            crate::paths::config_dir(),
            &backend_url,
            &creds,
            &hostname,
        )
        .await;
        let tokens = crate::identity::SessionTokens::bootstrap(&backend_url, &creds);
        crate::selfprotect::journal::upload::start(&tokens, &backend_url, &creds.agent_id);
        // Envelope-v2 verifier, as in the Linux `main`: it must exist before the
        // command, config, update and maintenance consumers are built below, so
        // the heartbeat never advertises v2 while those still refuse it.
        crate::sigv2::init(&creds.agent_id, &creds.project_id);
        (backend_url, creds.agent_id.clone(), tokens)
    };

    let output_mode = OutputMode::from_env();

    info!(
        agent_id  = %agent_id,
        device_id = %device_id,
        hostname  = %hostname,
        offline   = offline,
        "TRAPD Agent started (windows)"
    );

    crate::trust::windows::start();
    crate::trust::init();
    crate::detection::sensor_policy::set_clock(|| {
        let now = crate::trust::now();
        (now.effective, now.uncertain)
    });
    let (persisted_config, config_cache_finding) = config::load_persisted_and_repair_cache()?;
    let agent_config: Arc<RwLock<AgentConfig>> = Arc::new(RwLock::new(persisted_config));
    // Pins from the last verified signed config apply before the first connection.
    if let Ok(cfg) = agent_config.read() {
        crate::selfprotect::network_guard::signed_pins::apply_signed_config(&cfg);
    }
    let spool = if offline {
        Spool::in_memory(pipeline::SPOOL_MAX_MEMORY)
    } else {
        Spool::durable(pipeline::spool_max_from_env())
    };
    let mut spool = spool;
    let spool_tamper = spool.take_integrity_finding();
    let ring_buffer: Arc<Mutex<Spool>> = Arc::new(Mutex::new(spool));
    let (tx, mut rx) = create_pipeline();
    let overflow = pipeline::overflow::enable(&tx);
    // The journal was altered while the agent was down (see `spool_seal`).
    if let Some(finding) = spool_tamper {
        pipeline::emit_startup_finding(
            &tx,
            &agent_id,
            &hostname,
            trapd_schema::Severity::High,
            finding,
        );
    }
    // agent_config.json diverged from the signed snapshot (already rewritten).
    if let Some(finding) = config_cache_finding {
        pipeline::emit_startup_finding(
            &tx,
            &agent_id,
            &hostname,
            trapd_schema::Severity::Low,
            finding,
        );
    }
    let mut handles = Vec::new();
    // Evidence the System log kept while the agent was not running, and a
    // tamper alert a previous failed start could not deliver.
    if offline {
        // The in-memory spool is never drained offline: local output is the record.
        crate::selfprotect::tamper_alert::handoff_pending_offline(
            paths::state_dir(),
            &agent_id,
            &hostname,
            &output_mode,
        )
        .await;
    } else if let Ok(mut spool) = ring_buffer.lock() {
        crate::selfprotect::tamper_alert::handoff_pending(
            paths::state_dir(),
            &agent_id,
            &hostname,
            &mut spool,
        );
        if let Some(change) = backend_change.take() {
            crate::selfprotect::backend_binding::commit(
                crate::paths::state_dir(),
                change,
                &mut spool,
            );
        }
    }
    crate::selfprotect::guard::agent_link::attach(tx.clone(), agent_id.clone(), hostname.clone());
    // A start after a kill/crash/power loss is worth one low-severity signal.
    // An SCM stop, a host shutdown/preshutdown and an update restart all end in
    // an orderly stop (`mark_clean_shutdown`) and so never reach this.
    if let Some(finding) = crate::heartbeat::lifecycle::unclean_shutdown_finding(
        crate::heartbeat::lifecycle::begin_process().previous_shutdown(),
    ) {
        pipeline::emit_startup_finding(
            &tx,
            &agent_id,
            &hostname,
            trapd_schema::Severity::Low,
            finding,
        );
    }
    tokio::spawn(crate::selfprotect::restart_forensics::run(
        tx.clone(),
        agent_id.clone(),
        hostname.clone(),
        offline,
    ));
    crate::selfprotect::posture::spawn(tx.clone(), agent_id.clone(), hostname.clone());
    // Service/registry ACL guard (WP2/WP3): checks and re-asserts at start, then
    // watches. Only the SYSTEM service can apply the ACLs; a console run skips it.
    if as_service {
        tokio::spawn(crate::selfprotect::acl_guard::run(
            tx.clone(),
            agent_id.clone(),
            hostname.clone(),
        ));
    }
    let startup_audit =
        crate::prevention::audit::AuditEmitter::new(tx.clone(), agent_id.clone(), hostname.clone());
    for expired in startup_expired {
        startup_audit.emit(
            crate::schema::EventAction::IpUnblocked,
            crate::schema::Severity::Info,
            "ip_unblock",
            expired.target,
            true,
            "TTL expired during startup",
            None,
            Some(expired.command_id),
            serde_json::Value::Null,
        );
    }

    // ── Prevention subsystem (active response) ────────────────────────────────
    // Same runtime as the Linux agent: signed command channel, IoC enforcement
    // and policy-driven auto-response. It needs the backend, so it is skipped
    // offline; every action is gated on the live `prevention_enabled` flag.
    let reconcile_signal = Arc::new(tokio::sync::Notify::new());
    let prev_event_tx = if offline {
        info!("Prevention subsystem disabled (offline mode)");
        None
    } else {
        crate::prevention::runtime::bootstrap(
            &backend_url,
            &agent_id,
            Arc::clone(&tokens),
            &hostname,
            tx.clone(),
            Arc::clone(&agent_config),
            reconcile_signal,
        )
        .await
    };

    // Offline mode and policy-start failures must not turn a finite block
    // into a permanent one. Online prevention owns its own audited reconciler.
    if prev_event_tx.is_none() {
        let audit = crate::prevention::audit::AuditEmitter::new(
            tx.clone(),
            agent_id.clone(),
            hostname.clone(),
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                ticker.tick().await;
                for expired in reconcile_pending_firewall_expiry().await {
                    audit.emit(
                        crate::schema::EventAction::IpUnblocked,
                        crate::schema::Severity::Info,
                        "ip_unblock",
                        expired.target,
                        true,
                        "TTL expired",
                        None,
                        Some(expired.command_id),
                        serde_json::Value::Null,
                    );
                }
            }
        }));
    }

    // Each sensor and fallback has an independent failure domain and backoff.
    macro_rules! spawn_collector {
        ($collector:expr) => {{
            handles.push(tokio::spawn(crate::collectors::supervisor::supervise(
                $collector,
                tx.clone(),
                agent_id.clone(),
                hostname.clone(),
                crate::collectors::supervisor::RestartPolicy::default(),
                true,
            )));
        }};
    }
    spawn_collector!(SystemCollector::new());
    spawn_collector!(crate::collectors::windows::process::ProcessCollector::new());
    spawn_collector!(crate::collectors::windows::network::NetworkCollector);
    spawn_collector!(
        crate::collectors::windows::sensor_supervisor::SensorSupervisor::new(Arc::clone(
            &agent_config
        ))
    );
    // Runtime self-protection: periodic binary recheck and a health watchdog
    // over the liveness beats (consumer, event log, ETW).
    spawn_collector!(crate::selfprotect::runtime_guard::BinaryIntegrityMonitor);
    spawn_collector!(crate::selfprotect::process_integrity::ProcessIntegrityMonitor::new());
    // L4: WFP/firewall blocks, hosts/proxy/NRPT redirects, TLS pin mismatches.
    spawn_collector!(crate::selfprotect::network_guard::NetworkGuard::new(
        &backend_url
    ));
    handles.push(tokio::spawn(
        crate::selfprotect::runtime_guard::run_health_watchdog(),
    ));
    spawn_collector!(UserSessionCollector::new());
    spawn_collector!(crate::collectors::windows::device::DeviceCollector::new(
        Arc::clone(&agent_config)
    ));
    spawn_collector!(
        crate::collectors::windows::eventlog::EventLogCollector::new(
            Arc::clone(&agent_config),
            !offline
        )
    );
    spawn_collector!(
        crate::collectors::windows::filesystem::FilesystemCollector::new(Arc::clone(&agent_config))
    );
    // Honeytoken sentinel: decoy files (ReadDirectoryChangesW) + registry decoys
    // (RegNotifyChangeKeyValue), driven by the signed-config deception policy.
    spawn_collector!(HoneytokenCollector::new(Arc::clone(&agent_config)));
    // Generic log collector: IIS / http.sys and the web servers and databases
    // that run on Windows. Windows' own event logs have their own collector.
    spawn_collector!(crate::collectors::logs::LogCollector::new(Arc::clone(
        &agent_config
    )));
    // Periodic process-memory sweep (injection), gated by `memory_scan_enabled`.
    spawn_collector!(crate::collectors::windows::memscan::MemScanCollector::new(
        Arc::clone(&agent_config)
    ));

    // Registry persistence watcher (Run keys, services, IFEO, Winlogon, ...).
    spawn_collector!(crate::collectors::windows::regwatch::RegistryWatchCollector::new(!offline));

    // Weak: the liveness echo must not keep the pipeline open at shutdown.
    let echo_tx = tx.downgrade();
    drop(tx);

    crate::selfprotect::local_log::init_policy(Arc::clone(&agent_config));
    if let Ok(cfg) = agent_config.read() {
        crate::deception::activity::set_enabled(cfg.deception_activity_learning_enabled);
        crate::detection::sensor_policy::set_rule_modes(&cfg.rule_modes);
        crate::detection::sensor_policy::set_suppressions(
            &cfg.detection_suppressions,
            crate::config::applied_revision().as_deref(),
        );
    }

    // SIEM forwarder — same best-effort export path as the Linux agent.
    let siem = {
        let cfg = agent_config.read().ok();
        let fwd = cfg
            .map(|c| crate::output::siem::SiemForwarder::from_config(&c, env!("CARGO_PKG_VERSION")))
            .unwrap_or_else(|| {
                crate::output::siem::SiemForwarder::from_config(
                    &AgentConfig::default(),
                    env!("CARGO_PKG_VERSION"),
                )
            });
        if fwd.is_active() {
            info!("SIEM forwarding active");
        }
        fwd
    };

    let buf_for_consumer = Arc::clone(&ring_buffer);
    let mirror = if offline {
        output_mode
    } else {
        output_mode.buffered()
    };
    let mode = mirror.clone();
    let prev_tx = prev_event_tx.clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
    crate::telemetry::liveness::expect("pipeline_consumer", std::time::Duration::from_secs(180));
    let overflow_for_consumer = Arc::clone(&overflow);
    let mut consumer = tokio::spawn(async move {
        let overflow = overflow_for_consumer;
        let mut checkpoints = crate::detection::CheckpointTracker::default();
        let mut shutting_down = false;
        let mut batch = Vec::with_capacity(crate::pipeline::MAX_BATCH);
        // ETW/poller and the event log both report a process start; merge
        // them into one `process.create` before anything else sees them.
        let mut merger = crate::pipeline::process_merge::ProcessCreateMerger::new();
        // A console run beside the service must not take the service's file.
        if !offline {
            merger.restore(
                crate::pipeline::process_merge::take_reported(crate::paths::state_dir()),
                std::time::Instant::now(),
            );
        }
        // Service and task starts get the registration that caused them.
        let mut logical = crate::pipeline::logical_parent::LogicalParents::new();
        loop {
            // Idle wake-ups come from `flush_tick` (30 s), so a missing beat
            // means the consumer is stuck inside event handling.
            crate::telemetry::liveness::beat("pipeline_consumer");
            let held_until = merger.next_deadline().map(tokio::time::Instant::from_std);
            tokio::select! {
                _ = &mut shutdown_rx, if !shutting_down => {
                    rx.close();
                    shutting_down = true;
                }
                _ = async { tokio::time::sleep_until(held_until.unwrap()).await }, if held_until.is_some() => {
                    let mut due = merger.flush_due(std::time::Instant::now());
                    logical.annotate(&mut due);
                    if !due.is_empty() {
                        crate::consume_batch_with(
                            due,
                            &mut checkpoints,
                            prev_tx.as_ref(),
                            &mode,
                            &buf_for_consumer,
                            &siem,
                            crate::PreventionTee::ExceptProcessCreate,
                        )
                        .await;
                    }
                }
                more = crate::pipeline::next_batch_with(&mut rx, Some(&overflow), &mut batch) => {
                    if !more {
                        let mut rest = merger.flush_all(std::time::Instant::now());
                        logical.annotate(&mut rest);
                        if !rest.is_empty() {
                            crate::consume_batch_with(
                                rest,
                                &mut checkpoints,
                                prev_tx.as_ref(),
                                &mode,
                                &buf_for_consumer,
                                &siem,
                                crate::PreventionTee::ExceptProcessCreate,
                            )
                            .await;
                        }
                        break merger.reported();
                    }
                    // Prevention gets every live create now; the merger
                    // only shapes the telemetry sent upstream.
                    crate::tee_process_creates(&batch, prev_tx.as_ref());
                    use crate::pipeline::process_merge::{AUDIT_GRACE, ETW_GRACE};
                    let etw = crate::telemetry::coverage::snapshot().etw_process_active();
                    merger.hold_audit_for(if etw { ETW_GRACE } else { AUDIT_GRACE });
                    let mut ready = merger.process(
                        std::mem::take(&mut batch),
                        std::time::Instant::now(),
                    );
                    if merger.take_audit_wanted() {
                        crate::pipeline::process_merge::audit_wanted().notify_one();
                    }
                    logical.annotate(&mut ready);
                    crate::consume_batch_with(
                        ready,
                        &mut checkpoints,
                        prev_tx.as_ref(),
                        &mode,
                        &buf_for_consumer,
                        &siem,
                        crate::PreventionTee::ExceptProcessCreate,
                    )
                    .await;
                }
            }
        }
    });

    handles.push(tokio::spawn(
        crate::telemetry::snapshot::publish_periodically(
            offline,
            Some(crate::deception::activity::persist),
        ),
    ));

    let inventory = crate::inventory::InventoryReporter::new(
        &backend_url,
        agent_id.clone(),
        device_id.clone(),
        Arc::clone(&tokens),
        hostname.clone(),
        offline,
        Arc::clone(&agent_config),
    )?;
    handles.push(tokio::spawn(async move { inventory.run().await }));

    // How the agent ends is reported from here (see `selfprotect::stop`).
    let mut stop_announcer = crate::selfprotect::stop::StopAnnouncer::new(
        agent_id.clone(),
        hostname.clone(),
        Arc::clone(&ring_buffer),
    );

    // Backend access for reporting a consumed maintenance token before exit.
    let mut maintenance_report: Option<(String, String, Arc<crate::identity::SessionTokens>)> =
        None;
    if !offline {
        maintenance_report = Some((backend_url.clone(), agent_id.clone(), Arc::clone(&tokens)));
        let transport = Transport::new(
            Arc::clone(&ring_buffer),
            backend_url.clone(),
            Arc::clone(&tokens),
        )?;
        handles.push(tokio::spawn(async move { transport.run().await }));

        let config_puller = ConfigPuller::new(
            Arc::clone(&agent_config),
            &backend_url,
            &agent_id,
            Arc::clone(&tokens),
        )?
        .with_apply_hook(Arc::new(move |cfg: &AgentConfig| {
            crate::selfprotect::network_guard::signed_pins::apply_signed_config(cfg);
            crate::deception::activity::set_enabled(cfg.deception_activity_learning_enabled);
            crate::detection::sensor_policy::set_rule_modes(&cfg.rule_modes);
            crate::detection::sensor_policy::set_suppressions(
                &cfg.detection_suppressions,
                crate::config::applied_revision().as_deref(),
            );
        }));
        handles.push(tokio::spawn(async move { config_puller.run().await }));

        let heartbeat = Heartbeat::new(
            &backend_url,
            agent_id.clone(),
            Arc::clone(&tokens),
            hostname.clone(),
            Arc::clone(&agent_config),
        )?
        .with_liveness_echo(echo_tx);
        handles.push(tokio::spawn(async move { heartbeat.run().await }));
        let suspend_beat = Arc::new(Heartbeat::new(
            &backend_url,
            agent_id.clone(),
            Arc::clone(&tokens),
            hostname.clone(),
            Arc::clone(&agent_config),
        )?);
        handles.push(tokio::spawn(crate::heartbeat::suspend::serve(
            suspend,
            move || {
                let beat = Arc::clone(&suspend_beat);
                async move { beat.send_host_shutdown().await }
            },
        )));
        stop_announcer = stop_announcer.with_backend(
            Transport::new(
                Arc::clone(&ring_buffer),
                backend_url.clone(),
                Arc::clone(&tokens),
            )?,
            Heartbeat::new(
                &backend_url,
                agent_id.clone(),
                Arc::clone(&tokens),
                hostname.clone(),
                Arc::clone(&agent_config),
            )?,
        );

        // Report maintenance-token uses the CLI could not send (offline host).
        crate::selfprotect::maintenance::spawn_pending_report(
            backend_url.clone(),
            agent_id.clone(),
            tokens.clone(),
        );

        // Signed self-update. Opt-in by key provisioning: without the pinned
        // release and command keys no update can be verified, so it is not started.
        match crate::update::Updater::new(&backend_url, agent_id.clone(), tokens) {
            Ok(updater) => handles.push(tokio::spawn(async move { updater.run().await })),
            Err(e) => info!(error = %e, "Self-update disabled"),
        }
    }

    let mut stop_request = None;
    let mut reported = Vec::new();
    let consumer_finished = tokio::select! {
        request = stop.recv() => {
            info!(?request, "Stop requested, shutting down");
            crate::collectors::windows::etw::deliver_pending().await;
            for handle in &handles {
                handle.abort();
            }
            stop_request = request;
            false
        }
        done = &mut consumer => {
            info!("Consumer task exited");
            reported = done.unwrap_or_default();
            true
        }
    };

    for handle in &handles {
        handle.abort();
    }
    // Report the stop before the (slower) drain: bounded to a few seconds, well
    // inside the SCM wait hint, and never fatal.
    if let Some(request) = stop_request {
        // A token the service just claimed must reach the backend before the
        // stop notice does, so the backend can correlate the two. Bounded.
        if request.source == crate::selfprotect::stop::StopSource::MaintenanceToken {
            if let Some((url, id, tokens)) = &maintenance_report {
                let _ = tokio::time::timeout(
                    crate::selfprotect::stop::STOP_FLUSH_BUDGET,
                    crate::selfprotect::maintenance::report_pending(url, id, tokens),
                )
                .await;
            }
        }
        // A token the service claimed itself authorizes this stop directly
        // (no marker file); everything else goes through the marker check.
        let authorization = request
            .claimed_token_nonce
            .as_deref()
            .filter(|_| request.source == crate::selfprotect::stop::StopSource::MaintenanceToken)
            .and_then(|nonce| {
                crate::selfprotect::stop_marker::StopMarker::for_claimed_token(
                    nonce,
                    chrono::Utc::now().timestamp(),
                )
            });
        stop_announcer
            .announce_authorized(request.kind, request.source, authorization)
            .await;
    }
    // Close the receiver, reject further sends and drain already received
    // events before checkpointing, even if native monitor threads hold senders.
    let _ = shutdown_tx.send(());
    if !consumer_finished {
        match tokio::time::timeout(std::time::Duration::from_secs(10), &mut consumer).await {
            Ok(done) => reported = done.unwrap_or_default(),
            Err(_) => {
                consumer.abort();
                crate::telemetry::metrics::metrics()
                    .event_dropped(crate::telemetry::DropReason::InternalError);
                warn!("event consumer did not drain before shutdown deadline");
            }
        }
    }
    mirror.drain().await;
    // Under load events can still wait; they were accepted, so keep them.
    let waiting = crate::observe_batch(
        overflow.take_all(),
        &mut crate::detection::CheckpointTracker::default(),
        None,
        crate::PreventionTee::All,
    );
    if let Ok(mut spool) = ring_buffer.lock() {
        for event in waiting.fresh {
            let _ = spool.push(event);
        }
        spool.checkpoint();
    }
    // Only now: a second report is dropped for these, so they must be kept.
    if !offline {
        crate::pipeline::process_merge::store_reported(crate::paths::state_dir(), &reported);
    }
    crate::heartbeat::lifecycle::mark_clean_shutdown();
    info!("Shutdown complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::scrub_enroll_token;

    #[test]
    fn enroll_token_line_is_removed_and_the_rest_kept() {
        let input = "# c\nRUST_LOG=info\n TRAPD_ENROLL_TOKEN = abc\nTRAPD_BACKEND_URL=https://x\n";
        let out = scrub_enroll_token(input).unwrap();
        assert_eq!(out, "# c\nRUST_LOG=info\nTRAPD_BACKEND_URL=https://x\n");
        assert!(!out.contains("abc"));
    }

    #[test]
    fn nothing_to_scrub_returns_none() {
        assert!(scrub_enroll_token("RUST_LOG=info\n# TRAPD_ENROLL_TOKEN=x\n").is_none());
    }
}
