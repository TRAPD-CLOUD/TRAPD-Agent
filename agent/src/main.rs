#[cfg(target_os = "linux")]
use std::sync::RwLock;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tracing::{error, info, warn};
use uuid::Uuid;

mod audit_baseline;
mod collectors;
mod config;
mod deception;
use trapd_detection as detection;
mod detection_host;
mod enrollment;
mod forensics;
mod heartbeat;
mod http;
mod identity;
mod inventory;
mod output;
use trapd_platform::paths;
mod pipeline;
mod prevention;
#[cfg(target_os = "linux")]
mod rootkit;
use trapd_schema as schema;

/// Shadow-rule matches written to the local log per rule and heartbeat
/// interval, so a false-positive review can see what matched.
const SHADOW_LOG_PER_RULE: u64 = 5;
mod selfprotect;
mod sigv2;
mod telemetry;
mod transport;
mod trapdctl;
mod trust;
mod update;
mod validation;
#[cfg(windows)]
use trapd_platform::winacl;
#[cfg(windows)]
mod winsvc;

#[cfg(target_os = "linux")]
use collectors::linux::{
    agent_protect::AgentProtectCollector, authlog::AuthLogCollector, ebpf_exec::EbpfExecCollector,
    ebpf_syscalls::EbpfSyscallCollector, filesystem::FilesystemCollector,
    network::NetworkCollector, process::ProcessCollector, rootkit::RootkitCollector,
};
// Only consumed by the Linux `async fn main`; the Windows runtime (winsvc::run)
// imports these itself, so gate them to avoid an unused-import warning there.
#[cfg(target_os = "linux")]
use collectors::logs::LogCollector;
#[cfg(target_os = "linux")]
use collectors::system::SystemCollector;
#[cfg(target_os = "linux")]
use collectors::Collector;
#[cfg(target_os = "linux")]
use config::{AgentConfig, ConfigPuller};
#[cfg(target_os = "linux")]
use heartbeat::Heartbeat;
use output::{write_events, OutputMode};
#[cfg(target_os = "linux")]
use pipeline::create_pipeline;
use pipeline::Spool;
#[cfg(target_os = "linux")]
use transport::Transport;

/// Windows entry point: CLI verbs (`install` / `uninstall` / `run`) plus the
/// Service Control Manager dispatch path live in [`winsvc`]; the shared
/// telemetry pipeline (enrollment, heartbeat, collectors, transport) is reused
/// from the same modules the Linux agent uses.
#[cfg(windows)]
fn main() -> Result<()> {
    validate_arguments(std::env::args_os())?;
    if let Some(args) = trapdctl::requested(std::env::args()) {
        std::process::exit(trapdctl::run(&args));
    }
    // One-shot toast helper in the user's session: runs none of the agent.
    if std::env::args().nth(1).as_deref() == Some(prevention::usernotify::NOTIFY_FLAG) {
        return prevention::usernotify::run_helper(std::env::args().nth(2).as_deref());
    }
    detection_host::initialize();
    // reqwest has no bundled provider: install aws-lc-rs before any client.
    http::install_default_provider();
    winsvc::entry()
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<()> {
    validate_arguments(std::env::args_os())?;
    // `trapdctl …` or `trapd-agent ctl …`: the administrator's local tool. Runs
    // none of the agent and opens no network connection.
    if let Some(args) = trapdctl::requested(std::env::args()) {
        std::process::exit(trapdctl::run(&args));
    }
    detection_host::initialize();
    // reqwest has no bundled provider: install aws-lc-rs before any client.
    http::install_default_provider();
    if let Some(monitored_pid) = selfprotect::watchdog::detect() {
        selfprotect::watchdog::run_watchdog(monitored_pid);
    }

    let subcommand = std::env::args().nth(1);
    let subcommand = subcommand.as_deref();
    if subcommand == Some("--version") {
        println!("trapd-agent v{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // Before anything that can take time: the sleep hook's SIGUSR2 would
    // otherwise terminate the agent (default action).
    let (suspend, suspend_requests) = heartbeat::suspend::channel();
    heartbeat::suspend::install_sleep_signal(suspend);
    // SIGHUP / SIGUSR1 would otherwise end the agent (and the guard) cleanly.
    #[cfg(unix)]
    selfprotect::signals::install_ignore_handlers();

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    // `trapd-agent guard` — the second service of the guard pair (`trapd-guard`):
    // watches the agent and restarts it; holds no backend credentials.
    if subcommand == Some("guard") {
        paths::init_state_dir()?;
        return selfprotect::guard::run::run_until_signal().await;
    }

    // `trapd-agent trust-helper` — root service behind `trapd-trust.socket`,
    // the only writer of the policy trust record. It reads the agent's state
    // directory but never prepares or changes it.
    if subcommand == Some("trust-helper") {
        return trust::helper::run();
    }

    // `trapd-agent --apply-update` — helper started by the root-owned
    // `trapd-agent-update.service`; applies (or rolls back) a staged update.
    // The service itself cannot write its own binary (`ProtectSystem=strict`).
    if subcommand == Some("--apply-update") {
        paths::init_state_dir()?;
        return update::run_apply_helper();
    }

    // `trapd-agent --repair-units` — transient root unit started by the apply
    // helper when the installed systemd units are older than this binary.
    #[cfg(target_os = "linux")]
    if subcommand == Some("--repair-units") {
        return update::units::run_repair_cli();
    }

    // `trapd-agent uninstall` — remove every host artifact the agent planted.
    // On Windows that is the honeytoken decoy files + the registry decoys;
    // Linux honeytokens are deployed/revoked over the signed command channel,
    // so there is nothing to clean up locally.
    if subcommand == Some("uninstall") {
        #[cfg(target_os = "windows")]
        {
            paths::init_state_dir()?;
            collectors::windows::honeytokens::uninstall();
            crate::deception::activity::ActivityStore::purge(
                &crate::deception::activity::state_path(),
            );
            info!("Uninstall cleanup complete (honeytoken files + registry decoys + activity profile removed)");
        }
        #[cfg(not(target_os = "windows"))]
        info!("Uninstall: no local honeytoken artifacts on this platform — nothing to do");
        return Ok(());
    }

    // `trapd-agent validation list|run --offline`: the validation catalog and
    // an offline run of its scenarios (no backend, no marking).
    if subcommand == Some("validation") {
        return validation::cli::run(&subcommand_args());
    }
    // `trapd-agent perf-sysctl <apply|revert>`, run by the package scripts:
    // lowers Ubuntu's perf_event_paranoid=4 to 3 so the unit's CAP_PERFMON
    // can attach eBPF tracepoints, and restores it on removal (issue #216).
    if subcommand == Some("perf-sysctl") {
        #[cfg(target_os = "linux")]
        {
            return collectors::linux::perf_sysctl::run(&subcommand_args());
        }
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("perf-sysctl is Linux only");
    }

    // `trapd-agent stop-marker upgrade`, run by the deb's postinst right before
    // it restarts the service for a package upgrade (#392): the restart is then
    // claimed as a planned upgrade, which the backend verifies against the
    // version the agent comes back with.
    #[cfg(unix)]
    if subcommand == Some("stop-marker") {
        paths::load_agent_env_file();
        paths::init_state_dir()?;
        return selfprotect::maintenance::run_stop_marker(&subcommand_args());
    }

    // `trapd-agent uninstall-gate [--token-file <path>]`, run by the deb's
    // prerm before the service is stopped for a removal: a failure (non-zero
    // exit) aborts the removal. Same gate as the Windows MSI action.
    if subcommand == Some("uninstall-gate") {
        paths::load_agent_env_file();
        paths::init_state_dir()?;
        return selfprotect::maintenance::run_uninstall_gate(&subcommand_args())
            .inspect_err(|e| error!("uninstall refused: {e:#}"));
    }

    // `trapd-agent maintenance --purpose stop --token-file <path>` — sanctioned
    // stop authorised by a signed, single-use maintenance token (file input only).
    if subcommand == Some("maintenance") {
        // Same identity and state dir as the service: systemd loads agent.env
        // via EnvironmentFile, a shell does not. Load it before the (cached)
        // state dir is resolved.
        paths::load_agent_env_file();
        paths::init_state_dir()?;
        return selfprotect::maintenance::run_cli(&subcommand_args(), || {
            let status = std::process::Command::new("systemctl")
                .args(["stop", "trapd-agent"])
                .status()
                .context("run systemctl")?;
            anyhow::ensure!(status.success(), "systemctl stop failed ({status})");
            Ok(())
        });
    }

    // `trapd-agent diagnostics telemetry` — report on the running agent's
    // pipeline. Read-only and side-effect free, so it must run before any of
    // the start-up work below (which would fight the live agent for the state
    // directory).
    if subcommand == Some("diagnostics") {
        paths::init_state_dir()?;
        let topic = std::env::args().nth(2);
        return match topic.as_deref() {
            Some("telemetry") => {
                print!("{}", telemetry::diagnostics::run());
                Ok(())
            }
            // Runs one cross-view sweep in this process and reports the
            // views as well as the findings, so an operator can see whether
            // each interface actually answered before trusting a clean
            // result. Read-only: it leaves the agent's baselines alone.
            #[cfg(target_os = "linux")]
            Some("rootkit") => {
                print!("{}", rootkit::diagnostics());
                Ok(())
            }
            other => {
                eprintln!(
                    "unknown diagnostics topic {:?}\n\nusage: trapd-agent diagnostics <telemetry|rootkit>",
                    other.unwrap_or("(none)")
                );
                std::process::exit(2);
            }
        };
    }

    paths::init_state_dir()?;
    selfprotect::kernel_hardening::audit();
    selfprotect::process_integrity::linux::harden();

    // Before the first event, which may be the tamper report below.
    trust::init();

    if let Err(e) = selfprotect::binary_integrity::check() {
        error!("{e:#}");
        // One bounded, best-effort report (rate limited); else kept pending.
        selfprotect::tamper_alert::report(&e).await;
        // Not transient: hold before exiting so Restart=always cannot spin.
        if let Some(hold) = selfprotect::binary_integrity::hold_duration(&e) {
            tokio::time::sleep(hold).await;
        }
        anyhow::bail!("{e}");
    }

    selfprotect::watchdog::spawn_detached();

    // Pair with the guard service before enrollment: pairing can wait for a
    // human, and the guard must see pings in the meantime.
    selfprotect::guard::agent_link::start(true);
    // Enrollment can wait indefinitely; claim the run before credentials exist.
    heartbeat::lifecycle::begin_process();

    let device_id = load_or_create_device_id()
        .await
        .context("Failed to load/create device_id")?;

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".to_string());

    // ── Online vs offline ────────────────────────────────────────────────────
    // Offline/test mode lets the agent run on any Linux box with no backend:
    // telemetry is emitted locally (stdout/file) and all backend channels
    // (enrollment, ingest, heartbeat, config-pull, command-pull) are skipped.
    // Enabled explicitly with TRAPD_OFFLINE=1, or implicitly when no backend
    // URL is configured (so a bare `trapd-agent` run just works for testing).
    let backend_configured = std::env::var("TRAPD_BACKEND_URL").is_ok_and(|u| !u.trim().is_empty());
    let offline = env_truthy("TRAPD_OFFLINE") || !backend_configured;

    let mut backend_change = None;
    let (backend_url, agent_id, tokens, project_id) = if offline {
        if !backend_configured {
            warn!(
                "TRAPD_BACKEND_URL is not set — starting in OFFLINE mode. Telemetry is \
                 emitted locally only. Set TRAPD_BACKEND_URL in {}/agent.env \
                 for a backend-connected agent.",
                paths::config_dir().display()
            );
        } else {
            warn!("TRAPD_OFFLINE set — backend communication disabled (telemetry is local only).");
        }
        (
            String::new(),
            device_id.clone(),
            identity::SessionTokens::fixed(String::new()),
            "offline".to_string(),
        )
    } else {
        let backend_url =
            http::normalize_base_url(&std::env::var("TRAPD_BACKEND_URL").unwrap_or_default());
        let creds = tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => {
                info!("Received SIGINT during enrollment, shutting down");
                heartbeat::lifecycle::mark_clean_shutdown();
                return Ok(());
            }
            _ = terminate_signal() => {
                info!("Received SIGTERM during enrollment, shutting down");
                heartbeat::lifecycle::mark_clean_shutdown();
                return Ok(());
            }
            result = enrollment::load_or_enroll(&backend_url, &device_id, &hostname) => {
                result.context("Failed to obtain agent credentials")?
            }
        };
        backend_change = selfprotect::backend_binding::check(
            paths::state_dir(),
            paths::config_dir(),
            &backend_url,
            &creds,
            &hostname,
        )
        .await;
        let agent_id = creds.agent_id.clone();
        let tokens = identity::SessionTokens::bootstrap(&backend_url, &creds);
        selfprotect::journal::upload::start(&tokens, &backend_url, &creds.agent_id);
        let project_id = creds.project_id.clone();
        // Envelope-v2 verifier (signature policy, pinned keys, scope); used by
        // the command, config, update and maintenance channels next to v1.
        sigv2::init(&agent_id, &project_id);
        (backend_url, agent_id, tokens, project_id)
    };

    let output_mode = OutputMode::from_env();
    let output_label = match output_mode {
        OutputMode::Stdout => "stdout",
        OutputMode::File => "file",
        OutputMode::Off => "off",
        OutputMode::Buffered(_) => "buffered",
    };

    info!(
        agent_id   = %agent_id,
        device_id  = %device_id,
        hostname   = %hostname,
        project_id = %project_id,
        offline    = offline,
        output     = %output_label,
        "TRAPD Agent started"
    );

    trust::init();
    detection::sensor_policy::set_clock(|| {
        let now = trust::now();
        (now.effective, now.uncertain)
    });

    // Start from the last verified config on disk (defaults on first run), so a
    // restart keeps the real configuration even though the signed-config channel
    // re-serves it with an already-accepted (and thus replay-rejected) issued_at.
    let (persisted_config, config_cache_finding) = config::load_persisted_and_repair_cache()?;
    let agent_config: Arc<RwLock<AgentConfig>> = Arc::new(RwLock::new(persisted_config));
    // Pins from the last verified signed config apply before the first connection.
    if let Ok(cfg) = agent_config.read() {
        selfprotect::network_guard::signed_pins::apply_signed_config(&cfg);
    }
    #[cfg(windows)]
    selfprotect::local_log::init_policy(Arc::clone(&agent_config));
    if let Ok(cfg) = agent_config.read() {
        apply_runtime_policy(&cfg);
    }
    // Backend outbox. Online it is disk-backed (survives crash/restart, replays
    // on the next run); offline it is purely in-memory (the NDJSON output is the
    // system of record).
    let spool = if offline {
        Spool::in_memory(pipeline::SPOOL_MAX_MEMORY)
    } else {
        Spool::durable(pipeline::spool_max_from_env())
    };
    if spool.is_degraded() {
        warn!("spool has no durable backing — unacknowledged events will not survive a restart");
    }
    let mut spool = spool;
    let spool_tamper = spool.take_integrity_finding();
    let ring_buffer: Arc<Mutex<Spool>> = Arc::new(Mutex::new(spool));
    let (tx, mut rx) = create_pipeline();
    let overflow = pipeline::overflow::enable(&tx);
    // The journal was altered while the agent was down (see `spool_seal`).
    if let Some(finding) = spool_tamper {
        pipeline::emit_startup_finding(&tx, &agent_id, &hostname, schema::Severity::High, finding);
    }
    let mut handles = Vec::new();

    // A tamper alert a previous failed start could not deliver.
    if offline {
        // The in-memory spool is never drained offline: local output is the record.
        selfprotect::tamper_alert::handoff_pending_offline(
            paths::state_dir(),
            &agent_id,
            &hostname,
            &output_mode,
        )
        .await;
    } else if let Ok(mut spool) = ring_buffer.lock() {
        selfprotect::tamper_alert::handoff_pending(
            paths::state_dir(),
            &agent_id,
            &hostname,
            &mut spool,
        );
        if let Some(change) = backend_change.take() {
            selfprotect::backend_binding::commit(paths::state_dir(), change, &mut spool);
        }
    }

    // What the guard (or this process, about the guard) recorded while no agent
    // was shipping events; later ones are picked up by the link itself.
    selfprotect::guard::agent_link::attach(tx.clone(), agent_id.clone(), hostname.clone());

    // Recoveries an administrator ran with `trapdctl`, also while no agent ran.
    #[cfg(target_os = "linux")]
    trust::recovery::spawn_reporter(tx.clone(), agent_id.clone(), hostname.clone());

    // agent_config.json diverged from the signed snapshot (already rewritten).
    if let Some(finding) = config_cache_finding {
        pipeline::emit_startup_finding(&tx, &agent_id, &hostname, schema::Severity::Low, finding);
    }

    // A start after a kill/crash/power loss is worth one low-severity signal.
    if let Some(finding) = heartbeat::lifecycle::unclean_shutdown_finding(
        heartbeat::lifecycle::begin_process().previous_shutdown(),
    ) {
        pipeline::emit_startup_finding(&tx, &agent_id, &hostname, schema::Severity::Low, finding);
    }

    // The executable rewritten while no agent ran (swapped and restored).
    if let Ok(exe) = selfprotect::binary_integrity::exe_path() {
        selfprotect::binary_identity::run(
            paths::state_dir(),
            &exe,
            &selfprotect::binary_integrity::hash_store_path(),
            |finding| {
                let event = schema::AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    schema::EventClass::Detection,
                    schema::EventAction::Detected,
                    schema::Severity::Medium,
                    schema::EventData::Detection(Box::new(finding)),
                );
                pipeline::try_emit(&tx, event, "binary_identity")
            },
        );
    }

    // Platform posture (Secure Boot, lockdown, ...), measured boot and clock jumps.
    selfprotect::posture::spawn(tx.clone(), agent_id.clone(), hostname.clone());

    // ── Prevention subsystem (active response) ────────────────────────────────
    // Requires the backend (signed command channel), so it is skipped offline.
    // Keep the runtime available online even when initially disabled: each
    // enforcement path checks the live flag and signed config can enable it.
    // Shared kick from the prevention engine to the eBPF reconciler + the
    // honeytoken health checker: pulsed after every deploy/revoke so arming and
    // on-disk verification happen within ms instead of up to a full tick later.
    let reconcile_signal = Arc::new(tokio::sync::Notify::new());
    let prev_event_tx = if !offline {
        prevention::runtime::bootstrap(
            &backend_url,
            &agent_id,
            Arc::clone(&tokens),
            &hostname,
            tx.clone(),
            Arc::clone(&agent_config),
            Arc::clone(&reconcile_signal),
        )
        .await
    } else {
        info!("Prevention subsystem disabled (offline mode)");
        None
    };

    macro_rules! spawn_collector {
        ($collector:expr) => {{
            let mut c = $collector;
            let tx2 = tx.clone();
            let aid = agent_id.clone();
            let host = hostname.clone();
            let cname = c.name();
            handles.push(tokio::spawn(async move {
                let _observe_panic = collectors::ObservePanic(cname);
                telemetry::detectors::started(cname);
                let result = c.run(tx2, aid, host).await;
                if result.is_ok() {
                    telemetry::detectors::finished(cname);
                }
                if let Err(e) = result {
                    // A collector that exits is a blind spot, so it is counted
                    // and surfaced in health rather than only logged.
                    error!("{cname} exited with error: {e:#}");
                    collectors::report_failure(cname);
                }
            }));
        }};
    }

    #[cfg(target_os = "linux")]
    {
        let ebpf_exec = EbpfExecCollector::new();
        if ebpf_exec.is_available() {
            info!("eBPF exec tracer available — spawning EbpfExecCollector");
            spawn_collector!(ebpf_exec);
        } else {
            warn!("eBPF binary not found — exec events will be detected by polling only.");
            telemetry::detectors::unavailable("EbpfExecCollector", "binary_missing");
        }

        let ebpf_syscalls = EbpfSyscallCollector::new()
            .with_config(Arc::clone(&agent_config))
            .with_reconcile_signal(Arc::clone(&reconcile_signal));
        if ebpf_syscalls.is_available() {
            info!("eBPF syscall tracer available — spawning EbpfSyscallCollector");
            spawn_collector!(ebpf_syscalls);
        } else {
            warn!("eBPF binary not found — syscall events unavailable.");
            telemetry::detectors::unavailable("EbpfSyscallCollector", "binary_missing");
        }

        spawn_collector!(SystemCollector::new());
        spawn_collector!(ProcessCollector::new());
        spawn_collector!(NetworkCollector::new());
        spawn_collector!(AuthLogCollector::new());
        spawn_collector!(collectors::linux::device::DeviceCollector::new(Arc::clone(
            &agent_config
        )));
        spawn_collector!(LogCollector::new(Arc::clone(&agent_config)));
        spawn_collector!(FilesystemCollector::new(Arc::clone(&agent_config)));
        spawn_collector!(AgentProtectCollector::new());
        spawn_collector!(selfprotect::network_guard::NetworkGuard::new(&backend_url));
        spawn_collector!(collectors::linux::modscan::ModScanCollector::new());
        spawn_collector!(collectors::linux::containerwatch::ContainerWatchCollector::new());
        spawn_collector!(collectors::linux::memscan::MemScanCollector::new(
            Arc::clone(&agent_config)
        ));
        // Cross-view rootkit sweeps. Works without eBPF (the /proc-versus-netlink
        // and package-digest comparisons need no kernel programs); the eBPF
        // sightings, when available, add the checks that see below both views.
        spawn_collector!(RootkitCollector::new());
        // Passive DNS-response + TLS-handshake capture (AF_PACKET). Best-effort:
        // needs CAP_NET_RAW; logs and exits cleanly without it while the rest run.
        spawn_collector!(collectors::linux::packet_capture::PacketCaptureCollector::new());

        let tx_ap = tx.clone();
        let aid = agent_id.clone();
        let host = hostname.clone();
        handles.push(tokio::spawn(async move {
            selfprotect::anti_ptrace::run(tx_ap, aid, host).await;
        }));
        // L3: periodic process-integrity self-checks (mappings, preload,
        // tracer). `anti_ptrace` above stays the 10 s fast path for TracerPid.
        spawn_collector!(selfprotect::process_integrity::ProcessIntegrityMonitor::new());
    }

    // Windows: OS-neutral system snapshots, a sysinfo-based process collector
    // (create/terminate telemetry feeding the shared detection engine), and the
    // honeytoken sentinel (decoy files via ReadDirectoryChangesW + registry
    // decoys via RegNotifyChangeKeyValue). All of it emits the same OS-neutral
    // events as the Linux agent, through the same pipeline → spool → ingest path.
    #[cfg(target_os = "windows")]
    {
        spawn_collector!(SystemCollector::new());
        spawn_collector!(
            collectors::windows::sensor_supervisor::SensorSupervisor::new(Arc::clone(
                &agent_config
            ))
        );
        spawn_collector!(collectors::windows::device::DeviceCollector::new(
            Arc::clone(&agent_config)
        ));
        spawn_collector!(collectors::windows::eventlog::EventLogCollector::new(
            Arc::clone(&agent_config),
            !offline
        ));
        crate::deception::activity::set_enabled(
            agent_config
                .read()
                .map(|c| c.deception_activity_learning_enabled)
                .unwrap_or(false),
        );
        spawn_collector!(collectors::windows::honeytokens::HoneytokenCollector::new(
            Arc::clone(&agent_config)
        ));
    }

    // Weak: the liveness echo must not keep the pipeline open at shutdown.
    let echo_tx = tx.downgrade();
    drop(tx);

    // SIEM forwarder — best-effort export of every event (and detection) to
    // external syslog/HEC infrastructure, in parallel with backend ingest.
    let siem = {
        let cfg = agent_config.read().ok();
        let fwd = cfg
            .map(|c| output::siem::SiemForwarder::from_config(&c, env!("CARGO_PKG_VERSION")))
            .unwrap_or_else(|| {
                output::siem::SiemForwarder::from_config(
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
    let siem_fwd = siem.clone();
    // Shared, so that shutdown can still send what the stage holds after it
    // had to abort the consumer.
    let reduction = pipeline::reduce::Settings::from_env();
    info!(?reduction, "event reduction (off unless set in agent.env)");
    let reducer = Arc::new(Mutex::new(pipeline::reduce::Reducer::new(&reduction)));
    let reducer_for_consumer = Arc::clone(&reducer);
    let mut consumer = tokio::spawn(async move {
        let reducer = reducer_for_consumer;
        let mut checkpoints = detection::CheckpointTracker::default();
        let mut batch = Vec::with_capacity(pipeline::MAX_BATCH);
        loop {
            let held_until = lock_reducer(&reducer)
                .next_deadline()
                .map(tokio::time::Instant::from_std);
            tokio::select! {
                more = pipeline::next_batch_with(&mut rx, Some(&overflow), &mut batch) => {
                    if !more {
                        break;
                    }
                    let mut seen =
                        observe_batch(std::mem::take(&mut batch), &mut checkpoints, prev_tx.as_ref(), PreventionTee::All);
                    seen.fresh = lock_reducer(&reducer).process(seen.fresh, std::time::Instant::now());
                    deliver_batch(seen, &mode, &buf_for_consumer, &siem_fwd).await;
                }
                _ = async { tokio::time::sleep_until(held_until.unwrap()).await }, if held_until.is_some() => {
                    let due = lock_reducer(&reducer).flush_due(std::time::Instant::now());
                    deliver_batch(ObservedBatch::of(due), &mode, &buf_for_consumer, &siem_fwd).await;
                }
            }
        }
        let rest = lock_reducer(&reducer).flush_all();
        deliver_batch(ObservedBatch::of(rest), &mode, &buf_for_consumer, &siem_fwd).await;
    });

    // Publish the telemetry report the `diagnostics telemetry` command reads.
    // Runs in both modes: an offline agent still needs its queue and drop
    // counters to be inspectable.
    tokio::spawn(telemetry::snapshot::publish_periodically(offline, None));

    // Asset inventory reporter — runs in BOTH modes.  Online it POSTs to
    // `/api/v1/agents/{id}/inventory`; offline it writes <state>/inventory.json
    // so the asset profile is still inspectable on a test box.
    {
        let inv = inventory::InventoryReporter::new(
            &backend_url,
            agent_id.clone(),
            device_id.clone(),
            Arc::clone(&tokens),
            hostname.clone(),
            offline,
            Arc::clone(&agent_config),
        )?;
        tokio::spawn(async move { inv.run().await });
    }

    // The periodic senders must be stopped before the stop is announced: a
    // regular heartbeat after the final one would cancel the announcement.
    let mut backend_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    // How the agent ends is reported from here (see `selfprotect::stop`); the
    // backend parts are attached below when connected.
    let mut stop_announcer = selfprotect::stop::StopAnnouncer::new(
        agent_id.clone(),
        hostname.clone(),
        Arc::clone(&ring_buffer),
    );

    // Backend channels only run when connected; offline = pure local telemetry.
    if !offline {
        // All three open the (fail-closed) pinned control channel; a pinning
        // misconfig surfaces here as a hard error rather than a silent
        // fall-back to the system trust store.
        let transport = Transport::new(
            Arc::clone(&ring_buffer),
            backend_url.clone(),
            Arc::clone(&tokens),
        )?;
        backend_tasks.push(tokio::spawn(async move { transport.run().await }));

        let config_puller = ConfigPuller::new(
            Arc::clone(&agent_config),
            &backend_url,
            &agent_id,
            Arc::clone(&tokens),
        )?
        .with_apply_hook(std::sync::Arc::new(|cfg: &AgentConfig| {
            selfprotect::network_guard::signed_pins::apply_signed_config(cfg);
            apply_runtime_policy(cfg);
        }));
        tokio::spawn(async move { config_puller.run().await });

        // Detection validation: announces and reports runs on the control
        // channel; idle unless the signed config enables it.
        #[cfg(target_os = "linux")]
        if let Err(e) = validation::service::install(
            &backend_url,
            &agent_id,
            Arc::clone(&tokens),
            Arc::clone(&agent_config),
        ) {
            warn!(error = %e, "validation service not started");
        }

        let heartbeat = Heartbeat::new(
            &backend_url,
            agent_id.clone(),
            Arc::clone(&tokens),
            hostname.clone(),
            Arc::clone(&agent_config),
        )?
        .with_liveness_echo(echo_tx);
        backend_tasks.push(tokio::spawn(async move { heartbeat.run().await }));
        let suspend_beat = std::sync::Arc::new(Heartbeat::new(
            &backend_url,
            agent_id.clone(),
            Arc::clone(&tokens),
            hostname.clone(),
            Arc::clone(&agent_config),
        )?);
        backend_tasks.push(tokio::spawn(heartbeat::suspend::serve(
            suspend_requests,
            move || {
                let beat = std::sync::Arc::clone(&suspend_beat);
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
        selfprotect::maintenance::spawn_pending_report(
            backend_url.clone(),
            agent_id.clone(),
            tokens.clone(),
        );

        // Self-update is opt-in by key provisioning: without both pinned signing
        // keys no update can be verified, so the updater is not started.
        match update::Updater::new(&backend_url, agent_id.clone(), tokens) {
            Ok(updater) => {
                tokio::spawn(async move { updater.run().await });
            }
            Err(e) => info!(error = %e, "Self-update disabled"),
        }
    }

    let mut stop_source: Option<selfprotect::stop::StopSource> = None;
    let consumer_done = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT, shutting down");
            for handle in &handles {
                handle.abort();
            }
            stop_source = Some(selfprotect::stop::StopSource::Interrupt);
            false
        }
        // `systemctl stop` sends SIGTERM: shut down the same orderly way, so
        // the consumer drains and flushes pending finding aggregates.
        _ = terminate_signal() => {
            info!("Received SIGTERM, shutting down");
            for handle in &handles {
                handle.abort();
            }
            stop_source = Some(selfprotect::stop::StopSource::Sigterm);
            false
        }
        _ = &mut consumer => {
            info!("Consumer task exited");
            true
        }
    };

    // Report the stop first: it is bounded (a few seconds) and the one thing
    // that must reach the backend even if the rest of the shutdown is cut short.
    if let Some(source) = stop_source {
        for task in &backend_tasks {
            task.abort();
        }
        // A host shutdown also sends SIGTERM; only a service stop is a finding.
        let kind = match source {
            selfprotect::stop::StopSource::Sigterm => selfprotect::stop::classify_sigterm().await,
            _ => selfprotect::stop::StopKind::ServiceStop,
        };
        stop_announcer.announce(kind, source).await;
    }

    // The consumer ends once every event sender is gone, but tasks outside
    // `handles` (prevention audit, heartbeat, the detection feedback path)
    // hold senders for the life of the process. An unbounded wait here hung
    // shutdown until systemd's stop timeout killed the agent, losing the
    // spool checkpoint and the clean-shutdown mark on every stop and update.
    if !consumer_done
        && tokio::time::timeout(SHUTDOWN_DRAIN, &mut consumer)
            .await
            .is_err()
    {
        info!(
            drain_secs = SHUTDOWN_DRAIN.as_secs(),
            "event consumer still has live senders after the drain window — stopping it"
        );
        consumer.abort();
        // Wait for the end of the abort, so that nothing enters the stage after
        // it was emptied.
        let _ = consumer.await;
        let rest = lock_reducer(&reducer).flush_all();
        deliver_batch(ObservedBatch::of(rest), &mirror, &ring_buffer, &siem).await;
    }

    mirror.drain().await;

    // Reconcile the journal to exactly the un-acknowledged set, so the next
    // start replays those and nothing else.
    match ring_buffer.lock() {
        Ok(mut spool) => {
            spool.checkpoint();
            info!(
                pending = spool.len(),
                "spool checkpointed — pending events will be replayed on the next start"
            );
        }
        Err(e) => error!("could not checkpoint the spool on shutdown: {e}"),
    }

    heartbeat::lifecycle::mark_clean_shutdown();
    selfprotect::watchdog::stop();
    info!("Shutdown complete");
    // Returning would drop the runtime, which waits for every blocking task
    // (blocking sensor reads that never return on their own) and so would
    // hang the exit. All state worth keeping is persisted above.
    std::process::exit(0);
}

/// How long shutdown waits for the event consumer to drain what is queued.
#[cfg(target_os = "linux")]
const SHUTDOWN_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Resolves on SIGTERM.
#[cfg(target_os = "linux")]
async fn terminate_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            term.recv().await;
        }
        Err(e) => {
            warn!("could not install SIGTERM handler: {e}");
            std::future::pending::<()>().await;
        }
    }
}

/// Consume one batch from the collector channel: count, tee to prevention,
/// write the local mirror and export once per batch, then hand the whole batch
/// to the spool in a single blocking call.
///
/// A retried checkpoint record skips everything except the spool: it has
/// already been counted and exported by this consumer.
#[cfg(test)]
pub(crate) async fn consume_batch(
    batch: Vec<schema::AgentEvent>,
    checkpoints: &mut detection::CheckpointTracker,
    prev_tx: Option<&tokio::sync::mpsc::Sender<schema::AgentEvent>>,
    mode: &OutputMode,
    buf: &Arc<Mutex<Spool>>,
    siem: &output::siem::SiemForwarder,
) {
    consume_batch_with(
        batch,
        checkpoints,
        prev_tx,
        mode,
        buf,
        siem,
        PreventionTee::All,
    )
    .await
}

/// Which events [`consume_batch_with`] hands to prevention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum PreventionTee {
    /// Used by the Linux consumer only.
    #[cfg_attr(windows, allow(dead_code))]
    All,
    /// Process creates were already teed, unmerged and without delay, by
    /// [`tee_process_creates`]; the batch is the merged telemetry view.
    ExceptProcessCreate,
}

/// Tee every process create of a raw collector batch to prevention at once.
/// Prevention must see each live sensor report as it arrives; merging and
/// holding (`pipeline::process_merge`) only shape what is sent upstream.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn tee_process_creates(
    batch: &[schema::AgentEvent],
    prev_tx: Option<&tokio::sync::mpsc::Sender<schema::AgentEvent>>,
) {
    let Some(p) = prev_tx else { return };
    for event in batch {
        if matches!(event.data, schema::EventData::ProcessCreate(_)) {
            pipeline::try_tee(p, event.clone(), "prevention_tee");
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) async fn consume_batch_with(
    batch: Vec<schema::AgentEvent>,
    checkpoints: &mut detection::CheckpointTracker,
    prev_tx: Option<&tokio::sync::mpsc::Sender<schema::AgentEvent>>,
    mode: &OutputMode,
    buf: &Arc<Mutex<Spool>>,
    siem: &output::siem::SiemForwarder,
    tee: PreventionTee,
) {
    let seen = observe_batch(batch, checkpoints, prev_tx, tee);
    deliver_batch(seen, mode, buf, siem).await;
}

/// A batch that everything on the host has seen.
pub(crate) struct ObservedBatch {
    /// To be mirrored, forwarded and spooled.
    pub(crate) fresh: Vec<schema::AgentEvent>,
    /// Retried checkpoint records: spool only.
    retried: Vec<schema::AgentEvent>,
}

impl ObservedBatch {
    /// Events that went through [`observe_batch`] before.
    #[cfg(target_os = "linux")]
    fn of(fresh: Vec<schema::AgentEvent>) -> Self {
        Self {
            fresh,
            retried: Vec::new(),
        }
    }
}

#[cfg(target_os = "linux")]
fn lock_reducer(
    reducer: &Mutex<pipeline::reduce::Reducer>,
) -> std::sync::MutexGuard<'_, pipeline::reduce::Reducer> {
    reducer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// First half of the consumer: everything on the host that looks at events.
pub(crate) fn observe_batch(
    batch: Vec<schema::AgentEvent>,
    checkpoints: &mut detection::CheckpointTracker,
    prev_tx: Option<&tokio::sync::mpsc::Sender<schema::AgentEvent>>,
    tee: PreventionTee,
) -> ObservedBatch {
    let mut fresh = Vec::with_capacity(batch.len());
    let mut to_spool = Vec::with_capacity(batch.len());
    for mut event in batch {
        if checkpoints.is_retry(&event) {
            to_spool.push(event);
            continue;
        }
        // The only place a validation mark is set (or a forged one stripped).
        validation::registry::stamp(&mut event);
        // An alert-suppressed finding, or one that is only visible because an
        // exception lapsed with uncertain time, is shipped but kept from
        // prevention.
        let mut keep_from_prevention = false;
        // Findings the host raises itself carry the mode and severity that
        // local auto-response acts on (and the backend recomputes).
        match detection::sensor_policy::classify(&mut event) {
            detection::sensor_policy::Disposition::Forward => {
                if is_uncatalogued(&event) {
                    telemetry::metrics::metrics().detection_uncatalogued();
                }
            }
            detection::sensor_policy::Disposition::AlertOnly => {
                if is_uncatalogued(&event) {
                    telemetry::metrics::metrics().detection_uncatalogued();
                }
                keep_from_prevention = true;
            }
            // A validation run must see its own findings at the backend, which
            // evaluates shadow and suppression in its validation lane (the
            // chain view names "suppression" as the break). Locally they are
            // still never acted on: prevention skips marked findings.
            detection::sensor_policy::Disposition::Shadow(_)
            | detection::sensor_policy::Disposition::Suppressed
                if event.validation.is_some() => {}
            detection::sensor_policy::Disposition::Shadow(rule) => {
                telemetry::metrics::metrics()
                    .event_withheld(telemetry::metrics::Withheld::ShadowRule);
                // Shadow rules are counted, never emitted or acted on. The
                // first few matches per rule and heartbeat are also written
                // to the local log so a false-positive review can see what
                // matched; values are Debug-escaped and truncated.
                let n = telemetry::coverage::shadow_hit(&rule);
                if (1..=SHADOW_LOG_PER_RULE).contains(&n) {
                    if let schema::EventData::Detection(d) = &event.data {
                        let detail: String = d.detail.chars().take(256).collect();
                        tracing::info!(rule = %rule, detail = ?detail, "shadow rule matched (not alerted)");
                    }
                }
                #[cfg(any(windows, test))]
                pipeline::receipt::complete_discarded(event.event_id);
                continue;
            }
            // Alert suppression (B-0026 D4): shipped as a context signal marked
            // with disposition and policy version, so host and cross-endpoint
            // correlation keep the evidence. It is not handed to prevention,
            // exactly as before it was shipped: alert suppression changes
            // neither the prevention policy nor what prevention acts on.
            detection::sensor_policy::Disposition::Suppressed => {
                let bytes = serde_json::to_vec(&event).map_or(0, |b| b.len() as u64);
                telemetry::metrics::metrics().detection_suppressed(bytes);
                keep_from_prevention = true;
            }
        }
        // Forwarding to prevention is best-effort — a stalled enforcement
        // engine must not stall telemetry — but a dropped tee is still
        // counted rather than swallowed.
        let teed_already = tee == PreventionTee::ExceptProcessCreate
            && matches!(event.data, schema::EventData::ProcessCreate(_));
        if let (Some(p), false) = (prev_tx, teed_already || keep_from_prevention) {
            pipeline::try_tee(p, event.clone(), "prevention_tee");
            telemetry::metrics::metrics()
                .set_detection_queue_depth(p.max_capacity().saturating_sub(p.capacity()) as u64);
        }
        selfprotect::local_log::record(&event);
        pipeline::accepted(&event);
        fresh.push(event);
    }
    ObservedBatch {
        fresh,
        retried: to_spool,
    }
}

/// Second half: the local mirror, the SIEM forwarder and the spool.
pub(crate) async fn deliver_batch(
    seen: ObservedBatch,
    mode: &OutputMode,
    buf: &Arc<Mutex<Spool>>,
    siem: &output::siem::SiemForwarder,
) {
    let ObservedBatch {
        fresh,
        retried: mut to_spool,
    } = seen;
    if fresh.is_empty() && to_spool.is_empty() {
        return;
    }
    if let Err(err) = write_events(&fresh, mode).await {
        error!("Failed to write events: {err}");
    }
    let forward_validation = validation::siem_forward();
    for event in &fresh {
        if event.validation.is_none() || forward_validation {
            siem.forward(event).await;
        }
    }
    to_spool.extend(fresh);
    spool_events(to_spool, buf).await;
}

/// Hand a batch to the spool with one task switch and one lock. `Spool::push`
/// does synchronous disk I/O (journal append, periodic fsync — see
/// `pipeline::spool::FSYNC_EVERY`), so it must not run on the async executor.
async fn spool_events(events: Vec<schema::AgentEvent>, buf: &Arc<Mutex<Spool>>) {
    if events.is_empty() {
        return;
    }
    let buf = Arc::clone(buf);
    if let Err(e) = tokio::task::spawn_blocking(move || match buf.lock() {
        // A rejected push is already counted against a named drop reason by the
        // spool itself, so there is nothing to attribute here.
        Ok(mut b) => {
            for event in events {
                let _ = b.push(event);
            }
        }
        Err(e) => {
            error!("Spool mutex poisoned: {e}");
            telemetry::metrics::metrics()
                .events_dropped(telemetry::DropReason::InternalError, events.len() as u64);
        }
    })
    .await
    {
        error!("spool push task panicked: {e}");
    }
}

/// Arguments after the subcommand (argv[2..]).
#[cfg(target_os = "linux")]
fn subcommand_args() -> Vec<String> {
    std::env::args().skip(2).collect()
}

/// All CLI dispatchers use Unicode strings. Check the immutable process argv
/// before dispatch, including the watchdog and the Windows helper entry point.
fn validate_arguments(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<()> {
    anyhow::ensure!(
        args.into_iter().all(|arg| arg.to_str().is_some()),
        "command-line argument contains invalid Unicode"
    );
    Ok(())
}

/// A finding from a rule the local catalog does not know: `classify` marks it
/// with the `signal:uncatalogued` severity reason.
fn is_uncatalogued(event: &schema::AgentEvent) -> bool {
    matches!(&event.data, schema::EventData::Detection(d)
        if d.severity_reasons.iter().any(|r| r == "signal:uncatalogued"))
}

/// Interpret an environment variable as a boolean flag.
/// True for `1`, `true`, `yes`, `on` (case-insensitive); false otherwise.
fn env_truthy(key: &str) -> bool {
    std::env::var(key).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Load the persistent device identity, generating one on first run.
///
/// Stored in the state directory (default `/var/lib/trapd/device_id`) which is
/// resolved independently of `$HOME`, so this works under a hardened systemd
/// unit where `HOME` may be unset.  Written atomically at mode `0600`.
async fn load_or_create_device_id() -> Result<String> {
    tokio::task::spawn_blocking(|| device_id_at(&paths::device_id_file()))
        .await
        .context("join device identity task")?
}

fn device_id_at(file: &std::path::Path) -> Result<String> {
    match paths::bounded_regular_bytes(file, 4096) {
        Ok(raw) => {
            let text = std::str::from_utf8(&raw).context("invalid device_id encoding")?;
            let trimmed = text.trim();
            if Uuid::parse_str(trimmed).is_ok() {
                return Ok(trimmed.to_owned());
            }
            warn!("device_id file invalid — regenerating");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("Failed to read device_id file"),
    }

    let id = Uuid::new_v4().to_string();
    paths::write_atomic(file, id.as_bytes(), 0o600).context("Failed to write device_id file")?;
    info!("Generated new device_id");
    Ok(id)
}

/// The parts of the signed config that the detection and output paths read
/// from process-wide state. Applied from the persisted config at startup and
/// again on every accepted config, so a restart keeps them without waiting for
/// a new config (the puller does not re-apply one it already holds).
#[cfg(target_os = "linux")]
fn apply_runtime_policy(cfg: &AgentConfig) {
    detection::sensor_policy::set_rule_modes(&cfg.rule_modes);
    detection::sensor_policy::set_suppressions(
        &cfg.detection_suppressions,
        config::applied_revision().as_deref(),
    );
    validation::set_siem_forward(cfg.validation.as_ref().is_some_and(|v| v.siem_forward));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_device_identity_is_preserved_after_failed_read() {
        let file = std::env::temp_dir().join(Uuid::new_v4().to_string());
        std::fs::write(&file, [b'a'; 4097]).unwrap();
        assert!(device_id_at(&file).is_err());
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 4097);
        std::fs::remove_file(file).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn invalid_os_argument_returns_a_fixed_error() {
        use std::os::unix::ffi::OsStringExt;

        let bad = std::ffi::OsString::from_vec(vec![0xff]);
        assert_eq!(
            validate_arguments([bad]).unwrap_err().to_string(),
            "command-line argument contains invalid Unicode"
        );
    }

    #[test]
    fn env_truthy_recognises_true_values() {
        for v in ["1", "true", "TRUE", "Yes", "on", " on "] {
            std::env::set_var("TRAPD_TEST_FLAG", v);
            assert!(env_truthy("TRAPD_TEST_FLAG"), "expected {v:?} to be truthy");
        }
        std::env::remove_var("TRAPD_TEST_FLAG");
    }

    #[test]
    fn env_truthy_recognises_false_values() {
        for v in ["0", "false", "no", "off", ""] {
            std::env::set_var("TRAPD_TEST_FLAG2", v);
            assert!(
                !env_truthy("TRAPD_TEST_FLAG2"),
                "expected {v:?} to be falsy"
            );
        }
        std::env::remove_var("TRAPD_TEST_FLAG2");
        assert!(!env_truthy("TRAPD_DEFINITELY_UNSET_VAR_XYZ"));
    }

    fn dummy_event() -> schema::AgentEvent {
        schema::AgentEvent::new(
            uuid::Uuid::new_v4().to_string(),
            "test-host".to_string(),
            schema::EventClass::System,
            schema::EventAction::Snapshot,
            schema::Severity::Info,
            schema::EventData::SystemSnapshot(schema::SystemSnapshotData {
                os: "Linux".to_string(),
                kernel: "6.0.0".to_string(),
                distro: "Test".to_string(),
                cpu_count: 1,
                cpu_usage_pct: 0.0,
                memory_total_mb: 1024,
                memory_used_mb: 512,
                memory_free_mb: 512,
                uptime_secs: 100,
                load_avg: [0.0, 0.0, 0.0],
            }),
        )
    }

    /// `consume_batch` runs inside the single async consumer task; the spool
    /// journal append is synchronous disk I/O (`std::fs::write`/`sync_all`)
    /// and must not run directly on the async executor thread, or it starves
    /// every other task on a busy agent. On a `current_thread` runtime the
    /// test body and the executor are the same OS thread, so if the push
    /// happened inline it would be observed on `executor_thread`; wrapped in
    /// `spawn_blocking` it runs on a separate blocking-pool thread instead.
    #[tokio::test(flavor = "current_thread")]
    async fn consume_batch_offloads_spool_push_off_the_async_executor_thread() {
        let executor_thread = std::thread::current().id();

        let dir = std::env::temp_dir().join(format!(
            "trapd_handle_event_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        let spool = Spool::durable_at(dir.join("queue.journal"), 10);
        let buf: Arc<Mutex<Spool>> = Arc::new(Mutex::new(spool));

        let siem = output::siem::SiemForwarder::from_config(
            &config::AgentConfig::default(),
            env!("CARGO_PKG_VERSION"),
        );
        let batch = vec![dummy_event(), dummy_event(), dummy_event()];
        consume_batch(
            batch,
            &mut detection::CheckpointTracker::default(),
            None,
            &OutputMode::Off,
            &buf,
            &siem,
        )
        .await;

        let pushed_thread = buf.lock().unwrap().last_push_thread();
        assert_eq!(
            buf.lock().unwrap().len(),
            3,
            "every event of the batch must land in the spool"
        );
        assert_ne!(
            pushed_thread,
            Some(executor_thread),
            "spool push must run off the async executor thread (spawn_blocking), not inline"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A low-confidence host finding must reach the spool (and the prevention
    /// tee) already classified as a signal: auto-response excludes signals.
    #[tokio::test]
    async fn consume_batch_classifies_collector_findings_before_they_are_forwarded() {
        let _policy = RUNTIME_POLICY.lock().await;
        let spool: Arc<Mutex<Spool>> = Arc::new(Mutex::new(Spool::in_memory(10)));
        let siem = output::siem::SiemForwarder::from_config(
            &config::AgentConfig::default(),
            env!("CARGO_PKG_VERSION"),
        );
        let (tee_tx, mut tee_rx) = tokio::sync::mpsc::channel(4);
        let finding = schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Detection,
            schema::EventAction::Detected,
            schema::Severity::High,
            schema::EventData::Detection(Box::new(schema::DetectionData {
                rule_id: "memory.anon_exec".into(),
                confidence: 30,
                ..Default::default()
            })),
        );
        consume_batch(
            vec![finding],
            &mut detection::CheckpointTracker::default(),
            Some(&tee_tx),
            &OutputMode::Off,
            &spool,
            &siem,
        )
        .await;
        let teed = tee_rx.recv().await.expect("finding is teed to prevention");
        let schema::EventData::Detection(d) = &teed.data else {
            panic!("detection expected")
        };
        assert_eq!(d.mode, Some(schema::DetectionMode::Signal));
        assert!(teed.severity <= schema::Severity::Low);
        assert_eq!(spool.lock().unwrap().len(), 1);
    }

    /// Rule modes and suppressions are process-global; tests that set or
    /// reset them (also through `apply_runtime_policy`) hold this lock.
    static RUNTIME_POLICY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn alert_finding(rule: &str) -> schema::AgentEvent {
        schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Detection,
            schema::EventAction::Detected,
            schema::Severity::Critical,
            schema::EventData::Detection(Box::new(schema::DetectionData {
                rule_id: rule.into(),
                confidence: 90,
                ..Default::default()
            })),
        )
    }

    fn exec_event() -> schema::AgentEvent {
        schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Process,
            schema::EventAction::Exec,
            schema::Severity::Info,
            schema::EventData::ProcessExec(Box::new(schema::ExecEventData {
                pid: 42,
                ..Default::default()
            })),
        )
    }

    fn drop_suppression(rule: &str) -> detection::legacy_config::SuppressionRule {
        serde_json::from_value(serde_json::json!({
            "id": "6f1c1d3e-0000-4000-8000-0000000004a0",
            "rule": rule,
            "action": "drop",
        }))
        .unwrap()
    }

    /// Consume `batch` and return (what reached prevention, what was queued
    /// for upload).
    async fn consume_for_test(
        batch: Vec<schema::AgentEvent>,
    ) -> (Vec<schema::AgentEvent>, Vec<schema::AgentEvent>) {
        let spool: Arc<Mutex<Spool>> = Arc::new(Mutex::new(Spool::in_memory(10)));
        let siem = output::siem::SiemForwarder::from_config(
            &config::AgentConfig::default(),
            env!("CARGO_PKG_VERSION"),
        );
        let (tee_tx, mut tee_rx) = tokio::sync::mpsc::channel(8);
        consume_batch_with(
            batch,
            &mut detection::CheckpointTracker::default(),
            Some(&tee_tx),
            &OutputMode::Off,
            &spool,
            &siem,
            PreventionTee::All,
        )
        .await;
        drop(tee_tx);
        let mut teed = Vec::new();
        while let Some(e) = tee_rx.recv().await {
            teed.push(e);
        }
        let queued = spool
            .lock()
            .unwrap()
            .peek_batch(10)
            .into_iter()
            .map(|e| e.event)
            .collect();
        (teed, queued)
    }

    /// #400 / B-0026 D4: an alert-suppressed finding is queued for upload as a
    /// context signal with disposition and policy version instead of being
    /// discarded, and is counted with its size.
    #[tokio::test]
    async fn a_suppressed_detection_is_uploaded_with_disposition_and_policy_version() {
        let _policy = RUNTIME_POLICY.lock().await;
        detection::sensor_policy::set_suppressions(
            &[drop_suppression("memory.memfd_exec")],
            Some("2026-12-20T10:00:00Z"),
        );
        let before = telemetry::metrics::metrics().snapshot();
        let (_, queued) = consume_for_test(vec![alert_finding("memory.memfd_exec")]).await;
        let after = telemetry::metrics::metrics().snapshot();
        detection::sensor_policy::set_suppressions(&[], None);

        assert_eq!(queued.len(), 1, "a suppressed finding is not discarded");
        let wire = serde_json::to_value(&queued[0]).unwrap();
        assert_eq!(wire["data"]["disposition"], "suppressed");
        assert_eq!(wire["data"]["policy_version"], "2026-12-20T10:00:00Z");
        assert_eq!(wire["data"]["mode"], "signal");
        assert_eq!(
            wire["data"]["evidence"]["suppression_id"],
            "6f1c1d3e-0000-4000-8000-0000000004a0"
        );
        assert!(queued[0].severity <= schema::Severity::Low);
        assert!(after.detections_suppressed_total > before.detections_suppressed_total);
        assert!(
            after.detections_suppressed_bytes_total
                >= before.detections_suppressed_bytes_total
                    + serde_json::to_vec(&queued[0]).unwrap().len() as u64,
            "the shipped volume is measured"
        );
    }

    /// B-0026 D4: alert suppression neither enables nor disables a prevention
    /// action. Prevention sees exactly what it saw before #400: raw activity
    /// is always teed, a suppressed finding never (it was discarded before),
    /// and shipping the finding adds nothing to prevention's input.
    #[tokio::test]
    async fn alert_suppression_alone_does_not_change_what_prevention_acts_on() {
        let _policy = RUNTIME_POLICY.lock().await;

        detection::sensor_policy::set_suppressions(&[], None);
        let (unsuppressed, _) =
            consume_for_test(vec![exec_event(), alert_finding("memory.memfd_exec")]).await;

        detection::sensor_policy::set_suppressions(
            &[drop_suppression("memory.memfd_exec")],
            Some("r1"),
        );
        let (suppressed, queued) =
            consume_for_test(vec![exec_event(), alert_finding("memory.memfd_exec")]).await;
        // A suppression on the exec activity's own rule namespace changes
        // nothing for raw events either.
        detection::sensor_policy::set_suppressions(&[drop_suppression("*")], Some("r2"));
        let (all_suppressed, _) = consume_for_test(vec![exec_event()]).await;
        detection::sensor_policy::set_suppressions(&[], None);

        let is_exec = |e: &schema::AgentEvent| matches!(e.data, schema::EventData::ProcessExec(_));
        let is_finding = |e: &schema::AgentEvent| matches!(e.data, schema::EventData::Detection(_));
        assert_eq!(unsuppressed.len(), 2);
        assert!(unsuppressed.iter().any(is_exec) && unsuppressed.iter().any(is_finding));

        assert_eq!(
            suppressed.len(),
            1,
            "prevention input unchanged by shipping"
        );
        assert!(
            is_exec(&suppressed[0]),
            "prevention still sees raw activity"
        );
        assert_eq!(queued.len(), 2, "both are uploaded");

        assert_eq!(all_suppressed.len(), 1);
        assert!(is_exec(&all_suppressed[0]));
    }

    /// The Windows consumer tees raw process creates itself (before merging);
    /// the merged batch must not tee them a second time, everything else must.
    #[tokio::test]
    async fn prevention_sees_raw_creates_once_and_other_events_as_before() {
        let spool: Arc<Mutex<Spool>> = Arc::new(Mutex::new(Spool::in_memory(10)));
        let siem = output::siem::SiemForwarder::from_config(
            &config::AgentConfig::default(),
            env!("CARGO_PKG_VERSION"),
        );
        let (tee_tx, mut tee_rx) = tokio::sync::mpsc::channel(8);
        let create = schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Process,
            schema::EventAction::Create,
            schema::Severity::Info,
            schema::EventData::ProcessCreate(schema::ProcessCreateData {
                pid: 7,
                ..Default::default()
            }),
        );
        let stop = schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Process,
            schema::EventAction::Terminate,
            schema::Severity::Info,
            schema::EventData::ProcessTerminate(schema::ProcessTerminateData {
                pid: 7,
                name: "x".into(),
                process_start_time: None,
            }),
        );
        tee_process_creates(&[create.clone(), stop.clone()], Some(&tee_tx));
        consume_batch_with(
            vec![create, stop],
            &mut detection::CheckpointTracker::default(),
            Some(&tee_tx),
            &OutputMode::Off,
            &spool,
            &siem,
            PreventionTee::ExceptProcessCreate,
        )
        .await;
        let first = tee_rx.recv().await.unwrap();
        let second = tee_rx.recv().await.unwrap();
        assert!(matches!(first.data, schema::EventData::ProcessCreate(_)));
        assert!(matches!(
            second.data,
            schema::EventData::ProcessTerminate(_)
        ));
        assert!(tee_rx.try_recv().is_err(), "create teed twice");
        assert_eq!(spool.lock().unwrap().len(), 2);
    }

    /// The persisted config applied at startup sets SIEM forwarding of marked
    /// events, not only a config accepted later (a restart re-serves the
    /// already-applied config, which the puller does not apply again).
    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_policy_restores_validation_siem_forwarding() {
        let _policy = RUNTIME_POLICY.blocking_lock();
        let cfg = AgentConfig {
            validation: Some(config::ValidationConfig {
                interval_secs: 86_400,
                window_start_min: 0,
                window_len_min: 1440,
                max_risk: 0,
                disabled_scenarios: Vec::new(),
                siem_forward: true,
            }),
            ..AgentConfig::default()
        };
        apply_runtime_policy(&cfg);
        assert!(validation::siem_forward());
        apply_runtime_policy(&AgentConfig::default());
        assert!(!validation::siem_forward());
    }

    /// A rule the operator put in shadow mode (signed config) is counted but
    /// must neither reach the spool nor local auto-response.
    #[tokio::test]
    async fn consume_batch_drops_findings_of_shadow_rules() {
        let _policy = RUNTIME_POLICY.lock().await;
        detection::sensor_policy::set_rule_modes(&[detection::RuleModeOverride {
            rule: "selfprotect.unclean_shutdown".into(),
            mode: schema::DetectionMode::Shadow,
        }]);
        let spool: Arc<Mutex<Spool>> = Arc::new(Mutex::new(Spool::in_memory(10)));
        let siem = output::siem::SiemForwarder::from_config(
            &config::AgentConfig::default(),
            env!("CARGO_PKG_VERSION"),
        );
        let (tee_tx, mut tee_rx) = tokio::sync::mpsc::channel(4);
        let finding = schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            schema::EventClass::Detection,
            schema::EventAction::Detected,
            schema::Severity::High,
            schema::EventData::Detection(Box::new(schema::DetectionData {
                rule_id: "selfprotect.unclean_shutdown".into(),
                confidence: 90,
                ..Default::default()
            })),
        );
        consume_batch(
            vec![finding],
            &mut detection::CheckpointTracker::default(),
            Some(&tee_tx),
            &OutputMode::Off,
            &spool,
            &siem,
        )
        .await;
        assert!(
            tee_rx.try_recv().is_err(),
            "shadow finding must not reach prevention"
        );
        assert_eq!(spool.lock().unwrap().len(), 0, "and must not be spooled");
        // It took a sequence number, so the discard must be explainable.
        let filtered = telemetry::metrics::metrics()
            .snapshot()
            .fs_events_filtered_by_reason;
        assert!(filtered["shadow_rule:detection:detected"] >= 1);

        // Restart forensics hand findings over with a durable receipt. A
        // finding discarded by policy resolves it, so the sender neither
        // times out nor blocks the findings behind it.
        let dir = std::env::temp_dir().join(format!(
            "trapd_discard_receipt_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let durable: Arc<Mutex<Spool>> =
            Arc::new(Mutex::new(Spool::durable_at(dir.join("queue.journal"), 10)));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let consumer = {
            let durable = Arc::clone(&durable);
            tokio::spawn(async move {
                let mut tracker = detection::CheckpointTracker::default();
                while let Some(event) = rx.recv().await {
                    consume_batch(
                        vec![event],
                        &mut tracker,
                        None,
                        &OutputMode::Off,
                        &durable,
                        &siem,
                    )
                    .await;
                }
            })
        };
        let finding = |record_id: u64, rule: &str| selfprotect::restart_forensics::Finding {
            time: chrono::Utc::now(),
            severity: schema::Severity::High,
            record_id,
            detection: schema::DetectionData {
                rule_id: rule.into(),
                confidence: 90,
                ..Default::default()
            },
        };
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let delivered = selfprotect::restart_forensics::deliver_all(
            vec![
                finding(1, "selfprotect.unclean_shutdown"),
                finding(2, "selfprotect.test_forwarded"),
            ],
            |f| {
                let event = schema::AgentEvent::new(
                    "a".into(),
                    "h".into(),
                    schema::EventClass::Detection,
                    schema::EventAction::Detected,
                    f.severity,
                    schema::EventData::Detection(Box::new(f.detection)),
                );
                let tx = tx.clone();
                let seen = Arc::clone(&outcomes);
                let outcome = async move {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        pipeline::receipt::send_durable_outcome(&tx, event),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("receipt never resolved"))?
                };
                async move {
                    let o = outcome.await?;
                    seen.lock().unwrap().push(o);
                    Ok(())
                }
            },
        )
        .await;
        detection::sensor_policy::set_rule_modes(&[]);
        assert!(
            delivered,
            "a discarded finding must not block the watermark"
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            vec![
                pipeline::receipt::Outcome::Discarded,
                pipeline::receipt::Outcome::Durable
            ],
            "discarded is never reported as stored"
        );
        assert_eq!(durable.lock().unwrap().len(), 1, "only the later finding");
        consumer.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
