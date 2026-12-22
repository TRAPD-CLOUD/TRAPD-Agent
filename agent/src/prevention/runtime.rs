//! Prevention runtime: builds and starts the enforcement engine, the signed
//! command puller and the honeytoken health checker.
//!
//! Shared by the Linux `main` and the Windows service runtime so both agents
//! start the same subsystem the same way; everything platform-specific lives
//! behind the engine's leaf modules (`process`, `network`, `quarantine`, …).

use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use tracing::{info, warn};

use super::{
    audit::{AuditEmitter, AuditRecord},
    command_pubkey_path,
    command_puller::CommandPuller,
    commands::Verifier,
    engine::{Engine, EngineConfig},
    ensure_state_dirs, local_policy_path,
    network::{detect_backend, ensure_chains},
    nonce_store,
    policy::{load_local_policy, PolicyHandle},
};
use crate::config::AgentConfig;

/// Start the prevention subsystem for an online agent and log the outcome.
/// Shared by the Linux entry point and the Windows service so both report the
/// same way. A failed start leaves the agent in telemetry-only mode: `None`.
pub async fn bootstrap(
    backend_url: &str,
    agent_id: &str,
    tokens: Arc<crate::identity::SessionTokens>,
    hostname: &str,
    pipeline_tx: tokio::sync::mpsc::Sender<crate::schema::AgentEvent>,
    cfg_handle: Arc<RwLock<AgentConfig>>,
    reconcile_signal: Arc<tokio::sync::Notify>,
) -> Option<tokio::sync::mpsc::Sender<crate::schema::AgentEvent>> {
    match start(
        backend_url,
        agent_id,
        tokens,
        hostname,
        pipeline_tx,
        cfg_handle,
        reconcile_signal,
    )
    .await
    {
        Ok(tx) => {
            info!("Prevention subsystem started");
            Some(tx)
        }
        Err(e) => {
            warn!(error = %e, "prevention subsystem failed to start — continuing in telemetry-only mode");
            None
        }
    }
}

/// Build / spawn the prevention subsystem.  Returns the sender used by the
/// tee in the main consumer to forward events to the enforcement engine.
pub async fn start(
    backend_url: &str,
    agent_id: &str,
    tokens: Arc<crate::identity::SessionTokens>,
    hostname: &str,
    pipeline_tx: tokio::sync::mpsc::Sender<crate::schema::AgentEvent>,
    cfg_handle: Arc<RwLock<AgentConfig>>,
    reconcile_signal: Arc<tokio::sync::Notify>,
) -> Result<tokio::sync::mpsc::Sender<crate::schema::AgentEvent>> {
    ensure_state_dirs();

    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<crate::schema::AgentEvent>(1024);

    let audit = AuditEmitter::new(pipeline_tx.clone(), agent_id.into(), hostname.into());
    #[cfg(windows)]
    let audit = audit.with_user_notifications(Arc::clone(&cfg_handle));

    let policy_path = local_policy_path();
    let store = load_local_policy(&policy_path)
        .with_context(|| format!("load {}", policy_path.display()))?;
    let policy = PolicyHandle::new(store);

    let backend = detect_backend();
    if let Err(e) = ensure_chains(backend) {
        warn!(error = %e, "could not initialise the network containment backend — IP/isolation actions will fail");
    }

    let engine_cfg = EngineConfig {
        net_backend: backend,
        management_host: Some(backend_host(backend_url).context("invalid management backend URL")?),
    };

    // Once the trust record exists it holds the replay state; the old file is
    // not even read, so a damaged one cannot stop the command channel either.
    let verifier = match if crate::trust::legacy_files_in_use() {
        Verifier::new(&command_pubkey_path(), agent_id.to_string(), &nonce_store())
    } else {
        Verifier::without_replay_store(&command_pubkey_path(), agent_id.to_string())
    } {
        Ok(v) => Some(Arc::new(match crate::sigv2::get() {
            Some(v2) => v.with_v2(v2),
            None => v,
        })),
        Err(e) => {
            warn!(error = %e, "command verifier unavailable — backend commands will not be processed");
            None
        }
    };

    // Register of honeytokens this host has deployed (deploy/revoke lifecycle).
    let honeytokens = Arc::new(crate::deception::HoneytokenStore::load());
    info!(count = honeytokens.len(), "Honeytoken register loaded");

    // Periodic on-disk verification: confirms each planted token still exists
    // (and is unchanged), so the backend can flag one deleted/tampered
    // out-of-band — i.e. without tripping the eBPF access detector. Also kicked
    // immediately after a deploy/revoke via `reconcile_signal`.
    spawn_honeytoken_health(
        audit.clone(),
        Arc::clone(&honeytokens),
        Arc::clone(&reconcile_signal),
    );

    // The agent proves its own alarm path: every deployed token is opened by a
    // child process now and then and the sensor has to report it.
    spawn_honeytoken_selftest(
        audit.clone(),
        Arc::clone(&honeytokens),
        Arc::clone(&cfg_handle),
    );

    // Living decoys: keep the access time of the tokens plausible (opt-in).
    spawn_honeytoken_living(Arc::clone(&honeytokens), Arc::clone(&cfg_handle));

    // Results of signed commands, kept until the backend acknowledged them.
    // Without a durable outbox no signed command runs (fail closed).
    let outbox = verifier.as_ref().and_then(|_| {
        match super::result_outbox::ResultOutbox::load(&super::command_result_outbox()) {
            Ok(outbox) => {
                report_interrupted(&outbox);
                Some(Arc::new(outbox))
            }
            Err(e) => {
                warn!(error = %e, "command result outbox unavailable — backend commands will not be processed");
                None
            }
        }
    });

    let mut engine = Engine::new(
        policy.clone(),
        audit.clone(),
        engine_cfg,
        Arc::clone(&honeytokens),
        Arc::clone(&cfg_handle),
    )
    .with_reconcile_signal(reconcile_signal)
    .with_ioc_blocks(super::ioc_blocks::IocBlocks::load(
        &super::ioc_blocks::path(),
    ));
    if let Some(outbox) = &outbox {
        engine = engine.with_result_outbox(Arc::clone(outbox));
    }
    let engine = Arc::new(engine);
    #[cfg(windows)]
    Arc::clone(&engine).start_firewall_expiry().await;
    #[cfg(not(windows))]
    engine.restore_isolation().await;
    Arc::clone(&engine).start_ioc_reconciler().await;
    Arc::clone(&engine).spawn_event_loop(event_rx);

    if let (Some(v), Some(outbox)) = (verifier, outbox) {
        let reporter = super::result_reporter::ResultReporter::new(
            backend_url,
            agent_id,
            Arc::clone(&tokens),
            Arc::clone(&outbox),
        )?;
        tokio::spawn(async move { reporter.run().await });
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(64);
        let poll_secs = cfg_handle
            .read()
            .map(|c| c.command_poll_interval_secs)
            .unwrap_or(5);
        let puller = CommandPuller::new(
            backend_url,
            agent_id,
            tokens,
            v,
            audit.clone(),
            cmd_tx,
            poll_secs,
        )?;
        tokio::spawn(async move { puller.run().await });
        Arc::clone(&engine).spawn_command_loop(cmd_rx);
    }

    Ok(event_tx)
}

/// Commands the trust record says were consumed but never finished: a crash
/// between the two. They are reported, never executed.
fn report_interrupted(outbox: &super::result_outbox::ResultOutbox) {
    let open = match crate::trust::open_commands() {
        Ok(open) => open,
        Err(e) => {
            warn!(error = %e, "cannot tell which commands were interrupted");
            return;
        }
    };
    for command in open {
        let id = command.command_id;
        match outbox.record_interrupted(id, &command.action) {
            Ok(()) => crate::trust::finish_command(id, true),
            Err(e) => warn!(error = %e, command_id = %id, "cannot report an interrupted command"),
        }
    }
}

/// Periodic honeytoken health/existence verifier.
///
/// Answers a question the eBPF access detector cannot: *is the planted token
/// still there, and unchanged?* — catching a token deleted or edited
/// out-of-band (while the agent was down, or by a tool the content-read gate
/// does not cover). Emits one `prevention.honeytoken_health` audit event per
/// registered token each pass, which the backend correlates into the token's
/// `file_status` / `last_verified_at`. Runs on a modest interval and also fires
/// immediately on a deploy/revoke kick so a fresh token is verified within ms.
fn spawn_honeytoken_health(
    audit: AuditEmitter,
    store: Arc<crate::deception::HoneytokenStore>,
    reconcile_signal: Arc<tokio::sync::Notify>,
) {
    use crate::schema::{EventAction, Severity};
    // Slow enough to stay near-silent on a steady host, fresh enough that an
    // out-of-band deletion surfaces within a minute.
    const HEALTH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(HEALTH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = reconcile_signal.notified() => {}
            }
            // The engine mutates this same register on deploy/revoke, so the live
            // Arc already reflects the current set of planted tokens.
            for rec in store.list() {
                let rec_for_check = rec.clone();
                let health = match tokio::task::spawn_blocking(move || {
                    crate::deception::verify_record(&rec_for_check)
                })
                .await
                {
                    Ok(health) => health,
                    Err(error) => {
                        warn!(%error, token_id = %rec.id, "honeytoken verification task failed");
                        continue;
                    }
                };
                let severity = if health.present && !health.modified {
                    Severity::Info
                } else {
                    Severity::High
                };
                let reason = match health.status_label() {
                    "missing" => format!("honeytoken '{}' is missing from disk", rec.kind),
                    "modified" if health.actual_sha256.is_none() => {
                        format!("honeytoken '{}' cannot be safely verified", rec.kind)
                    }
                    "modified" => {
                        format!("honeytoken '{}' content changed since deployment", rec.kind)
                    }
                    _ => format!("honeytoken '{}' present and unchanged", rec.kind),
                };
                audit.record(
                    AuditRecord::ok(
                        EventAction::HoneytokenHealth,
                        severity,
                        "honeytoken_health",
                        rec.path.clone(),
                        reason,
                    )
                    .success(health.present && !health.modified)
                    // No command_id: health is autonomous telemetry, not a
                    // command result — leaving it out keeps the backend from
                    // mistaking it for the deploy command's completion.
                    .details(serde_json::json!({
                        "id": rec.id,
                        "kind": rec.kind,
                        "present": health.present,
                        "modified": health.modified,
                        "file_status": health.status_label(),
                        "expected_sha256": rec.sha256,
                        "actual_sha256": health.actual_sha256,
                        // Is anything actually watching this token?
                        "detection": detection_mode(),
                    })),
                );
            }
        }
    });
}

/// Scheduled end-to-end self-test of every deployed honeytoken (see
/// `deception::selftest`). Each token has its own due time: the first one is
/// jittered after start so a fleet that restarts together does not test together,
/// later ones follow the configured interval with ±10 % jitter. Tokens are tested
/// one after another, never in parallel.
fn spawn_honeytoken_selftest(
    audit: AuditEmitter,
    store: Arc<crate::deception::HoneytokenStore>,
    cfg_handle: Arc<RwLock<AgentConfig>>,
) {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    // A uniformly distributed value in `0..bound` from a random UUID: enough for
    // jitter, and it avoids a dependency for it.
    fn jitter(bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        let bytes = uuid::Uuid::new_v4().into_bytes();
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[..8]);
        u64::from_le_bytes(word) % bound
    }

    tokio::spawn(async move {
        let mut due: HashMap<String, Instant> = HashMap::new();
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let interval = cfg_handle
                .read()
                .map(|c| c.honeytoken_selftest_interval())
                .unwrap_or_else(|_| {
                    Duration::from_secs(crate::config::DEFAULT_SELFTEST_INTERVAL_SECS)
                });
            let now = Instant::now();
            let tokens = crate::deception::selftest::targets(&store);
            due.retain(|path, _| tokens.iter().any(|t| &t.path == path));
            for token in tokens {
                let at = *due.entry(token.path.clone()).or_insert_with(|| {
                    // First test: within the first 10 minutes to 6 hours, never later
                    // than one interval.
                    let window = Duration::from_secs(6 * 3600).min(interval);
                    now + Duration::from_secs(600).min(window)
                        + Duration::from_secs(jitter(window.as_secs().saturating_sub(600).max(1)))
                });
                if now < at {
                    continue;
                }
                let _ = crate::deception::selftest::run(&store, &audit, &token.path, None).await;
                let spread = interval.as_secs() / 10;
                let next = interval.as_secs() - spread + jitter(spread * 2 + 1);
                due.insert(token.path, Instant::now() + Duration::from_secs(next));
            }
        }
    });
}

/// Opt-in upkeep of the tokens' access times (see `deception::living`). Checks every six
/// hours; each token is looked at about once a day, with jitter, and the planner itself
/// decides on most of those days that nothing should change.
fn spawn_honeytoken_living(
    store: Arc<crate::deception::HoneytokenStore>,
    cfg_handle: Arc<RwLock<AgentConfig>>,
) {
    use std::collections::HashMap;
    use std::time::{Duration, Instant, SystemTime};

    tokio::spawn(async move {
        let mut due: HashMap<String, Instant> = HashMap::new();
        let mut ticker = tokio::time::interval(Duration::from_secs(6 * 3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if !cfg_handle
                .read()
                .map(|c| c.honeytoken_living_enabled)
                .unwrap_or(false)
            {
                due.clear();
                continue;
            }
            let now = Instant::now();
            let tokens = store.list();
            due.retain(|path, _| tokens.iter().any(|t| &t.path == path));
            for token in tokens {
                let at = *due.entry(token.path.clone()).or_insert(now);
                if now < at {
                    continue;
                }
                let bytes = uuid::Uuid::new_v4().into_bytes();
                let mut word = [0u8; 8];
                word.copy_from_slice(&bytes[..8]);
                let roll = u64::from_le_bytes(word);
                let rec = token.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::deception::living::apply(&rec, SystemTime::now(), roll)
                })
                .await;
                // Next look in 20..28 hours.
                let next = 20 * 3600 + roll % (8 * 3600);
                due.insert(token.path, Instant::now() + Duration::from_secs(next));
            }
        }
    });
}

/// What is actually watching the planted tokens right now. Linux reports the
/// eBPF sensor (`kernel` / `none`); Windows reports how decoy reads are
/// detected (`kernel`, `audit`, `last_access`, `tamper_only`), so the console
/// never calls a host protected whose decoy sits on disk unwatched.
fn detection_mode() -> String {
    #[cfg(target_os = "linux")]
    {
        crate::detection::honeytoken::kernel_detection_mode().to_string()
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::telemetry::coverage::snapshot()
            .decoy_detection
            .unwrap_or_else(|| "none".to_string())
    }
}

pub(super) async fn resolve_management_ips(host: &str) -> Result<Vec<std::net::IpAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![ip]);
    }
    #[cfg(test)]
    if let Some(answer) = tests::management_answer(host) {
        return validate_management_ips(answer?);
    }
    // Refresh at the isolation boundary, without blocking a Tokio worker or
    // holding the signed-config lock. Failure must leave firewall state alone:
    // stale/empty management addresses cannot guarantee a recovery channel.
    let resolved = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, 443)),
    )
    .await
    .context("management DNS resolution timed out")?
    .context("management DNS resolution failed")?;
    validate_management_ips(resolved.map(|addr| addr.ip()).collect())
}

fn validate_management_ips(mut out: Vec<std::net::IpAddr>) -> Result<Vec<std::net::IpAddr>> {
    anyhow::ensure!(
        !out.is_empty(),
        "management DNS resolution returned no addresses"
    );
    out.sort();
    out.dedup();
    Ok(out)
}

/// Only Windows enforces the explicit resolver prerequisite. Literal backend
/// addresses need no DNS. Keep native discovery outside Tokio/config locks.
pub(super) async fn management_dns_servers(
    host: &str,
    _backend: super::network::Backend,
) -> Result<Option<Vec<std::net::IpAddr>>> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(None);
    }
    #[cfg(test)]
    if let Some(servers) = tests::management_dns(host) {
        return servers.map(Some);
    }
    #[cfg(windows)]
    {
        if !matches!(_backend, super::network::Backend::WindowsFirewall) {
            return Ok(None);
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::task::spawn_blocking(super::winfirewall::management_dns_servers),
        )
        .await
        .context("OS DNS discovery timed out")?
        .context("OS DNS discovery task failed")?
        .map(Some)
    }
    #[cfg(not(windows))]
    Ok(None)
}

fn backend_host(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    // Url::host_str brackets IPv6 literals; IpAddr and ToSocketAddrs need
    // the host itself rather than the serialized URL authority.
    let host = url.host_str()?;
    Some(
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_string(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    type Answers = VecDeque<std::result::Result<Vec<std::net::IpAddr>, &'static str>>;
    struct ManagementFixture {
        answers: Answers,
        dns: Option<std::result::Result<Vec<std::net::IpAddr>, &'static str>>,
    }
    thread_local! {
        static MANAGEMENT_ANSWERS: RefCell<Option<ManagementFixture>> = const { RefCell::new(None) };
    }

    pub(crate) struct ManagementAnswers;
    impl Drop for ManagementAnswers {
        fn drop(&mut self) {
            MANAGEMENT_ANSWERS.with(|slot| *slot.borrow_mut() = None);
        }
    }

    pub(crate) fn fake_management_answers(answers: Answers) -> ManagementAnswers {
        MANAGEMENT_ANSWERS
            .with(|slot| *slot.borrow_mut() = Some(ManagementFixture { answers, dns: None }));
        ManagementAnswers
    }

    pub(crate) fn fake_management_dns(
        answers: Answers,
        dns: std::result::Result<Vec<std::net::IpAddr>, &'static str>,
    ) -> ManagementAnswers {
        MANAGEMENT_ANSWERS.with(|slot| {
            *slot.borrow_mut() = Some(ManagementFixture {
                answers,
                dns: Some(dns),
            })
        });
        ManagementAnswers
    }

    pub(super) fn management_dns(host: &str) -> Option<Result<Vec<std::net::IpAddr>>> {
        if host != "control.example.test" {
            return None;
        }
        MANAGEMENT_ANSWERS.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|fixture| fixture.dns.clone())
                .map(|dns| dns.map_err(anyhow::Error::msg))
        })
    }

    pub(super) fn management_answer(host: &str) -> Option<Result<Vec<std::net::IpAddr>>> {
        if host != "control.example.test" {
            return None;
        }
        MANAGEMENT_ANSWERS.with(|slot| {
            slot.borrow_mut().as_mut().map(|fixture| {
                fixture
                    .answers
                    .pop_front()
                    .expect("unexpected management DNS lookup")
                    .map_err(anyhow::Error::msg)
            })
        })
    }

    #[tokio::test]
    async fn ipv6_backend_remains_reachable_during_isolation() {
        let host = backend_host("https://[2001:db8::1]:8443/api").unwrap();
        let allow = resolve_management_ips(&host).await.unwrap();
        assert_eq!(
            allow,
            vec!["2001:db8::1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(backend_host("https://[::1]/"), Some("::1".into()));
    }

    #[test]
    fn backend_host_rejects_invalid_or_hostless_urls() {
        for url in [
            "",
            "https://[2001:db8::1",
            "file:///tmp/backend",
            "https://",
        ] {
            assert_eq!(backend_host(url), None, "{url}");
        }
    }

    #[test]
    fn backend_host_extracts_hostname() {
        assert_eq!(
            backend_host("https://api.example.com/path"),
            Some("api.example.com".into())
        );
        assert_eq!(
            backend_host("https://api.example.com:8443"),
            Some("api.example.com".into())
        );
        assert_eq!(
            backend_host("http://10.0.0.1:9000"),
            Some("10.0.0.1".into())
        );
        assert_eq!(backend_host(""), None);
    }
}
