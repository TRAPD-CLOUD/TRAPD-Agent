use super::{
    clamp_unattributed_isolation, creation_drives_exec_enforcement, is_valid_target_pid, Engine,
    EngineConfig, ResponseLevel,
};
use crate::config::AgentConfig;
use crate::deception::HoneytokenStore;
use crate::prevention::audit::AuditEmitter;
use crate::prevention::network::Backend;
use crate::prevention::policy::{Match, PolicyHandle, PolicyStore, RuleAction};
use crate::prevention::response::{self, AutoAction, Targets};
use crate::schema::{AgentEvent, EventAction, EventData};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

/// Build an `Engine` wired to an in-memory audit channel for command-path
/// tests. The honeytoken store points at a throwaway temp path (missing →
/// starts empty) and the network backend is `None` so nothing touches the
/// host firewall.
fn test_engine() -> (Engine, mpsc::Receiver<AgentEvent>) {
    let (tx, rx) = mpsc::channel(16);
    let audit = AuditEmitter::new(tx, "test-agent".into(), "test-host".into());
    let ht_path = std::env::temp_dir().join(format!(
        "trapd-test-ht-{}-{:p}.json",
        std::process::id(),
        &rx
    ));
    let engine = Engine::new(
        PolicyHandle::new(PolicyStore::default()),
        audit,
        EngineConfig {
            net_backend: Backend::None,
            management_host: None,
        },
        Arc::new(HoneytokenStore::load_from(ht_path)),
        Arc::new(RwLock::new(AgentConfig::default())),
    );
    (engine, rx)
}

#[tokio::test]
async fn signal_and_shadow_findings_never_trigger_automatic_response() {
    use crate::schema::{DetectionData, DetectionMode, EventClass, Severity};
    for mode in [DetectionMode::Signal, DetectionMode::Shadow] {
        let (engine, mut rx) = test_engine();
        {
            let mut cfg = engine.cfg_handle.write().unwrap();
            cfg.prevention_enabled = true;
            cfg.auto_response_enabled = true;
            cfg.auto_response_action = "alert".into();
            cfg.auto_response_min_severity = "low".into();
            cfg.auto_response_min_confidence = 0;
            cfg.auto_response_allowlist.clear();
        }
        let det = DetectionData {
            rule_id: "credential_access.lsass_memory_access".into(),
            category: "credential_access".into(),
            confidence: 100,
            mode: Some(mode),
            ..Default::default()
        };
        let event = AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Detection,
            EventAction::Detected,
            Severity::Critical,
            EventData::Detection(Box::new(det.clone())),
        );
        engine.auto_respond_detection(&event, &det).await;
        assert!(
            rx.try_recv().is_err(),
            "a non-alert must not emit a prevention action"
        );
        assert!(engine.auto_cooldown.lock().await.is_empty());
    }
}

/// Plan 6.3: the `lnx.memory.memfd_exec` simulation raises a critical,
/// confidence-90 `memory.memfd_exec` finding, which meets the default
/// auto-response thresholds. Marked, it must never kill or isolate.
#[tokio::test]
async fn validation_marked_memory_finding_never_triggers_kill_or_isolate() {
    use crate::schema::{DetectionData, DetectionMode, EventClass, Severity};
    let det = DetectionData {
        rule_id: "memory.memfd_exec".into(),
        category: "memory".into(),
        confidence: 90,
        mode: Some(DetectionMode::Alert),
        subject: "pid 999999 (sleep)".into(),
        // A pid that cannot exist (above pid_max), so a wrong kill finds nothing.
        evidence: serde_json::json!({ "pid": 4_194_305, "process_start_time": 1 }),
        ..Default::default()
    };
    let event = |marked: bool| {
        let mut e = AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Detection,
            EventAction::Detected,
            Severity::Critical,
            EventData::Detection(Box::new(det.clone())),
        );
        if marked {
            e.validation = Some(trapd_schema::ValidationMark {
                run_id: uuid::Uuid::new_v4(),
                scenario: "lnx.memory.memfd_exec".into(),
                step: 0,
            });
        }
        e
    };
    for action in ["kill", "isolate", "alert"] {
        let (engine, mut rx) = test_engine();
        {
            let mut cfg = engine.cfg_handle.write().unwrap();
            cfg.prevention_enabled = true;
            cfg.auto_response_enabled = true;
            cfg.auto_response_action = action.into();
            cfg.auto_response_min_severity = "critical".into();
            cfg.auto_response_min_confidence = 90;
            cfg.auto_response_allowlist.clear();
        }
        engine.auto_respond_detection(&event(true), &det).await;
        assert!(rx.try_recv().is_err(), "{action}: marked finding acted on");
        assert!(engine.auto_cooldown.lock().await.is_empty(), "{action}");
    }
    // Control: the same finding unmarked does reach the response decision.
    let (engine, mut rx) = test_engine();
    {
        let mut cfg = engine.cfg_handle.write().unwrap();
        cfg.prevention_enabled = true;
        cfg.auto_response_enabled = true;
        cfg.auto_response_action = "alert".into();
        cfg.auto_response_min_severity = "critical".into();
        cfg.auto_response_min_confidence = 90;
        cfg.auto_response_allowlist.clear();
    }
    engine.auto_respond_detection(&event(false), &det).await;
    assert!(rx.try_recv().is_ok(), "unmarked finding is decided on");
}

#[tokio::test]
async fn historical_windows_findings_never_authorize_automatic_response() {
    use crate::schema::{DetectionData, DetectionMode, EventClass, Severity};
    let (engine, mut rx) = test_engine();
    {
        let mut cfg = engine.cfg_handle.write().unwrap();
        cfg.prevention_enabled = true;
        cfg.auto_response_enabled = true;
        cfg.auto_response_action = "alert".into();
        cfg.auto_response_min_severity = "low".into();
        cfg.auto_response_min_confidence = 0;
        cfg.auto_response_allowlist.clear();
    }
    let det = DetectionData {
        rule_id: "execution.powershell_encoded".into(),
        category: "execution".into(),
        confidence: 100,
        mode: Some(DetectionMode::Alert),
        ..Default::default()
    };
    let event = AgentEvent::new(
        "test".into(),
        "host".into(),
        EventClass::Detection,
        EventAction::Detected,
        Severity::Critical,
        EventData::Detection(Box::new(det.clone())),
    )
    .with_source("windows_eventlog:Security:4688");
    engine.auto_respond_detection(&event, &det).await;
    assert!(
        rx.try_recv().is_err(),
        "archived evidence needs current verification before a response"
    );
}

#[tokio::test]
async fn isolation_dns_preflight_rejects_before_any_firewall_mutation() {
    use crate::prevention::network::test_support::{no_calls, setup};
    use crate::prevention::runtime::tests::fake_management_dns;
    let (mut engine, mut audit_rx) = test_engine();
    engine.cfg.net_backend = Backend::Iptables;
    engine.cfg.management_host = Some("control.example.test".into());
    engine.cfg_handle.write().unwrap().prevention_enabled = true;
    let backend = "192.0.2.1".parse().unwrap();
    let dns = "192.0.2.53".parse().unwrap();
    let dns_v6 = "2001:db8::53".parse().unwrap();
    for servers in [Ok(vec![dns, dns_v6]), Ok(vec![]), Err("OS DNS unavailable")] {
        let _fixture = fake_management_dns([Ok(vec![backend])].into(), servers);
        setup(false);
        engine.cmd_isolate(vec![dns], "dns-preflight").await;
        assert!(no_calls(), "DNS preflight failure must preserve rules");
        let EventData::Prevention(audit) = audit_rx.try_recv().unwrap().data else {
            panic!("audit");
        };
        assert!(!audit.success);
        assert!(audit.reason.contains("DNS"), "{}", audit.reason);
    }
    // A backend address must not implicitly authorize a DNS-server exception.
    let _fixture = fake_management_dns([Ok(vec![backend])].into(), Ok(vec![backend]));
    setup(false);
    engine.cmd_isolate(vec![], "dns-preflight").await;
    assert!(no_calls());
}

#[tokio::test]
async fn isolation_dns_preflight_accepts_explicit_resolvers_and_literal_backends() {
    use crate::prevention::network::test_support::{called, setup};
    use crate::prevention::runtime::tests::fake_management_dns;
    let (mut engine, _) = test_engine();
    engine.cfg.net_backend = Backend::Iptables;
    engine.cfg.management_host = Some("control.example.test".into());
    engine.cfg_handle.write().unwrap().prevention_enabled = true;
    let backend = "192.0.2.1".parse().unwrap();
    let dns = "192.0.2.53".parse().unwrap();
    let dns_v6 = "2001:db8::53".parse().unwrap();
    let _fixture = fake_management_dns(
        [Ok(vec![backend]), Ok(vec![backend])].into(),
        Ok(vec![dns, dns_v6]),
    );
    engine.cfg_handle.write().unwrap().isolation_allowlist_ips = vec![dns.to_string()];
    let allow = engine.isolation_allowlist(&[dns_v6]).await.unwrap();
    assert_eq!(allow.len(), 3);
    assert!(allow.contains(&backend) && allow.contains(&dns) && allow.contains(&dns_v6));
    setup(false);
    engine
        .cmd_isolate(vec![dns_v6], "dns-preflight-allowed")
        .await;
    assert!(called(
        "iptables",
        &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.53", "-j", "ACCEPT"]
    ));
    assert!(called(
        "ip6tables",
        &["-A", "TRAPD_ISOLATE", "-d", "2001:db8::53", "-j", "ACCEPT"]
    ));
    engine.cfg.management_host = Some("2001:db8::1".into());
    let allow = engine.isolation_allowlist(&[]).await.unwrap();
    assert!(allow.contains(&"2001:db8::1".parse().unwrap()));
}

#[tokio::test]
async fn isolation_resolves_the_backend_hostname_at_action_time() {
    let (mut engine, _) = test_engine();
    engine.cfg.management_host = Some("localhost".into());
    let allow = engine.isolation_allowlist(&[]).await.unwrap();
    assert!(
        allow.iter().any(std::net::IpAddr::is_loopback),
        "backend DNS was not refreshed: {allow:?}"
    );
}

#[tokio::test]
async fn isolation_refreshes_rotated_dns_for_all_paths_and_fails_before_mutation() {
    use crate::prevention::network::test_support::{called, no_calls, setup};
    use crate::prevention::runtime::tests::fake_management_answers;
    let (mut engine, mut audit_rx) = test_engine();
    engine.cfg.net_backend = Backend::Iptables;
    engine.cfg.management_host = Some("control.example.test".into());
    {
        let mut cfg = engine.cfg_handle.write().unwrap();
        cfg.prevention_enabled = true;
        cfg.honeytoken_response = "isolate".into();
    }
    let old = "192.0.2.1".parse().unwrap();
    let new = "192.0.2.2".parse().unwrap();
    let ipv6 = "2001:db8::2".parse().unwrap();
    let _answers = fake_management_answers(
        [
            Ok(vec![old]),
            Ok(vec![new, ipv6, new]),
            Ok(vec![new, ipv6]),
            Ok(vec![new, ipv6]),
            Err("DNS unavailable"),
            Ok(vec![]),
        ]
        .into(),
    );
    setup(false);
    engine.cmd_isolate(vec![], "initial-dns").await;
    assert!(called(
        "iptables",
        &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.1", "-j", "ACCEPT"]
    ));
    for path in ["command", "automatic", "honeytoken"] {
        setup(false);
        match path {
            "command" => engine.cmd_isolate(vec![], "rotated-dns").await,
            "automatic" => {
                engine
                    .execute_auto(
                        "dns-fixture",
                        "test",
                        "host",
                        &Targets {
                            pid: None,
                            process_start_time: None,
                            file_path: None,
                        },
                        &response::Decision {
                            action: AutoAction::Isolate,
                            reason: "fixture".into(),
                        },
                    )
                    .await
            }
            _ => {
                let mut data = access(false, None);
                data.accessor.pid = 0;
                engine.respond_honeytoken(&data).await;
            }
        }
        assert!(
            called(
                "iptables",
                &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.2", "-j", "ACCEPT"]
            ),
            "{path}"
        );
        assert!(
            called(
                "ip6tables",
                &["-A", "TRAPD_ISOLATE", "-d", "2001:db8::2", "-j", "ACCEPT"]
            ),
            "{path}"
        );
        assert!(
            !called(
                "iptables",
                &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.1", "-j", "ACCEPT"]
            ),
            "stale DNS allowance on {path}"
        );
    }
    while audit_rx.try_recv().is_ok() {}
    for cmd in ["failed-dns", "empty-dns"] {
        setup(false);
        engine
            .cmd_isolate(vec!["198.51.100.1".parse().unwrap()], cmd)
            .await;
        assert!(no_calls(), "failed resolution must not alter rules");
        let EventData::Prevention(audit) = audit_rx.try_recv().unwrap().data else {
            panic!("audit");
        };
        assert!(!audit.success);
    }
}

#[tokio::test]
async fn isolation_rechecks_live_prevention_setting_before_firewall_mutation() {
    use crate::prevention::network::test_support::{no_calls, setup};
    let (mut engine, mut audit_rx) = test_engine();
    engine.cfg.net_backend = Backend::Iptables;
    engine.cfg.management_host = Some("::1".into());
    engine.cfg_handle.write().unwrap().prevention_enabled = false;
    setup(false);
    engine.cmd_isolate(vec![], "disabled-prevention").await;
    assert!(no_calls());
    let EventData::Prevention(audit) = audit_rx.try_recv().unwrap().data else {
        panic!("audit");
    };
    assert!(!audit.success);
}

#[tokio::test]
async fn isolation_uses_live_allowlist_for_commands_and_automatic_responses() {
    use crate::prevention::network::test_support::{called, setup};
    let (mut engine, _audit_rx) = test_engine();
    engine.cfg.net_backend = Backend::Iptables;
    engine.cfg.management_host = Some("2001:db8::1".into());
    {
        let mut cfg = engine.cfg_handle.write().unwrap();
        cfg.prevention_enabled = true;
        cfg.honeytoken_response = "isolate".into();
        cfg.isolation_allowlist_ips = vec!["192.0.2.10".into()];
    }
    setup(false);
    engine.cmd_isolate(vec![], "initial").await;
    assert!(called(
        "iptables",
        &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.10", "-j", "ACCEPT"]
    ));
    engine.cfg_handle.write().unwrap().isolation_allowlist_ips =
        vec!["192.0.2.20".into(), "invalid".into()];
    for response_path in ["command", "automatic", "honeytoken"] {
        setup(false);
        match response_path {
            "command" => {
                engine
                    .cmd_isolate(vec!["192.0.2.30".parse().unwrap()], "updated")
                    .await
            }
            "automatic" => {
                engine
                    .execute_auto(
                        "test-rule",
                        "test",
                        "test",
                        &Targets {
                            pid: None,
                            process_start_time: None,
                            file_path: None,
                        },
                        &response::Decision {
                            action: AutoAction::Isolate,
                            reason: "test".into(),
                        },
                    )
                    .await
            }
            _ => {
                let mut data = access(false, None);
                data.accessor.pid = 0;
                engine.respond_honeytoken(&data).await;
            }
        }
        assert!(
            called(
                "ip6tables",
                &["-A", "TRAPD_ISOLATE", "-d", "2001:db8::1", "-j", "ACCEPT"]
            ),
            "{response_path}"
        );
        assert!(
            called(
                "iptables",
                &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.20", "-j", "ACCEPT"]
            ),
            "{response_path}"
        );
        assert!(
            !called(
                "iptables",
                &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.10", "-j", "ACCEPT"]
            ),
            "removed allowance on {response_path}"
        );
        if response_path == "command" {
            assert!(called(
                "iptables",
                &["-A", "TRAPD_ISOLATE", "-d", "192.0.2.30", "-j", "ACCEPT"]
            ));
        }
    }
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "blocks TEST-NET; requires elevated enforcing Windows host"]
async fn native_windows_firewall_engine_expiry_updates_dedup_and_audit() {
    let (mut engine, mut audit_rx) = test_engine();
    engine.cfg.net_backend = Backend::WindowsFirewall;
    engine
        .cmd_block_ip("203.0.113.81/32", Some(0), "command-expiry")
        .await;
    assert!(engine.blocked.lock().await.contains("203.0.113.81/32"));
    let blocked_event = audit_rx.recv().await.unwrap();
    assert!(matches!(blocked_event.action, EventAction::IpBlocked));
    match blocked_event.data {
        EventData::Prevention(data) => assert!(data.success),
        _ => panic!("expected prevention audit"),
    }
    engine.reconcile_firewall_expiry().await;
    assert!(engine.blocked.lock().await.is_empty());
    let expired_event = audit_rx.recv().await.unwrap();
    assert!(matches!(expired_event.action, EventAction::IpUnblocked));
    match expired_event.data {
        EventData::Prevention(data) => {
            assert!(data.success);
            assert_eq!(data.target, "203.0.113.81");
            assert_eq!(data.command_id.as_deref(), Some("command-expiry"));
        }
        _ => panic!("expected prevention audit"),
    }
}

#[cfg(any(target_os = "linux", windows))]
struct ChildFixture(std::process::Child);

#[cfg(any(target_os = "linux", windows))]
impl ChildFixture {
    fn new() -> Self {
        #[cfg(windows)]
        let mut command = {
            let mut c = std::process::Command::new("ping");
            c.args(["-n", "60", "127.0.0.1"]);
            c
        };
        #[cfg(target_os = "linux")]
        let mut command = {
            let mut c = std::process::Command::new("sleep");
            c.arg("60");
            c
        };
        Self(
            command
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    fn pid(&self) -> i32 {
        self.0.id() as i32
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Drop for ChildFixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(any(target_os = "linux", windows))]
fn memory_command(
    pid: i32,
    generation: Option<u64>,
) -> crate::prevention::commands::CommandEnvelope {
    let mut payload =
        serde_json::json!({ "kind": "collect_process_memory", "pid": pid, "max_bytes": 4096 });
    if let Some(start) = generation {
        payload["process_start_time"] = serde_json::json!(start);
    }
    serde_json::from_value(serde_json::json!({
        "command_id": uuid::Uuid::new_v4(),
        "issued_at": chrono::Utc::now(),
        "expires_at": chrono::Utc::now() + chrono::Duration::minutes(1),
        "agent_id": "test-agent",
        "nonce": uuid::Uuid::new_v4(),
        "payload": payload,
    }))
    .unwrap()
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn memory_commands_reject_zero_and_stale_generations_without_artifacts() {
    let child = ChildFixture::new();
    let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    for generation in [0, start + 1] {
        let (engine, mut rx) = test_engine();
        engine.cfg_handle.write().unwrap().rtr_enabled = true;
        let env = memory_command(child.pid(), Some(generation));
        let command_id = env.command_id.to_string();
        engine.handle(env).await;
        let event = rx.try_recv().unwrap();
        assert!(matches!(event.action, EventAction::CommandRejected));
        let EventData::Prevention(audit) = event.data else {
            panic!("audit")
        };
        assert!(!audit.success);
        assert_eq!(audit.command_id.as_deref(), Some(command_id.as_str()));
        assert_eq!(audit.details["process_start_time"], generation);
        assert!(
            audit.details.get("memory_b64").is_none(),
            "refusals must not include a memory artifact"
        );
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn memory_command_early_refusals_preserve_the_requested_generation() {
    for (pid, enabled, reason) in [
        (1, true, "invalid target"),
        (54321, false, "RTR is disabled"),
    ] {
        let (engine, mut rx) = test_engine();
        engine.cfg_handle.write().unwrap().rtr_enabled = enabled;
        engine.handle(memory_command(pid, Some(7))).await;
        let event = rx.try_recv().unwrap();
        assert!(matches!(event.action, EventAction::CommandRejected));
        let EventData::Prevention(audit) = event.data else {
            panic!("audit")
        };
        assert!(!audit.success);
        assert!(audit.reason.contains(reason));
        assert_eq!(audit.details["process_start_time"], 7);
        assert!(audit.details.get("memory_b64").is_none());
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn memory_commands_reject_missing_generation_without_an_artifact() {
    let child = ChildFixture::new();
    let (engine, mut rx) = test_engine();
    engine.cfg_handle.write().unwrap().rtr_enabled = true;
    engine.handle(memory_command(child.pid(), None)).await;
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::CommandRejected));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(!audit.success);
    assert_eq!(
        audit.details.get("process_start_time"),
        Some(&serde_json::Value::Null)
    );
    assert!(audit.details.get("memory_b64").is_none());
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn memory_commands_read_the_observed_child_and_audit_the_generation() {
    let child = ChildFixture::new();
    let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    let generation = Some(start);
    let (engine, mut rx) = test_engine();
    engine.cfg_handle.write().unwrap().rtr_enabled = true;
    engine.handle(memory_command(child.pid(), generation)).await;
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::CommandAccepted));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(audit.success);
    assert_eq!(
        audit.details["process_start_time"],
        serde_json::json!(generation)
    );
    let memory = audit.details["memory_b64"].as_str().unwrap();
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(memory)
        .unwrap();
    assert!(!bytes.is_empty());
    assert!(bytes.len() <= 4096);
}

#[cfg(unix)]
#[test]
fn an_operator_quarantine_of_a_protected_file_reports_failure_for_its_command() {
    let (engine, mut rx) = test_engine();
    engine.cmd_quarantine("/etc/passwd", "cmd-1");
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::FileQuarantined));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(!audit.success);
    assert_eq!(audit.command_id.as_deref(), Some("cmd-1"));
    assert!(std::path::Path::new("/etc/passwd").exists());
}

#[tokio::test]
async fn a_failed_isolation_and_release_report_failure_for_their_command() {
    let (engine, mut rx) = test_engine();
    engine.cmd_isolate(vec![], "cmd-2").await;
    engine.cmd_deisolate("cmd-3");
    for (action, id) in [("isolate", "cmd-2"), ("release", "cmd-3")] {
        let EventData::Prevention(audit) = rx.try_recv().unwrap().data else {
            panic!("audit")
        };
        assert!(!audit.success, "{action}");
        assert_eq!(audit.command_id.as_deref(), Some(id));
    }
}

#[cfg(any(target_os = "linux", windows))]
fn process_command(
    kind: &str,
    pid: i32,
    generation: Option<u64>,
) -> crate::prevention::commands::CommandEnvelope {
    use crate::prevention::commands::{CommandPayload, ProcessGeneration};
    let mut envelope: crate::prevention::commands::CommandEnvelope =
        serde_json::from_value(serde_json::json!({
            "command_id": uuid::Uuid::new_v4(), "issued_at": chrono::Utc::now(),
            "expires_at": chrono::Utc::now() + chrono::Duration::minutes(1),
            "agent_id": "test-agent", "nonce": uuid::Uuid::new_v4(),
            "payload": { "kind": kind, "pid": pid },
        }))
        .unwrap();
    // Built directly so a value the wire format refuses (0) still reaches
    // the engine, whose own check must reject it as well.
    let process_generation = generation.map(ProcessGeneration);
    envelope.payload = match kind {
        "kill_pid" => CommandPayload::KillPid {
            pid,
            process_generation,
        },
        "freeze_pid" => CommandPayload::FreezePid {
            pid,
            process_generation,
        },
        "thaw_pid" => CommandPayload::ThawPid {
            pid,
            process_generation,
        },
        other => panic!("unexpected process command {other}"),
    };
    envelope
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn backpressured_dispatch_preserves_the_result_and_rechecks_expiry() {
    let (engine, mut results) = test_engine();
    for _ in 0..results.max_capacity() {
        engine.audit.emit(
            EventAction::CommandRejected,
            crate::schema::Severity::Info,
            "test",
            "fixture",
            false,
            "fixture",
            None,
            None,
            serde_json::Value::Null,
        );
    }
    let mut child = ChildFixture::new();
    let generation = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    let mut cmd = process_command("kill_pid", child.pid(), Some(generation));
    cmd.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    let id = cmd.command_id.to_string();
    let (tx, rx) = mpsc::channel(1);
    Arc::new(engine).spawn_command_loop(rx);
    tx.send(cmd).await.unwrap();
    for _ in 0..results.max_capacity() {
        results.recv().await.unwrap();
    }
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), results.recv())
        .await
        .unwrap()
        .unwrap();
    let EventData::Prevention(result) = event.data else {
        panic!("missing result")
    };
    assert_eq!(result.command_id.as_deref(), Some(id.as_str()));
    assert!(!result.success);
    assert!(result.reason.contains("expired"));
    assert!(child.0.try_wait().unwrap().is_none());
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn manual_process_commands_reject_wrong_generations_without_collecting_snapshots() {
    for kind in ["kill_pid", "freeze_pid", "thaw_pid"] {
        for stale in [false, true] {
            let mut child = ChildFixture::new();
            let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
            let generation = if stale { start + 1 } else { 0 };
            let (engine, mut rx) = test_engine();
            engine
                .handle(process_command(kind, child.pid(), Some(generation)))
                .await;
            let event = rx.try_recv().unwrap();
            assert!(matches!(event.action, EventAction::CommandRejected));
            let EventData::Prevention(audit) = event.data else {
                panic!("audit")
            };
            assert!(!audit.success);
            assert_eq!(audit.details["process_start_time"], generation);
            assert!(
                audit.details.get("snapshot").is_none(),
                "refusal must not inspect a different generation"
            );
            assert!(child.0.try_wait().unwrap().is_none());
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn manual_process_commands_reject_missing_generations() {
    for kind in ["kill_pid", "freeze_pid", "thaw_pid"] {
        let mut child = ChildFixture::new();
        let (engine, mut rx) = test_engine();
        engine
            .handle(process_command(kind, child.pid(), None))
            .await;
        let event = rx.try_recv().unwrap();
        assert!(matches!(event.action, EventAction::CommandRejected));
        let EventData::Prevention(audit) = event.data else {
            panic!("audit")
        };
        assert!(!audit.success);
        assert_eq!(
            audit.details.get("process_start_time"),
            Some(&serde_json::Value::Null)
        );
        assert!(audit.details.get("snapshot").is_none());
        assert!(child.0.try_wait().unwrap().is_none());
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn manual_process_commands_control_the_observed_child() {
    // This child would exit in one second unless freeze actually stops it.
    #[cfg(windows)]
    let mut command = {
        let mut c = std::process::Command::new("ping");
        c.args(["-n", "2", "127.0.0.1"]);
        c
    };
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut c = std::process::Command::new("sleep");
        c.arg("1");
        c
    };
    let mut child = ChildFixture(
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    let generation = Some(start);
    let (engine, mut rx) = test_engine();
    engine
        .handle(process_command("freeze_pid", child.pid(), generation))
        .await;
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::ProcessFrozen));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(audit.success);
    assert_eq!(
        audit.details["process_start_time"],
        serde_json::json!(generation)
    );
    assert_eq!(audit.details["snapshot"]["frozen"], true);
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "freeze must stop the short-lived child"
    );

    engine
        .handle(process_command("thaw_pid", child.pid(), generation))
        .await;
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::ProcessThawed));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(audit.success);
    assert_eq!(
        audit.details["process_start_time"],
        serde_json::json!(generation)
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while child.0.try_wait().unwrap().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("thaw must allow the child to exit");

    let mut target = ChildFixture::new();
    let start = crate::telemetry::identity::process_start_time(target.pid()).unwrap();
    let generation = Some(start);
    engine
        .handle(process_command("kill_pid", target.pid(), generation))
        .await;
    let event = rx.try_recv().unwrap();
    assert!(matches!(event.action, EventAction::ProcessBlocked));
    let EventData::Prevention(audit) = event.data else {
        panic!("audit")
    };
    assert!(audit.success);
    assert_eq!(
        audit.details["process_start_time"],
        serde_json::json!(generation)
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while target.0.try_wait().unwrap().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("kill must terminate the observed child");
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn automatic_execution_never_kills_an_unknown_or_reused_generation() {
    for stale in [false, true] {
        let mut child = ChildFixture::new();
        let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
        let (engine, mut rx) = test_engine();
        engine
            .execute_auto(
                "memory.inject",
                "memory",
                "fixture",
                &Targets {
                    pid: Some(child.pid()),
                    process_start_time: stale.then_some(start + 1),
                    file_path: None,
                },
                &response::Decision {
                    action: AutoAction::Kill,
                    reason: "test fixture".into(),
                },
            )
            .await;
        let EventData::Prevention(audit) = rx.try_recv().unwrap().data else {
            panic!("audit");
        };
        assert!(!audit.success);
        assert_eq!(audit.details["killed"], false);
        assert!(child.0.try_wait().unwrap().is_none());
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn honeytoken_actions_never_control_an_unknown_or_reused_generation() {
    for level in ["kill", "freeze"] {
        for stale in [false, true] {
            let mut child = ChildFixture::new();
            let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
            let (engine, mut rx) = test_engine();
            engine.cfg_handle.write().unwrap().honeytoken_response = level.into();
            let mut data = access(false, None);
            data.accessor.pid = child.pid();
            data.accessor.process_start_time = stale.then_some(start + 1);
            engine.respond_honeytoken(&data).await;
            let EventData::Prevention(audit) = rx.try_recv().unwrap().data else {
                panic!("audit");
            };
            assert_eq!(audit.details["killed"], false);
            assert_eq!(audit.details["frozen"], false);
            assert!(child.0.try_wait().unwrap().is_none());
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn network_actions_never_kill_an_unknown_or_reused_generation() {
    for stale in [false, true] {
        let mut child = ChildFixture::new();
        let start = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
        let (engine, mut rx) = test_engine();
        engine
            .enforce_net_match(
                "203.0.113.7".parse().unwrap(),
                443,
                Some(child.pid()),
                stale.then_some(start + 1),
                Match {
                    rule_id: "fixture".into(),
                    action: RuleAction::Block,
                    reason: "fixture".into(),
                    withheld: None,
                    indicator: false,
                },
                "flow",
                None,
            )
            .await;
        let EventData::Prevention(audit) = rx.try_recv().unwrap().data else {
            panic!("audit");
        };
        assert_eq!(audit.details["killed"], false);
        assert!(child.0.try_wait().unwrap().is_none());
    }
}

#[tokio::test]
async fn disabled_prevention_rejects_commands_before_policy_mutation() {
    let (engine, mut rx) = test_engine();
    engine.cfg_handle.write().unwrap().prevention_enabled = false;
    let now = chrono::Utc::now();
    engine
        .handle(crate::prevention::commands::CommandEnvelope {
            command_id: uuid::Uuid::new_v4(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(1),
            agent_id: "test-agent".into(),
            nonce: uuid::Uuid::new_v4(),
            payload: crate::prevention::commands::CommandPayload::UpdatePolicy {
                rules: vec![crate::prevention::policy::IocRule::Comm {
                    id: "x".into(),
                    value: "bash".into(),
                    action: crate::prevention::policy::RuleAction::Block,
                }],
            },
        })
        .await;
    assert!(
        engine.policy.read().rules().is_empty(),
        "disabled prevention must not dispatch commands"
    );
    assert!(matches!(
        rx.try_recv().unwrap().action,
        EventAction::CommandRejected
    ));
}

#[tokio::test]
async fn disabled_prevention_does_not_enforce_dns_rules() {
    let (engine, mut rx) = test_engine();
    engine.cfg_handle.write().unwrap().prevention_enabled = false;
    engine.policy.replace(
        PolicyStore::from_rules(vec![crate::prevention::policy::IocRule::Domain {
            id: "block".into(),
            value: "evil.example".into(),
            action: crate::prevention::policy::RuleAction::Block,
        }])
        .unwrap(),
    );
    engine
        .enforce_dns_resolution(&crate::schema::DnsResolutionData {
            qname: "evil.example".into(),
            qtype: "A".into(),
            resolved_ips: vec!["198.51.100.9".into()],
            cnames: vec![],
            server_addr: "10.0.0.1".into(),
            client_addr: "10.0.0.2".into(),
            transaction_id: 42,
            rcode: "NOERROR".into(),
            query_status: None,
            pid: None,
            process: None,
            process_start_time: None,
        })
        .await;
    assert!(
        rx.try_recv().is_err(),
        "disabled prevention must not enforce DNS"
    );
}

#[test]
fn valid_target_pid_rejects_broadcast_init_and_self() {
    let own = 4242;
    // kill(2) broadcast / process-group selectors and init are never valid.
    assert!(!is_valid_target_pid(-1, own), "pid -1 (all processes)");
    assert!(!is_valid_target_pid(0, own), "pid 0 (process group)");
    assert!(!is_valid_target_pid(1, own), "pid 1 (init)");
    // The agent must never target itself via the command channel.
    assert!(!is_valid_target_pid(own, own), "own pid");
    // A real, individual, foreign PID is accepted.
    assert_eq!(is_valid_target_pid(2, own), !cfg!(windows));
    assert_eq!(is_valid_target_pid(4, own), !cfg!(windows));
    assert!(is_valid_target_pid(31337, own));
}

/// A signed `KillPid` whose target is a broadcast selector / init / the
/// agent itself must be rejected with a `CommandRejected` audit event and
/// must NOT reach `process::kill_pid` (which would SIGKILL every process the
/// root agent can signal). Issue #59.
#[test]
fn cmd_kill_pid_rejects_dangerous_targets_without_killing() {
    let own = std::process::id() as i32;
    for &pid in &[-1, 0, 1, own] {
        let (engine, mut rx) = test_engine();
        engine.cmd_kill_pid(pid, None, "cmd-1");

        let ev = rx.try_recv().expect("a rejection event must be emitted");
        assert!(
            matches!(ev.action, EventAction::CommandRejected),
            "pid {pid} must be rejected, not killed"
        );
        match ev.data {
            EventData::Prevention(p) => {
                assert!(!p.success);
                assert_eq!(p.kind, "process_block");
                assert_eq!(p.command_id.as_deref(), Some("cmd-1"));
            }
            other => panic!("expected a prevention event, got {other:?}"),
        }
        // Exactly one event (the rejection) — no ProcessBlocked follow-up.
        assert!(rx.try_recv().is_err(), "no further events for pid {pid}");
    }
}

/// The same guard protects the freeze (SIGSTOP) and thaw (SIGCONT) paths,
/// which would otherwise suspend/resume every process on `pid <= 0`.
#[test]
fn cmd_freeze_and_thaw_reject_dangerous_targets() {
    for &pid in &[-1, 0, 1] {
        let (engine, mut rx) = test_engine();
        engine.cmd_freeze_pid(pid, None, "cmd-f");
        let ev = rx.try_recv().expect("freeze rejection event");
        assert!(matches!(ev.action, EventAction::CommandRejected));

        let (engine, mut rx) = test_engine();
        engine.cmd_thaw_pid(pid, None, "cmd-t");
        let ev = rx.try_recv().expect("thaw rejection event");
        assert!(matches!(ev.action, EventAction::CommandRejected));
    }
}

/// A backend `Ip` Block rule must drive an inline `IpBlocked` enforcement
/// audit on a matching outbound flow (Phase 0 network enforcement). With the
/// `None` firewall backend nothing touches the host, but the decision still
/// fires and is audited — proving the wiring, not the side effect.
#[tokio::test]
async fn enforce_network_blocks_matching_ip_rule() {
    use crate::prevention::policy::{IocRule, RuleAction};
    use crate::schema::NetworkConnectionData;

    let (mut engine, mut rx) = test_engine();
    engine.time_trust = proven_now;
    let rules = vec![IocRule::Ip {
        id: "ioc-c2".into(),
        value: "203.0.113.7".parse().unwrap(),
        action: RuleAction::Block,
    }];
    block_rules(&engine, rules);

    let flow = NetworkConnectionData {
        protocol: "tcp".into(),
        src_addr: "10.0.0.5".into(),
        src_port: 44321,
        dst_addr: "203.0.113.7".into(),
        dst_port: 443,
        state: "established".into(),
        pid: Some(424242),
        process_start_time: None,
        process: Some("curl".into()),
        duration_ms: None,
        bytes_sent: None,
        bytes_recv: None,
        packets_sent: None,
        packets_recv: None,
        rtt_us: None,
    };
    engine.enforce_network(&flow).await;

    let ev = rx.try_recv().expect("an enforcement event must be emitted");
    assert!(matches!(ev.action, EventAction::IpBlocked));
    match ev.data {
        EventData::Prevention(p) => {
            assert_eq!(p.kind, "network_block");
            assert_eq!(p.rule_id.as_deref(), Some("ioc-c2"));
        }
        other => panic!("expected a prevention event, got {other:?}"),
    }
}

/// A non-matching destination must produce no enforcement event at all.
#[tokio::test]
async fn enforce_network_ignores_unmatched_flow() {
    use crate::schema::NetworkConnectionData;
    let (engine, mut rx) = test_engine();
    let flow = NetworkConnectionData {
        protocol: "tcp".into(),
        src_addr: "10.0.0.5".into(),
        src_port: 5000,
        dst_addr: "93.184.216.34".into(),
        dst_port: 443,
        state: "established".into(),
        pid: Some(1234),
        process_start_time: None,
        process: Some("firefox".into()),
        duration_ms: None,
        bytes_sent: None,
        bytes_recv: None,
        packets_sent: None,
        packets_recv: None,
        rtt_us: None,
    };
    engine.enforce_network(&flow).await;
    assert!(rx.try_recv().is_err(), "no rule → no enforcement event");
}

/// A `Domain` Block rule must drop every resolved A/AAAA from a matching DNS
/// answer (one enforcement audit per resolved address).
#[tokio::test]
async fn enforce_dns_resolution_blocks_resolved_ips() {
    use crate::prevention::policy::{IocRule, RuleAction};
    use crate::schema::DnsResolutionData;

    let (mut engine, mut rx) = test_engine();
    engine.time_trust = proven_now;
    let rules = vec![IocRule::Domain {
        id: "ioc-evil-domain".into(),
        value: "evil.example".into(),
        action: RuleAction::Block,
    }];
    block_rules(&engine, rules);

    let answer = DnsResolutionData {
        qname: "evil.example".into(),
        qtype: "A".into(),
        resolved_ips: vec!["198.51.100.9".into(), "198.51.100.10".into()],
        cnames: vec![],
        server_addr: "10.0.0.1".into(),
        client_addr: "10.0.0.5".into(),
        transaction_id: 4242,
        rcode: "NOERROR".into(),
        query_status: None,
        pid: None,
        process: None,
        process_start_time: None,
    };
    engine.enforce_dns_resolution(&answer).await;

    let (mut blocked, mut alerted) = (0, 0);
    while let Ok(ev) = rx.try_recv() {
        match ev.action {
            EventAction::IpBlocked => blocked += 1,
            EventAction::Detected => {
                let EventData::Prevention(p) = ev.data else {
                    panic!("prevention audit")
                };
                assert!(p.reason.contains("block not enforced"), "{}", p.reason);
                alerted += 1;
            }
            _ => {}
        }
    }
    if super::DNS_ANSWERS_DRIVE_BLOCKS {
        assert_eq!(blocked, 2, "both resolved IPs must be blocked");
    } else {
        // Passively captured answers are unauthenticated (F1): audit only.
        assert_eq!((blocked, alerted), (0, 2));
    }
}

fn flow(
    src: &str,
    src_port: u16,
    dst: &str,
    dst_port: u16,
) -> crate::schema::NetworkConnectionData {
    crate::schema::NetworkConnectionData {
        protocol: "tcp".into(),
        src_addr: src.into(),
        src_port,
        dst_addr: dst.into(),
        dst_port,
        state: "established".into(),
        pid: Some(424242),
        process_start_time: Some(1),
        process: Some("server".into()),
        duration_ms: None,
        bytes_sent: None,
        bytes_recv: None,
        packets_sent: None,
        packets_recv: None,
        rtt_us: None,
    }
}

/// Rules whose blocking authorization starts now.
fn block_rules(engine: &Engine, rules: Vec<crate::prevention::policy::IocRule>) {
    let provenance = crate::prevention::ioc_authorization::Provenance {
        trusted_origin: false,
        authorized_from: Some(chrono::Utc::now()),
    };
    engine.policy.replace(
        PolicyStore::from_rules(rules)
            .unwrap()
            .with_provenance(provenance),
    );
}

fn proven_now() -> crate::prevention::ioc_authorization::TimeTrust {
    crate::prevention::ioc_authorization::TimeTrust::Proven {
        effective_now: chrono::Utc::now(),
    }
}

#[test]
fn host_plumbing_is_never_an_automatic_block_target() {
    for (addr, reason) in [
        ("127.0.0.53", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("0.0.0.0", "unspecified"),
        ("169.254.169.254", "link-local"),
        ("fe80::1", "link-local"),
        ("255.255.255.255", "broadcast"),
        ("224.0.0.251", "multicast"),
    ] {
        assert_eq!(
            super::never_auto_block(addr.parse().unwrap()),
            Some(reason),
            "{addr}"
        );
    }
    assert_eq!(
        super::never_auto_block("203.0.113.7".parse().unwrap()),
        None
    );
}

#[cfg(not(windows))]
#[test]
fn resolv_conf_nameservers_are_parsed() {
    let text = "# x\nnameserver 10.0.0.53\nsearch lan\nnameserver fe80::1%eth0\nnameserver bogus\n";
    assert_eq!(
        super::parse_resolv_conf(text),
        vec![
            "10.0.0.53".parse::<std::net::IpAddr>().unwrap(),
            "fe80::1".parse().unwrap()
        ]
    );
}

#[tokio::test]
async fn automatic_blocks_never_target_the_management_backend_or_loopback() {
    use crate::prevention::policy::{IocRule, RuleAction};
    let (mut engine, mut rx) = test_engine();
    engine.cfg.management_host = Some("203.0.113.7".into());
    engine.cfg_handle.write().unwrap().isolation_allowlist_ips = vec!["198.51.100.5".into()];
    block_rules(
        &engine,
        vec![IocRule::Port {
            id: "port".into(),
            value: 53,
            action: RuleAction::Block,
        }],
    );
    for (dst, reason) in [
        ("203.0.113.7", "management backend"),
        ("::ffff:203.0.113.7", "management backend"),
        ("127.0.0.53", "loopback"),
        ("198.51.100.5", "isolation allowlist"),
    ] {
        engine
            .enforce_network(&flow("10.0.0.5", 40000, dst, 53))
            .await;
        let EventData::Prevention(p) = rx.try_recv().expect("audit").data else {
            panic!("audit")
        };
        assert_eq!(p.details["block_refused"], reason, "{dst}");
        assert_eq!(p.details["blocked"], false, "{dst}");
    }
}

#[tokio::test]
async fn unresolvable_management_backend_refuses_automatic_blocks() {
    use crate::prevention::policy::{IocRule, RuleAction};
    let (mut engine, mut rx) = test_engine();
    engine.cfg.management_host = Some("backend.invalid".into());
    engine.time_trust = proven_now;
    block_rules(
        &engine,
        vec![IocRule::Ip {
            id: "ip".into(),
            value: "203.0.113.9".parse().unwrap(),
            action: RuleAction::Block,
        }],
    );
    engine
        .enforce_network(&flow("10.0.0.5", 40000, "203.0.113.9", 443))
        .await;
    let EventData::Prevention(p) = rx.try_recv().expect("audit").data else {
        panic!("audit")
    };
    assert_eq!(p.details["block_refused"], "management backend unresolved");
}

#[tokio::test]
async fn listening_and_unconnected_sockets_are_never_matched() {
    use crate::prevention::policy::{IocRule, RuleAction};
    let (engine, mut rx) = test_engine();
    block_rules(
        &engine,
        vec![IocRule::Cidr {
            id: "bogons".into(),
            value: "0.0.0.0/8".parse().unwrap(),
            action: RuleAction::Block,
        }],
    );
    engine
        .enforce_network(&flow("0.0.0.0", 22, "0.0.0.0", 0))
        .await;
    engine.enforce_network(&flow("::", 22, "::", 0)).await;
    assert!(rx.try_recv().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn listener_lookup_matches_wildcard_and_exact_binds() {
    let l = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
    let local: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    assert!(super::listening_port_matches(
        [l("0.0.0.0:22")].into_iter(),
        local,
        22
    ));
    assert!(super::listening_port_matches(
        [l("[::]:22")].into_iter(),
        local,
        22
    ));
    assert!(super::listening_port_matches(
        [l("10.0.0.5:22")].into_iter(),
        local,
        22
    ));
    assert!(!super::listening_port_matches(
        [l("127.0.0.1:22")].into_iter(),
        local,
        22
    ));
    assert!(!super::listening_port_matches(
        [l("0.0.0.0:80")].into_iter(),
        local,
        22
    ));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inbound_connections_never_kill_the_local_server() {
    use crate::prevention::policy::{IocRule, RuleAction};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (engine, mut rx) = test_engine();
    // The peer's chosen source port must not match a Port rule.
    block_rules(
        &engine,
        vec![IocRule::Port {
            id: "port".into(),
            value: 4444,
            action: RuleAction::Block,
        }],
    );
    engine
        .enforce_network(&flow("127.0.0.1", port, "203.0.113.7", 4444))
        .await;
    assert!(rx.try_recv().is_err(), "port rules do not apply inbound");
    // An address rule still drops the remote peer, but never kills the owner.
    block_rules(
        &engine,
        vec![IocRule::Ip {
            id: "ip".into(),
            value: "203.0.113.7".parse().unwrap(),
            action: RuleAction::Block,
        }],
    );
    engine
        .enforce_network(&flow("127.0.0.1", port, "203.0.113.7", 4444))
        .await;
    let EventData::Prevention(p) = rx.try_recv().expect("audit").data else {
        panic!("audit")
    };
    assert_eq!(p.details["source"], "inbound_flow");
    assert!(p.details["target_pid"].is_null());
    drop(listener);
}

#[test]
fn response_level_parses_escalation_ladder() {
    assert_eq!(ResponseLevel::parse("none"), ResponseLevel::None);
    assert_eq!(ResponseLevel::parse("alert"), ResponseLevel::Alert);
    assert_eq!(ResponseLevel::parse("kill"), ResponseLevel::Kill);
    assert_eq!(ResponseLevel::parse("isolate"), ResponseLevel::Isolate);
    assert_eq!(
        ResponseLevel::parse("isolate_network"),
        ResponseLevel::Isolate
    );
    // Unknown values fail safe to the non-destructive default.
    assert_eq!(ResponseLevel::parse("wat"), ResponseLevel::Alert);
    // Case/whitespace insensitive.
    assert_eq!(ResponseLevel::parse("  KILL "), ResponseLevel::Kill);
}

#[test]
fn freeze_and_jail_both_mean_freeze_not_isolate() {
    // "jail" is the process-freeze response (SIGSTOP), NOT network isolation.
    assert_eq!(ResponseLevel::parse("freeze"), ResponseLevel::Freeze);
    assert_eq!(ResponseLevel::parse("jail"), ResponseLevel::Freeze);
    assert_eq!(ResponseLevel::Freeze.as_str(), "freeze");
}

#[test]
fn metadata_access_never_kills_or_freezes() {
    let mut data = access(false, None);
    data.access_kind = "stat".into();
    assert!(ResponseLevel::Kill.for_access(&data).is_none());
}

fn access(allowlisted: bool, tty: Option<&str>) -> crate::schema::HoneytokenAccessData {
    crate::schema::HoneytokenAccessData {
        sensor: None,
        assessment: None,
        assessment_reasons: Vec::new(),
        mode: None,
        token_id: "t".into(),
        path: "/home/alice/.ssh/id_ed25519".into(),
        kind: "ssh_private_key".into(),
        access_kind: "open".into(),
        open_flags: 0,
        confidence: 100,
        mitre_tactic: String::new(),
        mitre_technique: String::new(),
        accessor: crate::schema::ProcessLineage {
            pid: 4242,
            process_start_time: None,
            uid: 0,
            gid: 0,
            username: "root".into(),
            comm: "restic".into(),
            exe: None,
            cmdline: None,
            ancestors: Vec::new(),
        },
        session: tty.map(|t| crate::schema::SessionContext {
            tty: Some(t.into()),
            ..Default::default()
        }),
        allowlisted_accessor: allowlisted,
        scheduled_sweep: allowlisted && tty.is_none(),
        selftest: false,
    }
}

#[test]
fn verified_sweepers_are_never_disrupted_automatically() {
    for level in [
        ResponseLevel::Freeze,
        ResponseLevel::Kill,
        ResponseLevel::Isolate,
    ] {
        // Scheduled backup/AV run (as judged by the detector): no response.
        assert_eq!(level.for_access(&access(true, None)), None);
        // Same tool from a terminal: alert, but nothing disruptive.
        assert_eq!(
            level.for_access(&access(true, Some("pts/1"))),
            Some(ResponseLevel::Alert)
        );
        // Anyone else gets the configured response.
        assert_eq!(level.for_access(&access(false, None)), Some(level));
    }
    assert_eq!(
        ResponseLevel::None.for_access(&access(true, Some("pts/1"))),
        Some(ResponseLevel::None)
    );
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn command_result_reaches_the_durable_outbox() {
    use crate::prevention::result_outbox::{ResultOutbox, ResultStatus};
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&dir).unwrap();
    let outbox = Arc::new(ResultOutbox::load(&dir.join("command_results.json")).unwrap());
    let (engine, mut results) = test_engine();
    let engine = engine.with_result_outbox(Arc::clone(&outbox));
    let mut child = ChildFixture::new();
    let generation = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    let mut cmd = process_command("kill_pid", child.pid(), Some(generation));
    cmd.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    let id = cmd.command_id;
    let (tx, rx) = mpsc::channel(1);
    Arc::new(engine).spawn_command_loop(rx);
    tx.send(cmd).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), results.recv())
        .await
        .unwrap()
        .unwrap();
    let pending = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let pending = outbox.pending();
            if !pending.is_empty() {
                return pending;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].command_id, id);
    assert_eq!(pending[0].kind, "kill_pid");
    let outcome = pending[0].outcome.as_ref().unwrap();
    assert_eq!(outcome.status, ResultStatus::Failed);
    assert!(outcome.reason.contains("expired"));
    assert!(child.0.try_wait().unwrap().is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn command_without_a_durable_intent_never_runs() {
    use crate::prevention::result_outbox::ResultOutbox;
    let blocked = std::env::temp_dir()
        .join(uuid::Uuid::new_v4().to_string())
        .join("command_results.json");
    let outbox = Arc::new(ResultOutbox::load(&blocked).unwrap());
    // A directory where the file belongs: the intent cannot be written.
    std::fs::create_dir_all(&blocked).unwrap();
    let (engine, mut results) = test_engine();
    let engine = engine.with_result_outbox(outbox);
    let mut child = ChildFixture::new();
    let generation = crate::telemetry::identity::process_start_time(child.pid()).unwrap();
    let cmd = process_command("kill_pid", child.pid(), Some(generation));
    let (tx, rx) = mpsc::channel(1);
    Arc::new(engine).spawn_command_loop(rx);
    tx.send(cmd).await.unwrap();
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), results.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(event.action, EventAction::CommandRejected));
    let EventData::Prevention(result) = event.data else {
        panic!("missing result")
    };
    assert!(result.reason.contains("intent"));
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the process must survive"
    );
}

#[test]
fn unattributed_ransomware_indicator_never_isolates_the_host() {
    let isolate = || response::Decision {
        action: AutoAction::Isolate,
        reason: "critical".into(),
    };
    let none = Targets {
        pid: None,
        process_start_time: None,
        file_path: Some("/tmp/x".into()),
    };
    let clamped = clamp_unattributed_isolation("ransomware", &none, isolate());
    assert_eq!(clamped.action, AutoAction::Alert);
    assert!(clamped.reason.contains("isolation withheld"));
    // A pid without its generation is not attribution either.
    let pid_only = Targets {
        pid: Some(4242),
        ..none.clone()
    };
    assert_eq!(
        clamp_unattributed_isolation("ransomware", &pid_only, isolate()).action,
        AutoAction::Alert
    );
    let attributed = Targets {
        pid: Some(4242),
        process_start_time: Some(7),
        file_path: None,
    };
    assert_eq!(
        clamp_unattributed_isolation("ransomware", &attributed, isolate()).action,
        AutoAction::Isolate
    );
    // Other categories keep their configured host-level response.
    assert_eq!(
        clamp_unattributed_isolation("lateral_movement", &none, isolate()).action,
        AutoAction::Isolate
    );
}

#[test]
fn process_creation_enforces_exec_rules_only_without_the_ebpf_tracer() {
    assert!(!creation_drives_exec_enforcement(
        &EventAction::Snapshot,
        false
    ));
    assert!(creation_drives_exec_enforcement(
        &EventAction::Create,
        false
    ));
    // With eBPF exec events flowing, Linux enforces at exec only; Windows has
    // no exec event, so creation always enforces there.
    assert_eq!(
        creation_drives_exec_enforcement(&EventAction::Create, true),
        cfg!(windows)
    );
}

#[test]
fn management_addresses_are_not_resolved_per_flow() {
    let now = std::time::Instant::now();
    assert!(super::management_refresh_due(None, now));
    assert!(!super::management_refresh_due(Some(now), now));
    assert!(super::management_refresh_due(
        Some(now - super::MANAGEMENT_IPS_REFRESH),
        now
    ));
}
