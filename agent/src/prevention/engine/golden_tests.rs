//! Golden tests for the audit events the engine emits.
//!
//! The `details` object, the event action, severity, kind, target, success flag
//! and reason are a wire contract with the backend. These tests pin them
//! verbatim so a refactor of the emitting code cannot change them silently.

use super::{Engine, EngineConfig};
use crate::config::AgentConfig;
use crate::deception::HoneytokenStore;
use crate::prevention::audit::AuditEmitter;
use crate::prevention::network::Backend;
use crate::prevention::policy::{PolicyHandle, PolicyStore};
use crate::prevention::response::{self, AutoAction, Targets};
use crate::schema::{AgentEvent, EventData};
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

fn engine() -> (Engine, mpsc::Receiver<AgentEvent>) {
    let (tx, rx) = mpsc::channel(16);
    let audit = AuditEmitter::new(tx, "test-agent".into(), "test-host".into());
    let ht_path = std::env::temp_dir().join(format!(
        "trapd-golden-ht-{}-{:p}.json",
        std::process::id(),
        &rx
    ));
    let cfg = AgentConfig {
        prevention_enabled: true,
        ..AgentConfig::default()
    };
    let engine = Engine::new(
        PolicyHandle::new(PolicyStore::default()),
        audit,
        EngineConfig {
            net_backend: Backend::None,
            management_host: None,
        },
        Arc::new(HoneytokenStore::load_from(ht_path)),
        Arc::new(RwLock::new(cfg)),
    );
    (engine, rx)
}

/// Every wire-visible field of one audit event as a single JSON value.
fn golden(event: AgentEvent) -> Value {
    let EventData::Prevention(p) = event.data else {
        panic!("expected a prevention event");
    };
    json!({
        "action": event.action,
        "severity": event.severity,
        "kind": p.kind,
        "target": p.target,
        "success": p.success,
        "reason": p.reason,
        "rule_id": p.rule_id,
        "command_id": p.command_id,
        "details": p.details,
    })
}

fn next(rx: &mut mpsc::Receiver<AgentEvent>) -> Value {
    golden(rx.try_recv().expect("an audit event"))
}

fn drained(rx: &mut mpsc::Receiver<AgentEvent>) {
    assert!(rx.try_recv().is_err(), "no further audit event expected");
}

/// Remove a dynamic member from `details` and return it.
fn take(event: &mut Value, key: &str) -> Value {
    event["details"]
        .as_object_mut()
        .unwrap()
        .remove(key)
        .unwrap_or_else(|| panic!("details has no `{key}`"))
}

fn own_pid() -> i32 {
    std::process::id() as i32
}

fn access(pid: i32, start: Option<u64>, tty: Option<&str>) -> crate::schema::HoneytokenAccessData {
    crate::schema::HoneytokenAccessData {
        sensor: None,
        assessment: None,
        assessment_reasons: Vec::new(),
        mode: None,
        token_id: "tok-1".into(),
        path: "/home/alice/.ssh/id_ed25519".into(),
        kind: "ssh_private_key".into(),
        access_kind: "open".into(),
        open_flags: 0,
        confidence: 100,
        mitre_tactic: String::new(),
        mitre_technique: String::new(),
        accessor: crate::schema::ProcessLineage {
            pid,
            process_start_time: start,
            uid: 1000,
            gid: 1000,
            username: "alice".into(),
            comm: "cat".into(),
            exe: None,
            cmdline: None,
            ancestors: Vec::new(),
        },
        session: tty.map(|t| crate::schema::SessionContext {
            tty: Some(t.into()),
            ..Default::default()
        }),
        allowlisted_accessor: false,
        scheduled_sweep: false,
        selftest: false,
    }
}

fn decision(action: AutoAction) -> response::Decision {
    response::Decision {
        action,
        reason: "golden reason".into(),
    }
}

#[cfg(target_os = "linux")]
struct Child(std::process::Child);

#[cfg(target_os = "linux")]
impl Child {
    fn new() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("60")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    fn pid(&self) -> i32 {
        self.0.id() as i32
    }
    fn start(&self) -> u64 {
        crate::telemetry::identity::process_start_time(self.pid()).unwrap()
    }
}

#[cfg(target_os = "linux")]
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn set_response(engine: &Engine, level: &str, escalate: bool) {
    let mut cfg = engine.cfg_handle.write().unwrap();
    cfg.honeytoken_response = level.into();
    cfg.honeytoken_deception_escalation = escalate;
}

// ── honeytoken response ──────────────────────────────────────────────────────

#[tokio::test]
async fn honeytoken_alert_level_audit_is_pinned() {
    let (engine, mut rx) = engine();
    set_response(&engine, "alert", false);
    engine
        .respond_honeytoken(&access(4242, Some(99), None))
        .await;
    let mut ev = next(&mut rx);
    assert_eq!(take(&mut ev, "flight_recorder"), json!([]));
    assert_eq!(
        ev,
        json!({
            "action": "honeytoken_access",
            "severity": "critical",
            "kind": "honeytoken_response",
            "target": "/home/alice/.ssh/id_ed25519 (pid 4242)",
            "success": true,
            "reason": "honeytoken 'ssh_private_key' accessed by cat (pid 4242) — response level 'alert'",
            "rule_id": null,
            "command_id": null,
            "details": {
                "token_id": "tok-1",
                "path": "/home/alice/.ssh/id_ed25519",
                "kind": "ssh_private_key",
                "accessor_pid": 4242,
                "process_start_time": 99,
                "accessor_comm": "cat",
                "accessor_uid": 1000,
                "open_flags": 0,
                "response_level": "alert",
                "actions": ["alert"],
                "killed": false,
                "frozen": false,
                "isolated": false,
                "snapshot": null,
                "session": null,
                "escalation_triggered": false,
            }
        })
    );
    drained(&mut rx);
}

#[tokio::test]
async fn honeytoken_none_level_audit_is_pinned_with_high_severity() {
    let (engine, mut rx) = engine();
    set_response(&engine, "none", false);
    engine.respond_honeytoken(&access(4242, None, None)).await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    assert_eq!(ev["severity"], "high");
    assert_eq!(ev["action"], "honeytoken_access");
    assert_eq!(ev["details"]["response_level"], "none");
    assert_eq!(ev["details"]["actions"], json!(["alert"]));
    assert_eq!(ev["details"]["process_start_time"], Value::Null);
    drained(&mut rx);
}

#[tokio::test]
async fn honeytoken_escalation_emits_its_own_pinned_event_first() {
    let (engine, mut rx) = engine();
    set_response(&engine, "alert", true);
    engine
        .respond_honeytoken(&access(4242, Some(99), Some("pts/1")))
        .await;
    let escalation = next(&mut rx);
    assert_eq!(
        escalation,
        json!({
            "action": "deception_escalation",
            "severity": "critical",
            "kind": "deception_escalation",
            "target": "/home/alice/.ssh/id_ed25519 (pid 4242)",
            "success": true,
            "reason": "deception escalation triggered by honeytoken 'ssh_private_key' hit (pid 4242)",
            "rule_id": null,
            "command_id": null,
            "details": {
                "token_id": "tok-1",
                "path": "/home/alice/.ssh/id_ed25519",
                "kind": "ssh_private_key",
                "accessor": serde_json::to_value(access(4242, Some(99), None).accessor).unwrap(),
                "session": serde_json::to_value(
                    access(4242, Some(99), Some("pts/1")).session
                ).unwrap(),
                "recommended": ["deploy_additional_bait", "redirect_honeypot", "tarpit"],
            }
        })
    );
    let mut response = next(&mut rx);
    take(&mut response, "flight_recorder");
    assert_eq!(response["details"]["escalation_triggered"], true);
    assert_eq!(
        response["details"]["session"],
        escalation["details"]["session"]
    );
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn honeytoken_kill_level_audit_is_pinned() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    set_response(&engine, "kill", false);
    engine
        .respond_honeytoken(&access(child.pid(), Some(child.start()), None))
        .await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    assert_eq!(ev["severity"], "critical");
    assert_eq!(
        ev["details"],
        json!({
            "token_id": "tok-1",
            "path": "/home/alice/.ssh/id_ed25519",
            "kind": "ssh_private_key",
            "accessor_pid": child.pid(),
            "process_start_time": child.start(),
            "accessor_comm": "cat",
            "accessor_uid": 1000,
            "open_flags": 0,
            "response_level": "kill",
            "actions": ["alert", "kill"],
            "killed": true,
            "frozen": false,
            "isolated": false,
            "snapshot": null,
            "session": null,
            "escalation_triggered": false,
        })
    );
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn honeytoken_freeze_level_audit_is_pinned() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    set_response(&engine, "freeze", false);
    engine
        .respond_honeytoken(&access(child.pid(), Some(child.start()), None))
        .await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    let snapshot = take(&mut ev, "snapshot");
    assert_eq!(snapshot["frozen"], true);
    assert_eq!(ev["details"]["actions"], json!(["alert", "freeze"]));
    assert_eq!(ev["details"]["frozen"], true);
    assert_eq!(ev["details"]["killed"], false);
    assert_eq!(ev["details"]["response_level"], "freeze");
    let mut keys: Vec<_> = ev["details"].as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "accessor_comm",
            "accessor_pid",
            "accessor_uid",
            "actions",
            "escalation_triggered",
            "frozen",
            "isolated",
            "killed",
            "kind",
            "open_flags",
            "path",
            "process_start_time",
            "response_level",
            "session",
            "token_id",
        ]
    );
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn honeytoken_isolate_level_kills_then_reports_failed_isolation() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    set_response(&engine, "isolate", false);
    engine
        .respond_honeytoken(&access(child.pid(), Some(child.start()), None))
        .await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    assert_eq!(ev["severity"], "critical");
    assert_eq!(ev["details"]["response_level"], "isolate");
    assert_eq!(
        ev["details"]["actions"],
        json!(["alert", "kill", "isolate_failed"])
    );
    assert_eq!(ev["details"]["killed"], true);
    assert_eq!(ev["details"]["isolated"], false);
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn honeytoken_stale_generation_reports_failed_actions() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    set_response(&engine, "freeze", false);
    engine
        .respond_honeytoken(&access(child.pid(), Some(child.start() + 1), None))
        .await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    let snapshot = take(&mut ev, "snapshot");
    assert_eq!(snapshot["frozen"], false);
    assert_eq!(ev["details"]["actions"], json!(["alert", "freeze_failed"]));
    assert_eq!(ev["details"]["frozen"], false);

    set_response(&engine, "kill", false);
    engine
        .respond_honeytoken(&access(child.pid(), Some(child.start() + 1), None))
        .await;
    let mut ev = next(&mut rx);
    take(&mut ev, "flight_recorder");
    assert_eq!(ev["details"]["actions"], json!(["alert", "kill_failed"]));
    assert_eq!(ev["details"]["killed"], false);
    drained(&mut rx);
}

// ── automatic response ───────────────────────────────────────────────────────

fn auto_event_base(action: &str, success: bool, event_action: &str, reason: &str) -> Value {
    json!({
        "action": event_action,
        "severity": "critical",
        "kind": "auto_response",
        "target": "subject-1",
        "success": success,
        "reason": format!("auto-response '{action}' to detection 'rule.x' ({reason})"),
        "rule_id": "rule.x",
        "command_id": null,
    })
}

#[tokio::test]
async fn execute_auto_alert_audit_is_pinned() {
    let (engine, mut rx) = engine();
    let targets = Targets {
        pid: None,
        process_start_time: None,
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Alert),
        )
        .await;
    let mut expected = auto_event_base("alert", true, "detected", "golden reason");
    expected["details"] = json!({
        "rule_id": "rule.x",
        "category": "execution",
        "action": "alert",
        "reason": "golden reason",
        "target_pid": null,
        "process_start_time": null,
        "target_path": null,
        "actions": ["alert"],
        "killed": false,
        "quarantined": false,
        "isolated": false,
    });
    assert_eq!(next(&mut rx), expected);
    drained(&mut rx);
}

#[tokio::test]
async fn execute_auto_kill_without_a_pid_is_an_unsuccessful_alert_entry() {
    let (engine, mut rx) = engine();
    let targets = Targets {
        pid: None,
        process_start_time: None,
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Kill),
        )
        .await;
    let ev = next(&mut rx);
    assert_eq!(ev["action"], "process_blocked");
    assert_eq!(ev["success"], false);
    assert_eq!(ev["details"]["actions"], json!(["alert"]));
    assert_eq!(ev["details"]["killed"], false);
    drained(&mut rx);
}

#[tokio::test]
async fn execute_auto_never_kills_the_agent_itself() {
    let (engine, mut rx) = engine();
    let targets = Targets {
        pid: Some(own_pid()),
        process_start_time: Some(5),
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Kill),
        )
        .await;
    let mut expected = auto_event_base("kill", false, "process_blocked", "golden reason");
    expected["details"] = json!({
        "rule_id": "rule.x",
        "category": "execution",
        "action": "kill",
        "reason": "golden reason",
        "target_pid": own_pid(),
        "process_start_time": 5,
        "target_path": null,
        "actions": ["kill_skipped_self"],
        "killed": false,
        "quarantined": false,
        "isolated": false,
    });
    assert_eq!(next(&mut rx), expected);
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn execute_auto_kill_audit_is_pinned() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    let targets = Targets {
        pid: Some(child.pid()),
        process_start_time: Some(child.start()),
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Kill),
        )
        .await;
    let mut expected = auto_event_base("kill", true, "process_blocked", "golden reason");
    expected["details"] = json!({
        "rule_id": "rule.x",
        "category": "execution",
        "action": "kill",
        "reason": "golden reason",
        "target_pid": child.pid(),
        "process_start_time": child.start(),
        "target_path": null,
        "actions": ["kill"],
        "killed": true,
        "quarantined": false,
        "isolated": false,
    });
    assert_eq!(next(&mut rx), expected);
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn execute_auto_quarantine_and_isolate_failures_are_pinned() {
    let child = Child::new();
    let (engine, mut rx) = engine();
    let targets = Targets {
        pid: Some(child.pid()),
        process_start_time: Some(child.start()),
        file_path: Some("/etc/passwd".into()),
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Quarantine),
        )
        .await;
    let mut expected = auto_event_base("quarantine", true, "file_quarantined", "golden reason");
    // The kill succeeded, so the audit reports success although the
    // quarantine of the protected file was refused.
    expected["details"] = json!({
        "rule_id": "rule.x",
        "category": "execution",
        "action": "quarantine",
        "reason": "golden reason",
        "target_pid": child.pid(),
        "process_start_time": child.start(),
        "target_path": "/etc/passwd",
        "actions": ["kill", "quarantine_failed"],
        "killed": true,
        "quarantined": false,
        "isolated": false,
    });
    assert_eq!(next(&mut rx), expected);

    let child = Child::new();
    let targets = Targets {
        pid: Some(child.pid()),
        process_start_time: Some(child.start()),
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Isolate),
        )
        .await;
    let mut expected = auto_event_base("isolate", true, "network_isolated", "golden reason");
    expected["details"] = json!({
        "rule_id": "rule.x",
        "category": "execution",
        "action": "isolate",
        "reason": "golden reason",
        "target_pid": child.pid(),
        "process_start_time": child.start(),
        "target_path": null,
        "actions": ["kill", "isolate_failed"],
        "killed": true,
        "quarantined": false,
        "isolated": false,
    });
    assert_eq!(next(&mut rx), expected);
    drained(&mut rx);
}

#[tokio::test]
async fn execute_auto_does_nothing_when_prevention_is_disabled() {
    let (engine, mut rx) = engine();
    engine.cfg_handle.write().unwrap().prevention_enabled = false;
    let targets = Targets {
        pid: None,
        process_start_time: None,
        file_path: None,
    };
    engine
        .execute_auto(
            "rule.x",
            "execution",
            "subject-1",
            &targets,
            &decision(AutoAction::Alert),
        )
        .await;
    drained(&mut rx);
}

// ── signed commands ──────────────────────────────────────────────────────────

fn envelope(payload: Value) -> crate::prevention::commands::CommandEnvelope {
    serde_json::from_value(json!({
        "command_id": uuid::Uuid::new_v4(),
        "issued_at": chrono::Utc::now(),
        "expires_at": chrono::Utc::now() + chrono::Duration::minutes(1),
        "agent_id": "test-agent",
        "nonce": uuid::Uuid::new_v4(),
        "payload": payload,
    }))
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn process_commands_audit_is_pinned() {
    let child = Child::new();
    let start = child.start();
    let pid = child.pid();
    let (engine, mut rx) = engine();

    engine.cmd_freeze_pid(pid, Some(start), "cmd-freeze");
    let mut ev = next(&mut rx);
    let snapshot = take(&mut ev, "snapshot");
    assert_eq!(snapshot["frozen"], true);
    assert_eq!(
        ev,
        json!({
            "action": "process_frozen",
            "severity": "high",
            "kind": "process_freeze",
            "target": pid.to_string(),
            "success": true,
            "reason": format!("pid {pid} frozen (SIGSTOP) for forensic capture"),
            "rule_id": null,
            "command_id": "cmd-freeze",
            "details": { "pid": pid, "process_start_time": start, "frozen": true },
        })
    );

    engine.cmd_thaw_pid(pid, Some(start), "cmd-thaw");
    assert_eq!(
        next(&mut rx),
        json!({
            "action": "process_thawed",
            "severity": "info",
            "kind": "process_thaw",
            "target": pid.to_string(),
            "success": true,
            "reason": format!("pid {pid} resumed (SIGCONT)"),
            "rule_id": null,
            "command_id": "cmd-thaw",
            "details": { "pid": pid, "process_start_time": start, "thawed": true },
        })
    );

    engine.cmd_kill_pid(pid, Some(start), "cmd-kill");
    assert_eq!(
        next(&mut rx),
        json!({
            "action": "process_blocked",
            "severity": "high",
            "kind": "process_block",
            "target": pid.to_string(),
            "success": true,
            "reason": format!("SIGKILL delivered to pid {pid}"),
            "rule_id": null,
            "command_id": "cmd-kill",
            "details": { "pid": pid, "process_start_time": start, "source": "command" },
        })
    );
    drained(&mut rx);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn process_commands_with_a_stale_generation_audit_is_pinned() {
    let child = Child::new();
    let stale = child.start() + 1;
    let pid = child.pid();
    let (engine, mut rx) = engine();
    for (kind, run) in [
        ("process_freeze", 0),
        ("process_thaw", 1),
        ("process_block", 2),
    ] {
        match run {
            0 => engine.cmd_freeze_pid(pid, Some(stale), "cmd-1"),
            1 => engine.cmd_thaw_pid(pid, Some(stale), "cmd-1"),
            _ => engine.cmd_kill_pid(pid, Some(stale), "cmd-1"),
        }
        let mut ev = next(&mut rx);
        let reason = ev["reason"].as_str().unwrap().to_string();
        assert!(
            reason.starts_with("process action refused or failed: "),
            "{reason}"
        );
        ev["reason"] = json!("<reason>");
        assert_eq!(
            ev,
            json!({
                "action": "command_rejected",
                "severity": "medium",
                "kind": kind,
                "target": pid.to_string(),
                "success": false,
                "reason": "<reason>",
                "rule_id": null,
                "command_id": "cmd-1",
                "details": { "pid": pid, "process_start_time": stale, "source": "command" },
            })
        );
    }
    drained(&mut rx);
}

#[tokio::test]
async fn pid_rejection_audit_is_pinned_for_kill_freeze_thaw() {
    let (engine, mut rx) = engine();
    let own = own_pid();
    let first_valid = if cfg!(windows) { 4 } else { 1 };
    for pid in [-1, 0, first_valid, own] {
        for kind in ["process_block", "process_freeze", "process_thaw"] {
            match kind {
                "process_block" => engine.cmd_kill_pid(pid, Some(7), "cmd-9"),
                "process_freeze" => engine.cmd_freeze_pid(pid, Some(7), "cmd-9"),
                _ => engine.cmd_thaw_pid(pid, Some(7), "cmd-9"),
            }
            assert_eq!(
                next(&mut rx),
                json!({
                    "action": "command_rejected",
                    "severity": "medium",
                    "kind": kind,
                    "target": pid.to_string(),
                    "success": false,
                    "reason": format!(
                        "refusing PID-targeted command: pid {pid} is not a valid single \
                         target (must be > 1 and not the agent's own pid {own})"
                    ),
                    "rule_id": null,
                    "command_id": "cmd-9",
                    "details": {
                        "pid": pid,
                        "process_start_time": 7,
                        "rejected": "invalid_target_pid",
                    },
                })
            );
        }
    }
    drained(&mut rx);
}

#[cfg(unix)]
#[tokio::test]
async fn quarantine_command_failure_audit_is_pinned() {
    let (engine, mut rx) = engine();
    engine.cmd_quarantine("/etc/passwd", "cmd-q");
    let mut ev = next(&mut rx);
    let reason = ev["reason"].as_str().unwrap().to_string();
    assert!(reason.starts_with("quarantine failed: "), "{reason}");
    ev["reason"] = json!("<reason>");
    assert_eq!(
        ev,
        json!({
            "action": "file_quarantined",
            "severity": "medium",
            "kind": "quarantine",
            "target": "/etc/passwd",
            "success": false,
            "reason": "<reason>",
            "rule_id": null,
            "command_id": "cmd-q",
            "details": null,
        })
    );
    drained(&mut rx);
}

#[tokio::test]
async fn command_rejections_from_dispatch_are_pinned() {
    let (engine, mut rx) = engine();
    let mut expired = envelope(json!({ "kind": "deisolate_network" }));
    expired.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    let id = expired.command_id.to_string();
    engine.handle(expired).await;
    assert_eq!(
        next(&mut rx),
        json!({
            "action": "command_rejected",
            "severity": "medium",
            "kind": "command_rejected",
            "target": "<command>",
            "success": false,
            "reason": "command expired before execution",
            "rule_id": null,
            "command_id": id,
            "details": null,
        })
    );

    engine.cfg_handle.write().unwrap().prevention_enabled = false;
    let cmd = envelope(json!({ "kind": "deisolate_network" }));
    let id = cmd.command_id.to_string();
    engine.handle(cmd).await;
    assert_eq!(
        next(&mut rx),
        json!({
            "action": "command_rejected",
            "severity": "medium",
            "kind": "command_rejected",
            "target": "<command>",
            "success": false,
            "reason": "prevention is disabled by agent configuration",
            "rule_id": null,
            "command_id": id,
            "details": null,
        })
    );
    drained(&mut rx);
}

#[tokio::test]
async fn rtr_refusal_audit_is_pinned() {
    let (engine, mut rx) = engine();
    engine.cmd_list_directory("/tmp", "cmd-r");
    assert_eq!(
        next(&mut rx),
        json!({
            "action": "command_rejected",
            "severity": "medium",
            "kind": "rtr_list_directory",
            "target": "/tmp",
            "success": false,
            "reason": "RTR is disabled (set rtr_enabled=true to allow)",
            "rule_id": null,
            "command_id": "cmd-r",
            "details": null,
        })
    );
    drained(&mut rx);
}

// ── flight recorder redaction (TRAPD-Agent#402) ─────────────────────────────

/// A synthetic secret on a command line the recorder buffered must not reach
/// the honeytoken audit event, the only path that uploads recorder history.
/// The collector is assumed to have forgotten to redact, so the recorder's own
/// redaction is what this pins, for both process event kinds.
#[tokio::test]
async fn honeytoken_flight_recorder_never_uploads_a_command_line_secret() {
    use crate::schema::{EventAction, EventClass, ExecEventData, ProcessCreateData, Severity};
    const SECRET: &str = "PLACEHOLDER-NOT-A-SECRET";
    #[cfg(windows)]
    let cmdline = format!("net user bob {SECRET} /add");
    #[cfg(not(windows))]
    let cmdline = format!("mysql --user=app --password={SECRET} db");

    let (engine, mut rx) = engine();
    set_response(&engine, "alert", false);
    let create = EventData::ProcessCreate(ProcessCreateData {
        pid: 4242,
        name: "client".into(),
        cmdline: cmdline.clone(),
        ..Default::default()
    });
    let exec = EventData::ProcessExec(Box::new(ExecEventData {
        pid: 4242,
        exe: "/usr/bin/client".into(),
        cmdline: cmdline.clone(),
        ..Default::default()
    }));
    for (action, data) in [(EventAction::Create, create), (EventAction::Exec, exec)] {
        engine.recorder.record(&AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            action,
            Severity::Info,
            data,
        ));
    }

    engine
        .respond_honeytoken(&access(4242, Some(99), None))
        .await;
    let event = rx.try_recv().expect("an audit event");
    let wire = serde_json::to_string(&event).unwrap();
    assert!(!wire.contains(SECRET), "{wire}");
    let EventData::Prevention(p) = &event.data else {
        panic!("expected a prevention event");
    };
    let history = p.details["flight_recorder"].as_array().unwrap();
    assert_eq!(history.len(), 2, "{history:?}");
    drained(&mut rx);
}
