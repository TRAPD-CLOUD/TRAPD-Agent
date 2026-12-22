//! IoC blocking authorization on every enforcement path (B-0029 D9/D10).

// The firewall tests and what only they use need the mocked Linux tools.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};
use tokio::sync::mpsc;

use super::auto_response::clamp_unverified_ioc;
use super::{Engine, EngineConfig};
use crate::config::AgentConfig;
use crate::deception::HoneytokenStore;
use crate::prevention::audit::AuditEmitter;
use crate::prevention::commands::{CommandEnvelope, CommandPayload};
use crate::prevention::ioc_authorization::{Provenance, TimeTrust};
use crate::prevention::ioc_blocks::IocBlocks;
use crate::prevention::network::Backend;
use crate::prevention::policy::{IocRule, PolicyHandle, PolicyStore};
use crate::prevention::response::{AutoAction, Decision};
use crate::schema::{
    AgentEvent, DnsResolutionData, EventAction, EventData, NetworkConnectionData,
    PreventionEventData, Severity,
};

const C2: &str = "203.0.113.7";

fn engine(backend: Backend) -> (Engine, mpsc::Receiver<AgentEvent>) {
    let (tx, rx) = mpsc::channel(64);
    let store = std::env::temp_dir().join(format!("trapd-ioc-ht-{}.json", uuid::Uuid::new_v4()));
    let config = AgentConfig {
        prevention_enabled: true,
        ..Default::default()
    };
    let engine = Engine::new(
        PolicyHandle::new(PolicyStore::default()),
        AuditEmitter::new(tx, "agent".into(), "host".into()),
        EngineConfig {
            net_backend: backend,
            management_host: None,
        },
        Arc::new(HoneytokenStore::load_from(store)),
        Arc::new(RwLock::new(config)),
    );
    (engine, rx)
}

fn rules(json: serde_json::Value) -> Vec<IocRule> {
    serde_json::from_value(json).unwrap()
}

/// Policy as a signed command issued now would install it.
fn set_policy(engine: &Engine, json: serde_json::Value) {
    let provenance = Provenance {
        trusted_origin: false,
        authorized_from: Some(Utc::now()),
    };
    let store = PolicyStore::from_rules(rules(json)).unwrap();
    engine.policy.replace(store.with_provenance(provenance));
}

fn within_a_day() -> TimeTrust {
    TimeTrust::Proven {
        effective_now: Utc::now(),
    }
}
fn after_25_hours() -> TimeTrust {
    TimeTrust::Proven {
        effective_now: Utc::now() + Duration::hours(25),
    }
}

fn flow(dst: &str, port: u16, pid: Option<i32>, start: Option<u64>) -> NetworkConnectionData {
    NetworkConnectionData {
        protocol: "tcp".into(),
        src_addr: "10.0.0.5".into(),
        src_port: 40000,
        dst_addr: dst.into(),
        dst_port: port,
        state: "established".into(),
        pid,
        process_start_time: start,
        process: Some("x".into()),
        duration_ms: None,
        bytes_sent: None,
        bytes_recv: None,
        packets_sent: None,
        packets_recv: None,
        rtt_us: None,
    }
}

fn next(rx: &mut mpsc::Receiver<AgentEvent>) -> (EventAction, Severity, PreventionEventData) {
    let event = rx.try_recv().expect("an audit event");
    match event.data {
        EventData::Prevention(data) => (event.action, event.severity, data),
        other => panic!("unexpected event {other:?}"),
    }
}

fn assert_monitored(rx: &mut mpsc::Receiver<AgentEvent>, code: &str) {
    let (action, severity, data) = next(rx);
    assert!(matches!(action, EventAction::Detected), "{action:?}");
    assert!(matches!(severity, Severity::High));
    assert_eq!(data.kind, "network_alert");
    assert_eq!(data.details["action"], "alert");
    assert_eq!(data.details["block_withheld"], code);
    assert_eq!(data.details["blocked"], false);
    assert_eq!(data.details["killed"], false);
    assert!(
        data.reason.contains("block not enforced"),
        "{}",
        data.reason
    );
}

#[test]
fn the_agent_has_no_proof_of_time_yet() {
    let (engine, _rx) = engine(Backend::None);
    assert_eq!((engine.time_trust)(), TimeTrust::Uncertain);
}

#[test]
fn an_ioc_detection_never_kills_quarantines_or_isolates() {
    let decide = |rule: &str, category: &str, action| {
        let decision = Decision {
            action,
            reason: "r".into(),
        };
        clamp_unverified_ioc(rule, category, decision)
    };
    for action in [
        AutoAction::Kill,
        AutoAction::Quarantine,
        AutoAction::Isolate,
    ] {
        for (rule, category) in [("ioc.process_hash", "ioc"), ("x", "IOC"), ("ioc.x", "x")] {
            let d = decide(rule, category, action);
            assert_eq!(d.action, AutoAction::Alert);
            assert!(d.reason.contains("withheld"));
        }
        // Behavioural detections keep their action.
        let d = decide("reverse_shell.dev_tcp", "reverse_shell", action);
        assert_eq!(d.action, action);
    }
    let none = decide("ioc.process_hash", "ioc", AutoAction::None);
    assert_eq!(none.action, AutoAction::None);
}

/// Firewall behaviour against the mocked `iptables`.
#[cfg(target_os = "linux")]
mod firewall {
    use super::*;
    use crate::prevention::network::test_support;
    use serde_json::json;

    struct Record(PathBuf);
    impl Record {
        fn new() -> Self {
            let id = uuid::Uuid::new_v4();
            Self(std::env::temp_dir().join(format!("trapd-ioc-blocks-{id}.json")))
        }
        fn load(&self) -> IocBlocks {
            IocBlocks::load(&self.0)
        }
        /// A record that has already dealt with blocks of earlier versions.
        fn checked(&self) -> IocBlocks {
            let mut blocks = self.load();
            blocks.set_legacy((true, true), Vec::new()).unwrap();
            blocks
        }
    }
    impl Drop for Record {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(self.0.with_extension("json.damaged"));
        }
    }

    fn drops() -> Vec<String> {
        crate::prevention::network::installed_blocks(Backend::Iptables)
            .unwrap()
            .targets
            .iter()
            .map(|t| t.to_string())
            .collect()
    }

    struct Child(std::process::Child);
    impl Child {
        fn new() -> Self {
            Self(
                std::process::Command::new("sleep")
                    .arg("60")
                    .spawn()
                    .unwrap(),
            )
        }
        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
        fn start(&self) -> Option<u64> {
            crate::telemetry::identity::process_start_time(self.pid())
        }
        fn alive(&mut self) -> bool {
            self.0.try_wait().unwrap().is_none()
        }
    }
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn network_rules() -> serde_json::Value {
        json!([
            { "type": "ip", "id": "ip", "value": C2, "action": "block" },
            { "type": "cidr", "id": "cidr", "value": "198.51.100.0/24", "action": "block" },
            { "type": "domain", "id": "domain", "value": "evil.example", "action": "block" },
            { "type": "port", "id": "port", "value": 4444, "action": "block" },
        ])
    }

    async fn resolve(engine: &Engine) {
        engine
            .enforce_dns_resolution(&DnsResolutionData {
                qname: "evil.example".into(),
                qtype: "A".into(),
                resolved_ips: vec!["192.0.2.9".into()],
                cnames: vec![],
                server_addr: "10.0.0.1".into(),
                client_addr: "10.0.0.5".into(),
                transaction_id: 1,
                rcode: "NOERROR".into(),
                query_status: None,
                pid: None,
                process: None,
                process_start_time: None,
            })
            .await;
    }

    #[tokio::test]
    async fn a_time_uncertain_agent_never_blocks_on_a_network_ioc() {
        test_support::setup(false);
        let (engine, mut rx) = engine(Backend::Iptables);
        set_policy(&engine, network_rules());
        let mut child = Child::new();
        for dst in [C2, "198.51.100.20"] {
            engine
                .enforce_network(&flow(dst, 443, Some(child.pid()), child.start()))
                .await;
            assert_monitored(&mut rx, "time_uncertain");
        }
        resolve(&engine).await;
        assert_monitored(&mut rx, "time_uncertain");
        assert!(child.alive());
        assert!(test_support::no_calls(), "no firewall change");

        // A port rule is policy, not an indicator that ages.
        engine
            .enforce_network(&flow("192.0.2.44", 4444, Some(child.pid()), child.start()))
            .await;
        let (action, _, data) = next(&mut rx);
        assert!(matches!(action, EventAction::IpBlocked));
        assert_eq!(data.details["blocked"], true);
        assert_eq!(data.details["killed"], true);
        assert_eq!(drops(), ["192.0.2.44/32"]);
    }

    #[tokio::test]
    async fn an_expired_network_ioc_is_monitored_only() {
        test_support::setup(false);
        let (mut engine, mut rx) = engine(Backend::Iptables);
        engine.time_trust = after_25_hours;
        set_policy(&engine, network_rules());
        let mut child = Child::new();
        engine
            .enforce_network(&flow(C2, 443, Some(child.pid()), child.start()))
            .await;
        assert_monitored(&mut rx, "ioc_expired");
        assert!(child.alive());
        assert!(test_support::no_calls());
    }

    #[tokio::test]
    async fn an_installed_block_is_lifted_when_its_ioc_expires() {
        test_support::setup(false);
        let record = Record::new();
        let (mut engine, mut rx) = engine(Backend::Iptables);
        engine = engine.with_ioc_blocks(record.checked());
        engine.time_trust = within_a_day;
        set_policy(&engine, network_rules());
        engine.enforce_network(&flow(C2, 443, None, None)).await;
        assert!(matches!(next(&mut rx).0, EventAction::IpBlocked));
        engine.reconcile_ioc_blocks().await;
        assert_eq!(drops(), [format!("{C2}/32")], "still authorized");

        engine.time_trust = after_25_hours;
        engine.reconcile_ioc_blocks().await;
        assert!(drops().is_empty());
        let (action, _, data) = next(&mut rx);
        assert!(matches!(action, EventAction::IpUnblocked));
        assert!(data.success);
        assert_eq!(data.target, C2);
        assert_eq!(data.rule_id.as_deref(), Some("ip"));
        assert_eq!(data.details["cause"], "ioc_expired");
        assert!(record.load().list().is_empty());
        // The next match reports instead of claiming an existing block.
        engine.enforce_network(&flow(C2, 443, None, None)).await;
        assert_monitored(&mut rx, "ioc_expired");
    }

    #[tokio::test]
    async fn blocks_of_an_earlier_version_are_lifted_once_and_traceably() {
        test_support::setup(false);
        // The same address twice: an old agent added a copy per restart.
        test_support::set_listing(&format!(
            "-N TRAPD_BLOCK\n-A TRAPD_BLOCK -d {C2}/32 -j DROP\n-A TRAPD_BLOCK -d {C2}/32 -j DROP\n-A TRAPD_BLOCK -d 198.51.100.0/24 -j DROP\n-A TRAPD_BLOCK -d 2001:db8::1/128 -j DROP\n"
        ));
        let record = Record::new();
        let (first, mut rx) = engine(Backend::Iptables);
        let first = first.with_ioc_blocks(record.load());
        first.reconcile_ioc_blocks().await;
        for target in [C2, "2001:db8::1"] {
            let (action, severity, data) = next(&mut rx);
            assert!(matches!(action, EventAction::IpUnblocked));
            assert!(matches!(severity, Severity::High));
            assert!(data.success, "{}", data.reason);
            assert_eq!(data.target, target);
            assert!(data.reason.contains(target), "{}", data.reason);
            assert_eq!(data.details["cause"], "origin_unrecorded");
        }
        // Networks were only ever installed by a signed command.
        assert_eq!(drops(), ["198.51.100.0/24"]);

        // From now on an unrecorded block is an operator's and stays, also
        // after a restart.
        first.cmd_block_ip("192.0.2.77", None, "cmd").await;
        assert!(next(&mut rx).2.success);
        let (second, mut rx) = engine(Backend::Iptables);
        let second = second.with_ioc_blocks(record.load());
        second.reconcile_ioc_blocks().await;
        assert!(rx.try_recv().is_err());
        assert_eq!(drops(), ["192.0.2.77/32", "198.51.100.0/24"]);
    }

    #[tokio::test]
    async fn an_unreadable_address_family_is_checked_later() {
        test_support::setup(true); // ip6tables fails
        test_support::set_listing(&format!("-A TRAPD_BLOCK -d {C2}/32 -j DROP\n"));
        let record = Record::new();
        let (engine, mut rx) = engine(Backend::Iptables);
        let engine = engine.with_ioc_blocks(record.load());
        engine.reconcile_ioc_blocks().await;
        assert!(next(&mut rx).2.success);
        assert_eq!(record.load().legacy_checked(), (true, false));
    }

    #[tokio::test]
    async fn a_policy_update_lifts_the_drops_of_removed_rules() {
        test_support::setup(false);
        let record = Record::new();
        let (engine, mut rx) = engine(Backend::Iptables);
        let engine = engine.with_ioc_blocks(record.checked());
        set_policy(&engine, network_rules());
        for dst in ["192.0.2.44", "192.0.2.45"] {
            engine.enforce_network(&flow(dst, 4444, None, None)).await;
            assert!(matches!(next(&mut rx).0, EventAction::IpBlocked));
        }
        // An operator takes over one of the two addresses.
        engine.cmd_block_ip("192.0.2.45", None, "cmd").await;
        assert!(next(&mut rx).2.success);

        let now = Utc::now();
        engine
            .handle(CommandEnvelope {
                command_id: uuid::Uuid::new_v4(),
                issued_at: now,
                expires_at: now + Duration::minutes(1),
                agent_id: "agent".into(),
                nonce: uuid::Uuid::new_v4(),
                payload: CommandPayload::UpdatePolicy {
                    rules: rules(json!([
                        { "type": "ip", "id": "ip", "value": C2, "action": "block" },
                    ])),
                },
            })
            .await;
        assert_eq!(next(&mut rx).2.kind, "policy_update");
        let (action, _, data) = next(&mut rx);
        assert!(matches!(action, EventAction::IpUnblocked));
        assert_eq!(data.target, "192.0.2.44");
        assert_eq!(data.details["cause"], "rule_revoked");
        // The new rule cannot block yet, and the agent says so.
        let (_, severity, data) = next(&mut rx);
        assert!(matches!(severity, Severity::Medium));
        assert_eq!(data.kind, "ioc_protection_state");
        assert_eq!(data.details["monitor_reasons"]["time_uncertain"], 1);
        assert!(drops().iter().all(|d| d == "192.0.2.45/32"));
        assert!(!drops().is_empty());
        // Unchanged state is not reported again.
        engine.reconcile_ioc_policy().await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_operator_block_from_before_a_restart_is_not_taken_over() {
        test_support::setup(false);
        test_support::set_listing("-A TRAPD_BLOCK -d 192.0.2.44/32 -j DROP\n");
        let record = Record::new();
        let (engine, mut rx) = engine(Backend::Iptables);
        let engine = engine.with_ioc_blocks(record.checked());
        set_policy(&engine, network_rules());
        engine
            .enforce_network(&flow("192.0.2.44", 4444, None, None))
            .await;
        assert_eq!(next(&mut rx).2.details["blocked"], true);
        engine.policy.replace(PolicyStore::default());
        engine.reconcile_ioc_blocks().await;
        assert_eq!(drops(), ["192.0.2.44/32"]);
    }

    #[tokio::test]
    async fn a_block_that_cannot_be_recorded_is_not_installed() {
        test_support::setup(false);
        let dir = std::env::temp_dir().join(format!("trapd-ioc-dir-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("x")).unwrap();
        let (engine, mut rx) = engine(Backend::Iptables);
        let engine = engine.with_ioc_blocks(IocBlocks::load(&dir));
        set_policy(&engine, network_rules());
        engine
            .enforce_network(&flow("192.0.2.44", 4444, None, None))
            .await;
        std::fs::remove_dir_all(dir).unwrap();
        let (_, _, data) = next(&mut rx);
        assert!(!data.success);
        assert!(drops().is_empty());
    }

    const LISTED: &str = "-A TRAPD_BLOCK -d";

    #[tokio::test]
    async fn a_damaged_record_keeps_every_block_and_is_reported() {
        test_support::setup(false);
        test_support::set_listing(&format!("{LISTED} {C2}/32 -j DROP\n"));
        let record = Record::new();
        std::fs::write(&record.0, b"{broken").unwrap();
        for restart in 0..2 {
            let (engine, mut rx) = engine(Backend::Iptables);
            let engine = engine.with_ioc_blocks(record.load());
            for _ in 0..2 {
                engine.reconcile_ioc_blocks().await;
            }
            assert_eq!(drops(), [format!("{C2}/32")]);
            if restart == 0 {
                let (_, severity, data) = next(&mut rx);
                assert!(matches!(severity, Severity::High));
                assert!(!data.success);
                assert_eq!(data.kind, "ioc_block_record_damaged");
                assert_eq!(data.details["kept"], json!([C2]));
            }
            assert!(rx.try_recv().is_err(), "reported once");
        }
    }

    #[tokio::test]
    async fn an_operator_unblock_removes_the_drop_of_a_rule_too() {
        for ttl in [None, Some(1)] {
            test_support::setup(false);
            let (engine, mut rx) = engine(Backend::Iptables);
            set_policy(&engine, network_rules());
            engine
                .enforce_network(&flow("192.0.2.44", 4444, None, None))
                .await;
            assert!(next(&mut rx).2.success);
            engine.cmd_block_ip("192.0.2.44", ttl, "cmd").await;
            assert!(next(&mut rx).2.success);
            if ttl.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
            } else {
                engine.cmd_unblock_ip("192.0.2.44/32", "cmd2").await;
            }
            assert!(next(&mut rx).2.success);
            assert!(drops().is_empty(), "ttl {ttl:?}");
            assert!(engine.blocked.lock().await.is_empty());
        }
    }

    #[tokio::test]
    async fn an_expired_deadline_does_not_remove_a_later_block() {
        test_support::setup(false);
        let (engine, _rx) = engine(Backend::Iptables);
        engine.cmd_block_ip(C2, Some(1), "first").await;
        engine.cmd_block_ip(C2, None, "second").await;
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
        assert_eq!(drops(), [format!("{C2}/32")]);
    }

    #[tokio::test]
    async fn an_unreadable_firewall_refuses_an_automatic_drop() {
        test_support::setup(true); // ip6tables fails
        let (engine, mut rx) = engine(Backend::Iptables);
        set_policy(&engine, network_rules());
        engine
            .enforce_network(&flow("2001:db8::44", 4444, None, None))
            .await;
        let (_, _, data) = next(&mut rx);
        assert!(!data.success);
        assert_eq!(data.details["block_refused"], "existing blocks unreadable");
        assert!(engine.ioc_blocks().list().is_empty());
        assert!(!test_support::called(
            "ip6tables",
            &["-A", "TRAPD_BLOCK", "-d", "2001:db8::44", "-j", "DROP"]
        ));
    }

    #[tokio::test]
    async fn a_restart_keeps_policy_drops_until_a_signed_policy_arrives() {
        test_support::setup(false);
        let record = Record::new();
        let (mut before, _rx) = engine(Backend::Iptables);
        before = before.with_ioc_blocks(record.checked());
        before.time_trust = within_a_day;
        before
            .cmd_update_policy(rules(network_rules()), Utc::now(), "cmd")
            .await;
        before.enforce_network(&flow(C2, 443, None, None)).await;
        before
            .enforce_network(&flow("192.0.2.44", 4444, None, None))
            .await;
        assert_eq!(drops().len(), 2);

        // Restart: the signed rules are gone, an old local file is in place.
        let (after, mut rx) = engine(Backend::Iptables);
        let after = after.with_ioc_blocks(record.load());
        after.reconcile_ioc_blocks().await;
        let (_, _, data) = next(&mut rx);
        assert_eq!(data.target, C2, "an indicator needs proof");
        assert_eq!(data.details["cause"], "policy_unavailable");
        assert!(rx.try_recv().is_err());
        assert_eq!(drops(), ["192.0.2.44/32"]);

        // The next signed policy decides.
        after
            .cmd_update_policy(rules(network_rules()), Utc::now(), "cmd")
            .await;
        assert_eq!(drops(), ["192.0.2.44/32"]);
        after.cmd_update_policy(Vec::new(), Utc::now(), "cmd").await;
        assert!(drops().is_empty());
        let mut last = next(&mut rx).2;
        while last.kind != "ip_unblock" {
            last = next(&mut rx).2;
        }
        assert_eq!(last.details["cause"], "rule_revoked");
    }

    #[tokio::test]
    async fn repeated_withheld_blocks_are_reported_once_with_a_count() {
        test_support::setup(false);
        let (engine, mut rx) = engine(Backend::Iptables);
        set_policy(&engine, network_rules());
        for _ in 0..500 {
            engine
                .enforce_network(&flow(C2, 443, Some(77), Some(1)))
                .await;
        }
        assert_monitored(&mut rx, "time_uncertain");
        assert!(rx.try_recv().is_err());
        // Another process and another address are reported at once.
        engine
            .enforce_network(&flow(C2, 443, Some(78), Some(1)))
            .await;
        assert_monitored(&mut rx, "time_uncertain");
        engine
            .enforce_network(&flow("198.51.100.20", 443, Some(77), Some(1)))
            .await;
        assert_monitored(&mut rx, "time_uncertain");

        let later = std::time::Instant::now() + std::time::Duration::from_secs(61);
        engine.audit.flush_withheld(later);
        let (_, _, data) = next(&mut rx);
        assert_eq!(data.target, C2);
        assert_eq!(data.details["suppressed_repeats"], 499);
        assert!(rx.try_recv().is_err());
        // Blocks and plain alerts are never held back.
        for _ in 0..2 {
            engine
                .enforce_network(&flow("192.0.2.44", 4444, None, None))
                .await;
            assert!(matches!(next(&mut rx).0, EventAction::IpBlocked));
        }
    }

    #[tokio::test]
    async fn an_ioc_detection_leaves_the_process_running() {
        for (rule, category, killed) in [
            ("ioc.process_hash", "ioc", false),
            ("reverse_shell.dev_tcp", "reverse_shell", true),
        ] {
            let (engine, mut rx) = engine(Backend::None);
            {
                let mut config = engine.cfg_handle.write().unwrap();
                config.auto_response_enabled = true;
                config.auto_response_action = "kill".into();
                config.auto_response_min_severity = "low".into();
                config.auto_response_min_confidence = 0;
                config.auto_response_allowlist = Vec::new();
            }
            let mut child = Child::new();
            let detection: crate::schema::DetectionData = serde_json::from_value(json!({
                "rule_id": rule,
                "category": category,
                "confidence": 95,
                "subject": "/bin/sleep",
                "title": "t",
                "detail": "d",
                "evidence": { "pid": child.pid(), "process_start_time": child.start() },
            }))
            .unwrap();
            let event = AgentEvent::new(
                "agent".into(),
                "host".into(),
                crate::schema::EventClass::Detection,
                EventAction::Detected,
                Severity::Critical,
                EventData::Detection(Box::new(detection.clone())),
            );
            engine.auto_respond_detection(&event, &detection).await;
            let (_, _, data) = next(&mut rx);
            assert_eq!(data.kind, "auto_response");
            assert_eq!(data.details["killed"], killed, "{rule}");
            assert_eq!(data.reason.contains("withheld"), !killed, "{rule}");
            if killed {
                let _ = child.0.wait();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(100));
                assert!(child.alive());
            }
        }
    }

    #[tokio::test]
    async fn a_failed_lift_does_not_reopen_the_check_of_earlier_blocks() {
        test_support::setup(false);
        // A bare `-d` rule the mock lists but cannot delete.
        let stuck = format!("{LISTED} {C2} -j DROP\n");
        test_support::set_listing(&stuck);
        let record = Record::new();
        let (first, mut rx) = engine(Backend::Iptables);
        let first = first.with_ioc_blocks(record.load());
        first.reconcile_ioc_blocks().await;
        assert!(!next(&mut rx).2.success);
        assert_eq!(record.load().legacy_checked(), (true, true));
        first.cmd_block_ip("192.0.2.77", None, "cmd").await;
        assert!(next(&mut rx).2.success);

        // After a restart only the address found back then is tried again.
        let (second, mut rx) = engine(Backend::Iptables);
        let second = second.with_ioc_blocks(record.load());
        second.reconcile_ioc_blocks().await;
        let (_, _, data) = next(&mut rx);
        assert_eq!(data.target, C2);
        assert!(!data.success);
        // Not reported and not tried again right away.
        let calls = test_support::recorded_calls().len();
        second.reconcile_ioc_blocks().await;
        assert!(rx.try_recv().is_err());
        assert_eq!(
            test_support::recorded_calls().len() - calls,
            2,
            "listing only"
        );
        assert_eq!(drops(), ["192.0.2.77/32", &format!("{C2}/32")]);

        // An operator command takes the address over.
        second.cmd_block_ip(C2, None, "cmd").await;
        assert!(record.load().legacy().is_empty());
    }

    /// The same life cycle against the real tools. Changes the firewall of its
    /// network namespace: run it with
    /// `unshare -n <test binary> native_linux_ioc_blocks --ignored`.
    #[tokio::test]
    #[ignore = "needs root and its own network namespace"]
    async fn native_linux_ioc_blocks_are_lifted_by_nft_and_iptables() {
        use crate::prevention::network::{block_ip, ensure_chains, installed_blocks};
        for backend in [Backend::Nft, Backend::Iptables] {
            ensure_chains(backend).unwrap();
            for target in [C2, C2, "198.51.100.0/24", "2001:db8::1"] {
                block_ip(backend, target).unwrap();
            }
            let record = Record::new();
            let (engine, mut rx) = engine(backend);
            let engine = engine.with_ioc_blocks(record.load());
            engine.reconcile_ioc_blocks().await;
            assert!(next(&mut rx).2.success);
            assert!(next(&mut rx).2.success);
            let left = installed_blocks(backend).unwrap().targets;
            assert_eq!(left.len(), 1, "{backend:?}: {left:?}");
            assert_eq!(record.load().legacy_checked(), (true, true));

            // Rule drop, operator block, operator unblock: nothing stays.
            set_policy(&engine, network_rules());
            engine
                .enforce_network(&flow("192.0.2.44", 4444, None, None))
                .await;
            engine.cmd_block_ip("192.0.2.44", None, "cmd").await;
            engine.cmd_unblock_ip("192.0.2.44", "cmd").await;
            for _ in 0..3 {
                assert!(next(&mut rx).2.success);
            }
            assert_eq!(installed_blocks(backend).unwrap().targets, left);

            // Every spelling of a target names the same rule.
            for (blocked, unblocked) in [
                ("192.0.2.44", "192.0.2.44/32"),
                ("192.0.2.50/32", "192.0.2.50"),
                ("10.0.0.5/8", "10.0.0.0/8"),
                ("2001:db8::7/128", "2001:db8::7"),
            ] {
                engine.cmd_block_ip(blocked, None, "cmd").await;
                engine.cmd_unblock_ip(unblocked, "cmd").await;
                for _ in 0..2 {
                    assert!(next(&mut rx).2.success, "{backend:?} {blocked}");
                }
                assert_eq!(installed_blocks(backend).unwrap().targets, left);
            }
        }
    }
}
