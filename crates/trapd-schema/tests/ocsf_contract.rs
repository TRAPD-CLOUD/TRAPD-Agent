//! Independent source fixtures consumed by scripts/ocsf/validate.py.
use serde_json::{json, Value};
use trapd_schema::{ocsf, EventAction, EventClass};

fn all_eventclass() -> Vec<EventClass> {
    vec![
        EventClass::Process,
        EventClass::Network,
        EventClass::System,
        EventClass::User,
        EventClass::Filesystem,
        EventClass::Memory,
        EventClass::Kernel,
        EventClass::Ipc,
        EventClass::Prevention,
        EventClass::Detection,
        EventClass::Log,
        EventClass::Registry,
        EventClass::Device,
    ]
}

fn cover_eventclass(value: &EventClass) {
    match value {
        EventClass::Process => {}
        EventClass::Network => {}
        EventClass::System => {}
        EventClass::User => {}
        EventClass::Filesystem => {}
        EventClass::Memory => {}
        EventClass::Kernel => {}
        EventClass::Ipc => {}
        EventClass::Prevention => {}
        EventClass::Detection => {}
        EventClass::Log => {}
        EventClass::Registry => {}
        EventClass::Device => {}
    }
}

fn all_eventaction() -> Vec<EventAction> {
    vec![
        EventAction::Create,
        EventAction::Terminate,
        EventAction::Exec,
        EventAction::Connection,
        EventAction::Snapshot,
        EventAction::Logon,
        EventAction::LogonFailed,
        EventAction::SessionOpen,
        EventAction::SessionClose,
        EventAction::Delete,
        EventAction::Modify,
        EventAction::Open,
        EventAction::Bind,
        EventAction::Accept,
        EventAction::Fork,
        EventAction::Unlink,
        EventAction::Rename,
        EventAction::Chmod,
        EventAction::Chown,
        EventAction::Mmap,
        EventAction::Ptrace,
        EventAction::ProcessAccess,
        EventAction::ModuleLoad,
        EventAction::Shmget,
        EventAction::Shmat,
        EventAction::NsChange,
        EventAction::DnsQuery,
        EventAction::DnsResponse,
        EventAction::TlsHandshake,
        EventAction::IntegrityViolation,
        EventAction::RansomwareIndicator,
        EventAction::AgentTamper,
        EventAction::WriteRateAnomaly,
        EventAction::KillAttempt,
        EventAction::Setuid,
        EventAction::PrivilegeChange,
        EventAction::MemfdCreate,
        EventAction::MemoryAnomaly,
        EventAction::ProcessBlocked,
        EventAction::NetworkIsolated,
        EventAction::NetworkDeisolated,
        EventAction::IpBlocked,
        EventAction::IpUnblocked,
        EventAction::FileQuarantined,
        EventAction::FileRestored,
        EventAction::PolicyUpdated,
        EventAction::CommandRejected,
        EventAction::CommandAccepted,
        EventAction::ValidationRun,
        EventAction::Detected,
        EventAction::PackageInstalled,
        EventAction::PackageRemoved,
        EventAction::PackageUpgraded,
        EventAction::HoneytokenDeployed,
        EventAction::HoneytokenRevoked,
        EventAction::HoneytokenHealth,
        EventAction::HoneytokenAccess,
        EventAction::ProcessFrozen,
        EventAction::ProcessThawed,
        EventAction::DeceptionEscalation,
        EventAction::EbpfDrops,
        EventAction::Log,
    ]
}

fn cover_eventaction(value: &EventAction) {
    match value {
        EventAction::Create => {}
        EventAction::Terminate => {}
        EventAction::Exec => {}
        EventAction::Connection => {}
        EventAction::Snapshot => {}
        EventAction::Logon => {}
        EventAction::LogonFailed => {}
        EventAction::SessionOpen => {}
        EventAction::SessionClose => {}
        EventAction::Delete => {}
        EventAction::Modify => {}
        EventAction::Open => {}
        EventAction::Bind => {}
        EventAction::Accept => {}
        EventAction::Fork => {}
        EventAction::Unlink => {}
        EventAction::Rename => {}
        EventAction::Chmod => {}
        EventAction::Chown => {}
        EventAction::Mmap => {}
        EventAction::Ptrace => {}
        EventAction::ProcessAccess => {}
        EventAction::ModuleLoad => {}
        EventAction::Shmget => {}
        EventAction::Shmat => {}
        EventAction::NsChange => {}
        EventAction::DnsQuery => {}
        EventAction::DnsResponse => {}
        EventAction::TlsHandshake => {}
        EventAction::IntegrityViolation => {}
        EventAction::RansomwareIndicator => {}
        EventAction::AgentTamper => {}
        EventAction::WriteRateAnomaly => {}
        EventAction::KillAttempt => {}
        EventAction::Setuid => {}
        EventAction::PrivilegeChange => {}
        EventAction::MemfdCreate => {}
        EventAction::MemoryAnomaly => {}
        EventAction::ProcessBlocked => {}
        EventAction::NetworkIsolated => {}
        EventAction::NetworkDeisolated => {}
        EventAction::IpBlocked => {}
        EventAction::IpUnblocked => {}
        EventAction::FileQuarantined => {}
        EventAction::FileRestored => {}
        EventAction::PolicyUpdated => {}
        EventAction::CommandRejected => {}
        EventAction::CommandAccepted => {}
        EventAction::ValidationRun => {}
        EventAction::Detected => {}
        EventAction::PackageInstalled => {}
        EventAction::PackageRemoved => {}
        EventAction::PackageUpgraded => {}
        EventAction::HoneytokenDeployed => {}
        EventAction::HoneytokenRevoked => {}
        EventAction::HoneytokenHealth => {}
        EventAction::HoneytokenAccess => {}
        EventAction::ProcessFrozen => {}
        EventAction::ProcessThawed => {}
        EventAction::DeceptionEscalation => {}
        EventAction::EbpfDrops => {}
        EventAction::Log => {}
    }
}

fn source(class: Value, action: Value, data: Value) -> Value {
    json!({"event_id":"cbd68d02-60d2-4ef7-8ed0-5c763245ffb4", "agent_id":"contract-agent", "hostname":"contract-host",
        "timestamp":"2026-10-09T12:34:56.789Z", "class":class, "action":action, "severity":"medium", "data":data})
}

/// Equivalence guard for [`ocsf::encode_event`]: every source that decodes as
/// an `AgentEvent` encodes to the same document (parsed) and the same error as
/// the `Value` path on its re-serialized form. Returns whether it decoded.
fn assert_typed_matches(name: &str, source: &Value) -> bool {
    let Ok(event) = serde_json::from_value::<trapd_schema::AgentEvent>(source.clone()) else {
        return false;
    };
    assert_typed_event(name, &event);
    true
}

fn assert_typed_event(name: &str, event: &trapd_schema::AgentEvent) {
    let expected = ocsf::to_ocsf_owned(serde_json::to_value(event).unwrap());
    let typed = ocsf::encode_event(event)
        .map(|b| serde_json::from_slice::<Value>(&b).expect("typed output is JSON"));
    assert_eq!(
        typed, expected,
        "{name}: encode_event differs from the Value path"
    );
    if let Ok(doc) = &typed {
        assert_eq!(
            doc["unmapped"]["trapd"]["data"],
            serde_json::to_value(&event.data).unwrap(),
            "{name}: payload differs"
        );
    }
}

fn fixture(name: String, source: Value) -> Value {
    let ocsf = ocsf::to_ocsf(&source).unwrap_or_else(|e| panic!("{name}: {e}"));
    // Equivalence guard: the move-based path must produce the same document.
    assert_eq!(
        ocsf::to_ocsf_owned(source.clone()).as_ref(),
        Ok(&ocsf),
        "{name}: to_ocsf_owned differs from to_ocsf"
    );
    assert_typed_matches(&name, &source);
    json!({"name":name,"source":source,"ocsf":ocsf})
}

#[test]
fn emit_contract() {
    let mut fixtures = Vec::new();
    let data = json!({"pid":123,"ppid":1,"target_pid":124,"child_pid":125,"source_pid":126,"name":"test-process",
        "exe":"/usr/bin/test","cmdline":"test --fixture","username":"fixture-user","path":"/tmp/fixture.txt",
        "old_path":"/tmp/fixture-old.txt","src_addr":"192.0.2.1","src_port":12345,"dst_addr":"198.51.100.1",
        "dst_port":443,"addr":"127.0.0.1","port":8080,"protocol":"tcp","state":"established",
        "qname":"example.test","qtype":"A","resolved_ips":["203.0.113.1"],"server_addr":"192.0.2.53",
        "client_addr":"192.0.2.1","command_id":"contract-command","success":true,"description":"Fixture"});
    for class in all_eventclass() {
        cover_eventclass(&class);
        for action in all_eventaction() {
            cover_eventaction(&action);
            let c = serde_json::to_value(&class).unwrap();
            let a = serde_json::to_value(&action).unwrap();
            let mut payload = data.clone();
            if a == "logon_failed" {
                payload["success"] = json!(false);
            }
            fixtures.push(fixture(
                format!("matrix/{}/{}", c.as_str().unwrap(), a.as_str().unwrap()),
                source(c, a, payload),
            ));
        }
    }
    // Serialize actual typed collector payloads as well as the exhaustive matrix.
    fixtures.push(fixture(
        "typed/process-create".into(),
        source(
            json!("process"),
            json!("create"),
            serde_json::to_value(trapd_schema::ProcessCreateData {
                pid: 123,
                ppid: 1,
                name: "worker".into(),
                exe: "/usr/bin/worker".into(),
                cmdline: "worker".into(),
                username: "fixture".into(),
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/process-exec".into(),
        source(
            json!("process"),
            json!("exec"),
            serde_json::to_value(trapd_schema::ExecEventData {
                pid: 123,
                ppid: 1,
                comm: "worker".into(),
                exe: "/usr/bin/worker".into(),
                cmdline: "worker".into(),
                username: "fixture".into(),
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/process-terminate".into(),
        source(
            json!("process"),
            json!("terminate"),
            serde_json::to_value(trapd_schema::ProcessTerminateData {
                pid: 123,
                name: "worker".into(),
                process_start_time: Some(42),
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/dns-query-without-qname".into(),
        source(
            json!("network"),
            json!("dns_query"),
            serde_json::to_value(trapd_schema::DnsData {
                pid: 123,
                uid: 1000,
                gid: 1000,
                username: "fixture".into(),
                comm: "worker".into(),
                dst_addr: "192.0.2.53".into(),
                dst_port: 53,
                process_start_time: None,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/dns-response".into(),
        source(
            json!("network"),
            json!("dns_response"),
            serde_json::to_value(trapd_schema::DnsResolutionData {
                qname: "example.test".into(),
                qtype: "A".into(),
                resolved_ips: vec!["203.0.113.1".into()],
                cnames: vec![],
                server_addr: "192.0.2.53".into(),
                client_addr: "192.0.2.1".into(),
                transaction_id: 42,
                rcode: "NOERROR".into(),
                query_status: None,
                pid: None,
                process: None,
                process_start_time: None,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/file-open".into(),
        source(
            json!("filesystem"),
            json!("open"),
            serde_json::to_value(trapd_schema::FileOpenData {
                pid: 42,
                uid: 1000,
                gid: 1000,
                username: "fixture".into(),
                comm: "cat".into(),
                path: "/tmp/fixture.txt".into(),
                flags: 0,
                exe: None,
                process_start_time: None,
                cmdline: None,
                cmdline_evidence: None,
                argv_sha256: None,
                truncated_fields: None,
                ppid: None,
                parent_exe: None,
                sensitive_class: None,
                suppressed_repeats: None,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/user-logon".into(),
        source(
            json!("user"),
            json!("logon"),
            serde_json::to_value(trapd_schema::UserLogonData {
                username: "fixture".into(),
                src_addr: None,
                src_port: None,
                auth_method: Some("password".into()),
                success: true,
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/system-snapshot".into(),
        source(
            json!("system"),
            json!("snapshot"),
            serde_json::to_value(trapd_schema::SystemSnapshotData {
                os: "Linux".into(),
                kernel: "6.8".into(),
                distro: "Debian".into(),
                cpu_count: 4,
                cpu_usage_pct: 10.0,
                memory_total_mb: 4096,
                memory_used_mb: 1024,
                memory_free_mb: 3072,
                uptime_secs: 3600,
                load_avg: [0.1, 0.2, 0.3],
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/prevention".into(),
        source(
            json!("prevention"),
            json!("process_blocked"),
            serde_json::to_value(trapd_schema::PreventionEventData {
                kind: "process_block".into(),
                target: "123".into(),
                success: true,
                reason: "fixture".into(),
                rule_id: None,
                command_id: Some("contract-command".into()),
                details: Value::Null,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/detection".into(),
        source(
            json!("detection"),
            json!("detected"),
            serde_json::to_value(trapd_schema::DetectionData {
                rule_id: "fixture.rule".into(),
                title: "Finding title".into(),
                detail: "Finding explanation".into(),
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/network-connection".into(),
        source(
            json!("network"),
            json!("connection"),
            serde_json::to_value(
                serde_json::from_value::<trapd_schema::NetworkConnectionData>(data.clone())
                    .unwrap(),
            )
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/windows-etw-dns".into(),
        source(
            json!("network"),
            json!("dns_response"),
            serde_json::to_value(trapd_schema::DnsResolutionData {
                qname: "actualsource.example".into(),
                qtype: "A".into(),
                resolved_ips: vec!["203.0.113.7".into()],
                cnames: vec![],
                server_addr: "".into(),
                client_addr: "".into(),
                transaction_id: 0,
                rcode: "NOERROR".into(),
                query_status: None,
                pid: None,
                process: None,
                process_start_time: None,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/privilege_change".into(),
        source(
            json!("process"),
            json!("privilege_change"),
            serde_json::to_value(trapd_schema::PrivilegeChangeData {
                pid: 77,
                process_start_time: Some(4242),
                ppid: Some(1),
                exe: Some("/tmp/exploit".into()),
                comm: "exploit".into(),
                old_uid: 1000,
                new_uid: 0,
                new_euid: 0,
                new_suid: Some(0),
                setuid_binary: false,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/ptrace".into(),
        source(
            json!("process"),
            json!("ptrace"),
            serde_json::to_value(trapd_schema::PtraceData {
                pid: 77,
                uid: 1000,
                gid: 1000,
                username: "fixture".into(),
                comm: "gdb".into(),
                request: 16,
                target_pid: 88,
                process_start_time: None,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/process-access".into(),
        source(
            json!("process"),
            json!("process_access"),
            serde_json::to_value(trapd_schema::ProcessAccessData {
                kind: "open_process".into(),
                source_pid: 77,
                source_exe: Some("C:\\Temp\\dump.exe".into()),
                source_start_time: Some(134_000_000_000_000_000),
                source_user: Some("LAB\\fixture".into()),
                target_pid: 88,
                target_exe: Some("C:\\Windows\\System32\\lsass.exe".into()),
                target_start_time: Some(133_000_000_000_000_000),
                granted_access: Some("0x1010".into()),
                access_classes: vec!["vm_read".into()],
                target_tid: None,
                repeats: 0,
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/user-logon-failure".into(),
        source(
            json!("user"),
            json!("logon"),
            serde_json::to_value(trapd_schema::UserLogonData {
                username: "fixture".into(),
                src_addr: None,
                src_port: None,
                auth_method: Some("password".into()),
                success: false,
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "typed/process-create-hash".into(),
        source(
            json!("process"),
            json!("create"),
            serde_json::to_value(trapd_schema::ProcessCreateData {
                pid: 123,
                ppid: 1,
                name: "worker".into(),
                exe: "/usr/bin/worker".into(),
                cmdline: "worker".into(),
                username: "fixture".into(),
                exe_sha256: Some("a".repeat(64)),
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    let mut finding_failure = data.clone();
    finding_failure["success"] = json!(false);
    fixtures.push(fixture(
        "finding/false-outcome".into(),
        source(json!("detection"), json!("detected"), finding_failure),
    ));
    fixtures.push(fixture(
        "typed/user-logon-invalid-ip".into(),
        source(
            json!("user"),
            json!("logon"),
            serde_json::to_value(trapd_schema::UserLogonData {
                username: "fixture".into(),
                src_addr: Some("not-an-ip".into()),
                src_port: None,
                auth_method: Some("password".into()),
                success: true,
                ..Default::default()
            })
            .unwrap(),
        ),
    ));
    fixtures.push(fixture(
        "filesystem/username-only".into(),
        source(
            json!("filesystem"),
            json!("open"),
            json!({"username":"fixture","path":"/tmp/fixture.txt"}),
        ),
    ));
    let mut closed = data.clone();
    closed["state"] = json!("closed");
    fixtures.push(fixture(
        "network/closed".into(),
        source(json!("network"), json!("connection"), closed),
    ));
    fixtures.push(fixture(
        "network/tls_handshake-ja3s_hash".into(),
        source(
            json!("network"),
            json!("tls_handshake"),
            json!({
                "src_addr":"10.0.0.5","dst_addr":"93.184.216.34","dst_port":443,
                "sni":"example.com","tls_version":"TLS 1.2",
                "ja3":"771,4865,0-10-11,29,0","ja3_hash":"0123456789abcdef0123456789abcdef",
                "ja3s_hash":"8d2a028aa94425f76ced7826b1f39039",
                "ja3s":"771,49199,65281-11-35-16"
            }),
        ),
    ));
    let mut no_command = data.clone();
    no_command.as_object_mut().unwrap().remove("command_id");
    fixtures.push(fixture(
        "prevention/local-no-command".into(),
        source(json!("prevention"), json!("process_blocked"), no_command),
    ));
    if let Ok(path) = std::env::var("OCSF_CONTRACT_FIXTURE_FILE") {
        std::fs::write(path, serde_json::to_vec_pretty(&fixtures).unwrap()).unwrap();
    }
    assert!(fixtures.len() > 600);
}

#[test]
fn process_identifier_overflow_is_rejected() {
    for (class, action, data) in [
        ("process", "create", json!({"pid":u64::MAX})),
        ("process", "create", json!({"pid":1,"ppid":u64::MAX})),
        ("process", "ptrace", json!({"pid":u64::MAX,"target_pid":88})),
        (
            "process",
            "process_access",
            json!({"source_pid":u64::MAX,"target_pid":88}),
        ),
        (
            "filesystem",
            "open",
            json!({"path":"/tmp/fixture","pid":u64::MAX}),
        ),
        (
            "network",
            "connection",
            json!({"src_addr":"192.0.2.1","pid":u64::MAX}),
        ),
    ] {
        let src = source(json!(class), json!(action), data);
        let result = ocsf::to_ocsf(&src);
        assert_typed_matches(&format!("{class}/{action}"), &src);
        assert_eq!(ocsf::to_ocsf_owned(src), result, "{class}/{action}");
        assert!(
            result.is_err(),
            "{class}/{action}: overflowing process identifier accepted"
        );
    }
}

/// The detection-validation marker survives legacy → OCSF → legacy unchanged,
/// and an event without it gains no `validation` key on the way.
#[test]
fn validation_marker_round_trips_through_ocsf() {
    use serde_json::json;
    let mark = json!({"run_id":"5f0e1c2a-3b4c-4d5e-8f60-718293a4b5c6","scenario":"lnx.exec.revshell_dev_tcp","step":0});
    let legacy = json!({"event_id":"a2522ab9-4f09-4c6f-93cb-61f91c716224","agent_id":"agent_test","hostname":"host","timestamp":"2026-10-09T12:00:00.123456Z","class":"process","action":"exec","severity":"info","data":{"pid":10,"ppid":1,"exe":"/bin/sh","cmdline":"sh -c :","uid":0,"username":"root"},"validation":mark});
    let ocsf = trapd_schema::ocsf::to_ocsf(&legacy).unwrap();
    assert_eq!(ocsf["unmapped"]["trapd"]["validation"], mark);
    let back = trapd_schema::ocsf::from_ocsf(&ocsf).unwrap();
    assert_eq!(back["validation"], mark);

    let mut plain = legacy.clone();
    plain.as_object_mut().unwrap().remove("validation");
    let ocsf = trapd_schema::ocsf::to_ocsf(&plain).unwrap();
    assert!(ocsf["unmapped"]["trapd"].get("validation").is_none());
    let back = trapd_schema::ocsf::from_ocsf(&ocsf).unwrap();
    assert!(back.get("validation").is_none());
}

/// Malformed sources fail identically on both paths.
#[test]
fn owned_conversion_matches_errors() {
    let good = source(json!("process"), json!("exec"), json!({"pid":1}));
    let mut cases = vec![json!(null), json!([]), json!({})];
    for key in ["event_id", "timestamp", "data", "severity", "class"] {
        let mut v = good.clone();
        v.as_object_mut().unwrap().remove(key);
        cases.push(v.clone());
        v[key] = json!(7);
        cases.push(v);
    }
    for v in cases {
        assert_typed_matches("malformed", &v);
        assert_eq!(ocsf::to_ocsf_owned(v.clone()), ocsf::to_ocsf(&v), "{v}");
    }
}

/// The hot classes with every field the mapping reads populated, including
/// nested `actor` / `correlation` / `evidence`, encode identically on the
/// typed path, and each decodes as the intended payload variant.
#[test]
fn typed_encoding_matches_value_path_for_hot_classes() {
    use trapd_schema::EventData;
    let lineage = json!({"pid":77,"uid":0,"gid":0,"username":"root","comm":"vim","exe":"/usr/bin/vim","cmdline":"vim /etc/hosts","ancestors":[{"pid":1,"comm":"init"}]});
    let cases = [
        (
            "process",
            "exec",
            json!({"pid":4242,"ppid":1,"uid":1000,"gid":1000,"comm":"curl","exe":"/usr/bin/curl",
            "exe_sha256":"sha256:ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789",
            "cmdline":"curl -fsSL https://example.test","username":"deploy","parent_comm":"bash","parent_username":"deploy"}),
        ),
        (
            "process",
            "exec",
            json!({"pid":4242,"ppid":1,"comm":"","exe":"","cmdline":"","username":""}),
        ),
        ("process", "exec", json!({"pid":0,"ppid":0})),
        (
            "filesystem",
            "modify",
            json!({"path":"/etc/hosts","operation":"modified","source":"realtime","integrity":"violation",
            "actor":lineage,"actor_evidence":"kernel","change_summary":"+1.2.3.4 evil"}),
        ),
        (
            "filesystem",
            "modify",
            json!({"path":"/etc/hosts","operation":"modified","source":"realtime","integrity":"not_checked",
            "actor":lineage,"actor_evidence":"command_line"}),
        ),
        (
            "filesystem",
            "delete",
            json!({"path":"","operation":"deleted","source":"periodic_scan","integrity":"not_checked"}),
        ),
        (
            "network",
            "connection",
            json!({"protocol":"tcp","src_addr":"10.0.0.5","src_port":51514,"dst_addr":"198.51.100.7",
            "dst_port":443,"state":"closed","pid":4242,"process":"curl","bytes_sent":10}),
        ),
        (
            "network",
            "connection",
            json!({"protocol":"udp","src_addr":"not-an-ip","src_port":0,"dst_addr":"","dst_port":0,
            "state":"established","pid":null,"process":null}),
        ),
        (
            "detection",
            "detected",
            json!({"rule_id":"lolbin.x","title":"T","category":"lolbin","confidence":80,"subject":"pid 4242",
            "detail":"bash -> curl","evidence":{"pid":4242,"exe":"/usr/bin/curl","nested":{"pid":"x"}},
            "correlation":{"process_key":"k","pid":4242,"remote_port":443,"lineage_keys":["a"]},"severity_reasons":["base:high"]}),
        ),
        (
            "detection",
            "detected",
            json!({"rule_id":"r","title":"","category":"c","confidence":1,"subject":"","detail":"",
            "evidence":{"pid":-1}}),
        ),
    ];
    for (class, action, data) in cases {
        let name = format!("hot/{class}/{action}/{data}");
        let src = source(json!(class), json!(action), data.clone());
        if class == "process" {
            // Untagged decoding prefers the smaller process variants; build
            // the exec payload the collector actually emits.
            let mut exec = serde_json::to_value(trapd_schema::ExecEventData::default()).unwrap();
            exec.as_object_mut()
                .unwrap()
                .extend(data.as_object().unwrap().clone());
            let mut event: trapd_schema::AgentEvent =
                serde_json::from_value(source(json!(class), json!(action), json!({"path":"/x"})))
                    .unwrap();
            event.data = EventData::ProcessExec(Box::new(serde_json::from_value(exec).unwrap()));
            assert_typed_event(&name, &event);
            continue;
        }
        assert!(assert_typed_matches(&name, &src), "{name}: did not decode");
        let event: trapd_schema::AgentEvent = serde_json::from_value(src).unwrap();
        let variant_ok = matches!(
            (class, &event.data),
            ("filesystem", EventData::Filesystem(_))
                | ("network", EventData::NetworkConnection(_))
                | ("detection", EventData::Detection(_))
        );
        assert!(variant_ok, "{name}: decoded as an unintended variant");
    }
}

/// `f32` payload fields are widened to `f64` exactly as `serde_json::to_value`
/// does, so the typed encoder emits the same number as the `Value` path.
#[test]
fn typed_encoding_widens_f32_like_value_path() {
    let source = json!({"event_id":"019a0000-0000-7000-8000-000000000001","agent_id":"agent_1",
        "hostname":"h","timestamp":"2026-10-09T12:34:56.789Z","class":"system",
        "action":"snapshot","severity":"info","data":{"os":"Linux","kernel":"6.1",
        "distro":"d","cpu_count":4,"cpu_usage_pct":12.3,"memory_total_mb":1,
        "memory_used_mb":1,"memory_free_mb":0,"uptime_secs":5,"load_avg":[0.5,0.25,0.125]}});
    let event: trapd_schema::AgentEvent = serde_json::from_value(source).unwrap();
    assert!(matches!(
        event.data,
        trapd_schema::EventData::SystemSnapshot(_)
    ));
    assert_typed_event("f32 snapshot", &event);
    let bytes = ocsf::encode_event(&event).unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        doc["unmapped"]["trapd"]["data"]["cpu_usage_pct"],
        json!(f64::from(12.3f32))
    );
}
