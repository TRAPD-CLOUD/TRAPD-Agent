use std::time::Duration;

use super::test_support::{config_wire, config_wire_at, signed_time, TestHost};
use super::*;

fn accept_statement() {
    let done = admit_config(config_wire(60, Some(7), None), || ()).unwrap();
    assert!(matches!(done, Decided::Record(ConfigOutcome::Accepted {})));
}

fn sync_time() {
    let nonce = beat().time_nonce.expect("a nonce");
    let time = signed_time(&nonce, Utc::now().timestamp() + 2);
    accept_signed_time(&serde_json::to_vec(&serde_json::json!({"signed_time": time})).unwrap());
}

/// #416: flipping the gate is a deliberate change of this test, made together
/// with the recorded VM acceptance (`deploy/README-windows.md`).
#[test]
fn windows_stays_unreleased_until_its_vm_acceptance() {
    assert!(released(false));
    assert!(!released(true));
}

#[test]
fn the_service_answers_the_scm_before_its_30_second_limit() {
    assert!(token_time_wait(true) < Duration::from_secs(30));
    // Enough for the regular heartbeats another process has to wait for.
    assert!(token_time_wait(false) >= Duration::from_secs(60));
}

#[test]
fn an_unreachable_helper_means_legacy_only_without_any_record() {
    let host = TestHost::new();
    host.down();
    assert!(matches!(
        decide(Request::Status {}, || 5).unwrap(),
        Decided::Legacy(5)
    ));
    host.up();
    decide(Request::Status {}, || ()).unwrap();
    host.down();
    let ran = std::cell::Cell::new(false);
    assert!(decide(Request::Status {}, || ran.set(true)).is_err());
    assert!(!ran.get());
    // An unreadable directory is not "no record".
    std::fs::remove_dir_all(host.trust()).unwrap();
    std::fs::write(host.trust(), b"").unwrap();
    assert!(decide(Request::Status {}, || ran.set(true)).is_err());
    assert!(!ran.get());
}

#[test]
fn the_heartbeat_reports_only_what_the_record_holds() {
    let host = TestHost::new();
    host.down();
    let b = beat();
    assert!(!b.capable && b.report.is_none() && b.time_nonce.is_none());
    host.up();
    let b = beat();
    assert!(b.report.is_none() && b.time_nonce.is_none(), "no statement");
    accept_statement();
    let b = beat();
    assert!(b.time_nonce.is_some());
    let report = b.report.unwrap();
    assert_eq!((report.control_epoch, report.revision), (1, 7));
    // Helper lost: no capability, but the last known state stays visible.
    host.down();
    let b = beat();
    assert!(!b.capable && b.time_nonce.is_none() && b.report.is_some());
}

#[test]
fn time_is_uncertain_only_in_strict_mode_and_until_a_signed_answer() {
    let host = TestHost::new();
    host.up();
    init();
    assert!(!now().uncertain, "no statement: as before");
    accept_statement();
    assert!(now().uncertain);
    sync_time();
    let n = now();
    assert!(!n.uncertain);
    assert!(n.effective >= Utc::now() - chrono::Duration::seconds(1));
}

/// One event as the backend receives it, in both formats.
fn on_the_wire(event: &crate::schema::AgentEvent) -> (serde_json::Value, serde_json::Value) {
    let ocsf = trapd_schema::ocsf::encode_event(event).unwrap();
    let ocsf: serde_json::Value = serde_json::from_slice(&ocsf).unwrap();
    trapd_schema::ocsf::validate(&ocsf).unwrap();
    let legacy = serde_json::to_value(event).unwrap();
    assert_eq!(trapd_schema::ocsf::from_ocsf(&ocsf).unwrap(), legacy);
    (legacy, ocsf["unmapped"]["trapd"].clone())
}

#[test]
fn spooled_events_keep_the_epoch_they_were_captured_under() {
    use crate::schema::{AgentEvent, EventAction, EventClass, EventData, Severity, UserLogonData};
    trapd_schema::runtime::set_epoch_source(membership_epoch);
    let host = TestHost::new();
    host.up();
    let journal = host.root.join("q.journal");
    let mut spool = crate::pipeline::Spool::durable_at(journal.clone(), 10);
    let mut capture = || {
        let data = EventData::UserLogon(UserLogonData {
            username: "u".into(),
            success: true,
            ..Default::default()
        });
        let (class, action) = (EventClass::User, EventAction::Logon);
        let event = AgentEvent::new("a".into(), "h".into(), class, action, Severity::Info, data);
        spool.push(event).unwrap();
    };
    capture();
    accept_statement();
    capture();
    admit_config(config_wire_at(60, Some(8), None, 2), || ()).unwrap();
    capture();
    spool.checkpoint();
    drop(spool);
    // Sent after a restart, long after the epoch changed.
    let batch = crate::pipeline::Spool::durable_at(journal, 10).peek_batch(10);
    let mut seen = Vec::new();
    for entry in &batch {
        let (legacy, ocsf) = on_the_wire(&entry.event);
        assert_eq!(legacy.get("membership_epoch"), ocsf.get("membership_epoch"));
        seen.push(legacy.get("membership_epoch").cloned());
    }
    assert_eq!(seen, vec![None, Some(1.into()), Some(2.into())]);
}

#[test]
fn a_restarted_agent_without_helper_stays_strict() {
    let host = TestHost::new();
    host.up();
    accept_statement();
    KNOWN.with(|k| *k.write().unwrap() = None);
    host.down();
    init();
    assert!(now().uncertain);
    assert_eq!(accepted_revision().as_deref(), Some("1.7"));
}

fn known(lower_bound: i64, boot_ms: u64, offset_ms: i64) -> Known {
    Known {
        status: Status {
            report: Some(TrustReport {
                control_epoch: 1,
                revision: 1,
                content_sha256: String::new(),
                membership_epoch: 1,
                trust_generation: 1,
                counter: 1,
                conflict: None,
            }),
            time: TimeView {
                effective: lower_bound,
                lower_bound: Some(lower_bound),
                fresh_signed: Some(lower_bound),
            },
            boot_ms,
            control_keys: None,
        },
        offset_ms,
    }
}

#[test]
fn local_time_never_falls_behind_the_bound_and_a_clock_jump_is_uncertain() {
    let t = 1_800_000_000;
    let k = known(t, 10_000, t * 1000 - 10_000);
    let at = |secs: i64| DateTime::from_timestamp(secs, 0).unwrap();
    // 100 s later, clock intact.
    let n = judge(&k, at(t + 100), 110_000);
    assert_eq!((n.effective, n.uncertain), (at(t + 100), false));
    // Clock set back by a day: the bound holds, and never exceeds the truth.
    let n = judge(&k, at(t + 100 - 86_400), 110_000);
    assert!(n.uncertain && n.effective <= at(t + 100) && n.effective >= at(t + 98));
    // Clock set forward: later expiry decisions only get stricter.
    let n = judge(&k, at(t + 86_400), 110_000);
    assert!(n.uncertain && n.effective == at(t + 86_400));
}

#[test]
fn maintenance_tokens_need_signed_time_once_a_statement_was_accepted() {
    let host = TestHost::new();
    let now = Utc::now().timestamp();
    let check = |ttl: i64, ends| check_token_until(now, now + ttl, ends, Duration::ZERO);
    host.down();
    check(3600, true).unwrap();
    host.up();
    check(3600, true).unwrap();
    accept_statement();
    let e = check(900, true).unwrap_err();
    assert_eq!(e.to_string(), "rejected_time_uncertain");
    sync_time();
    check(900, true).unwrap();
    assert!(check(901, true).is_err(), "15 minutes for stop / uninstall");
    check(3600, false).unwrap();
    assert!(check(1, false).is_err(), "expired by signed time");
    host.down();
    let e = check(900, true).unwrap_err();
    assert_eq!(e.to_string(), "rejected_time_uncertain");
}

/// The heartbeat interval can be longer than the wait for a signed time, so a
/// maintenance command has to make the agent send one.
#[cfg(unix)]
#[test]
fn a_waiting_maintenance_command_asks_the_agent_for_a_heartbeat() {
    let host = TestHost::new();
    host.up();
    let now = Utc::now().timestamp();
    // Longer than one answer of the helper takes, or the wait ends unasked.
    let check = || check_token_until(now, now + 900, true, Duration::from_millis(300));
    check().unwrap();
    assert!(!take_time_request(), "nothing to wait for");
    accept_statement();
    assert!(check().is_err());
    assert!(take_time_request());
    assert!(!take_time_request(), "one request, one heartbeat");
    // Nothing is written through a planted link.
    let target = host.state().join("target");
    std::os::unix::fs::symlink(&target, host.state().join(TIME_REQUEST_FILE)).unwrap();
    request_time_from_agent();
    assert!(!target.exists());
    assert!(take_time_request());
}

#[cfg(target_os = "linux")]
mod socket {
    use std::io::Write;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::super::helper::{ask, serve};
    use super::*;
    use crate::prevention::commands::WireCommand;
    use crate::trust::test_support::command_wire;
    use trapd_command::trust::protocol::{read_frame, write_frame};

    /// The real helper loop body on a real socket, for `connections` peers.
    fn helper(host: &TestHost, connections: usize) -> (std::path::PathBuf, impl FnOnce()) {
        let path = host.root.join("trust.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut service = host.service();
        let thread = std::thread::spawn(move || {
            for _ in 0..connections {
                let (stream, _) = listener.accept().unwrap();
                let _ = serve(stream, &mut |r| service.handle(r));
            }
        });
        (path, move || thread.join().unwrap())
    }

    #[test]
    fn only_one_of_many_clients_gets_to_execute_a_command() {
        let host = TestHost::new();
        let (path, join) = helper(&host, 8);
        let (_, wire) = command_wire(serde_json::json!({"kind":"deisolate_network"}), false);
        let wire: WireCommand = serde_json::from_value(wire).unwrap();
        let clients: Vec<_> = (0..8)
            .map(|_| {
                let (path, wire) = (path.clone(), wire.clone());
                std::thread::spawn(move || {
                    let request = Request::Command {
                        wire: Box::new(wire),
                        last_try: true,
                    };
                    match ask(&path, &request).unwrap() {
                        Reached::Answer(r) => {
                            matches!(r.answer, Answer::Command(CommandOutcome::Execute { .. }))
                        }
                        Reached::Absent => panic!("absent"),
                    }
                })
            })
            .collect();
        let wins = clients.into_iter().map(|c| c.join().unwrap());
        assert_eq!(wins.filter(|won| *won).count(), 1);
        join();
    }

    #[test]
    fn junk_and_silence_do_not_stop_the_helper() {
        let host = TestHost::new();
        let (path, join) = helper(&host, 4);
        for junk in [&[0xffu8; 8][..], b"\0\0\0\x02{}", b"\0\0"] {
            let mut s = UnixStream::connect(&path).unwrap();
            let _ = s.write_all(junk);
        }
        assert!(matches!(
            ask(&path, &Request::Status {}).unwrap(),
            Reached::Answer(_)
        ));
        join();
    }

    #[test]
    fn no_socket_and_no_listener_are_absent_but_a_broken_answer_is_an_error() {
        let host = TestHost::new();
        let path = host.root.join("trust.sock");
        assert!(matches!(
            ask(&path, &Request::Status {}).unwrap(),
            Reached::Absent
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let thread = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _: Request = read_frame(&mut s, 1024).unwrap();
            // Closed without an answer: it may have been processed.
        });
        assert!(ask(&path, &Request::Status {}).is_err());
        thread.join().unwrap();
        assert!(matches!(
            ask(&path, &Request::Status {}).unwrap(),
            Reached::Absent
        ));
    }

    /// Another user cannot use the helper, even with the socket open to all.
    #[test]
    fn a_peer_with_another_uid_is_refused() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("needs root to change the uid; covered in CI containers");
            return;
        }
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::process::CommandExt;
        // Abstract, so that no directory mode keeps the peer from connecting.
        let name = format!("trapd-trust-{}", uuid::Uuid::new_v4());
        let address = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
        let listener = UnixListener::bind_addr(&address).unwrap();
        let mut frame = Vec::new();
        write_frame(&mut frame, &Request::Status {}, 1024).unwrap();
        let script =
            "import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect(chr(0)+sys.argv[1]);\
                      s.sendall(bytes.fromhex(sys.argv[2]));sys.exit(len(s.recv(1)))";
        let mut child = std::process::Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&name)
            .arg(hex::encode(frame))
            .current_dir("/")
            .uid(65534)
            .gid(65534)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut asked = false;
        let result = serve(stream, &mut |_| {
            asked = true;
            unreachable!("a foreign peer was served")
        });
        assert!(result.unwrap_err().to_string().contains("65534"));
        assert!(!asked);
        let _ = child.wait().unwrap();
    }
}

/// The whole path of a control key rotation as the heartbeat drives it.
#[cfg(target_os = "linux")]
#[test]
fn a_delegation_in_a_heartbeat_response_changes_the_command_keys_durably() {
    use trapd_command::trust::control_keys::KeySource;
    use trapd_sig::{
        CompositeSigner, Context, DelegatedKey, Delegation, Ed25519Signer, PartSigner,
        PublicKeyPart, Role, Scope, SigAlg, SlhDsaSigner,
    };
    let root = || -> Vec<Box<dyn PartSigner>> {
        vec![
            Box::new(SlhDsaSigner::from_seeds(&[5; 24], &[5; 24], &[5; 24])),
            Box::new(Ed25519Signer::from_seed(&[5; 32])),
        ]
    };
    let host = TestHost::new();
    let root_set: Vec<_> = root()
        .iter()
        .map(|p| PublicKeyPart::new(p.alg(), &p.public_key()))
        .collect();
    let pin = host.trust().join("installation-root.json");
    let root_set =
        serde_json::json!({"format": "trapd/root-set/v1", "keys": [{"parts": root_set}]});
    std::fs::write(&pin, serde_json::to_vec(&root_set).unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();

    host.up();
    let before = beat().control_keys.expect("a report");
    assert_eq!((before.source, before.epoch), (KeySource::Pinned, 0));
    assert_eq!(before.key_ids.len(), 1);
    assert_eq!(before.root_key_ids.len(), 1);

    let (from, to) = (Utc::now().timestamp() - 60, Utc::now().timestamp() + 86_400);
    let delegation = Delegation {
        cell: Some("0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10".into()),
        epoch: 1,
        release_policy_epoch: 0,
        keys: [1u8, 2]
            .iter()
            .map(|seed| DelegatedKey {
                role: Role::Control,
                parts: vec![PublicKeyPart::new(
                    SigAlg::Ed25519,
                    &Ed25519Signer::from_seed(&[*seed; 32]).public_key(),
                )],
                not_after: to,
            })
            .collect(),
    };
    let envelope = CompositeSigner::new(root())
        .unwrap()
        .sign(
            Context::Delegation,
            Scope::global(),
            from,
            Some(to),
            &delegation,
        )
        .unwrap();
    let body = serde_json::to_vec(&serde_json::json!({"ok": true, "control_delegation": envelope}))
        .unwrap();
    assert!(body.len() < crate::heartbeat::echo::MAX_RESPONSE_BYTES);

    // Before the first policy statement nothing changes; an older server sends
    // no such field.
    accept_control_delegation(&body);
    accept_control_delegation(br#"{"ok":true}"#);
    assert_eq!(beat().control_keys.as_ref(), Some(&before));

    accept_statement();
    // The helper commits and dies before it answers: the next beat reports it.
    host.loses_answers();
    accept_control_delegation(&body);
    host.up();
    let after = beat().control_keys.expect("a report");
    assert_eq!((after.source, after.epoch), (KeySource::Delegated, 1));
    assert_eq!(after.key_ids.len(), 2);
    assert!(after.key_ids.contains(&before.key_ids[0]));
    // Delivered again: no change.
    accept_control_delegation(&body);
    assert_eq!(beat().control_keys.as_ref(), Some(&after));
}
