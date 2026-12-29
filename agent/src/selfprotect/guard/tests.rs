use super::*;

fn t0() -> Instant {
    Instant::now()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ── Hung detection timing ─────────────────────────────────────────────────────

#[test]
fn a_peer_that_keeps_answering_is_never_lost() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    for i in 0..60 {
        let now = start + secs(i * 2);
        m.observe(now, Some(10), None);
        assert_eq!(m.poll(now + secs(1)), None, "tick {i}");
    }
}

#[test]
fn silence_counts_as_hung_only_after_the_hung_window() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    // A host stalled for 20 s (scan, update) is not a hang.
    assert_eq!(m.poll(start + secs(20)), None);
    assert_eq!(
        m.poll(start + HUNG_AFTER),
        None,
        "exactly the window is still tolerated"
    );
    let loss = m
        .poll(start + HUNG_AFTER + Duration::from_millis(1))
        .expect("hung");
    assert_eq!(loss.reason, LossReason::Hung);
    assert!(loss.first);
    assert_eq!(loss.class, None);
}

#[test]
fn a_process_exit_is_reported_at_once_as_died() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    m.mark_exited();
    let loss = m.poll(start + Duration::from_millis(100)).expect("died");
    assert_eq!(loss.reason, LossReason::Died);
}

#[test]
fn a_peer_never_heard_from_is_given_the_startup_grace() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    assert_eq!(m.poll(start + STARTUP_GRACE), None);
    let loss = m.poll(start + STARTUP_GRACE + secs(1)).expect("absent");
    assert_eq!(loss.reason, LossReason::Died);
}

#[test]
fn a_returning_peer_ends_the_episode_and_a_new_loss_reports_again() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let lost = start + HUNG_AFTER + secs(1);
    assert!(m.poll(lost).unwrap().first);
    m.observe(lost + secs(1), Some(11), None);
    assert_eq!(m.poll(lost + secs(2)), None);
    let again = m.poll(lost + secs(2) + HUNG_AFTER).expect("lost again");
    assert!(again.first, "a new episode reports again");
}

#[test]
fn a_lost_peer_is_rehandled_periodically_without_reporting_again() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let lost = start + HUNG_AFTER + secs(1);
    assert!(m.poll(lost).unwrap().first);
    assert_eq!(m.poll(lost + secs(1)), None, "not before the interval");
    let again = m.poll(lost + RELOSS_INTERVAL).expect("retry");
    assert!(!again.first);
}

#[test]
fn a_resumed_peer_is_not_lost_just_because_time_passed_while_suspended() {
    // `kill -STOP` then `kill -CONT` within the window: no event.
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    assert_eq!(m.poll(start + secs(8)), None);
    m.observe(start + secs(9), Some(10), None);
    assert_eq!(m.poll(start + secs(9) + HUNG_AFTER), None);
}

/// Rounds of the watch loop every two seconds over `awake`; returns the end and
/// whether a loss came up.
fn rounds(m: &mut PeerMonitor, from: Instant, awake: u64) -> (Instant, Option<Loss>) {
    let mut loss = None;
    for i in (0..=awake).step_by(2) {
        m.begin_round(from + secs(i));
        loss = loss.or(m.poll(from + secs(i)));
    }
    (from + secs(awake), loss)
}

#[test]
fn standby_of_the_host_is_not_silence_of_the_peer() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let (asleep, loss) = rounds(&mut m, start, 4);
    assert_eq!(loss, None);
    // Two hours of standby, woken for four seconds every ten minutes, and never
    // long enough for the peer to answer.
    let mut now = asleep;
    for _ in 0..2 {
        let (end, loss) = rounds(&mut m, now + secs(600), 2);
        assert_eq!(loss, None);
        now = end;
    }
    m.observe(now + secs(1), Some(10), None);
    assert_eq!(rounds(&mut m, now + secs(2), 20).1, None);
}

#[test]
fn a_peer_that_stays_silent_after_standby_is_still_lost() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    rounds(&mut m, start, 4);
    let (_, loss) = rounds(&mut m, start + secs(7200), 32);
    assert_eq!(loss.expect("hung").reason, LossReason::Hung);
}

#[test]
fn pauses_of_the_watcher_cannot_hide_a_silent_peer() {
    // Every pause still adds MAX_ROUND, the time in between counts in full.
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let mut now = start;
    let mut loss = None;
    for _ in 0..4 {
        now += secs(40);
        m.begin_round(now);
        loss = loss.or(m.poll(now));
    }
    assert_eq!(loss.expect("hung").reason, LossReason::Hung);
}

#[test]
fn an_answer_right_after_waking_does_not_blind_the_watcher() {
    // The answer is handled before the first round after two hours of standby.
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let awake = start + secs(7200);
    m.observe(awake, Some(10), None);
    let (_, loss) = rounds(&mut m, awake + secs(1), 32);
    assert_eq!(loss.expect("hung").reason, LossReason::Hung);
}

#[test]
fn a_peer_just_restarted_gets_the_startup_grace_instead_of_counting_as_hung() {
    // The PC44 loop: the restarted service needs longer than the hung window
    // to answer, was called hung again and killed again.
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let lost = start + HUNG_AFTER + secs(1);
    assert!(m.poll(lost).unwrap().first);
    let restarted = lost + secs(5);
    m.restart_issued(restarted);
    assert_eq!(m.poll(restarted + STARTUP_GRACE), None, "still starting");
    m.observe(restarted + STARTUP_GRACE - secs(1), Some(11), None);
    assert_eq!(m.poll(restarted + STARTUP_GRACE + secs(5)), None, "back");
}

#[test]
fn a_restarted_peer_that_never_answers_is_retried_without_a_second_report() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    let lost = start + HUNG_AFTER + secs(1);
    assert!(m.poll(lost).unwrap().first);
    m.restart_issued(lost);
    let again = m
        .poll(lost + STARTUP_GRACE + secs(1))
        .expect("still absent after the grace");
    assert_eq!(again.reason, LossReason::Died);
    assert!(!again.first, "same episode, no new alert");
}

// ── Announced stops ───────────────────────────────────────────────────────────

fn marker(reason: Reason, now: i64) -> StopMarker {
    StopMarker::new(
        reason,
        matches!(reason, Reason::Maintenance | Reason::Uninstall)
            .then(|| "0123456789abcdef0123456789abcdef".to_owned()),
        Some("0.7.9".into()),
        None,
        now,
    )
}

fn notice(kind: NoticeKind, m: Option<StopMarker>) -> StopNotice {
    StopNotice { kind, marker: m }
}

#[test]
fn notices_are_classified_by_their_validated_marker() {
    let now = 1_800_000_000;
    let c = |n: StopNotice| classify(&n, now);
    assert_eq!(
        c(notice(NoticeKind::HostShutdown, None)),
        StopClass::HostShutdown
    );
    assert_eq!(
        c(notice(NoticeKind::ServiceStop, None)),
        StopClass::Unauthorized
    );
    assert_eq!(
        c(notice(
            NoticeKind::ServiceStop,
            Some(marker(Reason::Upgrade, now))
        )),
        StopClass::Planned
    );
    assert_eq!(
        c(notice(
            NoticeKind::ServiceStop,
            Some(marker(Reason::SelfUpdate, now))
        )),
        StopClass::Planned
    );
    assert_eq!(
        c(notice(
            NoticeKind::ServiceStop,
            Some(marker(Reason::Maintenance, now))
        )),
        StopClass::Authorized
    );
    assert_eq!(
        c(notice(
            NoticeKind::ServiceStop,
            Some(marker(Reason::Uninstall, now))
        )),
        StopClass::Authorized
    );
}

#[test]
fn an_expired_or_inconsistent_marker_is_no_authorization() {
    let now = 1_800_000_000;
    let old = marker(Reason::Uninstall, now - 10_000);
    assert_eq!(
        classify(&notice(NoticeKind::ServiceStop, Some(old)), now),
        StopClass::Unauthorized
    );
    // A token-backed reason without its nonce.
    let mut no_nonce = marker(Reason::Maintenance, now);
    no_nonce.token_nonce = None;
    assert_eq!(
        classify(&notice(NoticeKind::ServiceStop, Some(no_nonce)), now),
        StopClass::Unauthorized
    );
}

#[test]
fn decisions_suppress_only_what_was_actually_authorized() {
    let d = |c, expired| decide(c, expired);
    // Unannounced and unauthorized stops are reported and restarted.
    for c in [None, Some(StopClass::Unauthorized)] {
        let x = d(c, false);
        assert!(
            x.report && x.restart == RestartPolicy::Now && !x.watcher_exits,
            "{c:?}"
        );
    }
    // Authorized: quiet, no restart, the guard follows.
    let x = d(Some(StopClass::Authorized), false);
    assert!(!x.report && x.restart == RestartPolicy::Never && x.watcher_exits);
    // Host shutdown: quiet, nobody restarts anything.
    let x = d(Some(StopClass::HostShutdown), false);
    assert!(!x.report && x.restart == RestartPolicy::Never && !x.watcher_exits);
    // Planned: quiet until the grace period is over, then like an unannounced loss.
    let x = d(Some(StopClass::Planned), false);
    assert!(!x.report && x.restart == RestartPolicy::Never);
    let x = d(Some(StopClass::Planned), true);
    assert!(x.report && x.restart == RestartPolicy::Now);
}

#[test]
fn an_announced_stop_is_not_reported_as_hung_while_the_process_shuts_down() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), None);
    m.observe(start + secs(2), Some(10), Some(StopClass::Authorized));
    assert_eq!(
        m.poll(start + secs(2) + HUNG_AFTER + secs(1)),
        None,
        "shutdown takes longer than a hang window"
    );
    let loss = m.poll(start + secs(63)).expect("stuck shutdown");
    assert_eq!(loss.reason, LossReason::Hung);
    assert_eq!(loss.class, Some(StopClass::Authorized));
}

#[test]
fn a_planned_stop_waits_for_the_peer_to_return_then_gives_up() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), Some(StopClass::Planned));
    m.mark_exited();
    assert_eq!(m.poll(start + secs(1)), None);
    assert_eq!(m.poll(start + PLANNED_RESTART_GRACE - secs(1)), None);
    let loss = m
        .poll(start + PLANNED_RESTART_GRACE + secs(2))
        .expect("did not return");
    assert!(loss.grace_expired && loss.first);
}

#[test]
fn a_planned_peer_that_comes_back_is_not_lost() {
    let start = t0();
    let mut m = PeerMonitor::new(start);
    m.observe(start, Some(10), Some(StopClass::Planned));
    m.mark_exited();
    assert_eq!(m.poll(start + secs(5)), None);
    m.observe(start + secs(20), Some(99), None);
    // It keeps answering after the restart, well past the original grace.
    let late = start + PLANNED_RESTART_GRACE + secs(60);
    m.observe(late, Some(99), None);
    assert_eq!(m.poll(late + secs(1)), None);
}

// ── Restart rate limit ────────────────────────────────────────────────────────

#[test]
fn restarts_are_limited_per_window_and_recover_afterwards() {
    let start = t0();
    let mut l = RestartLimiter::new();
    for i in 0..MAX_RESTARTS {
        assert!(l.try_acquire(start + secs(i as u64)), "attempt {i}");
    }
    assert!(!l.try_acquire(start + secs(10)));
    assert!(!l.try_acquire(start + RESTART_WINDOW - secs(1)));
    assert!(
        l.try_acquire(start + RESTART_WINDOW),
        "the oldest attempt aged out"
    );
}

// ── Protocol and records ──────────────────────────────────────────────────────

#[test]
fn frames_round_trip_and_reject_unknown_fields_and_oversize_input() {
    let ping = Ping {
        v: PROTOCOL_VERSION,
        seq: 5,
        stop: Some(notice(
            NoticeKind::ServiceStop,
            Some(marker(Reason::Upgrade, 1_800_000_000)),
        )),
    };
    let bytes = encode_frame(&ping).unwrap();
    assert_eq!(*bytes.last().unwrap(), b'\n');
    let back: Ping = parse_frame(&bytes[..bytes.len() - 1]).unwrap();
    assert_eq!(back, ping);
    assert!(parse_frame::<Ping>(br#"{"v":1,"seq":1,"x":1}"#).is_err());
    assert!(parse_frame::<Ping>(&vec![b' '; MAX_FRAME_BYTES + 1]).is_err());
    assert!(parse_frame::<Pong>(b"{}").is_err());
}

fn loss(class: Option<StopClass>) -> Loss {
    Loss {
        reason: LossReason::Hung,
        class,
        first: true,
        grace_expired: false,
    }
}

#[test]
fn the_peer_lost_event_carries_the_agreed_fields() {
    let r = Record::peer_lost(
        Peer::Agent,
        &loss(Some(StopClass::Unauthorized)),
        RestartOutcome::Started,
        Utc::now(),
    );
    assert!(r.validate());
    let event = record_event(&r, "agent-1", "host-1");
    assert_eq!(event.event_id, r.event_id);
    assert_eq!(event.severity, Severity::High);
    let EventData::Detection(d) = event.data else {
        panic!("detection expected")
    };
    assert_eq!(d.rule_id, "selfprotect.peer_lost");
    assert_eq!(d.evidence["peer"], "agent");
    assert_eq!(d.evidence["reason"], "hung");
    assert_eq!(d.evidence["announced_stop"], true);
    assert_eq!(d.evidence["maintenance_authorized"], false);
    assert_eq!(
        d.dedup_key.as_deref(),
        Some("selfprotect.peer_lost:trapd-agent"),
        "repeats fold into one open alert per lost service"
    );
}

#[test]
fn an_authorized_loss_is_medium_and_a_tampered_binary_is_critical() {
    let authorized = Record::peer_lost(
        Peer::Guard,
        &loss(Some(StopClass::Planned)),
        RestartOutcome::Started,
        Utc::now(),
    );
    assert_eq!(
        record_event(&authorized, "a", "h").severity,
        Severity::Medium
    );
    let h = |c: &str| format!("sha256:{}", c.repeat(64));
    let t = Record::binary_tampered(Peer::Agent, &loss(None), &h("a"), &h("b"), Utc::now());
    assert!(t.validate());
    let event = record_event(&t, "a", "h");
    assert_eq!(event.severity, Severity::Critical);
    let EventData::Detection(d) = event.data else {
        panic!()
    };
    assert_eq!(d.rule_id, "selfprotect.peer_binary_tampered");
    assert_eq!(d.evidence["current_hash"], h("b"));
}

#[test]
fn a_lost_signature_is_critical_and_folds_into_the_tampered_program_rule() {
    let h = |c: &str| format!("sha256:{}", c.repeat(64));
    let finding = witness::Finding {
        problem: witness::Problem::UnsignedReplacement,
        expected: h("a"),
        current: h("b"),
    };
    let r = Record::signature_lost(Peer::Agent, &finding, Utc::now());
    let read: Record = serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
    assert!(read.validate());
    let event = record_event(&read, "a", "h");
    assert_eq!(event.severity, Severity::Critical);
    let EventData::Detection(d) = event.data else {
        panic!()
    };
    assert_eq!(d.rule_id, "selfprotect.peer_binary_tampered");
    assert_eq!(d.evidence["problem"], "unsigned_replacement");
    assert_eq!(d.title, "TRAPD agent program was replaced");
    assert_eq!(d.evidence["expected_hash"], h("a"));
    assert!(d.evidence.get("reason").is_none(), "nothing was lost");

    let mut unchanged = r.clone();
    unchanged.problem = Some(witness::Problem::SignatureMissing);
    let EventData::Detection(d) = record_event(&unchanged, "a", "h").data else {
        panic!()
    };
    assert_eq!(d.title, "TRAPD agent program lost its release signature");

    let mut without_problem = r.clone();
    without_problem.problem = None;
    assert!(!without_problem.validate());
    let mut with_reason = r;
    with_reason.reason = Some(LossReason::Died);
    assert!(!with_reason.validate());
}

#[test]
fn records_with_hostile_content_do_not_validate() {
    let mut r = Record::peer_lost(
        Peer::Agent,
        &loss(None),
        RestartOutcome::Started,
        Utc::now(),
    );
    r.event_id = Uuid::nil();
    assert!(!r.validate());
    let h = "sha256:zz".to_owned();
    let t = Record::binary_tampered(Peer::Agent, &loss(None), &h, &h, Utc::now());
    assert!(!t.validate());
}

#[test]
fn the_spool_is_bounded() {
    let dir = std::env::temp_dir().join(format!("trapd-guard-spool-{}", Uuid::new_v4()));
    let r = || {
        Record::peer_lost(
            Peer::Agent,
            &loss(None),
            RestartOutcome::Started,
            Utc::now(),
        )
    };
    for _ in 0..MAX_SPOOL_RECORDS {
        write_record(&dir, &r()).unwrap();
    }
    assert!(write_record(&dir, &r()).is_err());
    assert_eq!(pending_count(&dir), MAX_SPOOL_RECORDS);
    // A recovered spool may exceed the writer's normal ceiling. Each pass
    // drains at most one batch, without dropping valid surplus records.
    let extra = r();
    std::fs::write(
        spool_dir(&dir).join("extra.json"),
        serde_json::to_vec(&extra).unwrap(),
    )
    .unwrap();
    let first = read_records(&dir);
    assert_eq!(first.len(), MAX_SPOOL_RECORDS);
    for (path, _) in first {
        remove_record(&path);
    }
    assert_eq!(read_records(&dir).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tracer_pid_is_read_from_proc_status() {
    let traced = "Name:\ttrapd-agent\nState:\tt (tracing stop)\nTracerPid:\t650\nUid:\t0\n";
    assert_eq!(parse_tracer_pid(traced), Some(650));
    assert_eq!(
        parse_tracer_pid("Name:\tx\nTracerPid:\t0\n"),
        None,
        "0 = not traced"
    );
    assert_eq!(parse_tracer_pid("Name:\tx\n"), None);
    assert_eq!(parse_tracer_pid("TracerPid:\tjunk\n"), None);
}

#[test]
fn a_record_with_a_malformed_tracer_is_rejected() {
    let loss = Loss {
        reason: LossReason::Hung,
        class: None,
        first: true,
        grace_expired: false,
    };
    let base = Record::peer_lost(
        Peer::Agent,
        &loss,
        RestartOutcome::Started,
        chrono::Utc::now(),
    );
    let ok = base.clone().with_tracer(Some(Tracer {
        pid: 650,
        exe: "/usr/bin/gdb".into(),
    }));
    assert!(ok.validate());
    for bad in [
        Tracer {
            pid: 1,
            exe: "/sbin/init".into(),
        },
        Tracer {
            pid: 650,
            exe: String::new(),
        },
        Tracer {
            pid: 650,
            exe: "/tmp/x\nforged line".into(),
        },
        Tracer {
            pid: 650,
            exe: "a".repeat(4097),
        },
    ] {
        assert!(!base.clone().with_tracer(Some(bad)).validate());
    }
}

#[test]
fn a_stopped_peer_is_lost_after_the_stopped_window_not_the_hung_window() {
    let s = t0();
    let mut m = PeerMonitor::new(s);
    m.observe(s, Some(7), None);
    m.observe_stopped(s + secs(1), true);
    assert!(m.poll(s + secs(5)).is_none(), "momentary stops are skipped");
    let loss = m.poll(s + secs(1) + STOPPED_AFTER).expect("lost");
    assert_eq!(loss.reason, LossReason::Stopped);
    assert!(loss.first);
    assert!(STOPPED_AFTER < HUNG_AFTER);
}

#[test]
fn a_stop_that_is_resumed_or_answered_in_time_is_not_a_loss() {
    let s = t0();
    let mut m = PeerMonitor::new(s);
    m.observe(s, Some(7), None);
    m.observe_stopped(s + secs(1), true);
    m.observe_stopped(s + secs(3), false);
    m.observe_stopped(s + secs(4), true);
    assert!(m.poll(s + secs(8)).is_none(), "the stretch restarted");
    m.observe(s + secs(8), Some(7), None);
    assert!(m.poll(s + secs(12)).is_none(), "an answer ends the stretch");
}

#[test]
fn the_stopped_state_is_read_after_the_last_parenthesis() {
    assert!(stat_is_stopped("42 (trapd-agent) T 1 42 42 0 -1"));
    assert!(stat_is_stopped("42 (gdb) target) t 1 42"));
    assert!(!stat_is_stopped("42 (a) T) S 1 42"));
    assert!(!stat_is_stopped("42 (trapd-agent) R 1"));
    assert!(!stat_is_stopped("garbage"));
    assert!(!stat_is_stopped(""));
}
