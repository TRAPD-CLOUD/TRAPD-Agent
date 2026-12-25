//! The released combinations are injected here, except where a test names the
//! shipped list. `trapd_response::local_prevention` tests what that one holds.
use std::sync::Arc;

use serde_json::json;
use tokio::sync::mpsc::Receiver;

use super::local_prevention::action_id;
use super::tests::test_engine;
#[cfg(any(target_os = "linux", windows))]
use super::tests::ChildFixture;
use super::Engine;
use crate::config::{LocalPreventionException, LocalPreventionPilot, LocalPreventionSetting};
use crate::prevention::local_prevention::{LocalAction, Os, ProcessTarget, Release, CLASSES};
use crate::prevention::result_outbox::{Entry, ResultOutbox, ResultStatus};
use crate::schema::{
    AgentEvent, DetectionData, DetectionMode, EventAction, EventClass, EventData, Severity,
};

const RULE: &str = "ransomware.file_encryption";
const KILL: &[Release] = &[Release {
    class: "ransomware",
    revision: 3,
    action: LocalAction::KillProcess,
    os: Os::CURRENT,
    pilot_only: false,
}];
const PILOT: &[Release] = &[Release {
    pilot_only: true,
    ..KILL[0]
}];

struct Fixture {
    engine: Engine,
    rx: Receiver<AgentEvent>,
    outbox: Arc<ResultOutbox>,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn setting(mode: &str, actions: &[&str]) -> LocalPreventionSetting {
    LocalPreventionSetting {
        class: "ransomware".into(),
        mode: mode.into(),
        actions: actions.iter().map(|a| a.to_string()).collect(),
        pilot: None,
        exceptions: Vec::new(),
    }
}

fn fixture(released: &'static [Release], settings: Vec<LocalPreventionSetting>) -> Fixture {
    let dir = std::env::temp_dir().join(format!("trapd-local-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let outbox = Arc::new(ResultOutbox::load(&dir.join("results.json")).unwrap());
    let (engine, rx) = test_engine();
    let mut engine = engine.with_result_outbox(Arc::clone(&outbox));
    engine.released = released;
    #[cfg(target_os = "linux")]
    {
        engine.is_service = |_| false;
    }
    engine.cfg_handle.write().unwrap().local_prevention = settings;
    Fixture {
        engine,
        rx,
        outbox,
        dir,
    }
}

fn finding(rule: &str, mode: DetectionMode, pid: i32, start: Option<u64>) -> AgentEvent {
    let mut evidence = json!({ "pid": pid });
    if let Some(start) = start {
        evidence["process_start_time"] = start.into();
    }
    AgentEvent::new(
        "test-agent".into(),
        "test-host".into(),
        EventClass::Detection,
        EventAction::Detected,
        Severity::Critical,
        EventData::Detection(Box::new(DetectionData {
            rule_id: rule.into(),
            category: "ransomware".into(),
            confidence: 100,
            mode: Some(mode),
            evidence,
            ..Default::default()
        })),
    )
}

impl Fixture {
    async fn run(&self, event: &AgentEvent) {
        let EventData::Detection(det) = &event.data else {
            panic!("not a finding")
        };
        self.engine.prevent_detection(event, det).await;
    }

    fn records(&self) -> Vec<Entry> {
        self.outbox.pending()
    }
}

#[cfg(any(target_os = "linux", windows))]
fn start_of(child: &ChildFixture) -> u64 {
    crate::telemetry::identity::process_start_time(child.pid()).unwrap()
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn a_released_kill_runs_once_and_keeps_a_full_record() {
    let mut child = ChildFixture::new();
    let mut f = fixture(KILL, vec![setting("prevent", &["kill_process"])]);
    let event = finding(
        RULE,
        DetectionMode::Alert,
        child.pid(),
        Some(start_of(&child)),
    );
    f.run(&event).await;
    f.run(&event).await;

    let records = f.records();
    assert_eq!(records.len(), 1);
    let (entry, facts) = (&records[0], records[0].local.as_ref().unwrap());
    let outcome = entry.outcome.as_ref().unwrap();
    assert_eq!(
        outcome.status,
        ResultStatus::Succeeded,
        "{}",
        outcome.reason
    );
    assert_eq!(entry.kind, "kill_process");
    assert_eq!(facts.detection_event_id, event.event_id);
    assert_eq!((facts.pid, facts.rule_id.as_str()), (child.pid(), RULE));
    assert!(!facts.boot_id.is_empty());
    let EventData::Prevention(audit) = f.rx.try_recv().unwrap().data else {
        panic!("audit")
    };
    assert_eq!(
        (audit.kind.as_str(), audit.success),
        ("local_prevention", true)
    );
    assert_eq!(audit.details["action_id"], json!(entry.command_id));
    // Isolation is declared as well but was not permitted: reported, not done.
    let EventData::Prevention(withheld) = f.rx.try_recv().unwrap().data else {
        panic!("audit")
    };
    assert_eq!(withheld.details["withheld"], "not_permitted");
    assert!(f.rx.try_recv().is_err());
    child.0.wait().unwrap();
}

/// A release for pilots only: acts inside a running pilot and for no longer.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_pilot_kills_until_it_ends() {
    let pilot = |ends_in: i64| LocalPreventionSetting {
        pilot: Some(LocalPreventionPilot {
            id: "p1".into(),
            expires_at: chrono::Utc::now().timestamp() + ends_in,
        }),
        ..setting("prevent", &["kill_process", "isolate_host"])
    };
    let mut child = ChildFixture::new();
    let start = start_of(&child);
    let event = finding(RULE, DetectionMode::Alert, child.pid(), Some(start));

    let f = fixture(PILOT, vec![pilot(-1)]);
    f.run(&event).await;
    assert!(f.records().is_empty());
    assert!(child.0.try_wait().unwrap().is_none(), "the pilot is over");

    let f = fixture(PILOT, vec![pilot(600)]);
    f.run(&event).await;
    let records = f.records();
    assert_eq!(records.len(), 1, "no isolation");
    assert_eq!(records[0].kind, "kill_process");
    let facts = records[0].local.as_ref().unwrap();
    assert_eq!(facts.pilot_id.as_deref(), Some("p1"));
    assert!(!child.0.wait().unwrap().success());
}

/// An installer raises these. They do not act, not even with a full identity
/// inside a pilot, as a finding or as the older indicator event.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn host_wide_indicators_never_act() {
    let mut child = ChildFixture::new();
    let start = start_of(&child);
    let f = fixture(KILL, vec![setting("prevent", &["kill_process"])]);
    for indicator in [
        "high_entropy",
        "high_write_rate",
        "mass_modification",
        "rename_burst",
        "suspicious_extension",
    ] {
        let rule = format!("ransomware.{indicator}");
        let event = finding(&rule, DetectionMode::Alert, child.pid(), Some(start));
        f.run(&event).await;
        let data = crate::schema::RansomwareIndicatorData {
            indicator_type: indicator.into(),
            pid: Some(child.pid()),
            process_start_time: Some(start),
            path: None,
            comm: None,
            entropy: None,
            write_rate: None,
            details: String::new(),
        };
        f.engine.prevent_ransomware(&event, &data).await;
    }
    assert!(f.records().is_empty());
    assert!(child.0.try_wait().unwrap().is_none());
}

/// Killing the kernel's own threads or what keeps the host reachable is never
/// tried, whatever the finding says.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_critical_process_is_withheld_and_said_so() {
    // Not visible in a container with its own process list.
    if !crate::prevention::process::is_critical(2) {
        return;
    }
    let mut f = fixture(KILL, vec![setting("prevent", &["kill_process"])]);
    let start = crate::telemetry::identity::process_start_time(2);
    f.run(&finding(RULE, DetectionMode::Alert, 2, start)).await;
    assert!(f.records().is_empty());
    let EventData::Prevention(audit) = f.rx.try_recv().unwrap().data else {
        panic!("audit")
    };
    assert_eq!(audit.details["withheld"], "critical_process");
}

/// Ransomware that runs as a service is reported. Stopping a service takes a
/// person, because someone may have made it look guilty.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_service_is_withheld_and_said_so() {
    let mut child = ChildFixture::new();
    let mut f = fixture(KILL, vec![setting("prevent", &["kill_process"])]);
    f.engine.is_service = |_| true;
    let start = Some(start_of(&child));
    f.run(&finding(RULE, DetectionMode::Alert, child.pid(), start))
        .await;
    assert!(f.records().is_empty());
    assert!(child.0.try_wait().unwrap().is_none());
    let EventData::Prevention(audit) = f.rx.try_recv().unwrap().data else {
        panic!("audit")
    };
    assert_eq!(audit.details["withheld"], "service_process");
}

/// Everything that must leave the process alone although `prevent` is set.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn nothing_runs_when_any_condition_is_missing() {
    let mut child = ChildFixture::new();
    let start = start_of(&child);
    let prevent = || vec![setting("prevent", &["kill_process"])];
    let alert = |start| finding(RULE, DetectionMode::Alert, child.pid(), start);
    let expired = LocalPreventionSetting {
        pilot: Some(LocalPreventionPilot {
            id: "p".into(),
            expires_at: chrono::Utc::now().timestamp() - 1,
        }),
        ..prevent().remove(0)
    };
    let mut marked = alert(Some(start));
    marked.validation = Some(trapd_schema::ValidationMark {
        run_id: uuid::Uuid::new_v4(),
        scenario: "lnx.x".into(),
        step: 0,
    });
    let cases: Vec<(&str, &'static [Release], Vec<_>, AgentEvent)> = vec![
        (
            "the shipped list",
            crate::prevention::local_prevention::RELEASED,
            prevent(),
            alert(Some(start)),
        ),
        ("no setting", KILL, vec![], alert(Some(start))),
        (
            "report only",
            KILL,
            vec![setting("report_only", &["kill_process"])],
            alert(Some(start)),
        ),
        (
            "a second, stricter setting",
            KILL,
            vec![prevent().remove(0), setting("report_only", &[])],
            alert(Some(start)),
        ),
        (
            "action not permitted",
            KILL,
            vec![setting("prevent", &["isolate_host", "kill"])],
            alert(Some(start)),
        ),
        (
            "released for pilots only",
            PILOT,
            prevent(),
            alert(Some(start)),
        ),
        ("expired pilot", PILOT, vec![expired], alert(Some(start))),
        ("unknown start time", KILL, prevent(), alert(None)),
        (
            "signal",
            KILL,
            prevent(),
            finding(RULE, DetectionMode::Signal, child.pid(), Some(start)),
        ),
        (
            "shadow",
            KILL,
            prevent(),
            finding(RULE, DetectionMode::Shadow, child.pid(), Some(start)),
        ),
        ("validation run", KILL, prevent(), marked),
        (
            "archived record",
            KILL,
            prevent(),
            alert(Some(start)).with_source("windows_eventlog:Security:4688"),
        ),
        (
            "rule outside the classes",
            KILL,
            prevent(),
            finding(
                "ioc.process_hash",
                DetectionMode::Alert,
                child.pid(),
                Some(start),
            ),
        ),
    ];
    for (name, released, settings, event) in cases {
        let f = fixture(released, settings);
        f.run(&event).await;
        assert!(f.records().is_empty(), "{name}");
    }

    let own = std::process::id() as i32;
    let f = fixture(KILL, prevent());
    f.run(&finding(RULE, DetectionMode::Alert, own, Some(1)))
        .await;
    assert!(f.records().is_empty(), "the agent itself");

    // The switch for every active response wins.
    let f = fixture(KILL, prevent());
    f.engine.cfg_handle.write().unwrap().prevention_enabled = false;
    f.run(&alert(Some(start))).await;
    assert!(f.records().is_empty(), "active response off");

    // No durable record, no action.
    let f = fixture(KILL, prevent());
    std::fs::create_dir(f.dir.join("results.json")).unwrap();
    f.run(&alert(Some(start))).await;
    assert!(f.records().is_empty(), "record not writable");

    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the process survived"
    );
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn a_reused_pid_is_a_failed_action_and_not_a_kill() {
    let mut child = ChildFixture::new();
    let f = fixture(KILL, vec![setting("prevent", &["kill_process"])]);
    let stale = start_of(&child) + 1;
    f.run(&finding(
        RULE,
        DetectionMode::Alert,
        child.pid(),
        Some(stale),
    ))
    .await;
    assert_eq!(
        f.records()[0].outcome.as_ref().unwrap().status,
        ResultStatus::Failed
    );
    assert!(child.0.try_wait().unwrap().is_none());
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn an_exception_stops_the_action_and_names_itself() {
    let mut child = ChildFixture::new();
    let start = start_of(&child);
    let target = ProcessTarget {
        pid: child.pid(),
        start_time: start,
    };
    // Between fork and exec the child still runs the image of the test.
    let own = std::env::current_exe().unwrap();
    let image = loop {
        let image = crate::prevention::image::read(target);
        if image.path.as_deref() != own.to_str() && image.sha256.is_some() {
            break image;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let now = chrono::Utc::now().timestamp();
    let entry = |path: Option<&str>, sha256: Option<&str>, expires_at| LocalPreventionException {
        id: "e1".into(),
        path: path.map(Into::into),
        sha256: sha256.map(Into::into),
        expires_at,
    };
    let with = |exceptions| LocalPreventionSetting {
        exceptions,
        ..setting("prevent", &["kill_process"])
    };
    let (path, sha) = (image.path.as_deref(), image.sha256.as_deref());
    let end = Some(now + 600);
    let cases = [
        (
            "path",
            vec![with(vec![entry(path, None, end)])],
            "exception",
        ),
        ("hash", vec![with(vec![entry(None, sha, end)])], "exception"),
        (
            "in the second setting",
            vec![with(vec![]), with(vec![entry(path, None, end)])],
            "exception",
        ),
        (
            "unreadable",
            vec![with(vec![entry(None, None, end)])],
            "exception_unreadable",
        ),
    ];
    for (name, settings, why) in cases {
        let mut f = fixture(KILL, settings);
        f.run(&finding(
            RULE,
            DetectionMode::Alert,
            child.pid(),
            Some(start),
        ))
        .await;
        assert!(f.records().is_empty(), "{name}");
        let EventData::Prevention(audit) = f.rx.try_recv().unwrap().data else {
            panic!("audit")
        };
        assert_eq!(audit.details["withheld"], why, "{name}");
        assert_eq!(audit.details["exception_id"], "e1", "{name}");
    }
    assert!(child.0.try_wait().unwrap().is_none(), "still running");

    // Neither an expired entry nor one for another program protects it.
    let other = entry(Some("/opt/other/program"), None, end);
    let f = fixture(
        KILL,
        vec![with(vec![entry(path, None, Some(now - 1)), other])],
    );
    f.run(&finding(
        RULE,
        DetectionMode::Alert,
        child.pid(),
        Some(start),
    ))
    .await;
    assert_eq!(f.records().len(), 1);
    child.0.wait().unwrap();
}

/// An exception alone turns nothing on.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn an_exception_never_adds_an_action() {
    let mut child = ChildFixture::new();
    let start = start_of(&child);
    let exceptions = vec![LocalPreventionException {
        id: "e1".into(),
        path: Some("/opt/other/program".into()),
        sha256: None,
        expires_at: Some(chrono::Utc::now().timestamp() + 600),
    }];
    let with = |mode: &str, actions: &[&str]| LocalPreventionSetting {
        exceptions: exceptions.clone(),
        ..setting(mode, actions)
    };
    for (released, s) in [
        (
            crate::prevention::local_prevention::RELEASED,
            with("prevent", &["kill_process"]),
        ),
        (KILL, with("report_only", &["kill_process"])),
        (KILL, with("prevent", &[])),
    ] {
        let f = fixture(released, vec![s]);
        f.run(&finding(
            RULE,
            DetectionMode::Alert,
            child.pid(),
            Some(start),
        ))
        .await;
        assert!(f.records().is_empty());
    }
    assert!(child.0.try_wait().unwrap().is_none());
}

#[test]
fn the_action_id_names_finding_action_and_process() {
    let event = uuid::Uuid::new_v4();
    let target = ProcessTarget {
        pid: 42,
        start_time: 7,
    };
    let id = |agent: &str, event, action, target| action_id(agent, event, action, target);
    let base = id("a", event, LocalAction::KillProcess, target);
    assert_eq!(base, id("a", event, LocalAction::KillProcess, target));
    let reused = ProcessTarget {
        start_time: 8,
        ..target
    };
    for other in [
        id("b", event, LocalAction::KillProcess, target),
        id("a", uuid::Uuid::new_v4(), LocalAction::KillProcess, target),
        id("a", event, LocalAction::IsolateHost, target),
        id("a", event, LocalAction::KillProcess, reused),
    ] {
        assert_ne!(base, other);
    }
}

/// A class that names a rule nobody raises would look protected and never act.
#[test]
fn every_rule_of_a_class_exists() {
    let catalog = include_str!("../../../../crates/trapd-detection/rule-catalog.json");
    let heuristics = include_str!("../../../../crates/trapd-detection/src/fs_heuristics.rs");
    for rule in CLASSES.iter().flat_map(|c| c.rules) {
        let indicator = rule
            .strip_prefix("ransomware.")
            .is_some_and(|i| heuristics.contains(&format!("\"{i}\"")));
        assert!(
            indicator || catalog.contains(&format!("\"id\": \"{rule}\"")),
            "{rule}"
        );
    }
}
