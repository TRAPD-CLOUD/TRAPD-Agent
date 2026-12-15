//! Logical parents for processes started by a Windows broker.
//!
//! A service runs as a child of `services.exe` and a scheduled task as a child
//! of the Task Scheduler's `svchost.exe`. The technical parent therefore says
//! nothing about who caused the process, and a process tree breaks exactly
//! where attackers gain execution and persistence. This stage remembers the
//! registrations the event log reports:
//!
//! * Security 4697 and System 7045 (service installed: name, image path; 4697
//!   also names the installing account and logon session);
//! * Security 4698 / 4702 (task registered / updated: path, action command
//!   and arguments, registering account and logon session); 4699 (deleted)
//!   forgets the task;
//!
//! and fills `ProcessCreateData::logical_parent` on a later create whose
//! technical parent is the matching broker and whose image (and, for tasks,
//! arguments) is the one registered. The technical parent is never replaced.
//!
//! A link is only made with evidence: the broker parent image must be known,
//! the registration must predate the child, and exactly one remembered
//! registration may fit. Services hosted in a shared `svchost.exe` are not
//! remembered, since their image says nothing about which service started.
//! When the registration record arrives after the child (the event log is
//! polled), no link is made.
//!
//! WMI starts (child of `WmiPrvSE.exe`) are not covered: the WMI-Activity
//! Operational channel does not record method calls with the client process,
//! and the trace provider that does is not consumed yet.
//!
//! The stage is pure (no clock, no I/O) and bounded by [`MAX_REGISTRATIONS`].

use std::collections::VecDeque;

use chrono::{DateTime, Duration, Utc};

use crate::schema::{
    AgentEvent, EventData, LogEventData, LogicalParent, LogicalParentKind, ProcessCreateData,
};

/// Registrations kept at most; the oldest is dropped first.
pub const MAX_REGISTRATIONS: usize = 512;
/// A service started later than this after its installation is not linked.
const SERVICE_TTL: Duration = Duration::hours(24);
/// A task run later than this after its registration is not linked.
const TASK_TTL: Duration = Duration::days(7);
/// Clock skew allowed between the registration record and the child's time.
const SKEW: Duration = Duration::seconds(2);
/// Longest name, account or logon id copied from a record.
const MAX_TEXT: usize = 512;

#[derive(Debug, Clone)]
struct Registration {
    kind: LogicalParentKind,
    name: String,
    /// Lower-case image path, or only the file name when the record gave no
    /// absolute path (environment variables, bare program name).
    images: Vec<(Image, Option<String>)>,
    account: Option<String>,
    logon_id: Option<String>,
    at: DateTime<Utc>,
    source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Image {
    Path(String),
    FileName(String),
}

impl Image {
    fn parse(command: &str) -> Option<Self> {
        let command = command.trim();
        let path = if let Some(rest) = command.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else if let Some(end) = command.to_ascii_lowercase().find(".exe") {
            &command[..end + 4]
        } else {
            command.split_whitespace().next().unwrap_or("")
        };
        let path = path.trim().replace('/', "\\").to_lowercase();
        let path = path.strip_prefix(r"\??\").unwrap_or(&path).to_string();
        if path.is_empty() || path.len() > 4096 || path.contains('\0') {
            return None;
        }
        let absolute = path.as_bytes().get(1..3) == Some(b":\\") || path.starts_with(r"\\");
        if absolute && !path.contains('%') {
            Some(Image::Path(path))
        } else {
            Some(Image::FileName(file_name(&path).to_string()))
        }
    }

    fn matches(&self, exe: &str) -> bool {
        let exe = exe.replace('/', "\\").to_lowercase();
        match self {
            Image::Path(p) => *p == exe,
            Image::FileName(f) => file_name(&exe) == f,
        }
    }

    fn file_name(&self) -> &str {
        match self {
            Image::Path(p) => file_name(p),
            Image::FileName(f) => f,
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn bounded(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text == "-" {
        return None;
    }
    let end = text
        .char_indices()
        .nth(MAX_TEXT)
        .map_or(text.len(), |(i, _)| i);
    Some(text[..end].to_string())
}

fn field<'a>(log: &'a LogEventData, key: &str) -> &'a str {
    log.fields.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn subject(log: &LogEventData) -> (Option<String>, Option<String>) {
    let user = field(log, "SubjectUserName");
    let domain = field(log, "SubjectDomainName");
    let account = match (bounded(user), bounded(domain)) {
        (Some(u), Some(d)) => bounded(&format!("{d}\\{u}")),
        (Some(u), None) => Some(u),
        _ => None,
    };
    (account, bounded(field(log, "SubjectLogonId")))
}

/// Exec actions of a task definition: `(image, arguments)`.
fn task_actions(xml: &str) -> Vec<(Image, Option<String>)> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    let text = |node: roxmltree::Node, name: &str| {
        node.children()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(str::to_string)
    };
    doc.descendants()
        .filter(|n| n.tag_name().name() == "Exec")
        .filter_map(|exec| {
            let image = Image::parse(&text(exec, "Command")?)?;
            let args = text(exec, "Arguments").and_then(|a| bounded(&a));
            Some((image, args))
        })
        .take(32)
        .collect()
}

enum Record {
    Register(Registration),
    ForgetTask(String),
}

fn record(log: &LogEventData) -> Option<Record> {
    let id = log.fields.get("EventID")?.as_u64()?;
    let at = log.log_timestamp?;
    let security = log.source_path == "Security"
        && log.proc.as_deref() == Some("Microsoft-Windows-Security-Auditing");
    let scm = log.source_path == "System" && log.proc.as_deref() == Some("Service Control Manager");
    let (kind, name, images, (account, logon_id)) = match id {
        4697 if security => (
            LogicalParentKind::Service,
            field(log, "ServiceName"),
            vec![(Image::parse(field(log, "ServiceFileName"))?, None)],
            subject(log),
        ),
        7045 if scm => (
            LogicalParentKind::Service,
            field(log, "ServiceName"),
            vec![(Image::parse(field(log, "ImagePath"))?, None)],
            (None, None),
        ),
        4698 | 4702 if security => {
            // A truncated definition may have lost an action: do not guess.
            if log
                .truncated_fields
                .as_ref()
                .is_some_and(|t| t.keys().any(|k| k.starts_with("fields.TaskContent")))
            {
                return None;
            }
            let content = if id == 4698 {
                field(log, "TaskContent")
            } else {
                field(log, "TaskContentNew")
            };
            (
                LogicalParentKind::ScheduledTask,
                field(log, "TaskName"),
                task_actions(content),
                subject(log),
            )
        }
        4699 if security => return bounded(field(log, "TaskName")).map(Record::ForgetTask),
        _ => return None,
    };
    let name = bounded(name)?;
    // A shared service host image cannot tell which service it runs.
    let images: Vec<_> = images
        .into_iter()
        .filter(|(image, _)| {
            !(kind == LogicalParentKind::Service && image.file_name() == "svchost.exe")
        })
        .collect();
    if images.is_empty() {
        return None;
    }
    Some(Record::Register(Registration {
        kind,
        name,
        images,
        account,
        logon_id,
        at,
        source: format!("{}:{id}", log.source_path),
    }))
}

fn broker(parent_exe: &str) -> Option<LogicalParentKind> {
    match file_name(&parent_exe.to_lowercase()) {
        "services.exe" => Some(LogicalParentKind::Service),
        "svchost.exe" | "taskeng.exe" => Some(LogicalParentKind::ScheduledTask),
        _ => None,
    }
}

#[derive(Debug, Default)]
pub struct LogicalParents {
    registrations: VecDeque<Registration>,
}

impl LogicalParents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Learn registrations from `batch` first, then annotate its creates.
    pub fn annotate(&mut self, batch: &mut [AgentEvent]) {
        for event in batch.iter() {
            if let EventData::Log(log) = &event.data {
                match record(log) {
                    Some(Record::Register(r)) => self.remember(r),
                    Some(Record::ForgetTask(name)) => self.registrations.retain(|r| {
                        !(r.kind == LogicalParentKind::ScheduledTask && r.name == name)
                    }),
                    None => {}
                }
            }
        }
        for event in batch.iter_mut() {
            let at = event.timestamp;
            if let EventData::ProcessCreate(data) = &mut event.data {
                if data.logical_parent.is_none() {
                    data.logical_parent = self.lookup(data, at);
                }
            }
        }
    }

    fn remember(&mut self, new: Registration) {
        let previous = self
            .registrations
            .iter()
            .position(|r| r.kind == new.kind && r.name == new.name);
        let mut new = new;
        if let Some(i) = previous {
            let old = self.registrations.remove(i).expect("index in range");
            // 7045 and 4697 describe the same installation; keep the installer.
            if new.account.is_none() && old.images == new.images {
                new.account = old.account;
                new.logon_id = old.logon_id;
                new.source = old.source;
            }
        }
        if self.registrations.len() >= MAX_REGISTRATIONS {
            self.registrations.pop_front();
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
        }
        self.registrations.push_back(new);
    }

    fn lookup(&self, child: &ProcessCreateData, at: DateTime<Utc>) -> Option<LogicalParent> {
        let kind = broker(child.parent_exe.as_deref()?)?;
        let ttl = match kind {
            LogicalParentKind::Service => SERVICE_TTL,
            LogicalParentKind::ScheduledTask => TASK_TTL,
        };
        let cmdline = child.cmdline.to_lowercase();
        let mut found = self.registrations.iter().filter(|r| {
            r.kind == kind
                && r.at <= at + SKEW
                && at - r.at <= ttl
                && r.images.iter().any(|(image, args)| {
                    image.matches(&child.exe)
                        && args
                            .as_ref()
                            .is_none_or(|a| cmdline.contains(&a.to_lowercase()))
                })
        });
        let r = found.next()?;
        if found.next().is_some() {
            return None;
        }
        Some(LogicalParent {
            kind: r.kind,
            name: r.name.clone(),
            account: r.account.clone(),
            logon_id: r.logon_id.clone(),
            registered_at: r.at,
            source: r.source.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventAction, EventClass, Severity};

    fn time(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn log(channel: &str, provider: &str, id: u64, at: i64, fields: &[(&str, &str)]) -> AgentEvent {
        let mut map = serde_json::Map::new();
        map.insert("EventID".into(), id.into());
        for (k, v) in fields {
            map.insert((*k).into(), (*v).into());
        }
        let data = LogEventData {
            source: format!("windows_{channel}"),
            source_type: "windows_eventlog".into(),
            source_path: channel.into(),
            parser: "windows_eventlog_xml".into(),
            message: String::new(),
            category: "system".into(),
            log_timestamp: Some(time(at)),
            facility: None,
            log_severity: None,
            proc: Some(provider.into()),
            pid: None,
            log_host: None,
            uid: None,
            username: None,
            fields: map,
            mitre_tactic: None,
            mitre_technique: None,
            offset: None,
            inode: None,
            truncated_fields: None,
        };
        let mut e = AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Log,
            EventAction::Create,
            Severity::Info,
            EventData::Log(Box::new(data)),
        );
        e.timestamp = time(at);
        e
    }

    const SEC: &str = "Microsoft-Windows-Security-Auditing";

    fn subject() -> [(&'static str, &'static str); 3] {
        [
            ("SubjectUserName", "eve"),
            ("SubjectDomainName", "LAB"),
            ("SubjectLogonId", "0x5a1f2"),
        ]
    }

    fn task(id: u64, at: i64, name: &str, command: &str, args: &str) -> AgentEvent {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" \
             xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions Context=\"Author\">\
             <Exec><Command>{command}</Command><Arguments>{args}</Arguments></Exec></Actions></Task>"
        );
        let mut f = subject().to_vec();
        f.push(("TaskName", name));
        f.push(("TaskContent", &xml));
        log("Security", SEC, id, at, &f)
    }

    fn service(at: i64, name: &str, image: &str) -> AgentEvent {
        let mut f = subject().to_vec();
        f.push(("ServiceName", name));
        f.push(("ServiceFileName", image));
        log("Security", SEC, 4697, at, &f)
    }

    fn create(at: i64, parent: &str, exe: &str, cmdline: &str) -> AgentEvent {
        let mut e = AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            EventAction::Create,
            Severity::Info,
            EventData::ProcessCreate(ProcessCreateData {
                pid: 900,
                ppid: 700,
                exe: exe.into(),
                cmdline: cmdline.into(),
                parent_exe: (!parent.is_empty()).then(|| parent.into()),
                ..Default::default()
            }),
        );
        e.timestamp = time(at);
        e
    }

    fn parent_of(event: &AgentEvent) -> Option<LogicalParent> {
        match &event.data {
            EventData::ProcessCreate(d) => d.logical_parent.clone(),
            _ => unreachable!(),
        }
    }

    const SCHED: &str = r"C:\Windows\System32\svchost.exe";
    const SCM: &str = r"C:\Windows\System32\services.exe";

    #[test]
    fn task_run_is_linked_to_its_registrar() {
        let mut stage = LogicalParents::new();
        stage.annotate(&mut [task(
            4698,
            0,
            r"\Updater",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "-nop -w hidden -enc AAAA",
        )]);
        let mut batch = [create(
            3600,
            SCHED,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r#""powershell.exe" -nop -w hidden -enc AAAA"#,
        )];
        stage.annotate(&mut batch);
        let p = parent_of(&batch[0]).expect("linked");
        assert_eq!(p.kind, LogicalParentKind::ScheduledTask);
        assert_eq!(p.name, r"\Updater");
        assert_eq!(p.account.as_deref(), Some(r"LAB\eve"));
        assert_eq!(p.logon_id.as_deref(), Some("0x5a1f2"));
        assert_eq!(p.registered_at, time(0));
        assert_eq!(p.source, "Security:4698");
        let json = serde_json::to_value(&batch[0].data).unwrap();
        assert_eq!(json["logical_parent"]["kind"], "scheduled_task");
    }

    #[test]
    fn task_with_other_arguments_or_parent_is_not_linked() {
        let mut stage = LogicalParents::new();
        stage.annotate(&mut [task(4698, 0, r"\T", "cmd.exe", "/c evil.bat")]);
        let mut batch = [
            create(
                10,
                SCHED,
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe /c backup.bat",
            ),
            create(
                10,
                r"C:\Windows\explorer.exe",
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe /c evil.bat",
            ),
            create(
                10,
                "",
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe /c evil.bat",
            ),
            create(
                10,
                SCHED,
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe /c evil.bat",
            ),
        ];
        stage.annotate(&mut batch);
        assert!(parent_of(&batch[0]).is_none());
        assert!(parent_of(&batch[1]).is_none());
        assert!(parent_of(&batch[2]).is_none());
        assert_eq!(parent_of(&batch[3]).unwrap().name, r"\T");
    }

    #[test]
    fn deleted_expired_or_later_registered_tasks_are_not_linked() {
        let mut stage = LogicalParents::new();
        stage.annotate(&mut [task(4698, 0, r"\T", r"C:\x\a.exe", "")]);
        let mut late = [create(TASK_TTL.num_seconds() + 1, SCHED, r"C:\x\a.exe", "")];
        stage.annotate(&mut late);
        assert!(parent_of(&late[0]).is_none());
        let mut before = [create(-60, SCHED, r"C:\x\a.exe", "")];
        stage.annotate(&mut before);
        assert!(parent_of(&before[0]).is_none());
        let mut deleted = [
            log("Security", SEC, 4699, 5, &[("TaskName", r"\T")]),
            create(10, SCHED, r"C:\x\a.exe", ""),
        ];
        stage.annotate(&mut deleted);
        assert!(parent_of(&deleted[1]).is_none());
    }

    #[test]
    fn ambiguous_registrations_link_nothing() {
        let mut stage = LogicalParents::new();
        stage.annotate(&mut [
            task(4698, 0, r"\A", r"C:\x\a.exe", ""),
            task(4698, 1, r"\B", r"C:\x\a.exe", ""),
        ]);
        let mut batch = [create(10, SCHED, r"C:\x\a.exe", "")];
        stage.annotate(&mut batch);
        assert!(parent_of(&batch[0]).is_none());
        // Re-registering the same task replaces it rather than doubling it.
        let mut stage = LogicalParents::new();
        stage.annotate(&mut [
            task(4698, 0, r"\A", r"C:\x\a.exe", ""),
            task(4702, 1, r"\A", r"C:\x\a.exe", ""),
        ]);
        let mut batch = [create(10, SCHED, r"C:\x\a.exe", "")];
        stage.annotate(&mut batch);
        assert!(parent_of(&batch[0]).is_some());
    }

    #[test]
    fn service_process_is_linked_to_its_installer() {
        let mut stage = LogicalParents::new();
        let mut batch = [
            service(0, "PSEXESVC", r"%SystemRoot%\PSEXESVC.exe"),
            log(
                "System",
                "Service Control Manager",
                7045,
                0,
                &[
                    ("ServiceName", "PSEXESVC"),
                    ("ImagePath", r"%SystemRoot%\PSEXESVC.exe"),
                ],
            ),
            create(1, SCM, r"C:\Windows\PSEXESVC.exe", ""),
        ];
        stage.annotate(&mut batch);
        let p = parent_of(&batch[2]).expect("linked");
        assert_eq!(p.kind, LogicalParentKind::Service);
        assert_eq!(p.name, "PSEXESVC");
        assert_eq!(p.account.as_deref(), Some(r"LAB\eve"));
        assert_eq!(p.source, "Security:4697");
        // A task broker child with the same image is not a service start.
        let mut other = [create(2, SCHED, r"C:\Windows\PSEXESVC.exe", "")];
        stage.annotate(&mut other);
        assert!(parent_of(&other[0]).is_none());
    }

    #[test]
    fn quoted_service_path_with_arguments_matches_the_image() {
        let mut stage = LogicalParents::new();
        let mut batch = [
            service(0, "evil", r#""C:\Program Files\Evil Co\agent.exe" --run"#),
            service(0, "unquoted", r"C:\Program Files\Other\tool.exe -k x"),
            create(1, SCM, r"C:\Program Files\Evil Co\agent.exe", ""),
            create(1, SCM, r"C:\Program Files\Other\tool.exe", ""),
            create(1, SCM, r"C:\Temp\agent.exe", ""),
        ];
        stage.annotate(&mut batch);
        assert_eq!(parent_of(&batch[2]).unwrap().name, "evil");
        assert_eq!(parent_of(&batch[3]).unwrap().name, "unquoted");
        assert!(parent_of(&batch[4]).is_none());
    }

    #[test]
    fn shared_svchost_services_are_not_remembered() {
        let mut stage = LogicalParents::new();
        let mut batch = [
            service(0, "x", r"%SystemRoot%\System32\svchost.exe -k netsvcs"),
            create(
                1,
                SCM,
                r"C:\Windows\System32\svchost.exe",
                "svchost.exe -k netsvcs",
            ),
        ];
        stage.annotate(&mut batch);
        assert!(parent_of(&batch[1]).is_none());
        assert!(stage.registrations.is_empty());
    }

    #[test]
    fn records_from_other_providers_or_truncated_are_ignored() {
        let mut stage = LogicalParents::new();
        let mut forged = service(0, "x", r"C:\x\a.exe");
        if let EventData::Log(l) = &mut forged.data {
            l.proc = Some("Some-App".into());
        }
        let mut truncated = task(4698, 0, r"\T", r"C:\x\b.exe", "");
        if let EventData::Log(l) = &mut truncated.data {
            l.truncated_fields = Some(
                [(
                    "fields.TaskContent".to_string(),
                    crate::telemetry::limits::truncate_str(&"x".repeat(20), 4)
                        .1
                        .unwrap(),
                )]
                .into(),
            );
        }
        stage.annotate(&mut [forged, truncated]);
        assert!(stage.registrations.is_empty());
    }

    #[test]
    fn memory_is_bounded() {
        let mut stage = LogicalParents::new();
        let mut batch: Vec<_> = (0..MAX_REGISTRATIONS + 10)
            .map(|i| task(4698, 0, &format!(r"\T{i}"), &format!(r"C:\x\{i}.exe"), ""))
            .collect();
        stage.annotate(&mut batch);
        assert_eq!(stage.registrations.len(), MAX_REGISTRATIONS);
        let mut first = [create(1, SCHED, r"C:\x\0.exe", "")];
        stage.annotate(&mut first);
        assert!(parent_of(&first[0]).is_none());
    }
}
