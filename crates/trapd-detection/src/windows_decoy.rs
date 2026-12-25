//! Grading of a Windows decoy access from a 4663 object-access audit event.
//!
//! An SACL on each decoy plus the "Audit File System" subcategory makes Windows
//! log Security event 4663 whenever a process reads one — with the process
//! image, PID, the subject account and the access mask. That is the attribution
//! the `ReadDirectoryChangesW` / last-access fallback never had.
//!
//! The grading is the false-positive gate, and it is the whole point: a decoy
//! placed to fit a user will occasionally be brushed by that user or by a
//! backup/indexer, and treating every touch as critical would be exactly the
//! noise this project exists to remove. So:
//!
//!   * a metadata-only access (attributes/listing, no `ReadData`) → signal;
//!   * `ReadData` by a **verified** sweeper (AV, backup) → info/signal;
//!   * `ReadData` by the decoy's **owner in an interactive session** → high,
//!     flagged "possibly the legitimate user", raised when it comes from a
//!     remote session or outside the user's learned active hours;
//!   * `ReadData` by any other process or account → critical.
//!
//! Pure over its inputs, so every rule above is unit-tested.

use serde::Serialize;

use trapd_schema::{HoneytokenAccessData, HoneytokenAssessment, HoneytokenSensor, ProcessLineage};

/// Windows access-mask bits (winnt.h) relevant to a file read.
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_READ_EA: u32 = 0x0008;
pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub const FILE_EXECUTE: u32 = 0x0020;
pub const DELETE: u32 = 0x0001_0000;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_APPEND_DATA: u32 = 0x0004;

/// A decoy the agent planted, with what it needs to grade an access.
#[derive(Debug, Clone)]
pub struct DecoyInfo {
    pub token_id: String,
    pub path: String,
    pub kind: String,
    /// SID of the user the decoy belongs to (its placement owner).
    pub owner_sid: String,
    pub audit_ready: bool,
}

/// The accessor as the 4663 event reports it.
#[derive(Debug, Clone, Default)]
pub struct Accessor {
    pub process_name: String,
    pub pid: i32,
    pub subject_user: String,
    pub subject_sid: String,
    pub access_mask: u32,
    /// Logon type of the subject's session, when it can be correlated
    /// (2 interactive, 10 RemoteInteractive/RDP, 3 network, 5 service, …).
    pub logon_type: Option<u32>,
    /// Whether the signature of `process_name` was verified (Authenticode).
    pub signed_trusted: bool,
}

/// Verified-sweeper image names (lowercase). A name match alone is never
/// enough — the caller sets `signed_trusted` only after a signature check, and
/// both are required before a content read is downgraded.
pub const WINDOWS_SWEEPERS: &[&str] = &[
    "msmpeng.exe", // Microsoft Defender
    "mpcmdrun.exe",
    "windefend",
    "searchindexer.exe", // Windows Search
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "veeam.endpoint.service.exe",
    "veeamagent.exe",
    "veeam.backup.manager.exe",
    "acronis",
    "cbengine.exe", // Windows Server Backup
    "wbengine.exe",
    "sense.exe", // Defender for Endpoint
    "mssense.exe",
    "ccmexec.exe", // SCCM inventory
    "antimalwareserviceexecutable.exe",
];

fn basename(name: &str) -> String {
    name.rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn is_sweeper(a: &Accessor) -> bool {
    let b = basename(&a.process_name);
    a.signed_trusted && a.logon_type == Some(5) && WINDOWS_SWEEPERS.contains(&b.as_str())
}

/// Grade of a decoy access, most benign first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// Metadata only, or a verified sweeper: evidence, not an alert.
    Signal,
    /// The owner in an interactive session read it: likely legitimate.
    OwnerInteractive,
    /// A foreign process/account read the content: intrusion.
    Foreign,
}

/// Why the grade landed where it did (human-readable, no local paths).
#[derive(Debug, Clone)]
pub struct Verdict {
    pub grade: Grade,
    pub confidence: u8,
    pub access_kind: &'static str,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub reasons: Vec<String>,
}

fn classify_access(mask: u32) -> (&'static str, bool) {
    // Returns (access_kind, is_content_read).
    if mask
        & (FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | 0x10
            | 0x100
            | 0x40000
            | 0x80000
            | 0x40000000
            | 0x10000000)
        != 0
    {
        ("modify", false)
    } else if mask & DELETE != 0 {
        ("unlink", false)
    } else if mask == 0
        || mask
            & !(FILE_READ_DATA
                | FILE_READ_EA
                | FILE_READ_ATTRIBUTES
                | FILE_EXECUTE
                | 0x100000
                | 0x20000)
            != 0
    {
        ("unknown", true)
    } else if mask & FILE_EXECUTE != 0 {
        ("exec", false)
    } else if mask & FILE_READ_DATA != 0 {
        ("open", true)
    } else if mask & (FILE_READ_ATTRIBUTES | FILE_READ_EA) != 0 {
        ("stat", false)
    } else {
        ("unknown", true)
    }
}

/// Grade one access. `active_hour` is the caller's "is the current hour unusual
/// for this user" verdict from activity learning (`Some(true)` = unusual),
/// `None` when unknown.
pub fn grade(decoy: &DecoyInfo, a: &Accessor, unusual_hour: Option<bool>) -> Verdict {
    let (access_kind, content_read) = classify_access(a.access_mask);
    let mut reasons = Vec::new();

    // Writes, renames and deletes are tamper, always a strong signal
    // regardless of who: nobody edits a decoy by accident.
    if !content_read && matches!(access_kind, "modify" | "unlink" | "exec") {
        return Verdict {
            grade: Grade::Foreign,
            confidence: 90,
            access_kind,
            reasons: vec![format!("{access_kind} of a decoy")],
        };
    }
    if !content_read {
        reasons.push("metadata access only (listing or attributes)".into());
        return Verdict {
            grade: Grade::Signal,
            confidence: 40,
            access_kind,
            reasons,
        };
    }

    if access_kind != "unknown" && is_sweeper(a) {
        reasons.push(format!(
            "verified sweeper {} read the content",
            basename(&a.process_name)
        ));
        return Verdict {
            grade: Grade::Signal,
            confidence: 30,
            access_kind,
            reasons,
        };
    }

    let owner = !a.subject_sid.is_empty() && a.subject_sid.eq_ignore_ascii_case(&decoy.owner_sid);
    let interactive = matches!(a.logon_type, Some(2) | Some(10) | Some(11));
    if access_kind != "unknown" && owner && interactive {
        let mut confidence = 70;
        reasons.push(
            "read by the decoy's owner in an interactive session (possibly legitimate)".into(),
        );
        if a.logon_type == Some(10) {
            confidence = 85;
            reasons.push("owner session is remote (RDP)".into());
        }
        if unusual_hour == Some(true) {
            confidence = confidence.max(85);
            reasons.push("access outside the user's usual active hours".into());
        }
        return Verdict {
            grade: Grade::OwnerInteractive,
            confidence,
            access_kind,
            reasons,
        };
    }

    // Foreign process or account, or a non-interactive logon reading content.
    if owner {
        reasons.push("decoy owner's account but a non-interactive logon read the content".into());
    } else if a.subject_sid.is_empty() {
        reasons.push("content read; accessor account not resolved".into());
    } else {
        reasons.push(format!(
            "content read by a different account ({})",
            a.subject_user
        ));
    }
    Verdict {
        grade: Grade::Foreign,
        confidence: 100,
        access_kind,
        reasons,
    }
}

/// Only a read by this live Agent generation can be excluded. Historic PID
/// reuse, missing source time, same basename elsewhere, writes and exec stay.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_agent_self_read(
    a: &Accessor,
    pid: i32,
    exe: &str,
    started: Option<u64>,
    observed: Option<u64>,
) -> bool {
    let valid_time = matches!((started, observed), (Some(s), Some(t)) if s > 0 && t >= s);
    a.pid == pid
        && pid > 0
        && !exe.is_empty()
        && a.process_name.eq_ignore_ascii_case(exe)
        && valid_time
        && a.access_mask != 0
        && a.access_mask
            & !(FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | 0x100000 | 0x20000)
            == 0
        && a.access_mask & (FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA) != 0
}

/// Whether the run of the agent before this one read the decoy. Its audit
/// records can arrive after a restart. `run` is that process, `ended_by` the
/// start of the current one: a later record belongs to whoever got the PID next.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_previous_agent_read(
    a: &Accessor,
    run: (i32, &str, u64),
    ended_by: Option<u64>,
    observed: Option<u64>,
) -> bool {
    let (pid, exe, started) = run;
    matches!((ended_by, observed), (Some(end), Some(at)) if at < end)
        && is_agent_self_read(a, pid, exe, Some(started), observed)
}

/// Build the honeytoken detection payload for an access the grader did not
/// drop. The engine's gate and severity policy then decide alert vs. signal
/// (`OwnerInteractive` is High/Alert, metadata or scheduled sweeps are Signals).
pub fn to_access_data(decoy: &DecoyInfo, a: &Accessor, verdict: &Verdict) -> HoneytokenAccessData {
    let (tactic, technique) = match verdict.access_kind {
        "modify" | "unlink" => ("TA0040 Impact", "T1565.001"),
        _ => ("TA0006 Credential Access", "T1552.001"),
    };
    HoneytokenAccessData {
        sensor: Some(HoneytokenSensor::WindowsAudit),
        assessment: Some(match verdict.grade {
            Grade::OwnerInteractive => HoneytokenAssessment::OwnerInteractive,
            Grade::Signal if verdict.access_kind == "stat" => HoneytokenAssessment::Metadata,
            Grade::Signal => HoneytokenAssessment::ScheduledSweep,
            Grade::Foreign if matches!(verdict.access_kind, "modify" | "unlink" | "exec") => {
                HoneytokenAssessment::Tamper
            }
            _ => HoneytokenAssessment::ContentAccess,
        }),
        assessment_reasons: {
            let mut reasons = Vec::new();
            if verdict.grade == Grade::OwnerInteractive {
                if a.logon_type == Some(10) {
                    reasons.push("remote_owner_session".into());
                }
                if verdict
                    .reasons
                    .iter()
                    .any(|r| r.contains("usual active hours"))
                {
                    reasons.push("outside_learned_hours".into());
                }
            }
            reasons
        },
        mode: None,
        token_id: decoy.token_id.clone(),
        path: decoy.path.clone(),
        kind: decoy.kind.clone(),
        access_kind: verdict.access_kind.to_string(),
        open_flags: a.access_mask as u64,
        confidence: verdict.confidence,
        mitre_tactic: tactic.to_string(),
        mitre_technique: technique.to_string(),
        accessor: ProcessLineage {
            pid: a.pid,
            process_start_time: None,
            uid: 0,
            gid: 0,
            username: a.subject_user.clone(),
            comm: basename(&a.process_name),
            exe: (!a.process_name.is_empty()).then(|| a.process_name.clone()),
            cmdline: None,
            ancestors: Vec::new(),
        },
        session: None,
        allowlisted_accessor: is_sweeper(a),
        scheduled_sweep: verdict.grade == Grade::Signal && is_sweeper(a),
        // Windows events carry no process start time and no test is retained there.
        selftest: crate::selftest::claim(a.pid, &decoy.path, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoy() -> DecoyInfo {
        DecoyInfo {
            token_id: "winfs:abc".into(),
            path: "C:\\Users\\anna\\Documents\\IT\\Zugangsdaten.txt".into(),
            kind: "password_note".into(),
            audit_ready: false,
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
        }
    }
    fn accessor(proc: &str, sid: &str, mask: u32) -> Accessor {
        Accessor {
            process_name: proc.into(),
            pid: 4242,
            subject_user: "CORP\\x".into(),
            subject_sid: sid.into(),
            access_mask: mask,
            logon_type: Some(2),
            signed_trusted: false,
        }
    }

    #[test]
    fn unknown_or_attribute_mutation_masks_never_authorize_sweepers() {
        for mask in [
            0,
            0x8000_0000,
            FILE_READ_ATTRIBUTES | 0x100,
            FILE_READ_DATA | 0x10,
        ] {
            let a = Accessor {
                process_name: "C:\\Windows\\System32\\searchindexer.exe".into(),
                signed_trusted: true,
                logon_type: Some(5),
                access_mask: mask,
                ..Default::default()
            };
            let v = grade(&decoy(), &a, None);
            assert_eq!(v.grade, Grade::Foreign, "mask {mask:x}");
            assert_eq!(
                crate::honeytoken_policy::assess(
                    &to_access_data(&decoy(), &a, &v),
                    trapd_schema::Severity::Critical
                )
                .mode,
                trapd_schema::DetectionMode::Alert
            );
        }
    }

    #[test]
    fn execution_by_owner_or_verified_sweeper_is_always_tamper() {
        let decoy = DecoyInfo {
            token_id: "t".into(),
            path: "C:\\bait.exe".into(),
            kind: "note".into(),
            audit_ready: false,
            owner_sid: "owner".into(),
        };
        for (logon, exe) in [
            (2, "C:\\app.exe"),
            (5, "C:\\Windows\\System32\\searchindexer.exe"),
        ] {
            let a = Accessor {
                process_name: exe.into(),
                subject_sid: "owner".into(),
                signed_trusted: true,
                logon_type: Some(logon),
                access_mask: FILE_EXECUTE | FILE_READ_DATA,
                ..Default::default()
            };
            let v = grade(&decoy, &a, None);
            assert_eq!(v.access_kind, "exec");
            assert_eq!(v.grade, Grade::Foreign);
            let data = to_access_data(&decoy, &a, &v);
            assert_eq!(
                crate::honeytoken_policy::assess(&data, trapd_schema::Severity::Low).mode,
                trapd_schema::DetectionMode::Alert
            );
        }
    }

    #[test]
    fn self_read_requires_current_generation_and_full_image_identity() {
        let mut a = accessor(
            "C:\\Program Files\\TRAPD\\trapd-agent.exe",
            "S-1-5-18",
            FILE_READ_DATA,
        );
        a.pid = 77;
        assert!(is_agent_self_read(
            &a,
            77,
            &a.process_name,
            Some(100),
            Some(101)
        ));
        assert!(!is_agent_self_read(
            &a,
            77,
            &a.process_name,
            Some(100),
            Some(99)
        ));
        assert!(!is_agent_self_read(
            &a,
            77,
            "C:\\Other\\trapd-agent.exe",
            Some(100),
            Some(101)
        ));
        assert!(!is_agent_self_read(
            &a,
            77,
            &a.process_name,
            None,
            Some(101)
        ));
        a.access_mask |= FILE_WRITE_DATA;
        assert!(!is_agent_self_read(
            &a,
            77,
            &a.process_name,
            Some(100),
            Some(101)
        ));
    }

    #[test]
    fn a_read_of_the_previous_run_needs_its_exact_process_and_lifetime() {
        let exe = "C:\\Program Files\\TRAPD\\trapd-agent.exe";
        let mut a = accessor(exe, "S-1-5-18", FILE_READ_DATA);
        a.pid = 77;
        let read = |a: &Accessor, run, end, at| is_previous_agent_read(a, run, end, at);
        assert!(read(&a, (77, exe, 100), Some(200), Some(150)));
        // Another process, another program, before it or after its end.
        assert!(!read(&a, (78, exe, 100), Some(200), Some(150)));
        assert!(!read(
            &a,
            (77, "C:\\x\\trapd-agent.exe", 100),
            Some(200),
            Some(150)
        ));
        assert!(!read(&a, (77, exe, 100), Some(200), Some(99)));
        assert!(!read(&a, (77, exe, 100), Some(200), Some(200)));
        // Unknown times prove nothing, and a write is never excused.
        assert!(!read(&a, (77, exe, 100), None, Some(150)));
        assert!(!read(&a, (77, exe, 100), Some(200), None));
        a.access_mask |= FILE_WRITE_DATA;
        assert!(!read(&a, (77, exe, 100), Some(200), Some(150)));
    }

    #[test]
    fn audit_grade_survives_payload_and_unknown_sessions_are_not_owner_interactive() {
        let mut a = accessor("notepad.exe", "S-1-5-21-1-2-3-1001", FILE_READ_DATA);
        let verdict = grade(&decoy(), &a, None);
        let data = to_access_data(&decoy(), &a, &verdict);
        let outcome = crate::honeytoken_policy::assess(&data, trapd_schema::Severity::Critical);
        assert_eq!(outcome.severity, trapd_schema::Severity::High);
        a.logon_type = None;
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Foreign);
    }

    #[test]
    fn interactive_signed_backup_is_not_an_expected_sweep() {
        let mut a = accessor("wbengine.exe", "S-1-5-18", FILE_READ_DATA);
        a.signed_trusted = true;
        a.logon_type = Some(10);
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Foreign);
        a.logon_type = None;
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Foreign);
    }

    #[test]
    fn foreign_content_read_is_critical() {
        let v = grade(
            &decoy(),
            &accessor(
                "C:\\Tools\\mimikatz.exe",
                "S-1-5-21-9-9-9-500",
                FILE_READ_DATA,
            ),
            None,
        );
        assert_eq!(v.grade, Grade::Foreign);
        assert_eq!(v.confidence, 100);
        assert_eq!(v.access_kind, "open");
    }

    #[test]
    fn owner_interactive_read_is_high_not_critical() {
        let v = grade(
            &decoy(),
            &accessor(
                "C:\\Windows\\System32\\notepad.exe",
                "S-1-5-21-1-2-3-1001",
                FILE_READ_DATA,
            ),
            None,
        );
        assert_eq!(v.grade, Grade::OwnerInteractive);
        assert_eq!(v.confidence, 70);
    }

    #[test]
    fn owner_read_over_rdp_or_off_hours_scores_higher() {
        let mut a = accessor("notepad.exe", "S-1-5-21-1-2-3-1001", FILE_READ_DATA);
        a.logon_type = Some(10);
        assert_eq!(grade(&decoy(), &a, None).confidence, 85);
        a.logon_type = Some(2);
        assert_eq!(grade(&decoy(), &a, Some(true)).confidence, 85);
    }

    #[test]
    fn metadata_access_is_a_signal() {
        let v = grade(
            &decoy(),
            &accessor("explorer.exe", "S-1-5-21-1-2-3-1001", FILE_READ_ATTRIBUTES),
            None,
        );
        assert_eq!(v.grade, Grade::Signal);
        assert_eq!(v.access_kind, "stat");
    }

    #[test]
    fn verified_sweeper_content_read_is_a_signal_name_alone_is_not() {
        let mut a = accessor(
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
            "S-1-5-18",
            FILE_READ_DATA,
        );
        a.signed_trusted = true;
        a.logon_type = Some(5);
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Signal);
        // Same name, unsigned → not trusted → graded as a foreign read.
        a.signed_trusted = false;
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Foreign);
    }

    #[test]
    fn tamper_is_always_strong() {
        assert_eq!(
            grade(
                &decoy(),
                &accessor("x.exe", "S-1-5-21-1-2-3-1001", FILE_WRITE_DATA),
                None
            )
            .access_kind,
            "modify"
        );
        let del = grade(
            &decoy(),
            &accessor("x.exe", "S-1-5-21-1-2-3-1001", DELETE),
            None,
        );
        assert_eq!(del.grade, Grade::Foreign);
        assert_eq!(del.access_kind, "unlink");
    }

    #[test]
    fn owner_account_non_interactive_is_foreign() {
        let mut a = accessor("svc.exe", "S-1-5-21-1-2-3-1001", FILE_READ_DATA);
        a.logon_type = Some(3); // network logon
        assert_eq!(grade(&decoy(), &a, None).grade, Grade::Foreign);
    }

    #[test]
    fn payload_carries_process_and_mask() {
        let a = accessor("C:\\Tools\\x.exe", "S-1-5-21-9-9-9-500", FILE_READ_DATA);
        let v = grade(&decoy(), &a, None);
        let d = to_access_data(&decoy(), &a, &v);
        assert_eq!(d.accessor.comm, "x.exe");
        assert_eq!(d.accessor.exe.as_deref(), Some("C:\\Tools\\x.exe"));
        assert_eq!(d.open_flags, FILE_READ_DATA as u64);
        assert_eq!(d.confidence, 100);
        assert!(!d.allowlisted_accessor);
    }
}

// ── 4663 field parsing + shared decoy registry ──────────────────────────────

use std::collections::HashMap;
use std::sync::Mutex;

/// Logon type of a 4663 subject session. The built-in service accounts
/// (SYSTEM 0x3e7, NetworkService 0x3e4, LocalService 0x3e5) log on at boot,
/// before the agent reads the Security log, so no 4624 for them is ever seen.
/// They are service sessions (type 5) when the logon id AND the account SID
/// agree; everything else comes from the observed 4624 records (`seen`).
/// This only feeds the sweeper check, which still requires a verified image.
pub fn resolve_logon_type(
    logon_id: &str,
    subject_sid: &str,
    seen: impl Fn(&str) -> Option<u32>,
) -> Option<u32> {
    let id = logon_id.trim();
    if id.is_empty() {
        return None;
    }
    let luid = id
        .strip_prefix("0x")
        .or_else(|| id.strip_prefix("0X"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok());
    let well_known = matches!(
        (luid, subject_sid.trim()),
        (Some(0x3e7), "S-1-5-18") | (Some(0x3e4), "S-1-5-20") | (Some(0x3e5), "S-1-5-19")
    );
    if well_known {
        return Some(5);
    }
    seen(id)
}

/// Build an [`Accessor`] from a 4663 event's `Data` fields and a logon-type
/// looked up from the subject's logon id (4624 correlation; `None` if unknown).
pub fn accessor_from_4663(
    field: impl Fn(&str) -> String,
    logon_type: Option<u32>,
    signed_trusted: bool,
) -> Accessor {
    fn number(raw: &str) -> Option<u32> {
        let raw = raw.trim();
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            raw.parse().ok()
        }
    }
    Accessor {
        process_name: field("ProcessName"),
        pid: number(&field("ProcessId"))
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0),
        subject_user: {
            let d = field("SubjectDomainName");
            let u = field("SubjectUserName");
            if d.is_empty() {
                u
            } else {
                format!("{d}\\{u}")
            }
        },
        subject_sid: field("SubjectUserSid"),
        access_mask: number(&field("AccessMask")).unwrap_or(0),
        logon_type,
        signed_trusted,
    }
}

#[derive(Default)]
struct Registry {
    by_path: HashMap<String, DecoyInfo>,
}

impl Registry {
    fn register(&mut self, info: DecoyInfo) -> bool {
        let key = info.path.to_ascii_lowercase();
        if self.by_path.len() >= 1024 && !self.by_path.contains_key(&key) {
            return false;
        }
        self.by_path.insert(key, info);
        true
    }
}

fn registry() -> &'static Mutex<Registry> {
    static R: std::sync::OnceLock<Mutex<Registry>> = std::sync::OnceLock::new();
    R.get_or_init(|| Mutex::new(Registry::default()))
}

/// Register (or refresh) a planted decoy so the 4663 path can attribute reads.
/// Paths are compared case-insensitively (Windows file system).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn register_decoy(info: DecoyInfo) {
    if let Ok(mut r) = registry().lock() {
        if !r.register(info) {
            trapd_schema::runtime::runtime().state_capacity_dropped(1);
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn forget_decoy(path: &str) {
    if let Ok(mut r) = registry().lock() {
        r.by_path.remove(&path.to_ascii_lowercase());
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn audit_coverage() -> (usize, usize) {
    registry()
        .lock()
        .map(|r| {
            let ready = r.by_path.values().filter(|d| d.audit_ready).count();
            (ready, r.by_path.len() - ready)
        })
        .unwrap_or_default()
}

/// The decoy at `path`, if one is registered there.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn lookup_decoy(path: &str) -> Option<DecoyInfo> {
    registry()
        .lock()
        .ok()
        .and_then(|r| r.by_path.get(&path.to_ascii_lowercase()).cloned())
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    #[test]
    fn built_in_service_sessions_resolve_to_service_logons() {
        let none = |_: &str| None;
        assert_eq!(resolve_logon_type("0x3e7", "S-1-5-18", none), Some(5));
        assert_eq!(resolve_logon_type("0x3E4", "S-1-5-20", none), Some(5));
        assert_eq!(resolve_logon_type("0x3e5", "S-1-5-19", none), Some(5));
    }

    #[test]
    fn well_known_logon_id_with_a_foreign_sid_is_not_trusted() {
        let none = |_: &str| None;
        // A user SID on the SYSTEM logon id is inconsistent: not a service.
        assert_eq!(
            resolve_logon_type("0x3e7", "S-1-5-21-1-2-3-1001", none),
            None
        );
        assert_eq!(resolve_logon_type("0x3e7", "S-1-5-20", none), None);
        assert_eq!(resolve_logon_type("", "S-1-5-18", none), None);
    }

    #[test]
    fn other_sessions_use_the_observed_4624_type() {
        let seen = |id: &str| (id == "0x5a1b2").then_some(2);
        assert_eq!(
            resolve_logon_type("0x5a1b2", "S-1-5-21-1-2-3-1001", seen),
            Some(2)
        );
        assert_eq!(
            resolve_logon_type("0x99", "S-1-5-21-1-2-3-1001", seen),
            None
        );
    }

    #[test]
    fn signed_indexer_on_the_system_session_is_a_sweeper_signal() {
        let f = |k: &str| match k {
            "ProcessName" => "C:\\Windows\\System32\\SearchProtocolHost.exe".to_string(),
            "ProcessId" => "0xdfc".to_string(),
            "SubjectUserName" => "CLT$".to_string(),
            "SubjectDomainName" => "WORKGROUP".to_string(),
            "SubjectUserSid" => "S-1-5-18".to_string(),
            "SubjectLogonId" => "0x3e7".to_string(),
            "AccessMask" => "0x1".to_string(),
            _ => String::new(),
        };
        let lt = resolve_logon_type(&f("SubjectLogonId"), &f("SubjectUserSid"), |_| None);
        let a = accessor_from_4663(f, lt, true);
        assert!(is_sweeper(&a));
        // Without the verified signature it is never downgraded.
        let unsigned = Accessor {
            signed_trusted: false,
            ..a
        };
        assert!(!is_sweeper(&unsigned));
    }

    #[test]
    fn decimal_pid_and_unknown_access_mask_are_not_misparsed() {
        let data = accessor_from_4663(
            |key| match key {
                "ProcessId" => "4242".into(),
                "AccessMask" => "invalid".into(),
                _ => String::new(),
            },
            None,
            false,
        );
        assert_eq!(data.pid, 4242);
        assert_eq!(classify_access(data.access_mask), ("unknown", true));
    }

    #[test]
    fn parses_4663_fields_and_hex_mask() {
        let f = |k: &str| match k {
            "ProcessName" => "C:\\Tools\\x.exe".to_string(),
            "ProcessId" => "0x10a4".to_string(),
            "SubjectUserName" => "anna".to_string(),
            "SubjectDomainName" => "CORP".to_string(),
            "SubjectUserSid" => "S-1-5-21-1-2-3-1001".to_string(),
            "AccessMask" => "0x1".to_string(),
            _ => String::new(),
        };
        let a = accessor_from_4663(f, Some(2), false);
        assert_eq!(a.pid, 0x10a4);
        assert_eq!(a.subject_user, "CORP\\anna");
        assert_eq!(a.access_mask, FILE_READ_DATA);
    }

    #[test]
    fn a_full_registry_can_refresh_an_existing_decoy() {
        let mut r = Registry::default();
        let info = |slot: usize| DecoyInfo {
            token_id: slot.to_string(),
            path: format!(r"C:\decoys\{slot}"),
            kind: "note".into(),
            audit_ready: false,
            owner_sid: String::new(),
        };
        for slot in 0..1024 {
            assert!(r.register(info(slot)));
        }
        assert!(!r.register(info(1024)));
        assert!(r.register(info(0)));
        assert_eq!(r.by_path.len(), 1024);
    }

    #[test]
    fn registry_round_trip_is_case_insensitive() {
        register_decoy(DecoyInfo {
            token_id: "t".into(),
            path: "C:\\Users\\Anna\\Documents\\IT\\Zugang.txt".into(),
            kind: "password_note".into(),
            audit_ready: false,
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
        });
        assert!(lookup_decoy("c:\\users\\anna\\documents\\it\\zugang.txt").is_some());
        forget_decoy("C:\\Users\\Anna\\Documents\\IT\\Zugang.txt");
        assert!(lookup_decoy("c:\\users\\anna\\documents\\it\\zugang.txt").is_none());
    }
}
