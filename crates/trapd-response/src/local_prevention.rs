//! Which detector classes may act on their own, and when (TRAPD ADR B-0028).
//!
//! Local prevention is the agent acting without a backend decision. It is
//! limited to [`CLASSES`], and an action runs only if all of this holds:
//!
//! 1. the class declares the action for this operating system,
//! 2. the signed config sets the class to `prevent` and permits the action,
//! 3. [`RELEASED`] lists exactly this class revision, action and system,
//! 4. the acting process is attributed by pid **and** start time.
//!
//! Everything here is pure. An entry of [`RELEASED`] is a decision of its own
//! (B-0028 §7), never the outcome of a build or a config.

/// Operating mode of a detector class. The order is the order of B-0028 §5:
/// the smaller one is more restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// Context for the backend: no alert, no action.
    CorrelationOnly,
    /// Alert, no action.
    ReportOnly,
    /// Alert and the declared actions.
    Prevent,
}

impl Mode {
    /// An unknown value reads as [`Mode::ReportOnly`]: visible, and it never acts.
    pub fn parse(s: &str) -> Self {
        match s {
            "correlation_only" => Mode::CorrelationOnly,
            "prevent" => Mode::Prevent,
            _ => Mode::ReportOnly,
        }
    }
}

/// Separate actions with their own conditions. None implies another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalAction {
    KillProcess,
    IsolateHost,
}

impl LocalAction {
    pub fn as_str(self) -> &'static str {
        match self {
            LocalAction::KillProcess => "kill_process",
            LocalAction::IsolateHost => "isolate_host",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
}

impl Os {
    pub const CURRENT: Os = if cfg!(windows) {
        Os::Windows
    } else {
        Os::Linux
    };
}

/// A group of detections that local prevention may act on.
#[derive(Debug)]
pub struct DetectorClass {
    pub id: &'static str,
    /// Raised with every change to the rules, the actions or their conditions.
    /// A release names one revision, so a change ends it (B-0028 §7).
    pub revision: u32,
    /// Exact rule ids. No prefix and no category: a new rule must not become
    /// able to act by its name.
    pub rules: &'static [&'static str],
    pub actions: &'static [(LocalAction, &'static [Os])],
}

/// The versioned list of time-critical classes (B-0028 §1). Known-bad hashes at
/// process start are not in it: they follow the blocking authorization of the
/// indicator (B-0029 D9/D10).
pub const CLASSES: &[DetectorClass] = &[
    // Encryption goes on while a command makes its round trip. The path of an
    // indicator is the file of the victim, so nothing is quarantined.
    DetectorClass {
        id: "ransomware",
        // 2: only `file_encryption`, which names the process and requires that it
        // replaced existing documents. The host-wide indicators (write rate,
        // entropy, renames, extensions) also fire for an ordinary installer and
        // therefore only report. Critical programs are spared.
        revision: 3,
        rules: &["ransomware.file_encryption"],
        actions: &[
            (LocalAction::KillProcess, &[Os::Linux, Os::Windows]),
            (LocalAction::IsolateHost, &[Os::Linux, Os::Windows]),
        ],
    },
    // Secrets that were read once are lost, whatever a later command does.
    DetectorClass {
        id: "credential_dump",
        revision: 1,
        rules: &[
            "credential_access.lsass_dump",
            "credential_access.lsass_memory_access",
            "credential_access.mimikatz",
            "credential_access.ntds_dump",
            "credential_access.sam_hive_save",
        ],
        actions: &[(LocalAction::KillProcess, &[Os::Windows])],
    },
];

pub fn class_of(rule_id: &str) -> Option<&'static DetectorClass> {
    CLASSES.iter().find(|c| c.rules.contains(&rule_id))
}

/// One combination that may act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub class: &'static str,
    pub revision: u32,
    pub action: LocalAction,
    pub os: Os,
    /// Only inside an approved, expiring pilot (B-0028, amendment K6).
    pub pilot_only: bool,
}

/// What may run at all: nothing so far. See `docs/local-prevention.md`.
pub const RELEASED: &[Release] = &[];

/// How far an action of a class is released on `os`: `none`, `pilot` or `general`.
pub fn release_state(
    class: &DetectorClass,
    released: &[Release],
    action: LocalAction,
    os: Os,
) -> &'static str {
    let mut states = released
        .iter()
        .filter(|r| (r.class, r.revision, r.action, r.os) == (class.id, class.revision, action, os))
        .map(|r| r.pilot_only)
        .collect::<Vec<_>>();
    states.sort_unstable();
    match states.first() {
        None => "none",
        Some(true) => "pilot",
        Some(false) => "general",
    }
}

/// An approved pilot of the signed config. Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pilot {
    pub id: String,
    pub expires_at: i64,
}

/// What the config says about one class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassPolicy {
    pub mode: Mode,
    pub actions: Vec<LocalAction>,
    pub pilot: Option<Pilot>,
}

impl ClassPolicy {
    /// Without a setting a class only reports. Several settings for one class
    /// are combined to the most restrictive one. A setting with a pilot ends
    /// with it, and `now` is `None` while the agent cannot prove the time.
    pub fn resolve(settings: impl IntoIterator<Item = Self>, now: Option<i64>) -> Self {
        let mut result: Option<Self> = None;
        for s in settings {
            let expired = s
                .pilot
                .as_ref()
                .is_some_and(|p| now.is_none_or(|now| now >= p.expires_at));
            let mode = if expired {
                s.mode.min(Mode::ReportOnly)
            } else {
                s.mode
            };
            result = Some(match result {
                None => Self {
                    mode,
                    actions: s.actions,
                    pilot: s.pilot,
                },
                Some(mut r) => {
                    r.mode = r.mode.min(mode);
                    r.actions.retain(|a| s.actions.contains(a));
                    // Two different pilots approve nothing together.
                    if r.pilot != s.pilot {
                        r.pilot = None;
                    }
                    r
                }
            });
        }
        let mut policy = result.unwrap_or(Self {
            mode: Mode::ReportOnly,
            actions: Vec::new(),
            pilot: None,
        });
        if policy.mode != Mode::Prevent {
            policy.actions.clear();
            policy.pilot = None;
        }
        policy
    }
}

/// The process an action is about, as the sensor observed it. The boot is the
/// current one: findings of an earlier boot never get here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessTarget {
    pub pid: i32,
    pub start_time: u64,
}

/// Why a declared action does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    UnsupportedOs,
    NotPermitted,
    NotReleased,
    NoAttributedProcess,
    /// The host cannot be used or reached without the process.
    CriticalProcess,
    /// Part of a service, or the first process of a container.
    ServiceProcess,
    /// An exception names the program.
    Exception,
    /// An entry says "do not act", but not readably for what.
    ExceptionUnreadable,
    /// An exception may name the program, but the program could not be read.
    ImageUnknown,
}

impl Withheld {
    pub fn as_str(self) -> &'static str {
        match self {
            Withheld::UnsupportedOs => "unsupported_os",
            Withheld::NotPermitted => "not_permitted",
            Withheld::NotReleased => "not_released",
            Withheld::NoAttributedProcess => "no_attributed_process",
            Withheld::CriticalProcess => "critical_process",
            Withheld::ServiceProcess => "service_process",
            Withheld::Exception => "exception",
            Withheld::ExceptionUnreadable => "exception_unreadable",
            Withheld::ImageUnknown => "image_unknown",
        }
    }
}

/// Decide on every action the class declares. Empty unless the class is in
/// `prevent`: the other modes have no action to explain.
pub fn decide(
    class: &DetectorClass,
    policy: &ClassPolicy,
    released: &[Release],
    os: Os,
    target: Option<ProcessTarget>,
) -> Vec<(LocalAction, Result<ProcessTarget, Withheld>)> {
    if policy.mode != Mode::Prevent {
        return Vec::new();
    }
    let verdict = |action: LocalAction, systems: &[Os]| {
        if !systems.contains(&os) {
            return Err(Withheld::UnsupportedOs);
        }
        if !policy.actions.contains(&action) {
            return Err(Withheld::NotPermitted);
        }
        let released = released.iter().any(|r| {
            (r.class, r.revision, r.action, r.os) == (class.id, class.revision, action, os)
                && (!r.pilot_only || policy.pilot.is_some())
        });
        if !released {
            return Err(Withheld::NotReleased);
        }
        // Host-wide counters name no writer. They never cut a host off.
        target.ok_or(Withheld::NoAttributedProcess)
    };
    class
        .actions
        .iter()
        .map(|(action, systems)| (*action, verdict(*action, systems)))
        .collect()
}

/// The one program an [`Exception`] names. No wildcard in either form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    /// Full path. Case counts, except on Windows.
    Path(String),
    /// Lower-case hex.
    Sha256(String),
}

/// "Do not act on this program" (B-0028, amendment on exceptions). The finding
/// is raised as without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    pub id: String,
    /// `None`: the entry could not be read.
    pub program: Option<Program>,
    /// Unix seconds. `None`: could not be read.
    pub expires_at: Option<i64>,
}

impl Exception {
    pub fn parse(
        id: &str,
        path: Option<&str>,
        sha256: Option<&str>,
        expires_at: Option<i64>,
    ) -> Self {
        let program = match (path, sha256) {
            (Some(p), None) if is_full_path(p) => Some(Program::Path(p.into())),
            (None, Some(h)) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(Program::Sha256(h.to_ascii_lowercase()))
            }
            _ => None,
        };
        Self {
            id: id.into(),
            program,
            expires_at,
        }
    }
}

fn is_full_path(p: &str) -> bool {
    let b = p.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\";
    (b.len() > 1 && b[0] == b'/') || drive
}

/// The program of a process, as read right before the action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    pub path: Option<String>,
    pub sha256: Option<String>,
}

/// Why `exceptions` stop an action on a process running `image`, with the id of
/// the entry. `now` is `None` while the agent cannot prove the time: then no
/// entry expires, because expiry would allow an action again.
pub fn excepted<'a>(
    exceptions: &'a [Exception],
    image: &Image,
    now: Option<i64>,
    os: Os,
) -> Option<(Withheld, &'a str)> {
    let mut doubt = None;
    for e in exceptions {
        if now.zip(e.expires_at).is_some_and(|(now, end)| now >= end) {
            continue;
        }
        let same = match (&e.program, e.expires_at) {
            (None, _) | (_, None) => Err(Withheld::ExceptionUnreadable),
            (Some(Program::Path(p)), _) => match &image.path {
                Some(i) if os == Os::Windows => Ok(i.to_lowercase() == p.to_lowercase()),
                Some(i) => Ok(i == p),
                None => Err(Withheld::ImageUnknown),
            },
            (Some(Program::Sha256(h)), _) => match &image.sha256 {
                Some(i) => Ok(i == h),
                None => Err(Withheld::ImageUnknown),
            },
        };
        match same {
            Ok(true) => return Some((Withheld::Exception, &e.id)),
            Ok(false) => {}
            // A later entry may name the program exactly.
            Err(why) => doubt = doubt.or(Some((why, e.id.as_str()))),
        }
    }
    doubt
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIONS: [LocalAction; 2] = [LocalAction::KillProcess, LocalAction::IsolateHost];
    const MODES: [Mode; 3] = [Mode::CorrelationOnly, Mode::ReportOnly, Mode::Prevent];
    const TARGET: Option<ProcessTarget> = Some(ProcessTarget {
        pid: 4242,
        start_time: 7,
    });

    fn all_released(pilot_only: bool) -> Vec<Release> {
        let mut all = Vec::new();
        for c in CLASSES {
            for action in ACTIONS {
                for os in [Os::Linux, Os::Windows] {
                    all.push(Release {
                        class: c.id,
                        revision: c.revision,
                        action,
                        os,
                        pilot_only,
                    });
                }
            }
        }
        all
    }

    fn pilot(expires_at: i64) -> Option<Pilot> {
        Some(Pilot {
            id: "p".into(),
            expires_at,
        })
    }

    /// Every setting the config can express for one class.
    fn settings() -> Vec<ClassPolicy> {
        let mut all = Vec::new();
        for mode in MODES {
            for bits in 0..4usize {
                for pilot in [None, pilot(50), pilot(200)] {
                    all.push(ClassPolicy {
                        mode,
                        actions: (0..2)
                            .filter(|i| bits & (1 << i) != 0)
                            .map(|i| ACTIONS[i])
                            .collect(),
                        pilot,
                    });
                }
            }
        }
        all
    }

    fn acting(
        class: &DetectorClass,
        policy: &ClassPolicy,
        released: &[Release],
        os: Os,
    ) -> Vec<LocalAction> {
        decide(class, policy, released, os, TARGET)
            .into_iter()
            .filter(|(_, v)| v.is_ok())
            .map(|(a, _)| a)
            .collect()
    }

    /// Changing this means that more may act. A general release needs the gate K6
    /// (B-0028 §7).
    #[test]
    fn nothing_is_released() {
        assert!(RELEASED.is_empty());
    }

    /// What a pilot of the ransomware class on Linux permits, and nothing beside.
    #[test]
    fn a_ransomware_pilot_on_linux_permits_only_that() {
        let released = [Release {
            class: "ransomware",
            revision: class_of("ransomware.file_encryption").unwrap().revision,
            action: LocalAction::KillProcess,
            os: Os::Linux,
            pilot_only: true,
        }];
        let mut acted = false;
        for class in CLASSES {
            for s in settings() {
                for now in [None, Some(100), Some(300)] {
                    let policy = ClassPolicy::resolve([s.clone()], now);
                    // 200 is the end of the longer pilot in `settings`.
                    let approved = now == Some(100)
                        && s.mode == Mode::Prevent
                        && s.pilot.as_ref().is_some_and(|p| p.expires_at == 200)
                        && s.actions.contains(&LocalAction::KillProcess)
                        && class.id == "ransomware";
                    let linux = acting(class, &policy, &released, Os::Linux);
                    let expected: &[_] = if approved {
                        &[LocalAction::KillProcess]
                    } else {
                        &[]
                    };
                    assert_eq!(linux, expected);
                    acted |= approved;
                    assert!(acting(class, &policy, &released, Os::Windows).is_empty());
                }
            }
        }
        assert!(acted);
    }

    /// B-0028, validation criteria: no combination widens prevention.
    #[test]
    fn another_setting_never_adds_an_action() {
        let released = all_released(false);
        for class in CLASSES {
            for os in [Os::Linux, Os::Windows] {
                for a in settings() {
                    let alone = acting(
                        class,
                        &ClassPolicy::resolve([a.clone()], Some(100)),
                        &released,
                        os,
                    );
                    for b in settings() {
                        for pair in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
                            let policy = ClassPolicy::resolve(pair, Some(100));
                            for action in acting(class, &policy, &released, os) {
                                assert!(alone.contains(&action), "{a:?} + {b:?}");
                            }
                            assert!(policy.mode <= a.mode && policy.mode <= b.mode);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_pilot_ends_at_its_time_and_without_proven_time() {
        let class = class_of("ransomware.file_encryption").unwrap();
        let released = all_released(true);
        let acts = |pilot, now| {
            let setting = ClassPolicy {
                mode: Mode::Prevent,
                actions: ACTIONS.to_vec(),
                pilot,
            };
            let policy = ClassPolicy::resolve([setting], now);
            !acting(class, &policy, &released, Os::Linux).is_empty()
        };
        assert!(acts(pilot(200), Some(199)));
        assert!(!acts(pilot(200), Some(200)));
        assert!(!acts(pilot(200), None));
        // Released for pilots only: the general setting is not enough.
        assert!(!acts(None, Some(100)));
    }

    #[test]
    fn a_release_covers_one_revision_action_and_system() {
        let class = class_of("ransomware.file_encryption").unwrap();
        let policy = ClassPolicy {
            mode: Mode::Prevent,
            actions: ACTIONS.to_vec(),
            pilot: None,
        };
        let release = Release {
            class: "ransomware",
            revision: class.revision,
            action: LocalAction::KillProcess,
            os: Os::Linux,
            pilot_only: false,
        };
        assert_eq!(
            acting(class, &policy, &[release], Os::Linux),
            [LocalAction::KillProcess]
        );
        assert!(acting(class, &policy, &[release], Os::Windows).is_empty());
        let state =
            |released: &[Release], os| release_state(class, released, LocalAction::KillProcess, os);
        assert_eq!(state(&[release], Os::Linux), "general");
        assert_eq!(state(&[release], Os::Windows), "none");
        let pilot = Release {
            pilot_only: true,
            ..release
        };
        assert_eq!(state(&[pilot], Os::Linux), "pilot");
        assert_eq!(state(&[pilot, release], Os::Linux), "general");
        let other = Release {
            revision: class.revision + 1,
            ..release
        };
        assert!(acting(class, &policy, &[other], Os::Linux).is_empty());
        let dump = class_of("credential_access.lsass_dump").unwrap();
        assert!(acting(dump, &policy, &[release], Os::Linux).is_empty());
    }

    /// An installer raises `high_write_rate` and `high_entropy` together. No
    /// class holds them, so no setting, pilot or release makes them act.
    #[test]
    fn host_wide_indicators_are_in_no_class() {
        for rule in [
            "ransomware.high_entropy",
            "ransomware.high_write_rate",
            "ransomware.mass_modification",
            "ransomware.rename_burst",
            "ransomware.suspicious_extension",
        ] {
            assert!(class_of(rule).is_none(), "{rule}");
        }
    }

    #[test]
    fn no_action_without_an_attributed_process() {
        let class = class_of("ransomware.file_encryption").unwrap();
        let policy = ClassPolicy {
            mode: Mode::Prevent,
            actions: ACTIONS.to_vec(),
            pilot: None,
        };
        let verdicts = decide(class, &policy, &all_released(false), Os::Linux, None);
        assert_eq!(verdicts.len(), 2);
        assert!(verdicts
            .iter()
            .all(|(_, v)| *v == Err(Withheld::NoAttributedProcess)));
    }

    #[test]
    fn the_default_and_unknown_values_only_report() {
        assert_eq!(
            ClassPolicy::resolve([], Some(1)),
            ClassPolicy {
                mode: Mode::ReportOnly,
                actions: vec![],
                pilot: None
            }
        );
        for s in ["", "Prevent", "PREVENT", "prevent ", "block"] {
            assert_eq!(Mode::parse(s), Mode::ReportOnly, "{s:?}");
        }
    }

    #[test]
    fn a_rule_belongs_to_at_most_one_class_and_only_by_its_exact_id() {
        let mut seen = std::collections::HashSet::new();
        for class in CLASSES {
            for rule in class.rules {
                assert!(seen.insert(rule), "{rule}");
            }
        }
        for rule in [
            "ransomware.new_rule",
            "credential_access",
            "ioc.process_hash",
            "memory.memfd_exec",
        ] {
            assert!(class_of(rule).is_none(), "{rule}");
        }
    }

    const HASH: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn image(path: Option<&str>, sha256: Option<&str>) -> Image {
        Image {
            path: path.map(Into::into),
            sha256: sha256.map(Into::into),
        }
    }

    #[test]
    fn an_exception_names_exactly_one_program() {
        let path = [Exception::parse("p", Some("/opt/b"), None, Some(100))];
        let hash = [Exception::parse(
            "h",
            None,
            Some(&HASH.to_uppercase()),
            Some(100),
        )];
        let hit = |e, i: &Image, os| excepted(e, i, Some(99), os).map(|(w, _)| w);
        let known = image(Some("/opt/b"), Some(HASH));
        assert_eq!(
            hit(&path, &known, Os::Linux),
            Some(Withheld::Exception),
            "path"
        );
        assert_eq!(hit(&hash, &known, Os::Linux), Some(Withheld::Exception));
        for other in ["/opt/B", "/opt/b2", "/opt/b/x", "/opt"] {
            assert_eq!(
                hit(&path, &image(Some(other), Some(HASH)), Os::Linux),
                None,
                "{other}"
            );
        }
        let win = [Exception::parse("w", Some("C:\\A\\b.exe"), None, Some(100))];
        assert_eq!(
            hit(&win, &image(Some("c:\\a\\B.EXE"), None), Os::Windows),
            Some(Withheld::Exception)
        );
    }

    #[test]
    fn doubt_about_an_exception_stops_the_action() {
        let full = image(Some("/opt/other"), Some(HASH));
        for (path, sha, end) in [
            (None, None, Some(100)),
            (Some("/opt/b"), Some(HASH), Some(100)),
            (Some("b"), None, Some(100)),
            (Some(""), None, Some(100)),
            (None, Some("abc"), Some(100)),
            (Some("/opt/b"), None, None),
        ] {
            let e = [Exception::parse("e", path, sha, end)];
            assert_eq!(
                excepted(&e, &full, Some(1), Os::Linux),
                Some((Withheld::ExceptionUnreadable, "e")),
                "{path:?} {sha:?} {end:?}"
            );
        }
        let path = Exception::parse("p", Some("/opt/b"), None, Some(100));
        let hash = Exception::parse("h", None, Some(HASH), Some(100));
        let no_path = image(None, Some(HASH));
        assert_eq!(
            excepted(std::slice::from_ref(&path), &no_path, Some(1), Os::Linux),
            Some((Withheld::ImageUnknown, "p"))
        );
        // The exact entry is named, whatever stands before it.
        assert_eq!(
            excepted(&[path, hash], &no_path, Some(1), Os::Linux),
            Some((Withheld::Exception, "h"))
        );
    }

    #[test]
    fn an_exception_ends_only_with_a_proven_time() {
        let e = [Exception::parse("e", Some("/opt/b"), None, Some(100))];
        let i = image(Some("/opt/b"), None);
        let hit = |now| excepted(&e, &i, now, Os::Linux).is_some();
        assert_eq!(
            [hit(Some(99)), hit(Some(100)), hit(None)],
            [true, false, true]
        );
    }
}
