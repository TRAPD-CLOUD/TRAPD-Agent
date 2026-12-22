//! Turns a stream of Windows file-change notifications into the actions the
//! collector must take — telemetry, ransomware indicators, agent-tamper — as a
//! pure, deterministic planner.
//!
//! The Windows collector owns only the I/O (watching directories, reading a
//! file for entropy, sending events). *What a change means* lives here, so the
//! rules are unit-tested on every CI host instead of only on a Windows runner,
//! and they build on the same heuristics the Linux collector uses
//! ([`super::fs_heuristics`]).

// Only the Windows collector drives the planner; the logic is compiled (and
// tested) everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use std::time::{Duration, Instant};

use super::fs_heuristics::{
    is_compressed_by_nature, CheckThrottle, Coalescer, MassModification, RenameBurst,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Created,
    Modified,
    /// Attribute / security change: telemetry, never a content signal.
    Attrib,
    Deleted,
    RenamedFrom,
    RenamedTo,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Plain telemetry for a watched path.
    Generic { path: String, change: Change },
    /// A change inside the agent's own configuration directory.
    Tamper { path: String, action: &'static str },
    /// A file appeared under a known ransomware extension.
    RansomExtension { path: String },
    /// Many distinct files appeared under ransomware extensions in seconds;
    /// `count` is the burst size when it entered a new severity tier.
    RansomBurst { count: usize },
    /// Read the file and evaluate its entropy (I/O: done by the collector).
    EntropyCheck { path: String },
    /// Many distinct files changed in a short window.
    WriteRate { rate: usize },
    /// A file in a backup location was removed or moved.
    BackupDeletion { path: String },
}

/// Watched locations, already lower-cased with `\` separators and a trailing
/// separator (see [`normalise_root`]).
#[derive(Default, Clone)]
pub struct Roots {
    pub generic: Vec<String>,
    pub ransom: Vec<String>,
    pub backup: Vec<String>,
    pub tamper: Vec<String>,
}

/// Lower-case, `\`-separated form used for every comparison. Windows paths are
/// case-insensitive and tools mix `/` and `\`.
pub fn normalise(path: &str) -> String {
    let mut p = path.replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix("\\\\?\\") {
        p = rest.to_string();
    }
    p
}

/// A root in comparison form: normalised and ending in exactly one `\`, so
/// `c:\users` can never match `c:\users-backup\x`.
pub fn normalise_root(root: &str) -> String {
    let mut r = normalise(root);
    while r.ends_with('\\') {
        r.pop();
    }
    r.push('\\');
    r
}

fn under(normalised_path: &str, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|r| normalised_path.starts_with(r.as_str()))
}

/// Tamper watches are deliberately nonrecursive: include the directory itself
/// (replacement/removal), and its direct children, without sibling or nested churn.
pub fn is_tamper_path(normalised_path: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| {
        normalised_path == root.trim_end_matches('\\')
            || normalised_path
                .strip_prefix(root)
                .is_some_and(|child| !child.is_empty() && !child.contains('\\'))
    })
}

/// Keep the shared/default user-data tree and add relocated local profiles.
/// Registry mistakes must not widen a profile watch to a drive or network root.
pub fn ransom_roots<'a>(
    profiles: impl IntoIterator<Item = (&'a str, &'a str)>,
    fallback: &str,
) -> (Vec<String>, bool) {
    const MAX_EXTRA_ROOTS: usize = 256;
    let mut roots = vec![normalise_root(fallback)];
    for (sid, profile) in profiles {
        // Exclude known service identities, while retaining local/domain and
        // Entra (S-1-12-1-...) profiles and other registered user identities.
        if matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
            || ["S-1-5-80-", "S-1-5-82-", "S-1-5-90-", "S-1-5-96-"]
                .iter()
                .any(|prefix| sid.starts_with(prefix))
        {
            continue;
        }
        let root = normalise_root(profile);
        let bytes = root.as_bytes();
        if bytes.len() <= 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
            || root[3..].split('\\').any(|c| {
                matches!(c, "." | "..")
                    || c.contains([':', '*', '?', '%'])
                    || c.chars().any(char::is_control)
            })
            || roots.iter().any(|existing| root.starts_with(existing))
        {
            continue;
        }
        // A later ancestor subsumes earlier child watches too; registry/account
        // enumeration order must not create duplicate recursive coverage.
        roots.retain(|existing| !existing.starts_with(&root));
        if roots.len() > MAX_EXTRA_ROOTS {
            return (roots, true);
        }
        roots.push(root);
    }
    (roots, false)
}

/// Application caches and other churn that must not count as "user data being
/// modified". `AppData` is excluded except its `Temp`, the Windows analogue of
/// `/tmp` that ransomware loaders and droppers actually use.
pub fn is_user_noise(normalised_path: &str) -> bool {
    (normalised_path.contains("\\appdata\\")
        && !normalised_path.contains("\\appdata\\local\\temp\\"))
        || normalised_path.contains("\\node_modules\\")
        || normalised_path.contains("\\.git\\")
        || normalised_path.contains("\\$recycle.bin\\")
}

/// Scratch files whose content says nothing about user data being encrypted:
/// anything under `AppData\Local\Temp` and `.tmp` files. Windows and installers
/// create compressed or random temp files constantly, so an entropy check on
/// them is pure noise. Mass modification and ransom extensions still apply.
pub fn is_scratch_file(normalised_path: &str) -> bool {
    normalised_path.contains("\\appdata\\local\\temp\\") || normalised_path.ends_with(".tmp")
}

/// Machine-wide persistence directories watched by default on Windows, next to
/// the hosts directory: the all-users Startup folder and the scheduled-task
/// store (`System32\Tasks`, including subfolders). Per-user Startup folders
/// are not included: they need the profile list and are a known gap.
pub fn default_persistence_dirs(system_root: &str, program_data: &str) -> Vec<String> {
    let trim = |s: &str| s.trim_end_matches(['\\', '/']).to_string();
    vec![
        format!(
            "{}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            trim(program_data)
        ),
        format!("{}\\System32\\Tasks", trim(system_root)),
    ]
}

/// Never filtered or coalesced: persistence and name-resolution targets.
pub fn is_security_critical(normalised_path: &str) -> bool {
    normalised_path.contains("\\microsoft\\windows\\start menu\\programs\\startup\\")
        || normalised_path.ends_with("\\system32\\drivers\\etc\\hosts")
        || normalised_path.contains("\\windows\\system32\\tasks\\")
        || normalised_path.contains("\\programdata\\trapd\\")
}

/// Noise class of a low-value write-amplification path (editor/Office lock
/// files, caches, partial downloads), or `None`. Events on these paths are
/// dropped but counted per class (TRAPD-Agent#399).
pub fn noisy_class(normalised_path: &str) -> Option<&'static str> {
    let name = normalised_path
        .rsplit('\\')
        .next()
        .unwrap_or(normalised_path);
    if name.starts_with("~$") {
        Some("office_lock")
    } else if name.ends_with(".tmp") {
        Some("tmp")
    } else if name.ends_with(".swp") {
        Some("swap")
    } else if name.ends_with('~') {
        Some("backup")
    } else if name.ends_with(".crdownload") || name.ends_with(".part") {
        Some("partial_download")
    } else if matches!(name, "thumbs.db" | "desktop.ini") {
        Some("shell_metadata")
    } else if normalised_path.contains("\\appdata\\local\\microsoft\\") {
        Some("appdata_local_microsoft")
    } else if normalised_path.contains("\\appdata\\local\\google\\") {
        Some("appdata_local_google")
    } else if normalised_path.contains("\\appdata\\local\\packages\\") {
        Some("appdata_local_packages")
    } else {
        None
    }
}

pub struct Planner {
    roots: Roots,
    mass: MassModification,
    burst: RenameBurst,
    coalescer: Coalescer,
    throttle: CheckThrottle,
}

impl Planner {
    pub fn new(roots: Roots, now: Instant) -> Self {
        Self {
            roots,
            mass: MassModification::default(),
            burst: RenameBurst::default(),
            coalescer: Coalescer::default(),
            // A modified file is read for entropy at most once per 5 s, and at
            // most 8 reads per second overall: enough for ransomware (which
            // rewrites many *different* files) without letting a busy build
            // directory turn the agent into a disk reader.
            throttle: CheckThrottle::new(Duration::from_secs(5), 8, now),
        }
    }

    pub fn set_generic_roots(&mut self, generic: Vec<String>) {
        self.roots.generic = generic;
    }

    pub fn plan(&mut self, change: Change, path: &str, now: Instant) -> Vec<Action> {
        let norm = normalise(path);
        let mut out = Vec::new();

        // Agent configuration: any foreign change is critical.
        if is_tamper_path(&norm, &self.roots.tamper) {
            // Staging presence cannot authenticate the author of a change.
            // Windows updates stop the service before mutating protected files.
            let action = match change {
                Change::Deleted | Change::RenamedFrom => "delete",
                Change::Created | Change::RenamedTo => "create",
                Change::Modified | Change::Attrib => "modify",
            };
            out.push(Action::Tamper {
                path: path.to_string(),
                action,
            });
        }

        // Backup sabotage is evaluated on its own roots, not only user data.
        if matches!(change, Change::Deleted | Change::RenamedFrom)
            && under(&norm, &self.roots.backup)
        {
            out.push(Action::BackupDeletion {
                path: path.to_string(),
            });
        }

        // Ransomware behaviour on user data.
        if under(&norm, &self.roots.ransom) && !is_user_noise(&norm) {
            match change {
                Change::Created | Change::RenamedTo => {
                    if super::fs_heuristics::has_ransom_extension(&norm) {
                        out.push(Action::RansomExtension {
                            path: path.to_string(),
                        });
                        if let Some(count) = self.burst.record(&norm, now) {
                            out.push(Action::RansomBurst { count });
                        }
                    }
                }
                Change::Modified => {
                    if !is_compressed_by_nature(&norm)
                        && !is_scratch_file(&norm)
                        && self.throttle.allow(&norm, now)
                    {
                        out.push(Action::EntropyCheck {
                            path: path.to_string(),
                        });
                    }
                    if let Some(rate) = self.mass.record(&norm, now) {
                        out.push(Action::WriteRate { rate });
                    }
                }
                _ => {}
            }
        }

        // Telemetry for explicitly watched paths, coalesced.
        if under(&norm, &self.roots.generic) {
            let key = match change {
                Change::Created | Change::RenamedTo => "create",
                Change::Deleted | Change::RenamedFrom => "delete",
                Change::Modified | Change::Attrib => "modify",
            };
            match self.coalescer.suppress(
                &norm,
                key,
                is_security_critical(&norm),
                noisy_class(&norm),
                now,
            ) {
                Some(filtered) => crate::telemetry::metrics::metrics().fs_event_filtered(filtered),
                None => out.push(Action::Generic {
                    path: path.to_string(),
                    change,
                }),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Roots {
        Roots {
            generic: vec![normalise_root("C:\\Windows\\System32\\drivers\\etc")],
            ransom: vec![normalise_root("C:\\Users")],
            backup: vec![normalise_root("C:\\Backup")],
            tamper: vec![normalise_root("C:\\ProgramData\\TRAPD\\config")],
        }
    }

    fn plan(p: &mut Planner, c: Change, path: &str, t: Instant) -> Vec<Action> {
        p.plan(c, path, t)
    }

    #[test]
    fn noisy_paths_report_their_class() {
        // TRAPD-Agent#399: staging and download locations are filtered as
        // noise, so each drop must name its class to be counted.
        for (path, class) in [
            (
                "c:\\users\\a\\downloads\\tool.exe.crdownload",
                "partial_download",
            ),
            ("c:\\users\\a\\downloads\\tool.zip.part", "partial_download"),
            ("c:\\users\\a\\documents\\x.tmp", "tmp"),
            ("c:\\users\\a\\documents\\~$report.docx", "office_lock"),
            ("c:\\users\\a\\pictures\\thumbs.db", "shell_metadata"),
            (
                "c:\\users\\a\\appdata\\local\\microsoft\\edge\\x.dat",
                "appdata_local_microsoft",
            ),
        ] {
            assert_eq!(noisy_class(path), Some(class), "{path}");
        }
        // AppData\Local\Temp is not a noise class: forwarded.
        assert_eq!(
            noisy_class("c:\\users\\a\\appdata\\local\\temp\\stage.ps1"),
            None
        );
        assert_eq!(noisy_class("c:\\users\\a\\documents\\report.docx"), None);
    }

    #[test]
    fn roots_compare_on_directory_boundaries_and_ignore_case() {
        assert_eq!(normalise_root("C:/Users"), "c:\\users\\");
        let r = vec![normalise_root("C:\\Users")];
        assert!(under(&normalise("c:\\USERS\\Bob\\a.txt"), &r));
        assert!(under(&normalise("\\\\?\\C:\\Users\\Bob\\a.txt"), &r));
        assert!(!under(&normalise("C:\\Users-old\\a.txt"), &r));
    }

    #[test]
    fn a_ransom_extension_in_a_user_profile_is_flagged() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let a = plan(
            &mut p,
            Change::Created,
            "C:\\Users\\bob\\Documents\\q3.xlsx.LOCKED",
            t,
        );
        assert!(a
            .iter()
            .any(|x| matches!(x, Action::RansomExtension { .. })));
        let a = plan(
            &mut p,
            Change::RenamedTo,
            "C:\\Users\\bob\\Desktop\\a.lockbit",
            t,
        );
        assert!(a
            .iter()
            .any(|x| matches!(x, Action::RansomExtension { .. })));
        // The same name outside the watched profiles tree is not evaluated.
        assert!(plan(&mut p, Change::Created, "D:\\data\\a.locked", t).is_empty());
    }

    #[test]
    fn thirty_renames_in_seconds_plan_a_burst_that_a_single_rename_does_not() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let mut bursts = Vec::new();
        for i in 0..30u64 {
            for a in plan(
                &mut p,
                Change::RenamedTo,
                &format!("C:\\Users\\bob\\Documents\\f{i}.docx.locked"),
                t + Duration::from_millis(i * 100),
            ) {
                if let Action::RansomBurst { count } = a {
                    bursts.push(count);
                }
            }
        }
        assert_eq!(bursts, vec![10, 30]);
        let mut p = Planner::new(roots(), t);
        let a = plan(
            &mut p,
            Change::RenamedTo,
            "C:\\Users\\bob\\a.docx.locked",
            t,
        );
        assert!(a
            .iter()
            .any(|x| matches!(x, Action::RansomExtension { .. })));
        assert!(!a.iter().any(|x| matches!(x, Action::RansomBurst { .. })));
    }

    #[test]
    fn app_data_churn_is_ignored_but_temp_is_not() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let cache = "C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\Cache\\f_0001";
        assert!(plan(&mut p, Change::Modified, cache, t).is_empty());
        let roaming = "C:\\Users\\bob\\AppData\\Roaming\\app\\state.json.locked";
        assert!(plan(&mut p, Change::Created, roaming, t).is_empty());
        let temp = "C:\\Users\\bob\\AppData\\Local\\Temp\\dropper.encrypted";
        assert!(plan(&mut p, Change::Created, temp, t)
            .iter()
            .any(|x| matches!(x, Action::RansomExtension { .. })));
    }

    #[test]
    fn modifications_request_an_entropy_check_once_and_skip_compressed_formats() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let doc = "C:\\Users\\bob\\Documents\\notes.txt";
        assert!(plan(&mut p, Change::Modified, doc, t)
            .iter()
            .any(|x| matches!(x, Action::EntropyCheck { .. })));
        // The same file again within the throttle interval: no second read.
        assert!(!plan(
            &mut p,
            Change::Modified,
            doc,
            t + Duration::from_millis(500)
        )
        .iter()
        .any(|x| matches!(x, Action::EntropyCheck { .. })));
        // A photo is high-entropy by nature: never read.
        assert!(!plan(
            &mut p,
            Change::Modified,
            "C:\\Users\\bob\\Pictures\\a.JPG",
            t
        )
        .iter()
        .any(|x| matches!(x, Action::EntropyCheck { .. })));
    }

    #[test]
    fn temp_scratch_files_are_never_entropy_checked() {
        // Windows/installers write random-looking .tmp files all day; a real host
        // reported "ransomware" for AppData\Local\Temp\TmpBB81.tmp.
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        for path in [
            "C:\\Users\\bob\\AppData\\Local\\Temp\\TmpBB81.tmp",
            "C:\\Users\\bob\\Documents\\~draft.tmp",
        ] {
            assert!(
                !plan(&mut p, Change::Modified, path, t)
                    .iter()
                    .any(|x| matches!(x, Action::EntropyCheck { .. })),
                "{path}"
            );
        }
        // A document still is.
        assert!(plan(
            &mut p,
            Change::Modified,
            "C:\\Users\\bob\\Documents\\a.txt",
            t
        )
        .iter()
        .any(|x| matches!(x, Action::EntropyCheck { .. })));
    }

    #[test]
    fn fifty_distinct_files_trigger_one_write_rate_indicator() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let mut rates = Vec::new();
        for i in 0..60 {
            for a in plan(
                &mut p,
                Change::Modified,
                &format!("C:\\Users\\bob\\Documents\\f{i}.docx"),
                t + Duration::from_millis(i),
            ) {
                if let Action::WriteRate { rate } = a {
                    rates.push(rate);
                }
            }
        }
        assert_eq!(rates.len(), 1, "one burst, one alert: {rates:?}");
        // One file saved repeatedly never does.
        let mut p = Planner::new(roots(), t);
        for i in 0..500 {
            let a = plan(
                &mut p,
                Change::Modified,
                "C:\\Users\\bob\\Documents\\big.docx",
                t + Duration::from_millis(i),
            );
            assert!(!a.iter().any(|x| matches!(x, Action::WriteRate { .. })));
        }
    }

    #[test]
    fn deleting_from_a_backup_location_is_flagged_even_outside_user_data() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        for c in [Change::Deleted, Change::RenamedFrom] {
            assert!(plan(&mut p, c, "C:\\Backup\\2026-10-01.vhdx", t)
                .iter()
                .any(|x| matches!(x, Action::BackupDeletion { .. })));
        }
        assert!(!plan(&mut p, Change::Created, "C:\\Backup\\new.vhdx", t)
            .iter()
            .any(|x| matches!(x, Action::BackupDeletion { .. })));
    }

    #[test]
    fn foreign_changes_in_the_agent_config_directory_are_tamper() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let key = "C:\\ProgramData\\TRAPD\\config\\command_signing.pub";
        for (c, want) in [
            (Change::Modified, "modify"),
            (Change::Deleted, "delete"),
            (Change::Created, "create"),
            (Change::RenamedFrom, "delete"),
        ] {
            let a = plan(&mut p, c, key, t);
            assert_eq!(
                a,
                vec![Action::Tamper {
                    path: key.into(),
                    action: want
                }]
            );
        }
    }

    #[test]
    fn replacing_the_config_directory_is_tamper_without_widening_scope() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let config = "C:\\ProgramData\\TRAPD\\config";
        for (change, action) in [
            (Change::RenamedFrom, "delete"),
            (Change::Deleted, "delete"),
            (Change::Created, "create"),
            (Change::RenamedTo, "create"),
        ] {
            assert_eq!(
                plan(&mut p, change, config, t),
                vec![Action::Tamper {
                    path: config.into(),
                    action
                }]
            );
        }
        for outside in [
            "C:\\ProgramData\\TRAPD\\config-old\\command_signing.pub",
            "C:\\ProgramData\\TRAPD\\state\\credentials.json",
            "C:\\ProgramData\\TRAPD\\config\\nested\\unrelated.txt",
        ] {
            assert!(plan(&mut p, Change::Modified, outside, t).is_empty());
        }
    }

    #[test]
    fn relocated_profiles_are_in_scope_without_watching_entire_drives() {
        let t = Instant::now();
        let r = Roots {
            ransom: ransom_roots(
                [
                    ("S-1-12-1-100-200-300-400", "D:\\Profiles\\alice"),
                    ("S-1-12-1-100-200-300-400", "d:/profiles/ALICE"),
                    ("S-1-5-21-100-200-300-1001", "C:\\Users\\bob"),
                    ("S-1-5-18", "C:\\Windows\\System32\\config\\systemprofile"),
                ],
                "C:\\Users",
            )
            .0,
            ..Roots::default()
        };
        assert_eq!(r.ransom.len(), 2, "deduplicate overlapping profile watches");
        let mut p = Planner::new(r, t);
        for path in [
            "D:\\Profiles\\alice\\Documents\\budget.xlsx.locked",
            "C:\\Users\\Public\\Documents\\report.txt.locked",
        ] {
            assert_eq!(
                plan(&mut p, Change::Created, path, t),
                vec![Action::RansomExtension { path: path.into() }]
            );
        }
        assert!(plan(&mut p, Change::Created, "D:\\Projects\\file.locked", t).is_empty());
        assert!(plan(
            &mut p,
            Change::Created,
            "D:\\Profiles\\alice-old\\file.locked",
            t
        )
        .is_empty());
    }

    #[test]
    fn overlapping_profile_roots_are_deduplicated_in_either_order() {
        for profiles in [
            ["D:\\People\\alice", "D:\\People\\alice\\Documents"],
            ["D:\\People\\alice\\Documents", "D:\\People\\alice"],
        ] {
            assert_eq!(
                ransom_roots(
                    profiles.map(|path| ("S-1-5-21-1-2-3-1001", path)),
                    "C:\\Users"
                ),
                (
                    vec!["c:\\users\\".to_string(), "d:\\people\\alice\\".to_string()],
                    false
                )
            );
        }
    }

    #[test]
    fn profile_scope_rejects_invalid_roots_and_bounds_additional_watches() {
        assert_eq!(
            ransom_roots(
                [
                    "",
                    "D:\\",
                    "relative\\profile",
                    "D:relative",
                    "D:\\Profiles\\..",
                    "\\\\server\\share"
                ]
                .map(|path| ("S-1-5-21-100-200-300-1001", path)),
                "C:\\Users"
            ),
            (vec!["c:\\users\\".to_string()], false)
        );
        let profiles: Vec<String> = (0..1000)
            .map(|i| format!("D:\\Profiles\\user{i}"))
            .collect();
        let (selected, truncated) = ransom_roots(
            profiles
                .iter()
                .map(|path| ("S-1-5-21-100-200-300-1001", path.as_str())),
            "C:\\Users",
        );
        assert!(selected.len() <= 257, "profile watches must remain bounded");
        assert!(
            selected.len() > 1,
            "valid relocated profiles must be included"
        );
        assert!(truncated, "partial coverage must be observable");
    }

    #[test]
    fn integrity_changes_are_tamper_from_the_first_notification() {
        let now = Instant::now();
        let mut planner = Planner::new(roots(), now);
        for name in [
            "binary.sha256",
            "binary.version",
            "binary.sig",
            ".binary.sha256.tmp.42",
        ] {
            for change in [Change::Created, Change::Modified, Change::Deleted] {
                let path = format!("C:\\ProgramData\\TRAPD\\config\\{name}");
                let actions = planner.plan(change, &path, now);
                assert!(
                    matches!(actions.as_slice(), [Action::Tamper { .. }]),
                    "{path}: {actions:?}"
                );
            }
        }
    }

    #[test]
    fn an_unsigned_staged_offer_cannot_excuse_integrity_or_binary_tamper() {
        let directory =
            std::env::temp_dir().join(format!("trapd-untrusted-stage-{}", uuid::Uuid::new_v4()));
        let staging = crate::update::apply::StagingPaths::new(&directory);
        std::fs::create_dir_all(&staging.dir).unwrap();
        std::fs::write(staging.offer(), b"unsigned invalid update marker").unwrap();
        assert!(staging.offer().exists());
        let now = Instant::now();
        let mut protected = roots();
        protected
            .tamper
            .push(normalise_root("C:\\Program Files\\TRAPD Agent"));
        let mut planner = Planner::new(protected, now);
        for path in [
            "C:\\ProgramData\\TRAPD\\config\\binary.sha256",
            "C:\\ProgramData\\TRAPD\\config\\binary.sig",
            "C:\\ProgramData\\TRAPD\\config\\.binary.sha256.tmp.42",
            "C:\\Program Files\\TRAPD Agent\\trapd-agent.exe",
        ] {
            for change in [Change::Created, Change::Modified, Change::Deleted] {
                let actions = planner.plan(change, path, now);
                assert!(
                    matches!(actions.as_slice(), [Action::Tamper { .. }]),
                    "{path}: {actions:?}"
                );
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn generic_telemetry_is_coalesced_but_the_hosts_file_never_is() {
        let t = Instant::now();
        let mut p = Planner::new(roots(), t);
        let hosts = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        for i in 0..3 {
            let a = plan(
                &mut p,
                Change::Modified,
                hosts,
                t + Duration::from_millis(i),
            );
            assert!(
                matches!(a.as_slice(), [Action::Generic { .. }]),
                "hosts always reported"
            );
        }
        let other = "C:\\Windows\\System32\\drivers\\etc\\services";
        assert_eq!(plan(&mut p, Change::Modified, other, t).len(), 1);
        assert!(plan(
            &mut p,
            Change::Modified,
            other,
            t + Duration::from_millis(5)
        )
        .is_empty());
        let lock = "C:\\Windows\\System32\\drivers\\etc\\~$lock";
        assert!(plan(&mut p, Change::Modified, lock, t).is_empty(), "noise");
    }

    #[test]
    fn default_persistence_dirs_are_classified_security_critical() {
        let dirs = default_persistence_dirs("C:\\Windows\\", "C:\\ProgramData");
        assert_eq!(dirs.len(), 2);
        for d in &dirs {
            let file = normalise(&format!("{d}\\sub\\evil.lnk"));
            assert!(is_security_critical(&file), "{file}");
        }
        assert!(dirs[1].ends_with("System32\\Tasks"), "{}", dirs[1]);
        assert!(!dirs[1].contains("\\\\"), "no doubled separators");
    }
}
