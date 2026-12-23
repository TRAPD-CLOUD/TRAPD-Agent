//! What a response may act on: the acting process of a detection and the paths
//! no quarantine may touch. Pure apart from resolving links in
//! [`validated_quarantine_path`]. Whether anything runs is decided in
//! [`crate::local_prevention`] and by the caller.

use crate::local_prevention::ProcessTarget;

/// Paths a response must never quarantine: the OS itself. Moving
/// `/usr/bin/bash` aside because a reverse shell ran *in* it would take the
/// host down with the attacker.
const NEVER_QUARANTINE: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/libx32/",
    "/etc/",
    "/boot/",
    "/opt/trapd",
    "/var/lib/dpkg/",
    "/var/lib/rpm/",
    "/snap/",
    "/proc/",
    "/sys/",
    "/dev/",
];

/// Windows OS and agent locations, matched on the part after the drive letter
/// so a relocated or secondary drive is protected the same way, case-insensitively.
const NEVER_QUARANTINE_WINDOWS: &[&str] = &[
    "windows\\",
    "program files\\trapd",
    "programdata\\trapd\\",
    "programdata\\microsoft\\",
    "program files\\windowsapps\\",
    "program files\\common files\\microsoft shared\\",
];

/// `X:\` or `X:/` — an absolute, local-drive Windows path. UNC and device paths
/// (`\\server\share`, `\\?\`) are deliberately not accepted: a response must
/// not move files on a remote share or through a device namespace.
fn is_windows_drive_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Normalize ordinary local Windows paths without consulting the filesystem.
/// Reject aliases (ADS, DOS devices, trailing dots/spaces) whose interpretation
/// would differ from the directory names checked by this decision layer.
fn normalized_windows_path(p: &str) -> Option<String> {
    if !is_windows_drive_path(p) || p.contains('\0') {
        return None;
    }
    let normalized = p.replace('/', "\\").to_ascii_lowercase();
    let mut parts = Vec::new();
    for part in normalized[3..].split('\\') {
        match part {
            "" | "." => continue,
            ".." => {
                parts.pop()?;
            }
            _ => {
                if part.contains(':') || part.ends_with(['.', ' ']) {
                    return None;
                }
                let stem = part.split('.').next()?;
                if matches!(stem, "con" | "prn" | "aux" | "nul")
                    || (stem.len() == 4
                        && (stem.starts_with("com") || stem.starts_with("lpt"))
                        && matches!(stem.as_bytes()[3], b'1'..=b'9'))
                {
                    return None;
                }
                parts.push(part);
            }
        }
    }
    Some(format!("{}\\{}", &normalized[..2], parts.join("\\")))
}

fn within_windows_directory(path: &str, directory: &str) -> bool {
    let directory = directory.trim_end_matches('\\');
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Whether `p` is inside the OS (or the agent itself) on Windows. `system_root`
/// is the host's `%SystemRoot%`, protected even when it is not `X:\Windows`.
fn is_windows_protected(p: &str, system_root: Option<&str>) -> bool {
    let Some(norm) = normalized_windows_path(p) else {
        return false;
    };
    if let Some(root) = system_root.and_then(normalized_windows_path) {
        if within_windows_directory(&norm, &root) {
            return true;
        }
    }
    let rest = &norm[3..];
    NEVER_QUARANTINE_WINDOWS.iter().any(|d| {
        let base = d.trim_end_matches('\\');
        rest == base || rest.starts_with(d)
    })
}

/// Pure candidate screening; the executor resolves filesystem aliases again
/// immediately before an automatic quarantine.
fn safe_quarantine_candidate(p: &str) -> bool {
    if is_windows_drive_path(p) {
        normalized_windows_path(p).is_some()
            && !is_windows_protected(p, std::env::var("SystemRoot").ok().as_deref())
    } else {
        !cfg!(windows)
            && p.starts_with('/')
            && !p.starts_with("//")
            && !p.contains('\0')
            && !NEVER_QUARANTINE.iter().any(|d| p.starts_with(d))
    }
}

/// Resolve a local automatic-quarantine target on Windows and check the final
/// path, catching junctions, symlinks and short-name aliases into protected
/// directories. A canonical UNC/device result is never a local response target.
pub fn validated_quarantine_path(p: &str) -> Option<String> {
    if !safe_quarantine_candidate(p) {
        return None;
    }
    #[cfg(windows)]
    {
        let resolved = std::fs::canonicalize(p).ok()?;
        let resolved = resolved
            .to_str()?
            .strip_prefix(r"\\?\")
            .unwrap_or(resolved.to_str()?);
        if !safe_quarantine_candidate(resolved) {
            return None;
        }
        // Drive-letter paths can still name mapped remote shares.
        let drive: Vec<u16> = resolved[..3].encode_utf16().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated local drive root is provided.
        use windows_sys::Win32::System::WindowsProgramming::{
            DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
        };
        if !matches!(
            unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(drive.as_ptr()) },
            DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE
        ) {
            return None;
        }
        let normalized = normalized_windows_path(resolved)?;
        let protected_dirs = [
            std::path::PathBuf::from(std::env::var("SystemRoot").ok()?),
            trapd_platform::paths::state_dir().to_path_buf(),
            trapd_platform::paths::config_dir().to_path_buf(),
            trapd_platform::paths::log_dir().to_path_buf(),
            std::env::current_exe().ok()?.parent()?.to_path_buf(),
        ];
        for directory in protected_dirs {
            let directory = std::fs::canonicalize(&directory).unwrap_or(directory);
            let directory = directory.to_str()?;
            let directory = directory.strip_prefix(r"\\?\").unwrap_or(directory);
            let directory = normalized_windows_path(directory)?;
            if within_windows_directory(&normalized, &directory) {
                return None;
            }
        }
        Some(resolved.to_string())
    }
    #[cfg(not(windows))]
    {
        // Resolve links first: a safe-looking path may point into the OS.
        let resolved = std::fs::canonicalize(p).ok()?;
        if resolved == std::env::current_exe().ok()? {
            return None;
        }
        let protected_dirs = [
            trapd_platform::paths::state_dir().to_path_buf(),
            trapd_platform::paths::config_dir().to_path_buf(),
            trapd_platform::paths::log_dir().to_path_buf(),
        ];
        for directory in protected_dirs {
            let directory = std::fs::canonicalize(&directory).unwrap_or(directory);
            if resolved.starts_with(directory) {
                return None;
            }
        }
        let resolved = resolved.to_str()?;
        safe_quarantine_candidate(resolved).then(|| resolved.to_string())
    }
}

/// The acting process of a detection, or `None` unless pid and start time were
/// observed together.
///
/// In priority order: an explicit `evidence.pid`, an `accessor_pid`, or the head
/// of the `process_lineage` the detection engine attaches. PID 0/1 are never
/// targets, and the start time is never looked up at action time.
pub fn acting_process(evidence: &serde_json::Value) -> Option<ProcessTarget> {
    let explicit_pid = evidence.get("pid").or_else(|| evidence.get("accessor_pid"));
    let lineage_head = evidence
        .get("process_lineage")
        .and_then(|l| l.as_array())
        .and_then(|a| a.first());
    let (pid, process_start_time) = if let Some(pid) = explicit_pid {
        (
            pid.as_i64(),
            match evidence.get("process_start_time") {
                Some(start) => start.as_u64(),
                None => lineage_head
                    .filter(|head| {
                        pid.as_i64().is_some()
                            && head.get("pid").and_then(|v| v.as_i64()) == pid.as_i64()
                    })
                    .and_then(|head| head.get("process_start_time"))
                    .and_then(|start| start.as_u64()),
            },
        )
    } else {
        (
            lineage_head
                .and_then(|h| h.get("pid"))
                .and_then(|v| v.as_i64()),
            lineage_head
                .and_then(|h| h.get("process_start_time"))
                .and_then(|v| v.as_u64()),
        )
    };
    let pid = pid
        .and_then(|p| i32::try_from(p).ok())
        .filter(|p| *p > if cfg!(windows) { 4 } else { 1 });
    let process_start_time = process_start_time.filter(|start| *start > 0);

    Some(ProcessTarget {
        pid: pid?,
        start_time: process_start_time?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn process(evidence: serde_json::Value) -> Option<(i32, u64)> {
        acting_process(&evidence).map(|p| (p.pid, p.start_time))
    }

    #[test]
    fn pid_and_start_time_were_observed_together_or_there_is_no_target() {
        let head = json!([{ "pid": 88, "process_start_time": 456 }]);
        // The explicit process wins, and never borrows the start of another one.
        assert_eq!(
            process(json!({"pid": 99, "process_start_time": 123, "process_lineage": head})),
            Some((99, 123))
        );
        assert_eq!(process(json!({"pid": 99, "process_lineage": head})), None);
        assert_eq!(process(json!({"process_lineage": head})), Some((88, 456)));
        for field in ["pid", "accessor_pid"] {
            assert_eq!(
                process(json!({field: 88, "process_lineage": head})),
                Some((88, 456)),
                "{field}"
            );
        }
        // An unusable explicit start is not replaced by the one of the lineage.
        for start in [json!(0), json!(-1), json!(null), json!("123")] {
            assert_eq!(
                process(json!({"pid": 88, "process_start_time": start, "process_lineage": head})),
                None,
                "{start}"
            );
        }
        for pid in [json!(0), json!(1), json!(-1), json!(4_294_967_395_i64)] {
            assert_eq!(
                process(json!({"pid": pid, "process_start_time": 1})),
                None,
                "{pid}"
            );
        }
        assert_eq!(process(json!({})), None);
    }

    #[test]
    fn windows_traversal_into_os_directory_is_protected() {
        for p in [
            r"C:\Users\Public\..\..\Windows\System32\notepad.exe",
            r"C:\Users\Public\..\..\ProgramData\TRAPD\payload.exe",
            r"C:/Users/Public/../../Windows/System32/notepad.exe",
        ] {
            assert!(is_windows_protected(p, Some(r"C:\Windows")), "{p}");
            assert!(!safe_quarantine_candidate(p), "{p}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn resolved_quarantine_target_rejects_a_symlink_into_windows() {
        let directory =
            std::env::temp_dir().join(format!("trapd-auto-path-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let malicious = directory.join("payload.exe");
        std::fs::write(&malicious, b"payload").unwrap();
        assert!(validated_quarantine_path(malicious.to_str().unwrap()).is_some());
        let alias = directory.join("alias.exe");
        let system = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap())
            .join("System32\\notepad.exe");
        std::os::windows::fs::symlink_file(system, &alias)
            .expect("native Windows tests require elevation");
        assert!(validated_quarantine_path(alias.to_str().unwrap()).is_none());
        std::fs::remove_file(&alias).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn validated_target_resolves_links_before_the_protected_check() {
        let directory = std::env::temp_dir().join(format!("trapd-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("payload");
        std::fs::write(&file, b"x").unwrap();
        let link = directory.join("link");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();

        let resolved = std::fs::canonicalize(&file).unwrap();
        assert_eq!(
            validated_quarantine_path(file.to_str().unwrap()).as_deref(),
            resolved.to_str()
        );
        assert_eq!(validated_quarantine_path(link.to_str().unwrap()), None);
        assert_eq!(validated_quarantine_path("/etc/passwd"), None);
        assert_eq!(validated_quarantine_path("/proc/self/status"), None);
        assert_eq!(
            validated_quarantine_path(std::env::current_exe().unwrap().to_str().unwrap()),
            None
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn operator_quarantine_refuses_a_protected_file_and_leaves_it_in_place() {
        let error = crate::quarantine::quarantine(std::path::Path::new("/etc/passwd")).unwrap_err();
        assert!(format!("{error:#}").contains("protected"));
        assert!(std::path::Path::new("/etc/passwd").exists());
    }

    #[test]
    fn remote_or_ambiguous_quarantine_paths_are_rejected() {
        for p in [
            "//server/share/payload.exe",
            r"\\server\share\payload.exe",
            r"\\?\C:\Users\Public\payload.exe",
            r"C:\Users\Public\payload.exe:stream",
            r"C:\Users\Public\payload.exe.\child",
            r"C:\Users\Public\NUL.exe",
        ] {
            assert!(!safe_quarantine_candidate(p), "{p}");
        }
    }

    #[test]
    fn windows_drive_paths_are_quarantine_targets_but_the_os_is_not() {
        assert!(safe_quarantine_candidate(
            "C:\\Users\\bob\\AppData\\Local\\Temp\\payload.exe"
        ));
        // Windows paths are only meaningful (and only matched case-insensitively
        // against the OS tree) on drive-letter form.
        assert!(is_windows_protected("C:\\Windows\\System32\\cmd.exe", None));
        assert!(is_windows_protected("d:/WINDOWS/system32/cmd.exe", None));
        assert!(is_windows_protected(
            "C:\\Program Files\\TRAPD\\trapd-agent.exe",
            None
        ));
        assert!(is_windows_protected(
            "C:\\ProgramData\\TRAPD\\state\\credentials.json",
            None
        ));
        assert!(is_windows_protected("E:\\WINNT\\x.exe", Some("E:\\WINNT")));
        assert!(!is_windows_protected(
            "C:\\Users\\bob\\Windows\\x.exe",
            None
        ));
        assert!(!is_windows_protected("C:\\Windows.old\\x.exe", None));
    }

    #[test]
    fn unc_and_device_paths_are_never_quarantine_targets() {
        for p in [
            "\\\\server\\share\\x.exe",
            "\\\\?\\C:\\x.exe",
            "relative\\x.exe",
            "C:x.exe",
        ] {
            assert!(!safe_quarantine_candidate(p), "{p}");
        }
    }
}
