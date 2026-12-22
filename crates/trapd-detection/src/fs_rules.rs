//! Linux anti-forensics and shell-persistence file rules.
//!
//! These are pure, path-and-intent based heuristics over the file events the
//! eBPF syscall collector already produces (open with flags, unlink), with the
//! writer's program file attached (`FileUnlinkData::exe` / `FileOpenData::exe`,
//! issue #306). The collector owns the I/O; everything here is a pure function
//! of `(path, change, writer)` so the rules are identical to reason about and
//! are unit-tested on every CI host.
//!
//! Coverage (confirmed as telemetry-present-but-unalerted on the Linux field
//! test, 2026-12-16):
//!   * `antiforensics.history_cleared`  — T1070.003, a shell history file is
//!     truncated or removed.
//!   * `persistence.shell_init_modified` — T1546.004, a shell start-up file is
//!     written by something other than a package manager.
//!
//! What a rule never does: trust the self-set `comm`. The package-manager
//! exemption keys on the writer's program-file path only, which the kernel
//! reported for the event; a matching name is not enough.

/// The kind of change the collector observed on a file. `WriteTrunc` is an open
/// that both writes and truncates (`O_TRUNC` with write intent, e.g. `>file`);
/// `Write` is a write-intent open that does not truncate (`>>file`, in-place
/// rewrite); `Unlink` is removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChange {
    Write,
    WriteTrunc,
    Unlink,
}

// open(2) flag bits (Linux, arch-independent for these).
const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_TRUNC: u64 = 0o1000;

/// Classify an `open` from its flags, or `None` if the open neither writes nor
/// truncates (a read-only open is not a change).
pub fn change_from_open_flags(flags: u64) -> Option<FileChange> {
    let writes = flags & (O_WRONLY | O_RDWR) != 0;
    if !writes {
        return None;
    }
    Some(if flags & O_TRUNC != 0 {
        FileChange::WriteTrunc
    } else {
        FileChange::Write
    })
}

/// A matched rule, ready for the collector to wrap in `DetectionData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRuleHit {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub tactic: &'static str,
    pub technique: &'static str,
    pub confidence: u8,
    pub detail: String,
}

/// The basename of a path, as bytes after the last `/`.
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Shell command-history files. Clearing one is anti-forensics, not routine:
/// a shell rewrites its history by appending or by an atomic rename of a temp
/// file, not by truncating or unlinking the live file mid-session.
const SHELL_HISTORY: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".ash_history",
    ".ksh_history",
    ".history",
];

fn is_shell_history(path: &str) -> bool {
    SHELL_HISTORY.contains(&basename(path))
}

/// Per-user shell start-up files (matched by basename) and well-known
/// system-wide ones (matched by full path or parent directory). Writing one
/// persists code that runs on the next login or interactive shell.
const SHELL_INIT_BASENAMES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".kshrc",
];

const SHELL_INIT_PATHS: &[&str] = &[
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/zsh/zshrc",
    "/etc/zsh/zshenv",
    "/etc/zsh/zprofile",
];

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => "",
    }
}

fn is_shell_init(path: &str) -> bool {
    SHELL_INIT_BASENAMES.contains(&basename(path))
        || SHELL_INIT_PATHS.contains(&path)
        || parent_dir(path) == "/etc/profile.d"
}

/// Program files of package managers and provisioning tools, which legitimately
/// write shell start-up files from a post-install script. Keyed on the writer's
/// program-file path (the kernel-reported image), never on `comm`. A `None`
/// writer is treated as not exempt: an unattributed write to a login file is
/// exactly what should be reported.
fn is_package_manager(writer_exe: Option<&str>) -> bool {
    let Some(exe) = writer_exe else {
        return false;
    };
    const PKG_TOOLS: &[&str] = &[
        "dpkg",
        "apt",
        "apt-get",
        "unattended-upgrade",
        "unattended-upgrades",
        "dnf",
        "yum",
        "rpm",
        "cloud-init",
    ];
    if PKG_TOOLS.contains(&basename(exe)) {
        return true;
    }
    // dpkg runs maintainer scripts; their interpreter's image is a shell, but
    // the write path is under dpkg's working tree.
    exe.starts_with("/var/lib/dpkg/") || exe.starts_with("/usr/lib/apt/")
}

/// The one decision function: given a file change and its writer, return a
/// finding or `None`. Pure and total.
pub fn classify(path: &str, change: FileChange, writer_exe: Option<&str>) -> Option<FileRuleHit> {
    // T1070.003 — shell history cleared. Truncation or removal only; a plain
    // append (the shell's own write) is not a clearing.
    if is_shell_history(path) && matches!(change, FileChange::WriteTrunc | FileChange::Unlink) {
        let how = if change == FileChange::Unlink {
            "removed"
        } else {
            "truncated"
        };
        return Some(FileRuleHit {
            rule_id: "antiforensics.history_cleared",
            title: "Shell command history cleared",
            category: "antiforensics",
            tactic: "TA0005 Defense Evasion",
            technique: "T1070.003",
            confidence: 75,
            detail: format!(
                "Shell history file {path} was {how}. A shell appends to its \
                 history or rewrites it atomically; truncating or deleting the \
                 live file is a hallmark of covering tracks."
            ),
        });
    }

    // T1546.004 — shell start-up file written by a non-package process.
    if is_shell_init(path)
        && matches!(change, FileChange::Write | FileChange::WriteTrunc)
        && !is_package_manager(writer_exe)
    {
        let writer = writer_exe.unwrap_or("an unattributed process");
        return Some(FileRuleHit {
            rule_id: "persistence.shell_init_modified",
            title: "Shell start-up file modified",
            category: "persistence",
            tactic: "TA0003 Persistence",
            technique: "T1546.004",
            confidence: 55,
            detail: format!(
                "Shell start-up file {path} was written by {writer}. Code added \
                 here runs on the next login or interactive shell; package \
                 managers are exempt, so this write is attacker-controllable \
                 persistence until reviewed."
            ),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_flags_map_to_change() {
        assert_eq!(change_from_open_flags(0o0), None); // O_RDONLY
        assert_eq!(change_from_open_flags(O_WRONLY), Some(FileChange::Write));
        assert_eq!(
            change_from_open_flags(O_WRONLY | O_TRUNC),
            Some(FileChange::WriteTrunc)
        );
        assert_eq!(
            change_from_open_flags(O_RDWR | O_TRUNC),
            Some(FileChange::WriteTrunc)
        );
        // O_RDONLY with a stray O_TRUNC bit still needs write intent.
        assert_eq!(change_from_open_flags(O_TRUNC), None);
    }

    #[test]
    fn history_truncate_and_unlink_fire() {
        for p in [
            "/home/mbl/.bash_history",
            "/root/.bash_history",
            "/home/u/.zsh_history",
        ] {
            assert_eq!(
                classify(p, FileChange::WriteTrunc, Some("/usr/bin/bash"))
                    .unwrap()
                    .rule_id,
                "antiforensics.history_cleared"
            );
            assert_eq!(
                classify(p, FileChange::Unlink, Some("/usr/bin/rm"))
                    .unwrap()
                    .rule_id,
                "antiforensics.history_cleared"
            );
        }
    }

    #[test]
    fn history_append_does_not_fire() {
        // The shell's own append (`>>`) is not a clearing.
        assert!(classify(
            "/home/mbl/.bash_history",
            FileChange::Write,
            Some("/usr/bin/bash")
        )
        .is_none());
    }

    #[test]
    fn shell_init_write_fires_for_non_package() {
        for p in [
            "/home/mbl/.bashrc",
            "/home/mbl/.profile",
            "/etc/profile",
            "/etc/profile.d/evil.sh",
            "/home/u/.zshrc",
        ] {
            let hit = classify(p, FileChange::Write, Some("/usr/bin/python3.10")).unwrap();
            assert_eq!(hit.rule_id, "persistence.shell_init_modified");
            assert_eq!(hit.technique, "T1546.004");
        }
    }

    #[test]
    fn package_manager_writing_shell_init_is_exempt() {
        for exe in [
            Some("/usr/bin/dpkg"),
            Some("/usr/bin/apt-get"),
            Some("/var/lib/dpkg/info/bash.postinst"),
        ] {
            assert!(classify("/etc/profile", FileChange::Write, exe).is_none());
            assert!(classify("/etc/bash.bashrc", FileChange::WriteTrunc, exe).is_none());
        }
    }

    #[test]
    fn unattributed_shell_init_write_is_reported() {
        // A write with no known writer is not exempt; report it.
        let hit = classify("/home/mbl/.bashrc", FileChange::Write, None).unwrap();
        assert_eq!(hit.rule_id, "persistence.shell_init_modified");
        assert!(hit.detail.contains("unattributed"));
    }

    #[test]
    fn unrelated_paths_are_silent() {
        assert!(classify(
            "/tmp/notes.txt",
            FileChange::WriteTrunc,
            Some("/usr/bin/vim")
        )
        .is_none());
        assert!(classify("/home/mbl/project/.gitignore", FileChange::Write, None).is_none());
        // A history read (no change) never reaches classify with a write kind.
        assert!(classify(
            "/home/mbl/.bash_history",
            FileChange::Write,
            Some("/usr/bin/grep")
        )
        .is_none());
    }

    #[test]
    fn parent_dir_edges() {
        assert_eq!(parent_dir("/etc/profile.d/x.sh"), "/etc/profile.d");
        assert_eq!(parent_dir("/x"), "/");
        assert_eq!(parent_dir("rel"), "");
    }
}
