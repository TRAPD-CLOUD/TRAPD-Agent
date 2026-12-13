//! Where a decoy may never be written.
//!
//! A deploy is a file write with the agent's rights at a path and with a
//! content the backend names. Two rules keep a compromised or misused control
//! plane from turning that into a way to run code or grant access on the host:
//!
//!   * nothing is written to a location the OS executes or trusts, and
//!   * an existing file is only ever appended to if it is a command history
//!     file, whose lines are shown to a reader and never interpreted.
//!
//! The backend applies the same rules before it signs a command
//! (`frontend/lib/api/commands/sign.ts`); that check fails fast, this one is
//! the control. The lists are the well-known Linux locations: defence in depth,
//! not a proof that no application loads a file from some other directory.
//!
//! The check is on the path as written. A symlinked parent is refused
//! separately when the parent directory is opened.

use std::path::{Component, Path};

/// Directories and files the OS reads as configuration that runs code or
/// grants access. Matched as the path itself or as a parent directory.
const TRUSTED_SYSTEM_PATHS: &[&str] = &[
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/anacrontab",
    "/var/spool/cron",
    "/var/spool/at",
    "/etc/systemd",
    "/usr/lib/systemd",
    "/lib/systemd",
    "/run/systemd",
    "/etc/init.d",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/zsh",
    "/etc/environment",
    "/etc/pam.d",
    "/etc/security",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/udev",
    "/etc/ssh",
    "/etc/modules-load.d",
    "/etc/modprobe.d",
    "/etc/xdg/autostart",
    "/etc/apt/apt.conf.d",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
];

/// Per-user files a shell or login reads on its own, in whatever directory.
const USER_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
    ".login",
    ".xinitrc",
    ".xsession",
    ".xprofile",
    ".pam_environment",
];

/// Files in `.ssh` that sshd or ssh trust or execute. Private keys are not here.
const SSH_TRUSTED_FILES: &[&str] = &[
    "authorized_keys",
    "authorized_keys2",
    "rc",
    "config",
    "environment",
];

/// Per-user directories whose files are started or loaded automatically.
const USER_AUTORUN_DIRS: &[&[&str]] = &[
    &[".config", "systemd"],
    &[".local", "share", "systemd"],
    &[".config", "autostart"],
    &[".config", "fish"],
];

/// The named components of a path, without root, `.` and empty segments.
fn names(path: &Path) -> Vec<&str> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect()
}

/// Whether the OS would execute or trust a file at this path. A decoy or
/// breadcrumb there would be a persistence mechanism, not bait.
pub fn is_os_trusted_path(path: &Path) -> bool {
    let parts = names(path);
    let Some(name) = parts.last().copied() else {
        return false;
    };

    let trusted_system = TRUSTED_SYSTEM_PATHS.iter().any(|trusted| {
        let prefix: Vec<&str> = trusted.split('/').filter(|s| !s.is_empty()).collect();
        parts.len() >= prefix.len() && parts[..prefix.len()] == prefix[..]
    });
    if trusted_system || USER_STARTUP_FILES.contains(&name) {
        return true;
    }
    if parts.len() >= 2 && parts[parts.len() - 2] == ".ssh" && SSH_TRUSTED_FILES.contains(&name) {
        return true;
    }
    // The file itself is the last part; an autorun directory has to be above it.
    let dirs = &parts[..parts.len() - 1];
    USER_AUTORUN_DIRS
        .iter()
        .any(|dir| dirs.windows(dir.len()).any(|window| window == *dir))
}

/// A command history file (`.bash_history`, `.zsh_history`,
/// `.python_history`, …): the only kind of existing file a breadcrumb may
/// append to.
pub fn is_history_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(stem) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_suffix("_history"))
    else {
        return false;
    };
    (1..=32).contains(&stem.len())
        && stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_the_os_executes_or_trusts_are_recognised() {
        for path in [
            "/etc/cron.d/backup",
            "/etc/crontab",
            "/var/spool/cron/crontabs/root",
            "/etc/systemd/system/x.service",
            "/etc/sudoers.d/admin",
            "/etc/ld.so.preload",
            "/etc/pam.d/sshd",
            "/etc/profile.d/x.sh",
            "/etc/ssh/sshd_config",
            "/root/.ssh/authorized_keys",
            "/home/alice/.ssh/authorized_keys2",
            "/home/alice/.ssh/rc",
            "/root/.ssh/config",
            "/root/.bashrc",
            "/home/alice/.profile",
            "/home/alice/.zshenv",
            "/home/alice/.bash_login",
            "/home/alice/.config/systemd/user/x.service",
            "/home/alice/.config/autostart/x.desktop",
            // Spelling variants of the same location.
            "//etc//cron.d/backup",
            "/etc/./cron.d/backup",
            "/root/.ssh//authorized_keys",
        ] {
            assert!(is_os_trusted_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn ordinary_bait_locations_are_not_trusted_locations() {
        for path in [
            "/root/.aws/credentials",
            "/var/www/app/.env",
            "/root/.kube/config",
            "/root/.ssh/id_rsa",
            "/root/.ssh/id_rsa.bak",
            "/var/backups/shadow.bak",
            "/root/.bash_history.bak",
            "/root/.config/app/token.jwt",
            "/etc/shadow.bak",
            "/etc/cron.daily.bak",
            "/opt/app/config/profile",
            "/home/alice/notes/.bashrc.txt",
            "/home/alice/.config/systemd",
        ] {
            assert!(!is_os_trusted_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn only_command_history_files_count_as_history() {
        for path in [
            "/root/.bash_history",
            "/home/alice/.zsh_history",
            "/home/alice/.python_history",
            "/home/alice/.node_repl_history",
        ] {
            assert!(is_history_file(Path::new(path)), "{path}");
        }
        for path in [
            "/home/alice/notes.txt",
            "/home/alice/.bash_history.bak",
            "/home/alice/bash_history",
            "/home/alice/.BASH_history",
            "/home/alice/._history",
            "/root/.ssh/authorized_keys",
        ] {
            assert!(!is_history_file(Path::new(path)), "{path}");
        }
    }
}
