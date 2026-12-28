//! Process control by observed generation: kill, freeze and thaw a process
//! identified by PID *and* the start time the caller observed, so a PID reused
//! since the observation can never be hit. Policy decisions and auditing stay
//! with the caller (the agent's prevention engine).

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

/// `PF_KTHREAD` — the kernel's own flag marking a task as a kernel thread.
///
/// Using the flag rather than heuristics like "ppid == 2" is what makes this
/// reliable: a userspace process can be reparented, but only the kernel sets
/// this bit.
#[cfg(target_os = "linux")]
const PF_KTHREAD: u32 = 0x0020_0000;

/// Whether this task is a kernel thread, and therefore legitimately has no
/// executable image and no command line.
#[cfg(target_os = "linux")]
pub fn is_kernel_thread(stat: &procfs::process::Stat) -> bool {
    stat.flags & PF_KTHREAD != 0
}

/// Programs a host cannot be used or reached without. Killing one costs more
/// than any finding about it is worth.
#[cfg(target_os = "linux")]
const CRITICAL: &[&str] = &[
    "systemd",
    "init",
    "openrc-run",
    "dbus-daemon",
    "dbus-broker",
    "dbus-broker-launch",
    "sshd",
    "sshd-session",
    "dropbear",
    "sftp-server",
    "login",
    "agetty",
    "getty",
    "su",
    "sudo",
    "doas",
    "pkexec",
    "gdm-session-worker",
    "gdm-wayland-session",
    "gdm-x-session",
    "lxdm",
    "xdm",
    "greetd",
    "gdm",
    "gdm3",
    "sddm",
    "lightdm",
    "Xorg",
    "Xwayland",
    "gnome-shell",
    "gnome-session-binary",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "udevd",
    "NetworkManager",
    "wpa_supplicant",
    "polkitd",
    "auditd",
    "cron",
    "crond",
    "containerd",
    "dockerd",
    "crio",
    "kubelet",
    "conmon",
    "podman",
    "snapd",
    "runc",
    "crun",
    "trapd-agent",
];

/// Programs that bring files from elsewhere and read their own copy to compare.
/// If somebody spoils the source, they spoil the copy without being to blame.
#[cfg(target_os = "linux")]
const MIRRORS: &[&str] = &[
    "rsync",
    "rclone",
    "unison",
    "syncthing",
    "lsyncd",
    "csync2",
    "rdiff-backup",
    "restic",
    "borg",
    "duplicity",
    "nextcloud",
    "nextcloudcmd",
    "owncloud",
    "owncloudcmd",
    "dropbox",
    "insync",
    "zsync",
    "casync",
    "git",
];

/// Whether this program of the host is one of [`MIRRORS`] as installed on it.
#[cfg(target_os = "linux")]
pub fn is_mirror_program(path: &str, owner: u32, mode: u32) -> bool {
    MIRRORS.contains(&file_name(path)) && is_installed(path, owner, mode)
}

#[cfg(target_os = "linux")]
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// Whether `pid` runs a critical program of this host. The program file must be
/// the host's own (a container's `sshd` is not), belong to root and be writable
/// by nobody else, so a user cannot borrow the name. A process whose program
/// cannot be read counts as critical, one that is gone does too.
#[cfg(target_os = "linux")]
pub fn is_critical(pid: i32) -> bool {
    if pid <= 1 {
        return true;
    }
    if procfs::process::Process::new(pid)
        .and_then(|p| p.stat())
        .is_ok_and(|stat| is_kernel_thread(&stat))
    {
        return true;
    }
    if std::fs::metadata(format!("/proc/{pid}/exe")).is_err() {
        return true;
    }
    host_program(pid).is_some_and(|(path, owner, mode)| is_critical_program(&path, owner, mode))
}

/// The path of a program, from what `/proc/<pid>/exe` links to, if it is one that
/// [`is_critical_program`] or [`is_mirror_program`] can say yes to. For callers that
/// must not touch the file of any program: on a network or FUSE file system that
/// can take for ever.
#[cfg(target_os = "linux")]
pub fn notable_program(link: &std::path::Path) -> Option<String> {
    let path = link.to_string_lossy();
    let path = path.strip_suffix(" (deleted)").unwrap_or(&path);
    let named = is_critical_name(path) || MIRRORS.contains(&file_name(path));
    (named && is_system_path(path)).then(|| path.to_owned())
}

/// Path, owner and mode of the program `pid` runs, if it is one of the host's.
#[cfg(target_os = "linux")]
fn host_program(pid: i32) -> Option<(String, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let link = format!("/proc/{pid}/exe");
    let path = std::fs::read_link(&link).ok()?;
    let running = std::fs::metadata(&link).ok()?;
    let path = path.to_string_lossy();
    // Replaced by an update while running: the name still has to be right, the
    // file is no longer there to compare.
    let (path, replaced) = match path.strip_suffix(" (deleted)") {
        Some(path) => (path, true),
        None => (path.as_ref(), false),
    };
    let of_the_host = replaced
        || std::fs::metadata(path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (running.dev(), running.ino()));
    of_the_host.then(|| (path.to_owned(), running.uid(), running.mode()))
}

/// The same for a program of the host whose path, owner and mode are known.
#[cfg(target_os = "linux")]
pub fn is_critical_program(path: &str, owner: u32, mode: u32) -> bool {
    is_critical_name(path) && is_installed(path, owner, mode)
}

#[cfg(target_os = "linux")]
fn is_critical_name(path: &str) -> bool {
    let name = file_name(path);
    CRITICAL.contains(&name)
        || path.starts_with("/usr/lib/systemd/")
        || path.starts_with("/lib/systemd/")
        || name.starts_with("containerd-shim")
}

/// A file of root in a system directory, writable by nobody else.
#[cfg(target_os = "linux")]
fn is_installed(path: &str, owner: u32, mode: u32) -> bool {
    is_system_path(path) && owner == 0 && mode & 0o022 == 0
}

#[cfg(target_os = "linux")]
fn is_system_path(path: &str) -> bool {
    [
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/opt/",
        "/snap/",
        "/var/lib/snapd/snap/",
        "/nix/store/",
        "/gnu/store/",
    ]
    .iter()
    .any(|dir| path.starts_with(dir))
}

/// Whether `pid` is over and only waits to be collected, or is gone.
#[cfg(target_os = "linux")]
pub fn has_ended(pid: i32) -> bool {
    let stat = procfs::process::Process::new(pid).and_then(|p| p.stat());
    stat.map_or(true, |stat| matches!(stat.state, 'Z' | 'X'))
}

/// Whether `pid` belongs to a service of the host or is the first process of a
/// container. Stopping one of these stops what others rely on, so only a person
/// may do it. What cannot be read counts as one.
///
/// systemd names the unit in the control group. Without systemd a service is
/// known by its shape: it leads a session of its own, has no terminal and was
/// left to the init process.
#[cfg(target_os = "linux")]
pub fn is_service(pid: i32) -> bool {
    let read = |name: &str| std::fs::read_to_string(format!("/proc/{pid}/{name}")).ok();
    let (Some(groups), Some(status)) = (read("cgroup"), read("status")) else {
        return true;
    };
    let Ok(stat) = procfs::process::Process::new(pid).and_then(|p| p.stat()) else {
        return true;
    };
    let systemd = std::path::Path::new("/run/systemd/system").exists();
    match unit_of(&groups) {
        Unit::Service => return true,
        Unit::User => {}
        Unit::Unknown if systemd => return true,
        Unit::Unknown | Unit::Container => {
            // The last number is the process id as the container sees it.
            let ids = status.lines().find_map(|l| l.strip_prefix("NSpid:"));
            let ids: Vec<&str> = ids.unwrap_or_default().split_whitespace().collect();
            if ids.len() > 1 && ids.last() == Some(&"1") {
                return true;
            }
        }
    }
    !systemd && stat.ppid == 1 && stat.session == pid && stat.tty_nr == 0
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum Unit {
    /// A unit of the system manager, also of one inside a container.
    Service,
    /// Below the slice of a logged-in user.
    User,
    Container,
    Unknown,
}

/// What `/proc/<pid>/cgroup` says about the process.
#[cfg(target_os = "linux")]
fn unit_of(groups: &str) -> Unit {
    // The unified hierarchy, or the one systemd uses on cgroup v1.
    let path = |wanted: fn(&str) -> bool| {
        groups.lines().find_map(|line| {
            let mut fields = line.splitn(3, ':').skip(1);
            let (controllers, path) = (fields.next()?, fields.next()?);
            (wanted(controllers) && path != "/").then_some(path)
        })
    };
    let Some(path) = path(|c| c == "name=systemd").or_else(|| path(str::is_empty)) else {
        return Unit::Unknown;
    };
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let container = |part: &str| {
        let name = part.rsplit_once('.').map_or(part, |(name, _)| name);
        let id = name.rsplit('-').next().unwrap_or(name);
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
            || part.starts_with("lxc.payload")
            || part.starts_with("machine-")
    };
    // The innermost container and what it runs below that.
    let inside = parts.iter().rposition(|p| container(p));
    let own = &parts[inside.map_or(0, |at| at + 1)..];
    let of_user = own.first() == Some(&"user.slice");
    if !of_user
        && (own
            .iter()
            .any(|p| p.ends_with(".service") || *p == "init.scope")
            || inside.is_none() && own.first() == Some(&"system.slice"))
    {
        Unit::Service
    } else if of_user {
        Unit::User
    } else if inside.is_some() {
        Unit::Container
    } else {
        Unit::Unknown
    }
}

/// Control exactly the observed process generation. Unknown identity fails closed.
pub fn kill_observed(pid: i32, observed_start: Option<u64>) -> Result<()> {
    #[cfg(windows)]
    {
        crate::winproc::terminate(pid, observed_start)
    }
    #[cfg(target_os = "linux")]
    {
        signal_observed(pid, observed_start, libc::SIGKILL)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (pid, observed_start);
        anyhow::bail!("process control unsupported")
    }
}

pub fn freeze_observed(pid: i32, observed_start: Option<u64>) -> Result<()> {
    #[cfg(windows)]
    {
        crate::winproc::suspend(pid, observed_start)
    }
    #[cfg(target_os = "linux")]
    {
        signal_observed(pid, observed_start, libc::SIGSTOP)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (pid, observed_start);
        anyhow::bail!("process control unsupported")
    }
}

pub fn thaw_observed(pid: i32, observed_start: Option<u64>) -> Result<()> {
    #[cfg(windows)]
    {
        crate::winproc::resume(pid, observed_start)
    }
    #[cfg(target_os = "linux")]
    {
        signal_observed(pid, observed_start, libc::SIGCONT)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (pid, observed_start);
        anyhow::bail!("process control unsupported")
    }
}

#[cfg(target_os = "linux")]
fn signal_observed(pid: i32, observed_start: Option<u64>, signal: i32) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let expected = observed_start
        .filter(|t| *t > 0)
        .ok_or_else(|| anyhow::anyhow!("unknown observed identity for pid {pid}; refusing"))?;
    anyhow::ensure!(
        pid > 1 && pid != std::process::id() as i32,
        "unsafe target pid {pid}"
    );
    // Open the generation-stable kernel reference BEFORE the comparison. If
    // reuse occurs before opening the start check rejects it; after opening the
    // pidfd cannot address a replacement. Old kernels fail closed.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("pidfd_open");
    }
    // SAFETY: successful pidfd_open transferred one valid owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let stat = procfs::process::Process::new(pid)?.stat()?;
    anyhow::ensure!(
        !is_kernel_thread(&stat),
        "refusing to signal a kernel thread"
    );
    anyhow::ensure!(
        trapd_platform::procstart::canonical_start_time(stat.starttime) == Some(expected),
        "pid {pid} belongs to a different or unknown process; refusing"
    );
    // SAFETY: valid pidfd, signal, no siginfo and no flags.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error()).context("pidfd_send_signal");
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_thread_guard_uses_the_kernel_flag() {
        let mut stat = procfs::process::Process::myself().unwrap().stat().unwrap();
        assert!(!is_kernel_thread(&stat));
        stat.flags |= 0x0020_0000;
        assert!(is_kernel_thread(&stat));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observed_kill_rejects_unknown_and_stale_generations() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let start = trapd_platform::procstart::process_start_time(pid).unwrap();
        assert!(kill_observed(pid, None).is_err());
        assert!(kill_observed(pid, Some(start + 1)).is_err());
        assert!(
            child.try_wait().unwrap().is_none(),
            "unrelated generation must survive"
        );
        kill_observed(pid, Some(start)).expect("terminate exact generation using pidfd");
        assert!(!child.wait().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_service_is_known_by_its_control_group() {
        let id = "0123456789abcdef".repeat(4);
        let docker = format!("0::/system.slice/docker-{id}.scope");
        let inner = format!("{docker}/system.slice/nginx.service");
        let pod = format!("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-{id}.scope");
        let v1 = "5:memory:/x\n1:name=systemd:/system.slice/cron.service\n0::/";
        for (groups, unit) in [
            ("0::/system.slice/nginx.service", Unit::Service),
            (
                "0::/system.slice/system-getty.slice/getty@tty1.service",
                Unit::Service,
            ),
            ("0::/system.slice/run-1.scope", Unit::Service),
            ("0::/init.scope", Unit::Service),
            ("0::/custom.slice/app.service", Unit::Service),
            (v1, Unit::Service),
            (&inner, Unit::Service),
            ("0::/user.slice/user-1000.slice/session-3.scope", Unit::User),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope",
                Unit::User,
            ),
            (&docker, Unit::Container),
            (&pod, Unit::Container),
            (&format!("0::/docker/{id}"), Unit::Container),
            ("0::/", Unit::Unknown),
            ("", Unit::Unknown),
        ] {
            assert_eq!(unit_of(groups), unit, "{groups}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_cannot_be_read_is_never_stopped() {
        // Above the largest process id Linux gives out.
        assert!(is_critical(i32::MAX));
        assert!(is_service(i32::MAX));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_programs_with_such_a_name_are_worth_a_look() {
        for (link, notable) in [
            ("/usr/sbin/sshd", true),
            ("/usr/sbin/sshd (deleted)", true),
            ("/usr/bin/rsync", true),
            ("/usr/lib/systemd/systemd-logind", true),
            ("/usr/bin/python3", false),
            ("/home/a/sshd", false),
        ] {
            let found = notable_program(std::path::Path::new(link));
            assert_eq!(found.is_some(), notable, "{link}");
            assert!(found.is_none_or(|path| link.starts_with(&path)));
        }
    }

    #[test]
    fn a_critical_program_is_known_by_its_file_not_by_its_name() {
        assert!(is_critical(1) && is_critical(0) && is_critical(-1));
        assert!(!is_critical(std::process::id() as i32));
        for path in ["/usr/sbin/sshd", "/usr/lib/systemd/systemd-journald"] {
            assert!(is_critical_program(path, 0, 0o100755));
            assert!(!is_critical_program(path, 1000, 0o100755), "not of root");
            assert!(!is_critical_program(path, 0, 0o100777), "anyone writes it");
        }
        for path in ["/home/a/sshd", "/tmp/systemd", "/usr/bin/python3"] {
            assert!(!is_critical_program(path, 0, 0o100755), "{path}");
        }
        // Anyone can name a file sshd.
        let dir = std::env::temp_dir().join(format!("trapd-critical-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let fake = dir.join("sshd");
        // A shell that waits for input. Not `sleep`: where that is one program
        // with the other tools, it does nothing under another name.
        std::fs::copy("/bin/sh", &fake).unwrap();
        // Another test that forks while the copy is open for writing holds that
        // descriptor until its exec; the kernel refuses to run the file so long.
        let mut attempts = 0;
        let mut child = loop {
            attempts += 1;
            match std::process::Command::new(&fake)
                .args(["-c", "read line"])
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                Ok(child) => break child,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 100 => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        let critical = is_critical(child.id() as i32);
        let ended = child.try_wait().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(ended, None);
        assert!(!critical);
    }
}
