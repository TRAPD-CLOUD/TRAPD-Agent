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
}
