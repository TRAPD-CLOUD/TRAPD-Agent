//! Process start time: the generation stamp that distinguishes a process from a later
//! one that reuses its PID.

/// Start time of `pid` in clock ticks since boot (field 22 of `/proc/<pid>/stat`).
///
/// The `comm` field can contain spaces and parentheses, so the fields after it
/// are located by scanning to the **last** `')'` rather than splitting on
/// whitespace from the left.
pub fn process_start_time(pid: i32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // Read bytes: `comm` is printed raw and may be any non-UTF-8 bytes
        // (prctl(PR_SET_NAME), exec basename). Everything after the last ')'
        // is ASCII, so only that tail is decoded.
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        parse_start_time_bytes(&stat)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if pid <= 0 {
            return None;
        }
        // SAFETY: the owned process handle is closed on all paths; all FILETIME
        // out-parameters point to initialized storage. No process mutation.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32);
            if handle.is_null() {
                return None;
            }
            let mut created = FILETIME::default();
            let mut exited = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
            CloseHandle(handle);
            (ok != 0)
                .then_some(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

/// [`parse_start_time`] over the raw bytes of `/proc/<pid>/stat`.
pub fn parse_start_time_bytes(stat: &[u8]) -> Option<u64> {
    let close = stat.iter().rposition(|b| *b == b')')?;
    let rest = std::str::from_utf8(&stat[close + 1..]).ok()?;
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Extract field 22 (`starttime`) from a `/proc/<pid>/stat` line.
pub fn parse_start_time(stat: &str) -> Option<u64> {
    // Fields: pid (comm) state ppid ... starttime is the 22nd overall, i.e. the
    // 20th after the closing paren of `comm`.
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?;
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}
