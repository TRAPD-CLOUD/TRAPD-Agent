//! Process start time: the generation stamp that distinguishes a process from a later
//! one that reuses its PID.

use std::sync::OnceLock;

/// The time namespace this process reads `/proc` from.
///
/// The kernel adds the boot-time offset of the *reader's* time namespace to the
/// start time it prints in `/proc/<pid>/stat`, while eBPF reads the plain host
/// value. Without a correction the two sources of an agent in such a namespace
/// name the same process differently, and its keys match those of no other
/// agent run on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeNamespace {
    /// `/proc` shows host values: the initial namespace, a namespace without a
    /// boot-time offset, or a kernel without time namespaces.
    Host,
    /// `/proc` shows host values plus this many nanoseconds.
    Offset(i64),
    /// The offset cannot be determined, so no `/proc` start time is reported.
    Unknown,
}

/// The initial time namespace has a fixed inode (`PROC_TIME_INIT_INO`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const INITIAL_TIME_NAMESPACE: &str = "time:[4026531834]";

/// Decide from what the kernel says about this process: the targets of
/// `/proc/self/ns/time` and `ns/time_for_children`, and the content of
/// `/proc/self/timens_offsets`. `own` is `None` only when the kernel has no
/// such link. The offsets file describes the namespace of *children*, so it
/// counts for this process only while both links name the same namespace.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn classify(own: Option<&str>, for_children: Option<&str>, offsets: Option<&str>) -> TimeNamespace {
    let Some(own) = own else {
        return TimeNamespace::Host;
    };
    if own == INITIAL_TIME_NAMESPACE {
        return TimeNamespace::Host;
    }
    if for_children != Some(own) {
        return TimeNamespace::Unknown;
    }
    match offsets.and_then(boottime_offset_ns) {
        Some(0) => TimeNamespace::Host,
        Some(ns) => TimeNamespace::Offset(ns),
        None => TimeNamespace::Unknown,
    }
}

/// The `boottime <seconds> <nanoseconds>` line of `timens_offsets`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn boottime_offset_ns(offsets: &str) -> Option<i64> {
    let mut fields = offsets
        .lines()
        .map(str::split_whitespace)
        .find_map(|mut l| (l.next() == Some("boottime")).then_some(l))?;
    let secs: i64 = fields.next()?.parse().ok()?;
    let nanos: i64 = fields.next()?.parse().ok()?;
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// The host value behind a start time read in namespace `ns`. The kernel rounds
/// down after adding the offset; that can be undone exactly only for an offset
/// of whole ticks. Any other offset leaves two candidates, hence `None`.
fn host_ticks(ticks: u64, ns: TimeNamespace, ticks_per_second: Option<u64>) -> Option<u64> {
    let offset = match ns {
        TimeNamespace::Host => return Some(ticks),
        TimeNamespace::Offset(ns) => i128::from(ns) * i128::from(ticks_per_second?),
        TimeNamespace::Unknown => return None,
    };
    if offset % 1_000_000_000 != 0 {
        return None;
    }
    u64::try_from(i128::from(ticks) - offset / 1_000_000_000).ok()
}

/// The time namespace of this process, determined once: the agent never
/// changes it while running.
pub fn time_namespace() -> TimeNamespace {
    static NAMESPACE: OnceLock<TimeNamespace> = OnceLock::new();
    *NAMESPACE.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            let link = |name: &str| std::fs::read_link(format!("/proc/self/ns/{name}"));
            let own = match link("time") {
                Ok(target) => Some(target.to_string_lossy().into_owned()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return TimeNamespace::Unknown,
            };
            let for_children = link("time_for_children")
                .ok()
                .map(|target| target.to_string_lossy().into_owned());
            let offsets = std::fs::read_to_string("/proc/self/timens_offsets").ok();
            classify(own.as_deref(), for_children.as_deref(), offsets.as_deref())
        }
        #[cfg(not(target_os = "linux"))]
        TimeNamespace::Host
    })
}

/// Units per second of [`process_start_time`]: the host's `USER_HZ` on Linux,
/// never an assumed 100; 100 ns intervals on Windows. `None` when the system
/// does not say.
pub fn start_time_units_per_second() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysconf takes no pointers and queries a constant property.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        u64::try_from(hz).ok().filter(|hz| *hz > 0)
    }
    #[cfg(windows)]
    {
        Some(10_000_000)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// The canonical start time for a raw field 22 of `/proc/<pid>/stat` that this
/// process read. Every reader of that field goes through here.
pub fn canonical_start_time(raw_ticks: u64) -> Option<u64> {
    host_ticks(raw_ticks, time_namespace(), start_time_units_per_second())
}

/// Start time of `pid` in the host's clock ticks since boot (field 22 of
/// `/proc/<pid>/stat`, see [`canonical_start_time`]), or its creation FILETIME
/// on Windows.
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
        parse_start_time_bytes(&stat).and_then(canonical_start_time)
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

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: &str = "time:[4026532355]";
    const HZ: Option<u64> = Some(100);

    fn offsets(boottime: &str) -> String {
        format!("monotonic           7         0\nboottime   {boottime}\n")
    }

    #[test]
    fn a_kernel_without_time_namespaces_shows_host_values() {
        assert_eq!(classify(None, None, None), TimeNamespace::Host);
    }

    #[test]
    fn the_initial_namespace_is_recognised_without_the_offsets_file() {
        assert_eq!(
            classify(Some(INITIAL_TIME_NAMESPACE), None, None),
            TimeNamespace::Host
        );
        // Children are set to go elsewhere; this process still reads host values.
        assert_eq!(
            classify(
                Some(INITIAL_TIME_NAMESPACE),
                Some(OTHER),
                Some(&offsets("100000 0"))
            ),
            TimeNamespace::Host
        );
    }

    #[test]
    fn the_boottime_offset_decides_not_the_monotonic_one() {
        let of = |line: &str| classify(Some(OTHER), Some(OTHER), Some(&offsets(line)));
        assert_eq!(of("0 0"), TimeNamespace::Host);
        assert_eq!(of("100000 0"), TimeNamespace::Offset(100_000_000_000_000));
        // The kernel prints a negative offset with a positive nanosecond part.
        assert_eq!(of("-2 500000000"), TimeNamespace::Offset(-1_500_000_000));
    }

    #[test]
    fn an_undeterminable_offset_is_unknown_and_reports_no_start_time() {
        let good = offsets("100000 0");
        for (children, content) in [
            // The offsets describe another namespace than the reader's.
            (Some("time:[4026532999]"), Some(good.as_str())),
            (None, Some(good.as_str())),
            (Some(OTHER), None),
            (Some(OTHER), Some("")),
            (Some(OTHER), Some("monotonic 0 0\n")),
            (Some(OTHER), Some("boottime x 0\n")),
            (Some(OTHER), Some("boottime 5\n")),
            (Some(OTHER), Some("boottime 9223372036854775807 0\n")),
        ] {
            let ns = classify(Some(OTHER), children, content);
            assert_eq!(ns, TimeNamespace::Unknown, "{children:?} {content:?}");
            assert_eq!(host_ticks(5, ns, HZ), None);
        }
    }

    #[test]
    fn the_offset_is_removed_from_what_proc_shows() {
        // TRAPD#667 probe 1: 10020794 inside the namespace, 20794 on the host.
        let ns = TimeNamespace::Offset(100_000_000_000_000);
        assert_eq!(host_ticks(10_020_794, ns, HZ), Some(20_794));
        assert_eq!(
            host_ticks(20_644, TimeNamespace::Offset(-1_500_000_000), HZ),
            Some(20_794)
        );
        assert_eq!(host_ticks(20_794, TimeNamespace::Host, None), Some(20_794));
    }

    #[test]
    fn an_offset_that_cannot_be_undone_exactly_is_not_guessed() {
        // Half a tick: the rounded value fits two host ticks.
        assert_eq!(host_ticks(10, TimeNamespace::Offset(5_000_000), HZ), None);
        // Before boot: not a value this namespace can show.
        assert_eq!(
            host_ticks(10, TimeNamespace::Offset(1_000_000_000), HZ),
            None
        );
        assert_eq!(
            host_ticks(10_020_794, TimeNamespace::Offset(1_000_000_000), None),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_unit_is_what_the_system_reports() {
        // AT_CLKTCK of the auxiliary vector: the kernel's own statement.
        const AT_CLKTCK: u64 = 17;
        let auxv = std::fs::read("/proc/self/auxv").unwrap();
        let words: Vec<u64> = auxv
            .chunks_exact(8) // both supported architectures are 64-bit
            .map(|w| u64::from_ne_bytes(w.try_into().unwrap()))
            .collect();
        let reported = words
            .chunks_exact(2)
            .find(|entry| entry[0] == AT_CLKTCK)
            .map(|entry| entry[1]);
        assert!(reported.is_some());
        assert_eq!(start_time_units_per_second(), reported);
    }
}
