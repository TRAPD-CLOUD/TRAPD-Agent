//! Process start time: the generation stamp that distinguishes a process from a later
//! one that reuses its PID.

use std::sync::OnceLock;

/// The time namespace this process reads `/proc` from.
///
/// Newer kernels add the boot-time offset of the *reader's* time namespace to
/// the start time they print in `/proc/<pid>/stat`, while eBPF reads the plain
/// host value. Older ones have time namespaces but print the host value (seen on
/// 5.10 and EL 8's 4.18), so whether it is added is measured, not assumed. Without a correction the two sources of an agent in such a namespace
/// name the same process differently, and its keys match those of no other
/// agent run on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeNamespace {
    /// `/proc` shows host values: the initial namespace, a namespace without a
    /// boot-time offset, or a kernel that does not add it.
    Host,
    /// `/proc` shows host values plus this many clock ticks.
    Offset(i64),
    /// The offset cannot be determined or not be undone exactly, so no `/proc`
    /// start time is reported.
    Unknown,
}

/// The initial time namespace has a fixed inode (`PROC_TIME_INIT_INO`).
const INITIAL_TIME_NAMESPACE: &str = "time:[4026531834]";

/// Decide from what the kernel says about this process: the targets of
/// `/proc/self/ns/time` and `ns/time_for_children`, and the content of
/// `/proc/self/timens_offsets`. `own` is `None` only when the kernel has no
/// such link. The offsets file describes the namespace of *children*, so it
/// counts for this process only while both links name the same namespace.
///
/// `adds_offset` tells whether this kernel adds a given offset (in ns) to the
/// start times it prints; it is asked only when there is one. `None`: not known.
///
/// The kernel rounds a start time down to a tick after adding the offset. Only
/// an offset of whole ticks can be taken out again exactly; any other leaves two
/// candidates and is [`TimeNamespace::Unknown`].
pub fn resolve_time_namespace(
    own: Option<&str>,
    for_children: Option<&str>,
    offsets: Option<&str>,
    ticks_per_second: Option<u64>,
    adds_offset: impl FnOnce(i64) -> Option<bool>,
) -> TimeNamespace {
    let Some(own) = own else {
        return TimeNamespace::Host;
    };
    if own == INITIAL_TIME_NAMESPACE {
        return TimeNamespace::Host;
    }
    if for_children != Some(own) {
        return TimeNamespace::Unknown;
    }
    match offsets.and_then(|o| offset_ns(o, "boottime")) {
        Some(0) => TimeNamespace::Host,
        Some(ns) => match adds_offset(ns) {
            Some(false) => TimeNamespace::Host,
            Some(true) => ticks_per_second
                .and_then(|hz| whole_ticks(ns, hz))
                .map_or(TimeNamespace::Unknown, TimeNamespace::Offset),
            None => TimeNamespace::Unknown,
        },
        None => TimeNamespace::Unknown,
    }
}

/// Whether `/proc` showed `shown` ticks for a task started between `before` and
/// `after` (boot-time clock of this namespace, in ns) with the namespace's
/// offset added. `None` when both or neither reading fits.
#[cfg(any(target_os = "linux", test))]
fn offset_is_added(shown: u64, before: i64, after: i64, offset: i64, hz: u64) -> Option<bool> {
    let ticks = |ns: i128| (ns * i128::from(hz)).div_euclid(1_000_000_000);
    let fits = |offset: i64| {
        let (from, to) = (i128::from(before), i128::from(after));
        let offset = i128::from(offset);
        (ticks(from - offset)..=ticks(to - offset)).contains(&i128::from(shown))
    };
    match (fits(0), fits(offset)) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// Measure [`offset_is_added`] with a thread started for it. An offset of a few
/// ticks can be smaller than the time that takes, hence the repetitions.
#[cfg(target_os = "linux")]
fn kernel_adds_offset(offset: i64) -> Option<bool> {
    let hz = start_time_units_per_second()?;
    (0..5).find_map(|_| {
        let before = boottime_ns()?;
        let stat = std::thread::Builder::new()
            .spawn(|| std::fs::read("/proc/thread-self/stat").ok())
            .ok()?;
        let after = boottime_ns()?;
        let shown = parse_start_time_bytes(&stat.join().ok()??)?;
        offset_is_added(shown, before, after, offset, hz)
    })
}

#[cfg(target_os = "linux")]
fn boottime_ns() -> Option<i64> {
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    i64::try_from(i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)).ok()
}

fn whole_ticks(ns: i64, ticks_per_second: u64) -> Option<i64> {
    let scaled = i128::from(ns) * i128::from(ticks_per_second);
    (scaled % 1_000_000_000 == 0)
        .then(|| i64::try_from(scaled / 1_000_000_000).ok())
        .flatten()
}

/// The `<clock> <seconds> <nanoseconds>` line of `timens_offsets`.
fn offset_ns(offsets: &str, clock: &str) -> Option<i64> {
    let mut fields = offsets
        .lines()
        .map(str::split_whitespace)
        .find_map(|mut l| (l.next() == Some(clock)).then_some(l))?;
    let secs: i64 = fields.next()?.parse().ok()?;
    let nanos: i64 = fields.next()?.parse().ok()?;
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// What this process reads on `CLOCK_MONOTONIC` when `bpf_ktime_get_ns()`, which
/// knows no time namespace, says `kernel_ns`. `None` when the offset is not known.
#[cfg(target_os = "linux")]
pub fn own_monotonic_ns(kernel_ns: u64) -> Option<u64> {
    static OFFSET: OnceLock<Option<i64>> = OnceLock::new();
    let offset = OFFSET.get_or_init(|| {
        let link = |name: &str| {
            std::fs::read_link(format!("/proc/self/ns/{name}"))
                .map(|target| target.to_string_lossy().into_owned())
        };
        let own = match link("time") {
            Ok(own) => Some(own),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        monotonic_offset_ns(
            own.as_deref(),
            link("time_for_children").ok().as_deref(),
            std::fs::read_to_string("/proc/self/timens_offsets")
                .ok()
                .as_deref(),
        )
    });
    u64::try_from(i128::from(kernel_ns) + i128::from((*offset)?)).ok()
}

/// Arguments as for [`resolve_time_namespace`].
#[cfg(any(target_os = "linux", test))]
fn monotonic_offset_ns(
    own: Option<&str>,
    for_children: Option<&str>,
    offsets: Option<&str>,
) -> Option<i64> {
    match own {
        None | Some(INITIAL_TIME_NAMESPACE) => Some(0),
        Some(own) if for_children == Some(own) => offset_ns(offsets?, "monotonic"),
        Some(_) => None,
    }
}

/// The host value behind a start time read in namespace `ns`.
fn host_ticks(ticks: u64, ns: TimeNamespace) -> Option<u64> {
    match ns {
        TimeNamespace::Host => Some(ticks),
        TimeNamespace::Offset(offset) => u64::try_from(i128::from(ticks) - i128::from(offset)).ok(),
        TimeNamespace::Unknown => None,
    }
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
            resolve_time_namespace(
                own.as_deref(),
                for_children.as_deref(),
                offsets.as_deref(),
                start_time_units_per_second(),
                kernel_adds_offset,
            )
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
    host_ticks(raw_ticks, time_namespace())
}

/// Field 22 of `/proc/<pid>/stat` as this process reads it, for telling only
/// whether a PID changed owner between two reads. Not a start time to emit or
/// to compare with another source: see [`canonical_start_time`].
#[cfg(target_os = "linux")]
pub fn raw_start_time(pid: i32) -> Option<u64> {
    // Read bytes: `comm` is printed raw and may be any non-UTF-8 bytes
    // (prctl(PR_SET_NAME), exec basename). Everything after the last ')'
    // is ASCII, so only that tail is decoded.
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_start_time_bytes(&stat)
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
        raw_start_time(pid).and_then(canonical_start_time)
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

    fn added(_: i64) -> Option<bool> {
        Some(true)
    }

    fn never(_: i64) -> Option<bool> {
        panic!("nothing to measure")
    }

    fn offsets(boottime: &str) -> String {
        format!("monotonic           7         0\nboottime   {boottime}\n")
    }

    #[test]
    fn the_monotonic_offset_is_the_one_of_the_own_namespace() {
        let offsets = Some("monotonic -5 250000000\nboottime 7 0\n");
        let (host, other) = (INITIAL_TIME_NAMESPACE, "time:[4026532000]");
        let of = |own, children| monotonic_offset_ns(own, children, offsets);
        assert_eq!(of(None, None), Some(0));
        assert_eq!(of(Some(host), Some(other)), Some(0));
        assert_eq!(of(Some(other), Some(other)), Some(-4_750_000_000));
        assert_eq!(of(Some(other), Some(host)), None);
        assert_eq!(monotonic_offset_ns(Some(other), Some(other), None), None);
    }

    #[test]
    fn a_kernel_without_time_namespaces_shows_host_values() {
        assert_eq!(
            resolve_time_namespace(None, None, None, None, never),
            TimeNamespace::Host
        );
    }

    #[test]
    fn the_initial_namespace_is_recognised_without_the_offsets_file() {
        assert_eq!(
            resolve_time_namespace(Some(INITIAL_TIME_NAMESPACE), None, None, HZ, never),
            TimeNamespace::Host
        );
        // Children are set to go elsewhere; this process still reads host values.
        assert_eq!(
            resolve_time_namespace(
                Some(INITIAL_TIME_NAMESPACE),
                Some(OTHER),
                Some(&offsets("100000 0")),
                HZ,
                added
            ),
            TimeNamespace::Host
        );
    }

    #[test]
    fn the_boottime_offset_decides_not_the_monotonic_one() {
        let of = |line: &str| {
            resolve_time_namespace(Some(OTHER), Some(OTHER), Some(&offsets(line)), HZ, added)
        };
        assert_eq!(of("0 0"), TimeNamespace::Host);
        assert_eq!(of("100000 0"), TimeNamespace::Offset(10_000_000));
        // The kernel prints a negative offset with a positive nanosecond part.
        assert_eq!(of("-2 500000000"), TimeNamespace::Offset(-150));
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
            let ns = resolve_time_namespace(Some(OTHER), children, content, HZ, added);
            assert_eq!(ns, TimeNamespace::Unknown, "{children:?} {content:?}");
            assert_eq!(host_ticks(5, ns), None);
        }
    }

    #[test]
    fn the_offset_is_removed_from_what_proc_shows() {
        // TRAPD#667 probe 1: 10020794 inside the namespace, 20794 on the host.
        let ns = TimeNamespace::Offset(10_000_000);
        assert_eq!(host_ticks(10_020_794, ns), Some(20_794));
        assert_eq!(
            host_ticks(20_644, TimeNamespace::Offset(-150)),
            Some(20_794)
        );
        assert_eq!(host_ticks(20_794, TimeNamespace::Host), Some(20_794));
    }

    #[test]
    fn an_offset_that_cannot_be_undone_exactly_is_not_guessed() {
        let of = |line: &str, hz| {
            resolve_time_namespace(Some(OTHER), Some(OTHER), Some(&offsets(line)), hz, added)
        };
        // Half a tick: the rounded value fits two host ticks.
        assert_eq!(of("5 5000000", HZ), TimeNamespace::Unknown);
        assert_eq!(of("5 10000000", HZ), TimeNamespace::Offset(501));
        // An unknown tick length says nothing about the offset in ticks.
        assert_eq!(of("5 0", None), TimeNamespace::Unknown);
        assert_eq!(of("0 0", None), TimeNamespace::Host);
        // Before boot: not a value this namespace can show.
        assert_eq!(host_ticks(10, TimeNamespace::Offset(100)), None);
    }

    #[test]
    fn a_kernel_that_does_not_add_the_offset_shows_host_values() {
        let with = |line: &str, adds| {
            resolve_time_namespace(Some(OTHER), Some(OTHER), Some(&offsets(line)), HZ, |_| adds)
        };
        assert_eq!(with("100000 0", Some(false)), TimeNamespace::Host);
        // Nothing was added, so nothing was rounded either.
        assert_eq!(with("100000 5", Some(false)), TimeNamespace::Host);
        assert_eq!(with("100000 0", None), TimeNamespace::Unknown);
    }

    #[test]
    fn the_shown_start_time_tells_whether_the_offset_was_added() {
        const S: i64 = 1_000_000_000;
        let offset = 100_000 * S;
        // Debian 11, kernel 5.10: 65532 ticks at 655.33 s of host uptime.
        let (before, after) = (offset + 655_320_000_000, offset + 655_330_000_000);
        assert_eq!(
            offset_is_added(65_532, before, after, offset, 100),
            Some(false)
        );
        assert_eq!(
            offset_is_added(10_065_532, before, after, offset, 100),
            Some(true)
        );
        // Neither reading fits.
        assert_eq!(offset_is_added(1, before, after, offset, 100), None);
        // Both fit: the measurement took longer than the offset.
        assert_eq!(offset_is_added(501, 5 * S, 6 * S, S / 100, 100), None);
        // A clock set back.
        assert_eq!(offset_is_added(500, 5 * S, 5 * S, -2 * S, 100), Some(true));
        assert_eq!(offset_is_added(700, 5 * S, 5 * S, -2 * S, 100), Some(false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_thread_shows_the_boot_time_clock_of_this_namespace() {
        // Outside a time namespace nothing is added, which reads like an offset
        // that was: the measurement itself has to work on the running kernel.
        if time_namespace() == TimeNamespace::Host {
            assert_eq!(kernel_adds_offset(3_600_000_000_000), Some(true));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_unit_is_what_the_system_reports() {
        // AT_CLKTCK of the auxiliary vector: the kernel's own statement.
        const AT_CLKTCK: u64 = 17;
        let auxv = std::fs::read("/proc/self/auxv").unwrap();
        let words: Vec<u64> = auxv
            .as_chunks::<8>() // both supported architectures are 64-bit
            .0
            .iter()
            .map(|w| u64::from_ne_bytes(*w))
            .collect();
        let reported = words
            .as_chunks::<2>()
            .0
            .iter()
            .find(|entry| entry[0] == AT_CLKTCK)
            .map(|entry| entry[1]);
        assert!(reported.is_some());
        assert_eq!(start_time_units_per_second(), reported);
    }
}
