//! Periodic process-memory sweep for code injection — the Windows counterpart
//! of the Linux `/proc/<pid>/maps` scanner.
//!
//! Every interval, each process's address space is walked with `VirtualQueryEx`
//! and its executable, non-image regions are classified by the shared rules
//! ([`crate::collectors::win_mem_rules`]): RWX private/mapped memory, and PE
//! images sitting in memory a process allocated itself (reflective injection).
//! Only region metadata and the first KiB of candidate regions are read.
//! The sweep also compares the AMSI/ETW entry points of processes that loaded
//! `amsi.dll` with the files on disk ([`crate::collectors::win_api_check`]).
//!
//! Between sweeps a single process is scanned the same way when another
//! collector asks for it ([`crate::collectors::win_scan_trigger`]).
//!
//! Findings are first-class detections carrying the pid in `evidence`, so the
//! response engine can act on them exactly as it does for Linux.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, RwLock};

use anyhow::Result;
use async_trait::async_trait;
use sysinfo::{ProcessRefreshKind, System, UpdateKind};
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, Duration};
use tracing::info;

use crate::collectors::etw_map::{device_to_dos, DeviceMap};
use crate::collectors::mem_finding::{
    finding_to_detection, windows_context_dedup_key, MemFindingKey,
};
use crate::collectors::mem_reported::{self, Report, Reported};
use crate::collectors::win_api_check::{self as check, Checker, Limits, Mapped, Subject};
use crate::collectors::win_api_integrity::{self as api, HookTrust, TrustRoots};
use crate::collectors::win_mem_rules::{classify, is_jit_module, is_jit_process, RegionContext};
use crate::collectors::win_scan_trigger::{self as trigger, ScanRequest};
use crate::collectors::Collector;
use crate::config::AgentConfig;
use crate::prevention::winproc;
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, Severity};

/// Upper bound on candidate regions inspected per process per sweep.
const MAX_REGIONS_PER_PROCESS: usize = 256;
const MAX_TRACKED_FINDINGS: usize = 8192;
const MAX_SWEEP_FINDINGS: usize = 256;
type SweepFindings = Vec<(Severity, crate::schema::DetectionData)>;
type LiveGenerations = HashSet<(i32, u64)>;

pub struct MemScanCollector {
    cfg: Arc<RwLock<AgentConfig>>,
    state: ScanState,
}

/// What one scan hands to the next.
#[derive(Clone)]
struct ScanState {
    /// Already-reported generation/rule/region findings, so a standing condition is
    /// reported once rather than every interval.
    seen: HashSet<MemFindingKey>,
    /// The part of it that outlives a restart. `None` until the first run.
    reported: Option<Reported>,
    /// Digest of the settings on findings, for `reported`.
    policy: String,
    /// AMSI/ETW entry points: expected bytes, reported patches, counters.
    api: Checker,
    roots: TrustRoots,
}

impl MemScanCollector {
    pub fn new(cfg: Arc<RwLock<AgentConfig>>) -> Self {
        Self {
            cfg,
            state: ScanState::new(trust_roots()),
        }
    }
}

impl ScanState {
    fn new(roots: TrustRoots) -> Self {
        Self {
            seen: HashSet::new(),
            reported: None,
            policy: String::new(),
            api: Checker::default(),
            roots,
        }
    }
}

/// Module files larger than this are not compared.
const MAX_MODULE_BYTES: u64 = 64 * 1024 * 1024;
/// Module files kept in memory for the duration of one scan.
const MAX_KEPT_BYTES: usize = 32 * 1024 * 1024;
/// Time for the entry points of one process, and for walking its memory. Both
/// are far above what an ordinary process needs; they bound what a process can
/// cost that is built to be expensive.
const PROCESS_TIME: Duration = Duration::from_secs(2);
/// Time after which a sweep no longer compares `amsi.dll` and `ntdll.dll`
/// copies from outside the system directories.
const SWEEP_TIME: Duration = Duration::from_secs(10);

/// Where hooks of other security products may lead: the operator's list and
/// the program directories of this host.
fn trust_roots() -> TrustRoots {
    let raw = std::env::var(api::HOOK_ALLOW_ENV).ok();
    let allow = api::parse_hook_allow(raw.as_deref());
    let given = raw
        .as_deref()
        .map_or(0, |r| r.split(';').filter(|e| !e.trim().is_empty()).count());
    if given > allow.len() {
        tracing::warn!(
            env = api::HOOK_ALLOW_ENV,
            rejected = given - allow.len(),
            "ignored hook allowlist entries (must be absolute directories with at least two levels, not under \\Windows)"
        );
    }
    if !allow.is_empty() {
        tracing::info!(env = api::HOOK_ALLOW_ENV, prefixes = ?allow, "AMSI/ETW hook allowlist active");
    }
    let env = |name: &str| std::env::var(name).ok();
    TrustRoots::new(
        allow,
        &[
            env("ProgramFiles"),
            env("ProgramFiles(x86)"),
            env("ProgramData").map(|p| format!(r"{p}\Microsoft\Windows Defender\Platform")),
        ],
        env("SystemRoot"),
    )
}

/// One process, read through one handle.
struct LiveProcess<'a> {
    reader: winproc::ProcessReader,
    devices: &'a DeviceMap,
}

impl check::Target for LiveProcess<'_> {
    fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.reader.read(address, len)
    }

    fn image_at(&self, address: u64) -> Option<Mapped> {
        let image = self.reader.image_at(address)?;
        Some(Mapped {
            path: device_to_dos(&image.device_path, self.devices),
            base: image.base,
        })
    }
}

/// Files and trust answers of one scan. Each file is read and its signature
/// verified once per scan: with a product that hooks every process, a sweep
/// asks for the same module again and again.
struct Disk<'a> {
    roots: &'a TrustRoots,
    /// Start of the scan these answers belong to.
    started: std::time::Instant,
    files: RefCell<HashMap<String, Rc<Vec<u8>>>>,
    signed: RefCell<HashMap<String, bool>>,
}

impl<'a> Disk<'a> {
    fn new(roots: &'a TrustRoots) -> Self {
        Self {
            roots,
            started: std::time::Instant::now(),
            files: RefCell::default(),
            signed: RefCell::default(),
        }
    }
}

impl check::Files for Disk<'_> {
    fn read(&self, path: &str) -> Option<Rc<Vec<u8>>> {
        let mut files = self.files.borrow_mut();
        let key = path.to_ascii_lowercase();
        if let Some(known) = files.get(&key) {
            return Some(known.clone());
        }
        let bytes =
            crate::paths::bounded_regular_bytes(std::path::Path::new(path), MAX_MODULE_BYTES)
                .ok()?;
        let bytes = Rc::new(bytes);
        let kept: usize = files.values().map(|f| f.len()).sum();
        if kept + bytes.len() <= MAX_KEPT_BYTES {
            files.insert(key, bytes.clone());
        }
        Some(bytes)
    }

    fn trust(&self, path: &str, intact: Option<bool>) -> HookTrust {
        api::hook_trust(path, intact, self.roots, &module_write_locked, &|p| {
            *self
                .signed
                .borrow_mut()
                .entry(p.to_ascii_lowercase())
                .or_insert_with(|| super::sweeper_identity::signed_and_protected(p))
        })
    }

    fn is_system(&self, path: &str) -> bool {
        api::is_system_module(path, &self.roots.windows)
    }

    fn changed_at(&self, path: &str) -> Option<u64> {
        file_changed_at(std::path::Path::new(path))
    }

    fn booted_at(&self) -> u64 {
        let up = crate::selfprotect::posture::clock::monotonic_ms();
        filetime(std::time::SystemTime::now()).saturating_sub(up.saturating_mul(10_000))
    }
}

/// As FILETIME, the unit of process start times.
fn filetime(t: std::time::SystemTime) -> u64 {
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    let since = t
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        / 100;
    UNIX_EPOCH.saturating_add(u64::try_from(since).unwrap_or(u64::MAX))
}

/// Latest of creation, write and change time (FILETIME). An update links a
/// file that is much older into place; only the change time shows when.
fn file_changed_at(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    };
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: `file` keeps the handle open during the call; the out-struct is
    // plain data of the size given.
    let info = unsafe {
        let mut info: FILE_BASIC_INFO = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(
            file.as_raw_handle() as _,
            FileBasicInfo,
            (&mut info as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        );
        (ok != 0).then_some(info)
    }?;
    // A file system without a change time reports 0: then nothing is known.
    let changed = u64::try_from(info.ChangeTime).ok().filter(|t| *t > 0)?;
    [info.CreationTime, info.LastWriteTime]
        .into_iter()
        .filter_map(|t| u64::try_from(t).ok())
        .chain([changed])
        .max()
}

/// What one look at a process found.
struct Inspection {
    /// AMSI/ETW findings, each proven through the open handle.
    patched: SweepFindings,
    unbacked: Vec<winproc::InspectedRegion>,
}

/// AMSI/ETW findings and executable memory of one process generation, through
/// one handle. A sweep compares the entry points only in processes that loaded
/// `amsi.dll`; a trigger is reason enough by itself. `None` when the process
/// cannot be opened.
fn inspect(
    checker: &mut Checker,
    subject: &mut Subject<'_>,
    devices: &DeviceMap,
    disk: &Disk<'_>,
    budget: usize,
) -> Option<Inspection> {
    let reader = match winproc::ProcessReader::open(subject.pid, subject.start) {
        Ok(reader) => reader,
        Err(winproc::ReadError::AccessDenied) => {
            checker.count("access_denied");
            return None;
        }
        Err(winproc::ReadError::Gone) => {
            checker.count("process_gone");
            trigger::forget(subject.pid, subject.start);
            return None;
        }
    };
    let list = reader.modules();
    let modules: Vec<(String, u64)> = list.modules.into_iter().map(|m| (m.path, m.base)).collect();
    let process = LiveProcess { reader, devices };
    let started = std::time::Instant::now();
    let over = || {
        if started.elapsed() >= PROCESS_TIME {
            Some("process_time_used_up")
        } else if disk.started.elapsed() >= SWEEP_TIME {
            Some("sweep_time_used_up")
        } else {
            None
        }
    };
    let limits = |findings| Limits {
        findings,
        over: &over,
    };
    // `subject.exe` below: the process can rewrite what its loader data says
    // about its image, and suppressions match on this path, so it comes from
    // the kernel. Asked for before the check, because the process may be gone
    // by the time a patch is proven.
    let mut patched = Vec::new();
    let mut checked = false;
    if modules.is_empty() {
        // Exiting, so young that its loader list does not exist yet, or the
        // list was destroyed; the memory map below still names the modules.
        checker.count("modules_unreadable");
    } else {
        if !list.complete {
            checker.count("module_list_incomplete");
        }
        checker.note_loaded(&modules, &process, disk);
        checked =
            subject.trigger.is_some() || api::loads_amsi(modules.iter().map(|(p, _)| p.as_str()));
        if checked {
            subject.exe = crate::telemetry::identity::windows_process_image(subject.pid);
            patched = checker.check(subject, &modules, &process, disk, limits(budget));
        }
    }

    let survey = process.reader.survey(MAX_REGIONS_PER_PROCESS, PROCESS_TIME);
    if !survey.complete {
        checker.count("memory_walk_incomplete");
    }
    let hidden = check::unlisted(&survey.images, &modules, &process);
    if !modules.is_empty() && !hidden.is_empty() {
        checker.count("unlisted_modules");
    }
    let checked = checked || (modules.is_empty() && subject.trigger.is_some());
    let (listed, hidden) = check::after_unlisted(checked, modules, hidden);
    if !hidden.is_empty() {
        subject.exe = crate::telemetry::identity::windows_process_image(subject.pid);
    }
    if !listed.is_empty() {
        let left = budget.saturating_sub(patched.len());
        patched.extend(checker.check(subject, &listed, &process, disk, limits(left)));
    }
    if !hidden.is_empty() {
        let left = budget.saturating_sub(patched.len());
        patched.extend(checker.check_rest(subject, &hidden, &process, disk, limits(left)));
    }
    Some(Inspection {
        patched,
        unbacked: survey.unbacked,
    })
}

/// Whether only SYSTEM, Administrators and TrustedInstaller can modify the
/// module file and its directory (a hook module a user could replace or
/// plant next to is not trusted). Any read failure counts as not locked.
fn module_write_locked(path: &str) -> bool {
    let file = std::path::Path::new(path);
    let Some(dir) = file.parent() else {
        return false;
    };
    [file, dir].iter().all(|p| {
        trapd_platform::winacl::get_file_security(p)
            .map(|sddl| api::sddl_is_write_locked(&sddl))
            .unwrap_or(false)
    })
}

/// Make the counters of the entry-point check visible in coverage.
fn publish(checker: &Checker) {
    let counters = checker
        .counters()
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .chain(
            trigger::counters()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v)),
        )
        .filter(|(_, v)| *v > 0)
        .collect();
    crate::telemetry::coverage::update(|c| c.api_integrity_counters = counters);
}

// The snapshot must include image paths used by the shared confidence rules.
/// Images larger than this are not hashed (cost bound, same as the process
/// collector); such findings can still be suppressed by path.
const MAX_IMAGE_HASH_BYTES: u64 = 64 * 1024 * 1024;

fn snapshot_processes() -> System {
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet));
    sys
}

/// Image path of a scanned process. sysinfo reads it from the target's loader
/// data (`GetModuleFileNameExW`) and reports a failed read as an empty path,
/// not as absent; seen for packaged apps under `WindowsApps`. The kernel's own
/// record of the image (`QueryFullProcessImageNameW`) needs no read of the
/// target's memory and is asked then. `None` when neither names it.
fn image_path(known: Option<&std::path::Path>, pid: i32) -> Option<String> {
    known
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.is_empty())
        .or_else(|| crate::telemetry::identity::windows_process_image(pid))
        .filter(|p| !p.is_empty())
}

/// One blocking sweep over every process. Returns the new findings and the set
/// of live generations (to forget findings of exited or reused PIDs).
///
/// `between` runs after every process. It serves the triggered scans, which
/// must not wait until a sweep with expensive processes is through, and
/// returns the generations it scanned.
fn sweep(
    own_pid: i32,
    state: &mut ScanState,
    between: &mut dyn FnMut(&mut ScanState) -> Vec<(i32, u64)>,
) -> (SweepFindings, LiveGenerations) {
    let sys = snapshot_processes();
    let mut findings = Vec::new();
    let mut live = HashSet::new();
    // Capture generations before the thread snapshot: a recycled PID must not
    // combine the old process's thread addresses with the new process's memory.
    let generations: std::collections::HashMap<i32, u64> = sys
        .processes()
        .keys()
        .filter_map(|pid| {
            let pid = pid.as_u32() as i32;
            crate::telemetry::identity::process_start_time(pid).map(|start| (pid, start))
        })
        .collect();
    // One snapshot of every thread's start address for the whole sweep.
    let thread_starts = winproc::thread_start_addresses();
    let devices = super::etw::device_map();
    let roots = state.roots.clone();
    let disk = Disk::new(&roots);

    for (pid, process) in sys.processes() {
        let pid = pid.as_u32() as i32;
        // Idle, System, and ourselves.
        if pid <= 4 || pid == own_pid {
            continue;
        }
        let Some(&start) = generations.get(&pid) else {
            continue;
        };
        let subject = Subject {
            pid,
            start,
            name: process.name(),
            exe: None,
            trigger: None,
        };
        let starts = thread_starts.get(&pid).map(Vec::as_slice).unwrap_or(&[]);
        if scan_process(
            subject,
            process.exe(),
            starts,
            &devices,
            &disk,
            state,
            &mut findings,
        ) {
            live.insert((pid, start));
        }
        // Processes younger than the snapshot are alive as well; forgetting
        // them would report them again.
        live.extend(between(state));
    }
    (findings, live)
}

/// The scans other collectors asked for. Blocking.
fn scan_triggered(own_pid: i32, due: Vec<ScanRequest>, state: &mut ScanState) -> SweepFindings {
    let mut findings = Vec::new();
    let devices = super::etw::device_map();
    let roots = state.roots.clone();
    let disk = Disk::new(&roots);
    for r in due {
        if r.pid == own_pid {
            continue;
        }
        let image = crate::telemetry::identity::windows_process_image(r.pid);
        let name = image.as_deref().map(api::file_name).unwrap_or_default();
        let starts = winproc::thread_start_addresses_of(r.pid);
        let subject = Subject {
            pid: r.pid,
            start: r.process_start_time,
            name: &name,
            exe: None,
            trigger: Some(r.reason),
        };
        let known = image.as_deref().map(std::path::Path::new);
        if !scan_process(
            subject,
            known,
            &starts,
            &devices,
            &disk,
            state,
            &mut findings,
        ) {
            trigger::forget(r.pid, r.process_start_time);
        }
    }
    findings
}

/// Scan one process generation and append what is new. `false` when the
/// process is gone by the end. A patched entry point was proven through the
/// open handle and is reported all the same; what depends on data gathered by
/// PID is not.
fn scan_process(
    mut subject: Subject<'_>,
    known_image: Option<&std::path::Path>,
    thread_starts: &[u64],
    devices: &DeviceMap,
    disk: &Disk<'_>,
    state: &mut ScanState,
    findings: &mut SweepFindings,
) -> bool {
    let (pid, process_start_time) = (subject.pid, subject.start);
    let same_generation =
        || crate::telemetry::identity::process_start_time(pid) == Some(process_start_time);
    let image = image_path(known_image, pid);
    let name = subject.name;
    let budget = MAX_SWEEP_FINDINGS.saturating_sub(findings.len());
    // Unreadable (protected / exited) processes are skipped (counted): a
    // sweep that fails per process must not fail as a whole.
    let regions = match inspect(&mut state.api, &mut subject, devices, disk, budget) {
        Some(found) => {
            findings.extend(found.patched);
            found.unbacked
        }
        None => Vec::new(),
    };
    let mut process_findings = Vec::new();
    // Resolve the (more expensive) module list only when a rule would
    // actually fire for the process name alone.
    let mut jit = is_jit_process(name);
    let mut modules_checked = jit;
    for r in &regions {
        let mut ctx = RegionContext {
            header_is_pe: r.header_is_pe,
            thread_started_here: thread_starts.iter().any(|a| r.region.contains(*a)),
            jit_runtime: jit,
        };
        let mut finding = classify(&r.region, ctx);
        if finding.is_some() && !modules_checked && !ctx.header_is_pe && !ctx.thread_started_here {
            modules_checked = true;
            jit = winproc::module_names(pid).iter().any(|m| is_jit_module(m));
            ctx.jit_runtime = jit;
            finding = classify(&r.region, ctx);
        }
        let Some(f) = finding else { continue };
        let writable = r.region.is_writable_executable();
        let key = MemFindingKey::new(pid, process_start_time, &f, r.region.base, writable);
        let mut det = finding_to_detection(pid, name, &f);
        // Full image path, so suppressions match the binary (`exe`) and
        // not the spoofable process name in the subject.
        det.correlation = Some(crate::schema::CorrelationKeys {
            pid: Some(pid),
            exe: image.clone(),
            ..Default::default()
        });
        det.evidence["process_start_time"] = process_start_time.into();
        if let Some(reason) = subject.trigger {
            det.evidence["trigger"] = reason.into();
        }
        process_findings.push((key, f, writable, det));
    }
    // The helper queries open their own process handles. Never attach
    // findings from one generation to a PID that changed during the scan.
    if !same_generation() {
        return false;
    }
    // Hash the on-disk image once per process, and only when a finding is
    // actually new, so suppressions can match `sha256` as well as `exe`.
    // This identifies the file at that path, not the in-memory image of a
    // hollowed process; it is the same trust level as the path itself.
    let mut image_hash: Option<Option<String>> = None;
    let mut hash = || {
        let path = std::path::Path::new(image.as_deref()?);
        image_hash
            .get_or_insert_with(|| {
                crate::paths::bounded_regular_sha256_label(path, MAX_IMAGE_HASH_BYTES).ok()
            })
            .clone()
    };
    for (key, f, writable, mut det) in process_findings {
        if state.seen.contains(&key) {
            continue;
        }
        let condition = key.condition();
        let mut report = || Report {
            image: image.clone(),
            sha256: hash(),
            severity: f.severity,
            confidence: f.confidence,
            policy: state.policy.clone(),
        };
        // Reported by this agent before it restarted.
        let known = condition
            .zip(state.reported.as_ref())
            .is_some_and(|(c, r)| r.has(&c) && r.is_known(&c, &report()));
        if known {
            remember_finding(&mut state.seen, key, MAX_TRACKED_FINDINGS);
            continue;
        }
        if findings.len() >= MAX_SWEEP_FINDINGS {
            crate::telemetry::metrics::metrics()
                .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
            continue;
        }
        let report = report();
        // An eviction can at worst cause a repeated finding. Never suppress a
        // new finding forever because a long-running process filled the cache.
        remember_finding(&mut state.seen, key, MAX_TRACKED_FINDINGS);
        let sha = report.sha256.clone();
        if let Some(corr) = det.correlation.as_mut() {
            corr.exe_sha256 = sha.clone();
        }
        if let Some((condition, reported)) = condition.zip(state.reported.as_mut()) {
            reported.note(
                condition,
                report,
                chrono::Utc::now().timestamp(),
                std::time::Instant::now(),
            );
        }
        // Without a fold key the backend opens one signal per process
        // (subject and detail carry the pid), as the Linux scanner did
        // before it got the same key.
        det.dedup_key = windows_context_dedup_key(
            &f,
            writable,
            image.as_deref(),
            sha.as_deref(),
            name,
            (pid, process_start_time),
        );
        findings.push((f.severity, det));
    }
    true
}

fn remember_finding(seen: &mut HashSet<MemFindingKey>, key: MemFindingKey, limit: usize) {
    if seen.len() >= limit {
        if let Some(previous) = seen.iter().next().cloned() {
            seen.remove(&previous);
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
        }
    }
    seen.insert(key);
}

#[async_trait]
impl Collector for MemScanCollector {
    fn name(&self) -> &'static str {
        "WindowsMemScanCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        if !self
            .cfg
            .read()
            .map(|c| c.memory_scan_enabled)
            .unwrap_or(false)
        {
            info!("Windows memscan: disabled by config");
        }
        if self.state.reported.is_none() {
            let path = crate::paths::state_dir().join(mem_reported::FILE);
            let now = chrono::Utc::now().timestamp();
            self.state.reported = Some(Reported::load(&path, &agent_id, now));
        }
        let own_pid = std::process::id() as i32;
        let started = tokio::time::Instant::now();
        let mut ticker = interval(Duration::from_secs(1));
        let mut last_sweep: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticker.tick() => {}
            }
            let (enabled, interval_secs) = self
                .cfg
                .read()
                .map(|c| (c.memory_scan_enabled, c.memory_scan_interval_secs))
                .unwrap_or((false, 30));
            crate::telemetry::detectors::set_policy_enabled("WindowsMemScanCollector", enabled);
            if !enabled {
                last_sweep = None;
                trigger::clear(); // nothing is scanned while disabled
                continue;
            }
            self.state.policy = self
                .cfg
                .read()
                .map(|c| mem_reported::policy_digest(&(&c.rule_modes, &c.detection_suppressions)))
                .unwrap_or_default();
            // Triggered single-process scans run on every tick, independent of
            // the sweep interval.
            let due = trigger::take_due(started.elapsed().as_millis() as u64);
            if !due.is_empty() {
                // A copy, so a panicking scan cannot drop the dedup state and
                // re-report every known region on the next interval.
                let mut state = self.state.clone();
                let scanned = tokio::task::spawn_blocking(move || {
                    let findings = scan_triggered(own_pid, due, &mut state);
                    (findings, state)
                })
                .await;
                if let Ok((findings, state)) = scanned {
                    self.state = state;
                    publish(&self.state.api);
                    if !emit(&tx, &agent_id, &hostname, findings).await {
                        return Ok(());
                    }
                }
            }
            if last_sweep
                .is_some_and(|last| last.elapsed() < Duration::from_secs(interval_secs.max(30)))
            {
                continue;
            }
            last_sweep = Some(tokio::time::Instant::now());

            let mut state = self.state.clone();
            let (sender, agent, host) = (tx.clone(), agent_id.clone(), hostname.clone());
            let swept = tokio::task::spawn_blocking(move || {
                if let Some(reported) = state.reported.as_mut() {
                    reported.settle(std::time::Instant::now());
                }
                let mut between = |state: &mut ScanState| {
                    let due = trigger::take_due(started.elapsed().as_millis() as u64);
                    if due.is_empty() {
                        return Vec::new();
                    }
                    let scanned = due.iter().map(|r| (r.pid, r.process_start_time)).collect();
                    for (severity, det) in scan_triggered(own_pid, due, state) {
                        // Fails only when the agent stops.
                        let _ = sender.blocking_send(event(&agent, &host, severity, det));
                    }
                    scanned
                };
                let (findings, live) = sweep(own_pid, &mut state, &mut between);
                (findings, live, state)
            })
            .await;
            let Ok((findings, live, mut state)) = swept else {
                continue; // the sweep panicked: skip this interval, keep running
            };
            state
                .seen
                .retain(|key| live.contains(&(key.pid, key.process_start_time)));
            if let Some(reported) = state.reported.as_mut() {
                reported.retain(&live);
            }
            state.api.end_sweep(&live);
            self.state = state;
            publish(&self.state.api);
            if !emit(&tx, &agent_id, &hostname, findings).await {
                return Ok(());
            }
        }
    }
}

/// Send the findings; `false` when nobody listens any more.
async fn emit(
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    findings: SweepFindings,
) -> bool {
    for (severity, det) in findings {
        if tx
            .send(event(agent_id, hostname, severity, det))
            .await
            .is_err()
        {
            return false;
        }
    }
    true
}

fn event(
    agent_id: &str,
    hostname: &str,
    severity: Severity,
    det: crate::schema::DetectionData,
) -> AgentEvent {
    AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Detection,
        EventAction::Detected,
        severity,
        EventData::Detection(Box::new(det)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::mem_finding::MemFinding;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
    };

    #[test]
    fn sweep_snapshot_contains_the_current_process_image_path() {
        let sys = snapshot_processes();
        let own_pid = sysinfo::Pid::from_u32(std::process::id());
        let process = sys
            .process(own_pid)
            .expect("current process must be listed");
        let executable = process.exe().expect("sweep must request executable paths");
        assert_eq!(executable, std::env::current_exe().unwrap());
    }

    #[tokio::test]
    async fn initially_disabled_collector_waits_for_config_activation() {
        let config = AgentConfig {
            memory_scan_enabled: false,
            ..AgentConfig::default()
        };
        let cfg = Arc::new(RwLock::new(config));
        let mut collector = MemScanCollector::new(cfg.clone());
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move { collector.run(tx, "a".into(), "h".into()).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !task.is_finished(),
            "disabled collectors must remain available to config updates"
        );
        cfg.write().unwrap().memory_scan_enabled = true;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        drop(rx);
        // Only against a hang: the task may be inside a sweep of a busy machine.
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn dedup_key_groups_context_per_process_and_alerts_per_region() {
        let rwx = MemFinding {
            rule_id: "memory.anon_exec",
            title: "",
            technique: "T1055",
            confidence: 48,
            severity: Severity::High,
            region: String::new(),
        };
        assert_eq!(
            MemFindingKey::new(7, 100, &rwx, 0x1000, true),
            MemFindingKey::new(7, 100, &rwx, 0x9000, true)
        );
        let pe = MemFinding {
            rule_id: "memory.injected_pe",
            ..rwx.clone()
        };
        let mut seen = HashSet::new();
        for address in 1..100 {
            let key = MemFindingKey::new(7, 100, &pe, address, true);
            remember_finding(&mut seen, key.clone(), 4);
            assert!(seen.contains(&key));
            assert!(seen.len() <= 4);
        }
        assert_ne!(
            MemFindingKey::new(7, 100, &pe, 0x1000, true),
            MemFindingKey::new(7, 100, &pe, 0x9000, true)
        );
    }

    /// Native, end to end: this very test process allocates RWX memory and
    /// plants a PE header in it; the sweep's own primitives must see both.
    #[test]
    fn inspection_finds_rwx_memory_and_a_planted_pe_header_in_a_live_process() {
        // SAFETY: a private RWX allocation owned by this test, written within
        // its bounds and intentionally leaked for the process lifetime.
        let base = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                0x2000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        assert!(!base.is_null(), "VirtualAlloc failed");
        let mut image = vec![0u8; 0x200];
        image[0] = b'M';
        image[1] = b'Z';
        image[0x3c] = 0x80;
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        unsafe { std::ptr::copy_nonoverlapping(image.as_ptr(), base, image.len()) };

        let regions =
            winproc::inspect_unbacked_executable(std::process::id() as i32, 4096).unwrap();
        let ours = regions
            .iter()
            .find(|r| r.region.base == base as u64)
            .expect("the allocation must be reported");
        assert!(ours.region.is_writable_executable());
        assert!(
            ours.header_is_pe,
            "the planted PE header must be recognised"
        );
        let f = classify(
            &ours.region,
            RegionContext {
                header_is_pe: ours.header_is_pe,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(f.rule_id, "memory.injected_pe");
    }

    /// Native, end to end: a thread whose start address is inside a private RWX
    /// allocation of this process (the shape of `CreateRemoteThread` shellcode)
    /// must be visible to the sweep and classified as injected code running.
    #[test]
    fn a_thread_started_in_rwx_memory_is_detected_as_running_injected_code() {
        use std::time::{Duration, Instant};
        use windows_sys::Win32::System::Threading::{CreateThread, WaitForSingleObject};
        // Sets the byte at 0x100, then loops until the byte at 0x101 is set and
        // returns. The thread is never terminated from outside: a thread that
        // is killed while Windows still starts it takes the loader lock with
        // it, and this whole process hangs.
        const CODE: [u8; 19] = [
            0xC6, 0x05, 0xF9, 0x00, 0x00, 0x00, 0x01, // mov byte ptr [base+0x100], 1
            0x80, 0x3D, 0xF3, 0x00, 0x00, 0x00, 0x00, // cmp byte ptr [base+0x101], 0
            0x74, 0xF7, // je to the cmp
            0x31, 0xC0, 0xC3, // xor eax, eax; ret
        ];
        // SAFETY: a private RWX allocation owned by this test and leaked for the
        // process lifetime; both flag bytes lie inside it.
        unsafe {
            let base = VirtualAlloc(
                std::ptr::null(),
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            ) as *mut u8;
            assert!(!base.is_null());
            std::ptr::copy_nonoverlapping(CODE.as_ptr(), base, CODE.len());
            let entry: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32 =
                std::mem::transmute(base);
            let thread = CreateThread(
                std::ptr::null(),
                0,
                Some(entry),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            );
            assert!(!thread.is_null(), "CreateThread failed");
            let deadline = Instant::now() + Duration::from_secs(30);
            while base.add(0x100).read_volatile() == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            let ran = base.add(0x100).read_volatile() == 1;

            let starts = winproc::thread_start_addresses();
            let seen = starts
                .get(&(std::process::id() as i32))
                .is_some_and(|mine| mine.contains(&(base as u64)));
            // End the loop before any assertion can panic.
            base.add(0x101).write_volatile(1);
            let ended = WaitForSingleObject(thread, 30_000);
            windows_sys::Win32::Foundation::CloseHandle(thread);
            assert!(ran, "the thread must run");
            assert_eq!(ended, 0, "the thread must end by itself");
            assert!(
                seen,
                "the shellcode thread's start address must be reported"
            );

            let regions =
                winproc::inspect_unbacked_executable(std::process::id() as i32, 4096).unwrap();
            let ours = regions
                .iter()
                .find(|r| r.region.base == base as u64)
                .expect("region reported");
            let f = classify(
                &ours.region,
                RegionContext {
                    thread_started_here: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(f.confidence >= 90, "{f:?}");
        }
    }

    /// The tests below look at this very process while one of them loads and
    /// patches a module in it.
    static OWN_MODULES: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn own_modules() -> std::sync::MutexGuard<'static, ()> {
        OWN_MODULES.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn own_subject() -> Subject<'static> {
        let pid = std::process::id() as i32;
        Subject {
            pid,
            start: crate::telemetry::identity::process_start_time(pid).unwrap(),
            name: "test",
            exe: None,
            trigger: Some("test"),
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn check_entry_points(
        checker: &mut Checker,
        subject: &Subject<'_>,
        devices: &DeviceMap,
        disk: &Disk<'_>,
        budget: usize,
    ) -> SweepFindings {
        let mut subject = Subject {
            exe: None,
            ..*subject
        };
        inspect(checker, &mut subject, devices, disk, budget)
            .expect("the process can be opened")
            .patched
    }

    /// Native: the real ntdll.dll of this Windows build must compare equal, or
    /// every PowerShell would be reported.
    #[test]
    fn the_entry_points_of_this_process_match_the_files_on_disk() {
        let _guard = own_modules();
        let mut checker = Checker::default();
        let roots = trust_roots();
        let found = check_entry_points(
            &mut checker,
            &own_subject(),
            &super::super::etw::device_map(),
            &Disk::new(&roots),
            16,
        );
        let etw: Vec<_> = found
            .iter()
            .filter(|(_, d)| d.rule_id == api::RULE_ETW)
            .collect();
        assert!(etw.is_empty(), "{etw:?}");
        let counters = checker.counters();
        assert!(counters["functions"] >= 2, "{counters:?}");
        for label in [
            "export_missing",
            "image_updated",
            "file_unreadable",
            "header_damaged",
            "relocated_elsewhere",
            "memory_walk_incomplete",
        ] {
            assert_eq!(counters.get(label), None, "{counters:?}");
        }
    }

    /// Native: the 32-bit ntdll.dll of a WOW64 child is compared as well, with
    /// its own file below SysWOW64.
    #[test]
    fn the_entry_points_of_a_32_bit_child_match_the_files_on_disk() {
        let root = std::env::var("SystemRoot").unwrap();
        let mut child = std::process::Command::new(format!(r"{root}\SysWOW64\ping.exe"))
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn the 32-bit ping");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let pid = child.id() as i32;
        let subject = Subject {
            pid,
            start: crate::telemetry::identity::process_start_time(pid).unwrap(),
            ..own_subject()
        };
        let mut checker = Checker::default();
        let roots = trust_roots();
        let found = check_entry_points(
            &mut checker,
            &subject,
            &super::super::etw::device_map(),
            &Disk::new(&roots),
            16,
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(found.is_empty(), "{found:?}");
        // Both the 64-bit and the 32-bit ntdll.dll, two functions each.
        let counters = checker.counters();
        assert_eq!(counters["functions"], 4, "{counters:?}");
        assert_eq!(counters.get("export_missing"), None, "{counters:?}");
        assert_eq!(counters.get("file_unreadable"), None, "{counters:?}");
    }

    /// Native, end to end: a private copy of amsi.dll, loaded into this test
    /// process only and never used for a scan, gets the classic patch.
    #[test]
    fn a_patched_private_copy_of_amsi_is_reported_once() {
        let _guard = own_modules();
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_EXECUTE_READWRITE};
        let root = std::env::var("SystemRoot").unwrap();
        let dir = std::env::temp_dir().join(format!("trapd-amsi-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let copy = dir.join("amsi.dll");
        std::fs::copy(format!(r"{root}\System32\amsi.dll"), &copy).unwrap();
        let path = wide(&copy.to_string_lossy());
        // SAFETY: the module stays loaded until the end of the test; six bytes
        // of its own copy-on-write code are changed and never executed.
        let module = unsafe { LoadLibraryW(path.as_ptr()) };
        assert!(!module.is_null(), "load the private copy");

        let mut checker = Checker::default();
        let roots = trust_roots();
        let devices = super::super::etw::device_map();
        let mut amsi = || -> Vec<_> {
            check_entry_points(
                &mut checker,
                &own_subject(),
                &devices,
                &Disk::new(&roots),
                16,
            )
            .into_iter()
            .map(|(_, d)| d)
            .filter(|d| d.rule_id == api::RULE_AMSI)
            .collect()
        };
        let clean = amsi();
        unsafe {
            let f = GetProcAddress(module, c"AmsiScanBuffer".as_ptr().cast()).unwrap();
            let f = f as *mut u8;
            let mut old = 0;
            assert_ne!(
                VirtualProtect(f.cast(), 6, PAGE_EXECUTE_READWRITE, &mut old),
                0
            );
            let patch = [0xB8u8, 0x57, 0x00, 0x07, 0x80, 0xC3];
            std::ptr::copy_nonoverlapping(patch.as_ptr(), f, patch.len());
        }
        let found = amsi();
        let again = amsi();
        unsafe { FreeLibrary(module) };
        let _ = std::fs::remove_dir_all(&dir);

        assert!(clean.is_empty(), "{clean:?}");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].evidence["patch"], "early_return");
        assert!(found[0].evidence["module"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("trapd-amsi-"));
        assert!(again.is_empty(), "once per process generation");
    }

    /// Native: file times and the boot time are on the clock of process start
    /// times, and a new hard link (how updates put files in place) shows.
    #[test]
    fn file_and_boot_times_are_comparable_with_process_starts() {
        const MINUTE: u64 = 60 * 10_000_000;
        let roots = trust_roots();
        let disk = Disk::new(&roots);
        let start = own_subject().start;
        assert!(check::Files::booted_at(&disk) < start);
        assert!(start <= filetime(std::time::SystemTime::now()));
        let dir = std::env::temp_dir().join(format!("trapd-times-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        std::fs::write(&path, b"x").unwrap();
        let before = file_changed_at(&path).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        std::fs::hard_link(&path, dir.join("b")).unwrap();
        let after = file_changed_at(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(before + MINUTE > start, "{before} {start}");
        assert!(after > before, "{before} {after}");
    }

    #[test]
    fn signed_and_protected_needs_both() {
        let root = std::env::var("SystemRoot").unwrap();
        let copy = std::env::temp_dir().join(format!("trapd-copy-{}.dll", uuid::Uuid::new_v4()));
        let system = format!(r"{root}\System32\kernel32.dll");
        std::fs::copy(&system, &copy).unwrap();
        let signed = super::super::sweeper_identity::signed_and_protected;
        // A signed file in a directory its user can write.
        assert!(!signed(&copy.to_string_lossy()));
        let _ = std::fs::remove_file(&copy);
        // Trusted as a file, but never as the target of a hook.
        let roots = TrustRoots::new(vec![], &[], Some(root));
        let trust = check::Files::trust(&Disk::new(&roots), &system, Some(true));
        assert_ne!(trust, HookTrust::Product);
    }
}
