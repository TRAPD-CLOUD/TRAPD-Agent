//! Executes catalogued validation scenarios (ADR 0002, spec §7.3/§7.4).
//!
//! Every step runs as a child the agent forks itself. Between `fork` and
//! `execve` the child hardens itself (own session, dies with the agent, no new
//! privileges, tight rlimits, empty environment) and then waits on a gate pipe.
//! The runner reads the child's pid from a second pipe, records `(pid, start
//! time)` in the [`registry`](super::registry), and only then opens the gate.
//! So every event the child produces, from its very first `execve`, is
//! attributable by identity, never by command line.
//!
//! The scenario has `timeout_secs` to finish; afterwards its whole process
//! group is killed. Nothing in a step is chosen at run time except which
//! catalogued variant runs: programs and arguments come only from the catalog
//! compiled into the agent.

use super::registry;
use chrono::Utc;
use std::collections::BTreeMap;
use std::time::Duration;
use trapd_validation::catalog::{Scenario, Step, MEMFD_NAME, REQUIRED_PROGRAM};
use trapd_validation::report::{EventFates, ExecStatus, ScenarioResult, StepRecord};
use uuid::Uuid;

/// What the runner needs from its surroundings; tests swap these out.
pub struct Env<'a> {
    /// Highest risk class allowed to run.
    pub max_risk: u8,
    /// Scenario ids switched off by configuration.
    pub disabled: &'a [String],
    /// How long to keep the scenario armed after its last step, so the sensor
    /// can deliver late events (eBPF: about 5 s; polling: the carrier's
    /// keep-alive already covers it).
    pub observe: Duration,
    /// Snapshot of the global drop counters by reason.
    pub drops: &'a (dyn Fn() -> BTreeMap<String, u64> + Sync),
    /// Whether a path exists (prerequisites).
    pub exists: &'a (dyn Fn(&str) -> bool + Sync),
    /// Interval of the agent's memory scan, `None` when it does not run.
    /// A memfd step lives this long plus its hold time.
    pub memory_scan: Option<Duration>,
}

/// Global drop counters of this agent, by reason.
pub fn agent_drops() -> BTreeMap<String, u64> {
    use crate::telemetry::drops::DropReason;
    let m = crate::telemetry::metrics::metrics();
    DropReason::ALL
        .iter()
        .map(|r| (r.as_str().to_string(), m.drops_for(*r)))
        .collect()
}

pub fn path_exists(p: &str) -> bool {
    std::path::Path::new(p).exists()
}

/// Run one scenario of a run and describe what happened. Blocking: call it
/// from a blocking thread.
pub fn run_scenario(run_id: Uuid, scenario: &Scenario, env: &Env<'_>) -> ScenarioResult {
    let started_at = Utc::now();
    let n = scenario.variants.len().max(1);
    let variant = trapd_validation::variant::pick(run_id, &scenario.id, n);
    let mut result = ScenarioResult {
        scenario: scenario.id.clone(),
        version: scenario.version,
        variant: variant as u8,
        method: scenario.method,
        exec_status: ExecStatus::Executed,
        reason: None,
        started_at,
        ended_at: started_at,
        exit_code: None,
        steps: Vec::new(),
        events: EventFates::default(),
        drops_during: BTreeMap::new(),
        cleanup: "none".into(),
    };
    let refuse = |mut r: ScenarioResult, status: ExecStatus, reason: String| {
        r.exec_status = status;
        r.reason = Some(reason);
        r.ended_at = Utc::now();
        r
    };

    if trapd_validation::catalog::Platform::current() != Some(scenario.platform) {
        return refuse(result, ExecStatus::Unsupported, "platform".into());
    }
    if !cfg!(any(target_os = "linux", windows)) {
        return refuse(result, ExecStatus::Unsupported, "runner_unavailable".into());
    }
    if env.disabled.iter().any(|d| d == &scenario.id) {
        return refuse(result, ExecStatus::Disabled, "disabled_by_config".into());
    }
    if scenario.risk > env.max_risk {
        return refuse(
            result,
            ExecStatus::RiskNotAllowed,
            format!("risk {} > max {}", scenario.risk, env.max_risk),
        );
    }
    for f in trapd_validation::catalog::required_files(scenario) {
        if !(env.exists)(f) {
            return refuse(result, ExecStatus::PrerequisiteMissing, format!("file:{f}"));
        }
    }
    for f in trapd_validation::catalog::required_absent(scenario) {
        if (env.exists)(f) {
            return refuse(
                result,
                ExecStatus::PrerequisiteMissing,
                format!("absent:{f}"),
            );
        }
    }
    let alternatives = trapd_validation::catalog::required_programs(scenario);
    let chosen_program = alternatives.iter().find(|p| (env.exists)(p)).copied();
    if !alternatives.is_empty() && chosen_program.is_none() {
        return refuse(
            result,
            ExecStatus::PrerequisiteMissing,
            format!("any_program:{}", alternatives.join(",")),
        );
    }
    let Some(variant_def) = scenario.variants.get(variant) else {
        return refuse(result, ExecStatus::SpawnFailed, "no_variant".into());
    };
    // Resolve every step before anything runs: a missing program must not
    // leave a half-executed scenario behind.
    let mut plan = Vec::with_capacity(variant_def.steps.len());
    for step in &variant_def.steps {
        let Some(mut p) = resolve(step, chosen_program) else {
            return refuse(result, ExecStatus::SpawnFailed, "unresolvable_step".into());
        };
        p.program = imp::expand_program(&p.program);
        match &p.kind {
            Kind::Exec | Kind::EmptyFile { .. } => {}
            Kind::Decoy { .. } => {
                if let Err(reason) = imp::decoy_ready() {
                    return refuse(result, ExecStatus::PrerequisiteMissing, reason);
                }
                plan.push(p);
                continue;
            }
            Kind::Memfd { hold_secs } => {
                let Some(interval) = env.memory_scan else {
                    return refuse(
                        result,
                        ExecStatus::PrerequisiteMissing,
                        "memory_scan_disabled".into(),
                    );
                };
                // The scanner floors its interval at 30 s.
                let secs = interval.as_secs().max(30) + u64::from(*hold_secs);
                // Leave room for the spawn and the group kill.
                if secs + 10 > scenario.timeout_secs {
                    return refuse(
                        result,
                        ExecStatus::PrerequisiteMissing,
                        format!("memory_scan_interval:{}s", interval.as_secs()),
                    );
                }
                // A host that forbids executable memfds (`vm.memfd_noexec=2`,
                // a syscall filter) is a missing prerequisite, not a failure.
                if let Err(reason) = imp::memfd_ready() {
                    return refuse(result, ExecStatus::PrerequisiteMissing, reason);
                }
                p.args = vec!["-c".into(), format!("sleep {secs}; :")];
            }
        }
        if !(env.exists)(&p.program) {
            return refuse(
                result,
                ExecStatus::PrerequisiteMissing,
                format!("program:{}", p.program),
            );
        }
        plan.push(p);
    }

    let drops_before = (env.drops)();
    let deadline = std::time::Instant::now() + Duration::from_secs(scenario.timeout_secs);
    let mut cleanup_ok = true;
    let mut any_spawned = false;
    for (i, step) in plan.iter().enumerate() {
        let step_no = i as u8;
        if !registry::arm(run_id, &scenario.id, step_no) {
            result.exec_status = ExecStatus::SpawnFailed;
            result.reason = Some("registry_busy".into());
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        // A decoy or empty file exists only around its own step: removed
        // right after the child was reaped.
        let staged = match &step.kind {
            Kind::Decoy { name } => imp::stage_decoy(name).map(Some),
            Kind::EmptyFile { path } => imp::stage_empty_file(path).map(Some),
            _ => Ok(None),
        };
        let decoy = match staged {
            Ok(d) => d,
            Err(reason) => {
                registry::disarm(registry::RETAIN);
                result.exec_status = ExecStatus::SpawnFailed;
                result.reason = Some(reason);
                break;
            }
        };
        let outcome = imp::run_step(step, remaining);
        if let Some(d) = decoy {
            cleanup_ok &= d.remove();
        }
        any_spawned |= outcome.pid.is_some();
        cleanup_ok &= outcome.cleaned;
        result.steps.push(StepRecord {
            step: step_no,
            pid: outcome.pid,
            process_start_time: outcome.start,
            exe: match &step.kind {
                Kind::Memfd { .. } => format!("/memfd:{MEMFD_NAME}"),
                _ => step.program.clone(),
            },
        });
        result.exit_code = outcome.exit_code;
        let last = i + 1 == plan.len();
        if outcome.status != ExecStatus::Executed || last {
            // Observe the sensor while still armed, then release the scenario.
            // Its processes stay attributable for `RETAIN` afterwards.
            if outcome.pid.is_some() {
                std::thread::sleep(env.observe);
            }
            registry::disarm(registry::RETAIN);
        } else {
            registry::disarm(registry::RETAIN);
        }
        if outcome.status != ExecStatus::Executed {
            result.exec_status = outcome.status;
            result.reason = outcome.reason;
            break;
        }
    }
    let drops_after = (env.drops)();
    result.drops_during = drops_after
        .iter()
        .filter_map(|(k, after)| {
            let before = drops_before.get(k).copied().unwrap_or(0);
            (*after > before).then(|| (k.clone(), after - before))
        })
        .collect();
    if any_spawned {
        result.cleanup = if cleanup_ok { "ok" } else { "failed" }.into();
    }
    result.ended_at = Utc::now();
    result
}

/// Fill in what the registry and the pipeline know about the scenario's
/// events. Call once the run is over and the pipeline had time to ship.
pub fn collect_fates(run_id: Uuid, result: &mut ScenarioResult) {
    let Some(stats) = registry::stats_for(run_id, &result.scenario) else {
        return;
    };
    let mut fates = EventFates {
        tagged: stats.tagged,
        by_class: stats.by_class.clone(),
        ids: stats.ids.clone(),
        ..EventFates::default()
    };
    for id in &stats.ids {
        match super::fate::get(*id) {
            Some(super::fate::Fate::Acked) => fates.acked += 1,
            Some(super::fate::Fate::Queued) => fates.queued += 1,
            Some(super::fate::Fate::Dropped(reason)) => {
                *fates.dropped.entry(reason.to_string()).or_default() += 1
            }
            None => {}
        }
    }
    result.events = fates;
}

/// How a planned step reaches its `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `execve(program, args)`.
    Exec,
    /// `program` is the decoy the runner writes to `DECOY_DIR/<name>` right
    /// before the step and removes right after it.
    Decoy { name: String },
    /// The runner copies `program` into a sealed memfd; the child runs it with
    /// `fexecve` and `argv[0]` set to the program's file name.
    Memfd { hold_secs: u32 },
    /// The child creates the empty file `DECOY_DIR/<path>`; the runner makes
    /// the directories before the step and removes everything after it.
    EmptyFile { path: String },
}

/// A step reduced to one `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub program: String,
    pub args: Vec<String>,
    pub kind: Kind,
}

fn resolve(step: &Step, chosen: Option<&str>) -> Option<Planned> {
    match step {
        Step::Exec { program, args } => {
            let program = if program == REQUIRED_PROGRAM {
                chosen?.to_string()
            } else {
                program.clone()
            };
            Some(Planned {
                program,
                args: args.clone(),
                kind: Kind::Exec,
            })
        }
        Step::OpenClose { path } => Some(Planned {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), ": < \"$1\"".into(), "sh".into(), path.clone()],
            kind: Kind::Exec,
        }),
        // Address and port are positional arguments, never part of the
        // script; the catalog lint allows only loopback addresses.
        Step::ConnectLoopback { port, addr } => Some(Planned {
            program: "/bin/bash".into(),
            args: vec![
                "-c".into(),
                "exec 3<>\"/dev/tcp/$1/$2\"".into(),
                "bash".into(),
                addr.to_string(),
                port.to_string(),
            ],
            kind: Kind::Exec,
        }),
        Step::ExecDecoy { name, args } => Some(Planned {
            program: format!("{}/{name}", trapd_validation::catalog::DECOY_DIR),
            args: args.clone(),
            kind: Kind::Decoy { name: name.clone() },
        }),
        // The seconds argument depends on the agent's memory-scan interval
        // and is filled in by `run_scenario`.
        Step::MemfdExec { program, hold_secs } => Some(Planned {
            program: program.clone(),
            args: Vec::new(),
            kind: Kind::Memfd {
                hold_secs: *hold_secs,
            },
        }),
        // The path is a positional argument, never part of the script.
        Step::StartupFile { name: path } | Step::MarkerFile { path } => Some(Planned {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                ": > \"$1\"".into(),
                "sh".into(),
                format!("{}/{path}", trapd_validation::catalog::DECOY_DIR),
            ],
            kind: Kind::EmptyFile { path: path.clone() },
        }),
    }
}

/// Remove the decoy directory a crashed run left behind (agent start-up).
pub fn remove_stale_decoys() {
    imp::remove_stale_decoys();
}

pub struct StepOutcome {
    pub status: ExecStatus,
    pub reason: Option<String>,
    pub pid: Option<i32>,
    pub start: Option<u64>,
    pub exit_code: Option<i32>,
    pub cleaned: bool,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{registry, ExecStatus, Kind, Planned, StepOutcome};
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use trapd_validation::catalog::{DECOY_DIR, MEMFD_NAME};

    /// A minimal static ELF executable for this architecture that does
    /// nothing but `exit_group(0)`: one `PT_LOAD` segment (R+X) mapping the
    /// file at 0x400000, entry right after the program header. It has no
    /// interpreter, no libraries and does not look at its arguments, so where
    /// it runs from and what it is called cannot change what it does (ADR
    /// 0002, open question 1: no copy of a multicall binary).
    pub fn decoy_elf() -> Option<Vec<u8>> {
        #[cfg(target_arch = "x86_64")]
        let (machine, code): (u16, &[u8]) = (
            62, // EM_X86_64
            &[
                0x31, 0xff, // xor edi, edi
                0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (exit_group)
                0x0f, 0x05, // syscall
            ],
        );
        #[cfg(target_arch = "aarch64")]
        let (machine, code): (u16, &[u8]) = (
            183, // EM_AARCH64
            &[
                0x00, 0x00, 0x80, 0xd2, // mov x0, #0
                0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (exit_group)
                0x01, 0x00, 0x00, 0xd4, // svc #0
            ],
        );
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return None;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            const BASE: u64 = 0x40_0000;
            const EHDR: usize = 64;
            const PHDR: usize = 56;
            let len = (EHDR + PHDR + code.len()) as u64;
            let mut f = Vec::with_capacity(len as usize);
            // e_ident: magic, ELFCLASS64, little endian, version 1, SysV ABI.
            f.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
            f.extend_from_slice(&[0; 8]);
            f.extend_from_slice(&2u16.to_le_bytes()); // e_type: ET_EXEC
            f.extend_from_slice(&machine.to_le_bytes());
            f.extend_from_slice(&1u32.to_le_bytes()); // e_version
            f.extend_from_slice(&(BASE + (EHDR + PHDR) as u64).to_le_bytes()); // e_entry
            f.extend_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
            f.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
            f.extend_from_slice(&0u32.to_le_bytes()); // e_flags
            f.extend_from_slice(&(EHDR as u16).to_le_bytes()); // e_ehsize
            f.extend_from_slice(&(PHDR as u16).to_le_bytes()); // e_phentsize
            f.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
            f.extend_from_slice(&[0; 6]); // e_shentsize, e_shnum, e_shstrndx
            f.extend_from_slice(&1u32.to_le_bytes()); // p_type: PT_LOAD
            f.extend_from_slice(&5u32.to_le_bytes()); // p_flags: R+X
            f.extend_from_slice(&0u64.to_le_bytes()); // p_offset
            f.extend_from_slice(&BASE.to_le_bytes()); // p_vaddr
            f.extend_from_slice(&BASE.to_le_bytes()); // p_paddr
            f.extend_from_slice(&len.to_le_bytes()); // p_filesz
            f.extend_from_slice(&len.to_le_bytes()); // p_memsz
            f.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
            f.extend_from_slice(code);
            Some(f)
        }
    }

    fn decoy_parent() -> &'static str {
        DECOY_DIR.rsplit_once('/').map(|(p, _)| p).unwrap_or("/")
    }

    /// Whether a decoy can run here: an architecture we have a decoy for and
    /// a parent directory not mounted `noexec`.
    /// Linux catalog programs are literal paths.
    pub fn expand_program(program: &str) -> String {
        program.to_string()
    }

    pub fn decoy_ready() -> Result<(), String> {
        if decoy_elf().is_none() {
            return Err("decoy_unsupported_arch".into());
        }
        let parent = CString::new(decoy_parent()).map_err(|_| "decoy_path".to_string())?;
        // SAFETY: zeroed statvfs is a valid out-parameter; path is NUL-terminated.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(parent.as_ptr(), &mut st) } != 0 {
            return Err(format!("dir:{}", decoy_parent()));
        }
        if st.f_flag & libc::ST_NOEXEC != 0 {
            return Err(format!("noexec:{}", decoy_parent()));
        }
        Ok(())
    }

    /// A file below `DECOY_DIR` that exists for one step.
    pub struct Decoy {
        /// Directories between `DECOY_DIR` and `dir`, outermost first: the
        /// directory each one lies in and its name there.
        below: Vec<(OwnedFd, CString)>,
        dir: OwnedFd,
        name: CString,
        /// The step leaves an empty file; anything else there is not ours.
        empty: bool,
    }

    /// Open `DECOY_DIR` without following a symlink and check it is ours:
    /// a directory owned by the agent's user that nobody else can write.
    /// `/dev/shm` is world-writable, so anyone could have created it first;
    /// it is also sticky, so nobody else can rename or remove ours.
    fn open_decoy_dir() -> Result<OwnedFd, String> {
        let path = CString::new(DECOY_DIR).map_err(|_| "decoy_path".to_string())?;
        // SAFETY: NUL-terminated path.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!("decoy_dir: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: fresh descriptor we own.
        let dir = unsafe { OwnedFd::from_raw_fd(fd) };
        check_ours(&dir)?;
        Ok(dir)
    }

    /// A directory of the agent's user that nobody else can enter or write.
    fn check_ours(dir: &OwnedFd) -> Result<(), String> {
        // SAFETY: zeroed stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } != 0 {
            return Err(format!("decoy_dir: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: plain syscall.
        let euid = unsafe { libc::geteuid() };
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR
            || st.st_uid != euid
            || st.st_mode & 0o077 != 0
        {
            return Err("decoy_dir_untrusted".into());
        }
        Ok(())
    }

    /// Create `DECOY_DIR` if needed and make sure it is ours.
    fn ready_decoy_dir() -> Result<OwnedFd, String> {
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(DECOY_DIR) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("decoy_dir: {e}")),
            }
        }
        open_decoy_dir()
    }

    /// Create the directory `name` in `parent` if needed and make sure it is
    /// ours; a symlink in its place is refused.
    fn ready_subdir(parent: &OwnedFd, name: &CString) -> Result<OwnedFd, String> {
        let error = || format!("decoy_dir: {}", std::io::Error::last_os_error());
        // SAFETY: valid dir fd and NUL-terminated name.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            return Err(error());
        }
        // SAFETY: as above.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(error());
        }
        // SAFETY: fresh descriptor we own.
        let dir = unsafe { OwnedFd::from_raw_fd(fd) };
        check_ours(&dir)?;
        Ok(dir)
    }

    /// Remove `name` from `dir` if it is what a step leaves there: an empty
    /// regular file. Whether the name is free now.
    fn remove_empty_file(dir: &OwnedFd, name: &CString) -> bool {
        // SAFETY: zeroed stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid dir fd, NUL-terminated name and out-parameter.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
        }
        st.st_mode & libc::S_IFMT == libc::S_IFREG
            && st.st_size == 0
            // SAFETY: valid dir fd and NUL-terminated name.
            && unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0
    }

    /// Make sure `DECOY_DIR` and the directories of `path` below it are ours
    /// and the file is not there yet. An empty one is the leftover of an
    /// earlier step; a file with content is somebody else's, so the step is
    /// refused and the file stays. The result removes the file and the
    /// directories again.
    pub fn stage_empty_file(path: &str) -> Result<Decoy, String> {
        let cstring = |s: &str| CString::new(s).map_err(|_| "decoy_name".to_string());
        let mut names = path
            .split('/')
            .map(cstring)
            .collect::<Result<Vec<_>, _>>()?;
        let name = names.pop().ok_or_else(|| "decoy_name".to_string())?;
        let mut staged = Decoy {
            below: Vec::new(),
            dir: ready_decoy_dir()?,
            name,
            empty: true,
        };
        for sub in names {
            match ready_subdir(&staged.dir, &sub) {
                Ok(child) => {
                    let parent = std::mem::replace(&mut staged.dir, child);
                    staged.below.push((parent, sub));
                }
                Err(reason) => {
                    staged.remove_dirs();
                    return Err(reason);
                }
            }
        }
        if !remove_empty_file(&staged.dir, &staged.name) {
            staged.remove_dirs();
            return Err("decoy_file_foreign".into());
        }
        Ok(staged)
    }

    /// Make sure `DECOY_DIR` is ours and holds no `name`.
    fn stage_dir(name: &str) -> Result<Decoy, String> {
        let dir = ready_decoy_dir()?;
        let cname = CString::new(name).map_err(|_| "decoy_name".to_string())?;
        // A leftover of an earlier step; ENOENT is the normal case.
        // SAFETY: valid dir fd and NUL-terminated name.
        unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) };
        Ok(Decoy {
            below: Vec::new(),
            dir,
            name: cname,
            empty: false,
        })
    }

    pub fn stage_decoy(name: &str) -> Result<Decoy, String> {
        let elf = decoy_elf().ok_or_else(|| "decoy_unsupported_arch".to_string())?;
        let decoy = stage_dir(name)?;
        // SAFETY: valid dir fd and NUL-terminated name.
        let fd = unsafe {
            libc::openat(
                decoy.dir.as_raw_fd(),
                decoy.name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o500 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(format!("decoy: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: fresh descriptor we own; closed when `file` drops, before
        // the exec (an open writer would make it fail with ETXTBSY).
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        if let Err(e) = file.write_all(&elf) {
            decoy.remove();
            return Err(format!("decoy: {e}"));
        }
        Ok(decoy)
    }

    impl Decoy {
        /// Remove the file and, when empty, its directories. Whether the file
        /// and the directories below `DECOY_DIR` are gone.
        pub fn remove(self) -> bool {
            if self.empty {
                let gone = remove_empty_file(&self.dir, &self.name);
                return self.remove_dirs() && gone;
            }
            // SAFETY: valid dir fd and NUL-terminated name.
            let rc = unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
            let gone =
                rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
            self.remove_dirs();
            gone
        }

        /// Remove the directories, innermost first; each only when empty.
        fn remove_dirs(&self) -> bool {
            let mut gone = true;
            for (parent, name) in self.below.iter().rev() {
                // SAFETY: valid dir fd and NUL-terminated name.
                gone &= unsafe {
                    libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR)
                } == 0;
            }
            // Fails harmlessly while another file is in it.
            let _ = std::fs::remove_dir(DECOY_DIR);
            gone
        }
    }

    /// Start-up: remove the decoy directory of a crashed run, only if it is
    /// ours (see [`open_decoy_dir`]).
    pub fn remove_stale_decoys() {
        if open_decoy_dir().is_ok() {
            let _ = std::fs::remove_dir_all(DECOY_DIR);
        }
    }

    /// Largest program the runner copies into a memfd.
    const MEMFD_MAX_BYTES: u64 = 64 << 20;

    const MFD_EXEC: libc::c_uint = 0x0010;

    /// Why `memfd_create` refused, as a prerequisite reason.
    pub fn memfd_refusal(errno: Option<i32>) -> String {
        match errno {
            // `vm.memfd_noexec=2` (per pid namespace) refuses `MFD_EXEC`.
            Some(libc::EACCES) => "memfd_noexec".into(),
            // A syscall filter (`SystemCallErrorNumber=EPERM`) or an LSM.
            Some(libc::EPERM) => "memfd_create_denied".into(),
            Some(e) => format!("memfd_create: {}", std::io::Error::from_raw_os_error(e)),
            None => "memfd_create".into(),
        }
    }

    /// Whether this host lets the agent create an executable memfd. A probe
    /// with the same flags as [`memfd_copy`], not a guess from the sysctl:
    /// it covers `vm.memfd_noexec`, syscall filters and LSMs alike.
    pub fn memfd_ready() -> Result<(), String> {
        let name = CString::new(MEMFD_NAME).map_err(|_| "memfd_name".to_string())?;
        let base = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // SAFETY: NUL-terminated name, plain flags.
        let mut fd = unsafe { libc::memfd_create(name.as_ptr(), base | MFD_EXEC) };
        if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            // Before Linux 6.3 there is no `MFD_EXEC` and no `memfd_noexec`.
            // SAFETY: as above.
            fd = unsafe { libc::memfd_create(name.as_ptr(), base) };
        }
        if fd < 0 {
            return Err(memfd_refusal(
                std::io::Error::last_os_error().raw_os_error(),
            ));
        }
        // SAFETY: fresh descriptor we own.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        Ok(())
    }

    /// Copy `program` into a sealed memfd and return a read-only descriptor
    /// of it (close-on-exec). The writable descriptor is closed: `execve`
    /// refuses an image that is open for writing (`ETXTBSY`). The copy is
    /// made by the agent, so the scenario child never writes (its
    /// `RLIMIT_FSIZE` stays 0, as for every other scenario).
    fn memfd_copy(program: &str) -> Result<OwnedFd, String> {
        let name = CString::new(MEMFD_NAME).map_err(|_| "memfd_name".to_string())?;
        let base = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // MFD_EXEC (Linux 6.3) keeps `vm.memfd_noexec` from making the image
        // non-executable; older kernels reject the flag.
        // SAFETY: NUL-terminated name, plain flags.
        let mut fd = unsafe { libc::memfd_create(name.as_ptr(), base | MFD_EXEC) };
        if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            // SAFETY: as above.
            fd = unsafe { libc::memfd_create(name.as_ptr(), base) };
        }
        if fd < 0 {
            return Err(format!("memfd_create: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: fresh descriptor we own.
        let mut rw = unsafe { std::fs::File::from_raw_fd(fd) };
        let src = std::fs::File::open(program).map_err(|e| format!("memfd_source: {e}"))?;
        let n = std::io::copy(&mut src.take(MEMFD_MAX_BYTES + 1), &mut rw)
            .map_err(|e| format!("memfd_copy: {e}"))?;
        if n > MEMFD_MAX_BYTES {
            return Err("memfd_source_too_large".into());
        }
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: plain fcntl on our descriptor.
        if unsafe { libc::fcntl(rw.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
            return Err(format!("memfd_seal: {}", std::io::Error::last_os_error()));
        }
        let ro = std::fs::OpenOptions::new()
            .read(true)
            .open(format!("/proc/self/fd/{}", rw.as_raw_fd()))
            .map_err(|e| format!("memfd_reopen: {e}"))?;
        drop(rw);
        Ok(OwnedFd::from(ro))
    }

    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid two-element array.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: pipe2 returned two fresh descriptors we now own.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn failed(reason: String) -> StepOutcome {
        StepOutcome {
            status: ExecStatus::SpawnFailed,
            reason: Some(reason),
            pid: None,
            start: None,
            exit_code: None,
            cleaned: true,
        }
    }

    /// Syscalls a scenario child may not make (spec K3): signalling or
    /// tracing other processes, kernel and mount changes, ownership and mode
    /// changes, namespace changes. They fail with `EPERM`.
    fn denied_syscalls() -> Vec<u32> {
        let mut v: Vec<libc::c_long> = vec![
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_rt_tgsigqueueinfo,
            libc::SYS_pidfd_send_signal,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_move_mount,
            libc::SYS_fsopen,
            libc::SYS_fsmount,
            libc::SYS_open_tree,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_reboot,
            libc::SYS_fchown,
            libc::SYS_fchownat,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_setns,
            libc::SYS_unshare,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([libc::SYS_chown, libc::SYS_lchown, libc::SYS_chmod]);
        v.into_iter().map(|n| n as u32).collect()
    }

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    /// Classic BPF deny-list filter. Built before `fork` (it allocates); the
    /// child only passes a pointer to it to `prctl`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
        const RET_K: u16 = 0x06; // BPF_RET | BPF_K
        const ALLOW: u32 = 0x7fff_0000;
        const ERRNO_EPERM: u32 = 0x0005_0000 | libc::EPERM as u32;
        let stmt = |code, k| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
        let denied = denied_syscalls();
        let mut f = vec![
            // seccomp_data.arch: another ABI than ours is refused outright.
            stmt(LD_W_ABS, 4),
            jump(JEQ_K, AUDIT_ARCH, 1, 0),
            stmt(RET_K, ERRNO_EPERM),
            // seccomp_data.nr
            stmt(LD_W_ABS, 0),
            // x32 syscalls on x86_64 carry bit 30.
            jump(JGE_K, 0x4000_0000, (denied.len() + 1) as u8, 0),
        ];
        for (i, nr) in denied.iter().enumerate() {
            // Jump to the deny return at the end on a match.
            let to_deny = (denied.len() - i) as u8;
            f.push(jump(JEQ_K, *nr, to_deny, 0));
        }
        f.push(stmt(RET_K, ALLOW));
        f.push(stmt(RET_K, ERRNO_EPERM));
        f
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        Vec::new()
    }

    /// Whether the runner died between `fork` and `PR_SET_PDEATHSIG`: the
    /// child was reparented, so its parent pid is no longer the runner's.
    /// Comparing with `1` instead refuses every step of an agent that is
    /// itself pid 1 (a container entrypoint) and misses a reparenting to a
    /// subreaper. Async-signal-safe (called between `fork` and `execve`).
    pub fn parent_gone(ppid_now: libc::pid_t, runner: libc::pid_t) -> bool {
        ppid_now != runner
    }

    pub fn run_step(step: &Planned, budget: Duration) -> StepOutcome {
        if budget.is_zero() {
            return StepOutcome {
                status: ExecStatus::Timeout,
                reason: Some("scenario_deadline".into()),
                ..failed(String::new())
            };
        }
        let (gate_r, gate_w) = match pipe() {
            Ok(p) => p,
            Err(e) => return failed(format!("pipe: {e}")),
        };
        let (hello_r, hello_w) = match pipe() {
            Ok(p) => p,
            Err(e) => return failed(format!("pipe: {e}")),
        };
        let (gr, gw, hr, hw) = (
            gate_r.as_raw_fd(),
            gate_w.as_raw_fd(),
            hello_r.as_raw_fd(),
            hello_w.as_raw_fd(),
        );

        // The registrar learns the child's pid, records its identity and only
        // then opens the gate. If registration fails it drops the gate's write
        // end unopened: the child reads EOF and never reaches `execve`.
        let registrar = std::thread::spawn(move || -> Result<(i32, u64), String> {
            let mut hello = std::fs::File::from(hello_r);
            let mut buf = [0u8; 4];
            hello
                .read_exact(&mut buf)
                .map_err(|_| "child_gone_before_hello".to_string())?;
            let pid = i32::from_ne_bytes(buf);
            let start = crate::telemetry::identity::process_start_time(pid)
                .ok_or_else(|| "no_start_time".to_string())?;
            if !registry::add_child(pid, start) {
                return Err("registry_refused".into());
            }
            let mut gate = std::fs::File::from(gate_w);
            gate.write_all(&[1]).map_err(|e| format!("gate: {e}"))?;
            Ok((pid, start))
        });

        // Memfd steps: the image and the exact argv/envp the child hands to
        // `fexecve`, all built before `fork` (the child may not allocate).
        let memfd = match &step.kind {
            Kind::Memfd { .. } => match memfd_copy(&step.program) {
                Ok(fd) => Some(fd),
                Err(e) => return failed(e),
            },
            _ => None,
        };
        let arg0 = step.program.rsplit('/').next().unwrap_or(&step.program);
        let argv: Vec<CString> = std::iter::once(arg0)
            .chain(step.args.iter().map(String::as_str))
            .filter_map(|a| CString::new(a).ok())
            .collect();
        let envp: Vec<CString> = ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"]
            .iter()
            .filter_map(|e| CString::new(*e).ok())
            .collect();
        let argv_ptrs: Vec<*const libc::c_char> = argv
            .iter()
            .map(|a| a.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let envp_ptrs: Vec<*const libc::c_char> = envp
            .iter()
            .map(|e| e.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let memfd_raw = memfd.as_ref().map_or(-1, |fd| fd.as_raw_fd());
        let (argv_addr, envp_addr) = (argv_ptrs.as_ptr() as usize, envp_ptrs.as_ptr() as usize);

        let filter = seccomp_filter();
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        let prog_addr = &prog as *const libc::sock_fprog as usize;
        let runner_pid = std::process::id() as libc::pid_t;
        let mut cmd = Command::new(&step.program);
        cmd.args(&step.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the closure runs in the forked child before `execve` and
        // only makes async-signal-safe libc calls on plain integers.
        unsafe {
            cmd.pre_exec(move || {
                // Our copies of the parent's ends would keep the pipes open.
                libc::close(gw);
                libc::close(hr);
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The agent may already be gone (PDEATHSIG only covers later).
                if parent_gone(libc::getppid(), runner_pid) {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Best effort: a kernel or unit that refuses seccomp still
                // runs the scenario (R0 is harmless by construction).
                if (*(prog_addr as *const libc::sock_fprog)).len > 0 {
                    libc::prctl(
                        libc::PR_SET_SECCOMP,
                        libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                        prog_addr,
                        0,
                        0,
                    );
                }
                let limits: [(libc::__rlimit_resource_t, u64); 5] = [
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_CPU, 10),
                    // No step writes a regular file; any attempt dies.
                    (libc::RLIMIT_FSIZE, 0),
                    (libc::RLIMIT_NOFILE, 64),
                    (libc::RLIMIT_AS, 1 << 30),
                ];
                for (res, v) in limits {
                    let lim = libc::rlimit {
                        rlim_cur: v,
                        rlim_max: v,
                    };
                    if libc::setrlimit(res, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let pid = libc::getpid().to_ne_bytes();
                if libc::write(hw, pid.as_ptr().cast(), pid.len()) != pid.len() as isize {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(hw);
                let mut byte = 0u8;
                loop {
                    let n = libc::read(gr, (&mut byte as *mut u8).cast(), 1);
                    if n == 1 {
                        break;
                    }
                    if n < 0 && *libc::__errno_location() == libc::EINTR {
                        continue;
                    }
                    // EOF: the runner refused this child.
                    return Err(std::io::Error::from_raw_os_error(libc::ECANCELED));
                }
                libc::close(gr);
                if memfd_raw >= 0 {
                    // Runs the sealed copy; returns only on failure, and then
                    // the child ends without executing anything else.
                    libc::fexecve(
                        memfd_raw,
                        argv_addr as *const *const libc::c_char,
                        envp_addr as *const *const libc::c_char,
                    );
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        // `spawn` returns once the child has exec'd (or failed), i.e. after
        // the registrar opened the gate. Our ends of the child's halves must
        // be closed afterwards so the registrar sees EOF if the child died.
        let spawned = cmd.spawn();
        // The child copied the filter at fork; ours can go once it exec'd.
        drop(cmd);
        let _ = &prog;
        drop(filter);
        drop(memfd);
        drop((argv_ptrs, envp_ptrs, argv, envp));
        drop(gate_r);
        drop(hello_w);
        let registered = registrar.join().unwrap_or(Err("registrar_panicked".into()));
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                if let Ok((pid, _)) = registered {
                    registry::child_reaped(pid);
                }
                return failed(match registered {
                    Err(r) => r,
                    Ok(_) => format!("spawn: {e}"),
                });
            }
        };
        let pid = child.id() as i32;
        let (start, registered_ok) = match registered {
            Ok((p, s)) if p == pid => (Some(s), true),
            _ => (None, false),
        };

        let deadline = Instant::now() + budget;
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {}
                Err(_) => break None,
            }
            if Instant::now() >= deadline {
                timed_out = true;
                // SAFETY: plain syscall; the child leads its own group.
                unsafe { libc::killpg(pid, libc::SIGKILL) };
                break child.wait().ok();
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        registry::child_reaped(pid);
        // Descendants left behind (a carrier's `sleep`) go with the group.
        // ESRCH means the group is already empty.
        // SAFETY: plain syscall on the child's own process group.
        let rc = unsafe { libc::killpg(pid, libc::SIGKILL) };
        let cleaned =
            rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);

        let mut out = StepOutcome {
            status: ExecStatus::Executed,
            reason: None,
            pid: Some(pid),
            start,
            exit_code: status.and_then(|s| s.code()),
            cleaned,
        };
        if !registered_ok {
            out.status = ExecStatus::SpawnFailed;
            out.reason = Some("registration_mismatch".into());
        } else if timed_out {
            out.status = ExecStatus::Timeout;
            out.reason = Some("scenario_deadline".into());
        } else if let Some(sig) = status.and_then(|s| s.signal()) {
            out.status = signal_status(pid, sig, &step.program);
            out.reason = Some(format!("signal {sig}"));
        }
        out
    }

    /// Who killed a child that ended on `sig`: local prevention (userspace
    /// enforcement noted the pid, or the kernel exec blocker, which kills
    /// with SIGKILL at exec and tells no one, has the program armed) or
    /// something else.
    pub(super) fn signal_status(pid: i32, sig: i32, program: &str) -> ExecStatus {
        if super::super::policy_killed(pid)
            || (sig == libc::SIGKILL && super::super::kernel_blocks(program))
        {
            ExecStatus::KilledByPolicy
        } else {
            ExecStatus::BlockedExternal
        }
    }
}

// Windows: compiled and clippy-checked by cross-compilation only, never run
// (ADR 0002, "Windows-Runner"). Kept in its own file so it can be reverted
// as a unit.
#[cfg(windows)]
#[path = "runner_windows.rs"]
mod imp;

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::{ExecStatus, Planned, StepOutcome};
    use std::time::Duration;

    pub fn expand_program(program: &str) -> String {
        program.to_string()
    }

    pub struct Decoy;

    impl Decoy {
        pub fn remove(self) -> bool {
            true
        }
    }

    pub fn decoy_ready() -> Result<(), String> {
        Err("runner_unavailable".into())
    }

    pub fn memfd_ready() -> Result<(), String> {
        Err("runner_unavailable".into())
    }

    pub fn stage_dir(_name: &str) -> Result<Decoy, String> {
        Err("runner_unavailable".into())
    }

    pub fn stage_decoy(_name: &str) -> Result<Decoy, String> {
        Err("runner_unavailable".into())
    }

    pub fn remove_stale_decoys() {}

    pub fn run_step(_step: &Planned, _budget: Duration) -> StepOutcome {
        StepOutcome {
            status: ExecStatus::Unsupported,
            reason: Some("runner_unavailable".into()),
            pid: None,
            start: None,
            exit_code: None,
            cleaned: true,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A child the kernel exec blocker killed (SIGKILL at exec, no userspace
    /// notice) counts as our own policy, by comm or by inode; other kills
    /// stay external.
    #[test]
    fn kernel_exec_blocker_kills_are_attributed_to_local_policy() {
        use std::collections::BTreeSet;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("trapd-kblk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let by_inode = dir.join("trapd-kblk-ino");
        std::fs::write(&by_inode, b"x").unwrap();
        let ino = std::fs::metadata(&by_inode).unwrap().ino();
        let mut comm = [0u8; 16];
        comm[..15].copy_from_slice(b"trapd-kblk-comm");
        super::super::set_kernel_blocks(Some((BTreeSet::from([comm]), BTreeSet::from([ino]))));
        let pid = i32::MAX - 7; // never noted by userspace prevention
                                // comm: basename, first 15 bytes, like the kernel's task comm
        assert_eq!(
            imp::signal_status(pid, libc::SIGKILL, "/opt/x/trapd-kblk-comm-long-name"),
            ExecStatus::KilledByPolicy
        );
        assert_eq!(
            imp::signal_status(pid, libc::SIGKILL, by_inode.to_str().unwrap()),
            ExecStatus::KilledByPolicy
        );
        assert_eq!(
            imp::signal_status(pid, libc::SIGKILL, "/bin/trapd-kblk-other"),
            ExecStatus::BlockedExternal
        );
        // The blocker kills with SIGKILL only.
        assert_eq!(
            imp::signal_status(pid, libc::SIGTERM, "/opt/x/trapd-kblk-comm"),
            ExecStatus::BlockedExternal
        );
        super::super::set_kernel_blocks(None);
        assert_eq!(
            imp::signal_status(pid, libc::SIGKILL, "/opt/x/trapd-kblk-comm"),
            ExecStatus::BlockedExternal
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    use trapd_validation::catalog::{Method, Platform, Variant};

    fn scenario(id: &str, steps: Vec<Step>, timeout: u64) -> Scenario {
        Scenario {
            id: id.into(),
            version: 1,
            platform: Platform::Linux,
            title: "t".into(),
            description: "d".into(),
            technique: "T1059.004".into(),
            tactic: "execution".into(),
            risk: 0,
            method: Method::Carrier,
            min_agent_version: "0.8.0".into(),
            timeout_secs: timeout,
            event_budget: 10,
            hit_budget: 5,
            requires: vec![],
            variants: vec![Variant { steps }],
        }
    }

    fn no_drops() -> BTreeMap<String, u64> {
        BTreeMap::new()
    }

    fn env<'a>(
        drops: &'a (dyn Fn() -> BTreeMap<String, u64> + Sync),
        exists: &'a (dyn Fn(&str) -> bool + Sync),
    ) -> Env<'a> {
        Env {
            max_risk: 0,
            disabled: &[],
            observe: Duration::from_millis(10),
            drops,
            exists,
            memory_scan: None,
        }
    }

    #[test]
    fn executes_registers_and_cleans_up() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let s = scenario(
            "lnx.test.true",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "exit 0".into()],
            }],
            10,
        );
        let run = Uuid::new_v4();
        let r = run_scenario(run, &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Executed, "{:?}", r.reason);
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(r.steps.len(), 1);
        assert!(r.steps[0].pid.is_some() && r.steps[0].process_start_time.is_some());
        assert_eq!(r.cleanup, "ok");
        // The registry holds the exact identity of the child.
        let mut ev = trapd_schema::AgentEvent::new(
            "a".into(),
            "h".into(),
            trapd_schema::EventClass::Process,
            trapd_schema::EventAction::Exec,
            trapd_schema::Severity::Info,
            trapd_schema::EventData::ProcessExec(Box::new(trapd_schema::ExecEventData {
                pid: r.steps[0].pid.unwrap(),
                process_start_time: r.steps[0].process_start_time,
                exe: "/bin/sh".into(),
                ..Default::default()
            })),
        );
        registry::stamp(&mut ev);
        assert_eq!(ev.validation.as_ref().map(|m| m.run_id), Some(run));
    }

    #[test]
    fn timeout_kills_the_group() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let s = scenario(
            "lnx.test.sleep",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "sleep 30 & sleep 30".into()],
            }],
            1,
        );
        let t0 = std::time::Instant::now();
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Timeout);
        assert!(t0.elapsed() < Duration::from_secs(5));
        let pid = r.steps[0].pid.unwrap();
        // Nothing of the group survives.
        std::thread::sleep(Duration::from_millis(100));
        // Killed members may linger as zombies until init reaps them; none
        // may still be running.
        let running: Vec<String> = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| std::fs::read_to_string(e.ok()?.path().join("stat")).ok())
            .filter(|stat| {
                let rest = stat.rsplit_once(") ").map(|x| x.1).unwrap_or("");
                let f: Vec<&str> = rest.split_whitespace().collect();
                f.len() > 3 && f[2] == pid.to_string() && f[0] != "Z"
            })
            .collect();
        assert!(running.is_empty(), "{running:?}");
    }

    #[test]
    fn missing_program_is_a_prerequisite_not_a_failure() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let s = scenario(
            "lnx.test.missing",
            vec![Step::Exec {
                program: "/usr/bin/definitely-not-here".into(),
                args: vec![],
            }],
            5,
        );
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing);
        assert!(r.steps.is_empty());
    }

    #[test]
    fn any_program_requirement_picks_first_present() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let mut s = scenario(
            "lnx.test.require",
            vec![Step::Exec {
                program: REQUIRED_PROGRAM.into(),
                args: vec!["-c".into(), "exit 3".into()],
            }],
            5,
        );
        s.requires = vec!["any_program:/nope/x,/bin/sh".into()];
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Executed, "{:?}", r.reason);
        assert_eq!(r.exit_code, Some(3));
        assert_eq!(r.steps[0].exe, "/bin/sh");
        s.requires = vec!["any_program:/nope/x,/nope/y".into()];
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing);
    }

    #[test]
    fn external_kill_is_reported_as_blocked() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let probe = std::env::temp_dir()
            .join(format!("trapd-val-probe-{}", Uuid::new_v4()))
            .to_string_lossy()
            .into_owned();
        let s = scenario(
            "lnx.test.selfkill",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                // FSIZE 0: the write kills the shell with SIGXFSZ, a signal
                // the runner did not send.
                args: vec![
                    "-c".into(),
                    "echo x > \"$1\"".into(),
                    "sh".into(),
                    probe.clone(),
                ],
            }],
            5,
        );
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        let _ = std::fs::remove_file(&probe);
        assert_eq!(r.exec_status, ExecStatus::BlockedExternal, "{r:?}");
    }

    #[test]
    fn seccomp_denies_signals_to_other_processes() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        // `kill -0` only probes; with the filter it fails with EPERM.
        let s = scenario(
            "lnx.test.seccomp",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "kill -0 $PPID 2>/dev/null && exit 0 || exit 7".into(),
                ],
            }],
            5,
        );
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exit_code, Some(7), "{r:?}");
        // Plain work still runs under the filter.
        let s = scenario(
            "lnx.test.seccomp_ok",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), ": 'text'; /bin/true".into()],
            }],
            5,
        );
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exit_code, Some(0), "{r:?}");
    }

    #[test]
    fn child_has_empty_environment_and_no_file_writes() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        // FSIZE 0: writing a regular file kills the shell with SIGXFSZ, but
        // reading the environment shows only PATH and LANG.
        let s = scenario(
            "lnx.test.env",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "[ -z \"$HOME\" ] && [ \"$(ulimit -f)\" = 0 ] && [ \"$(ulimit -n)\" = 64 ]"
                        .into(),
                ],
            }],
            5,
        );
        std::env::set_var("TRAPD_VALIDATION_LEAK_TEST", "1");
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exit_code, Some(0), "{r:?}");
    }

    #[test]
    fn risk_and_disabled_are_refused_before_anything_runs() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let mut s = scenario(
            "lnx.test.risk",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "exit 0".into()],
            }],
            5,
        );
        s.risk = 1;
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::RiskNotAllowed);
        s.risk = 0;
        let disabled = vec!["lnx.test.risk".to_string()];
        let mut e = env(&no_drops, &path_exists);
        e.disabled = &disabled;
        let r = run_scenario(Uuid::new_v4(), &s, &e);
        assert_eq!(r.exec_status, ExecStatus::Disabled);
    }

    #[test]
    fn drop_deltas_are_reported() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let calls = std::sync::atomic::AtomicU64::new(0);
        let drops = move || {
            let n = calls.fetch_add(5, std::sync::atomic::Ordering::SeqCst);
            BTreeMap::from([
                ("userspace_channel_full".to_string(), n),
                ("event_too_large".to_string(), 7),
            ])
        };
        let s = scenario(
            "lnx.test.drops",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "exit 0".into()],
            }],
            5,
        );
        let r = run_scenario(Uuid::new_v4(), &s, &env(&drops, &path_exists));
        assert_eq!(
            r.drops_during,
            BTreeMap::from([("userspace_channel_full".to_string(), 5)])
        );
    }

    fn r1(mut s: Scenario) -> Scenario {
        s.risk = 1;
        s
    }

    fn env_r1<'a>(
        drops: &'a (dyn Fn() -> BTreeMap<String, u64> + Sync),
        exists: &'a (dyn Fn(&str) -> bool + Sync),
    ) -> Env<'a> {
        Env {
            max_risk: 1,
            ..env(drops, exists)
        }
    }

    /// Processes whose `/proc/<pid>/exe` matches, while they run.
    fn find_exe(prefix: &str) -> Vec<i32> {
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| {
                std::fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| p.to_string_lossy().starts_with(prefix))
                    .unwrap_or(false)
            })
            .collect()
    }

    #[test]
    fn decoy_runs_from_dev_shm_does_nothing_and_is_removed() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        if imp::decoy_ready().is_err() {
            eprintln!("skipped: no executable decoy directory here");
            return;
        }
        let s = r1(scenario(
            "lnx.test.decoy",
            vec![
                Step::Exec {
                    program: "/bin/sh".into(),
                    args: vec!["-c".into(), "exit 0".into()],
                },
                Step::ExecDecoy {
                    name: "update".into(),
                    args: vec!["--rm".into(), "-rf".into(), "/".into()],
                },
            ],
            10,
        ));
        let run = Uuid::new_v4();
        let r = run_scenario(run, &s, &env_r1(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Executed, "{r:?}");
        // The decoy ignores its arguments and only exits 0.
        assert_eq!(r.exit_code, Some(0), "{r:?}");
        assert_eq!(r.steps.len(), 2);
        assert_eq!(r.steps[1].exe, "/dev/shm/trapd-validation/update");
        assert!(r.steps[1].pid.is_some() && r.steps[1].process_start_time.is_some());
        assert_eq!(r.cleanup, "ok");
        assert!(
            !std::path::Path::new(trapd_validation::catalog::DECOY_DIR).exists(),
            "decoy directory removed"
        );
        // Without R1 nothing is written.
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::RiskNotAllowed);
    }

    #[test]
    fn startup_file_step_creates_an_empty_file_and_removes_it() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let dir = trapd_validation::catalog::DECOY_DIR;
        let file = format!("{dir}/.profile");
        let s = r1(scenario(
            "lnx.test.startup",
            vec![Step::StartupFile {
                name: ".profile".into(),
            }],
            10,
        ));
        let r = run_scenario(Uuid::new_v4(), &s, &env_r1(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Executed, "{r:?}");
        // The shell reports a file it could not create with another status.
        assert_eq!(r.exit_code, Some(0), "{r:?}");
        assert_eq!(r.steps[0].exe, "/bin/sh");
        assert_eq!(r.cleanup, "ok");
        assert!(!std::path::Path::new(dir).exists());

        // What the child leaves behind before the runner removes it.
        let staged = imp::stage_empty_file(".profile").unwrap();
        let step = resolve(&s.variants[0].steps[0], None).unwrap();
        assert!(registry::arm(Uuid::new_v4(), &s.id, 0));
        let outcome = imp::run_step(&step, Duration::from_secs(5));
        registry::disarm(registry::RETAIN);
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 0);
        assert!(staged.remove());
        assert!(!std::path::Path::new(dir).exists());

        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::RiskNotAllowed);
    }

    #[test]
    fn marker_file_steps_leave_nothing_behind() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let dir = std::path::Path::new(trapd_validation::catalog::DECOY_DIR);
        for path in trapd_validation::catalog::MARKER_FILES {
            let s = r1(scenario(
                "lnx.test.marker",
                vec![Step::MarkerFile {
                    path: (*path).into(),
                }],
                10,
            ));
            let r = run_scenario(Uuid::new_v4(), &s, &env_r1(&no_drops, &path_exists));
            assert_eq!(r.exec_status, ExecStatus::Executed, "{path}: {r:?}");
            // The shell reports a file it could not create with another status.
            assert_eq!(r.exit_code, Some(0), "{path}: {r:?}");
            assert_eq!(r.cleanup, "ok", "{path}");
            assert!(!dir.exists(), "{path}");

            let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
            assert_eq!(r.exec_status, ExecStatus::RiskNotAllowed);
            assert!(!dir.exists(), "{path}");
        }
    }

    #[test]
    fn marker_file_of_an_interrupted_run_is_cleaned_up() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let dir = std::path::Path::new(trapd_validation::catalog::DECOY_DIR);
        let path = ".ssh/authorized_keys";
        // The agent was killed between the step and the removal.
        let interrupt = || {
            std::mem::forget(imp::stage_empty_file(path).unwrap());
            std::fs::write(dir.join(path), "").unwrap();
        };
        interrupt();
        // The next start of the agent removes it ...
        remove_stale_decoys();
        assert!(!dir.exists());
        // ... and so does the next run.
        interrupt();
        let staged = imp::stage_empty_file(path).unwrap();
        assert!(!dir.join(path).exists());
        assert!(staged.remove());
        assert!(!dir.exists());
    }

    #[test]
    fn marker_file_with_foreign_content_is_refused_and_kept() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let dir = std::path::Path::new(trapd_validation::catalog::DECOY_DIR);
        let _ = std::fs::remove_dir_all(dir);
        let s = r1(scenario(
            "lnx.test.marker",
            vec![Step::MarkerFile {
                path: "etc/crontab".into(),
            }],
            10,
        ));
        let refused = |reason: &str| {
            let r = run_scenario(Uuid::new_v4(), &s, &env_r1(&no_drops, &path_exists));
            assert_eq!(r.exec_status, ExecStatus::SpawnFailed, "{r:?}");
            assert!(r.reason.as_deref().unwrap().starts_with(reason), "{r:?}");
            assert!(r.steps.is_empty());
        };
        let mkdir = |p: &std::path::Path| {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(p)
                .unwrap()
        };
        mkdir(&dir.join("etc"));
        let file = dir.join("etc/crontab");
        std::fs::write(&file, "foreign").unwrap();
        refused("decoy_file_foreign");
        assert_eq!(std::fs::read(&file).unwrap(), b"foreign");
        // A link to an empty file is not the file a step leaves.
        std::fs::remove_file(&file).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "").unwrap();
        symlink(&target, &file).unwrap();
        refused("decoy_file_foreign");
        assert!(target.exists() && file.is_symlink());
        // Content that appears during the step is kept and reported.
        std::fs::remove_file(&file).unwrap();
        let staged = imp::stage_empty_file("etc/crontab").unwrap();
        std::fs::write(&file, "foreign").unwrap();
        assert!(!staged.remove());
        assert_eq!(std::fs::read(&file).unwrap(), b"foreign");
        // A link in place of a directory leads out of the decoy directory.
        std::fs::remove_dir_all(dir.join("etc")).unwrap();
        let outside = std::env::temp_dir().join(format!("trapd-val-{}", Uuid::new_v4()));
        mkdir(&outside);
        symlink(&outside, dir.join("etc")).unwrap();
        refused("decoy_dir");
        assert!(!outside.join("crontab").exists());
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir(&outside).unwrap();
    }

    #[test]
    fn a_scenario_waits_until_its_absent_path_is_gone() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let mut s = scenario(
            "lnx.test.absent",
            vec![Step::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "exit 0".into()],
            }],
            10,
        );
        s.requires = vec!["absent:/var/log/trapd-validation.absent".into()];
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &|_: &str| true));
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing);
        assert_eq!(
            r.reason.as_deref(),
            Some("absent:/var/log/trapd-validation.absent")
        );
        assert!(r.steps.is_empty());
        let r = run_scenario(Uuid::new_v4(), &s, &env(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::Executed, "{r:?}");
    }

    #[test]
    fn decoy_directory_owned_by_someone_else_is_refused() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        use std::os::unix::fs::PermissionsExt;
        let dir = trapd_validation::catalog::DECOY_DIR;
        let _ = std::fs::remove_dir_all(dir);
        // A pre-created, group/world-writable directory (as another user
        // could leave in /dev/shm) must not be written into.
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let refused = imp::stage_decoy("x");
        assert_eq!(refused.err().as_deref(), Some("decoy_dir_untrusted"));
        assert!(!std::path::Path::new(dir).join("x").exists());
        // Start-up cleanup leaves a directory that is not ours alone.
        remove_stale_decoys();
        assert!(std::path::Path::new(dir).exists());
        std::fs::remove_dir(dir).unwrap();
        // A symlink in its place is refused as well.
        std::os::unix::fs::symlink("/etc", dir).unwrap();
        assert!(imp::stage_decoy("x").is_err());
        assert!(!std::path::Path::new("/etc/x").exists());
        std::fs::remove_file(dir).unwrap();
        // Our own leftover is removed at start-up.
        let d = imp::stage_decoy("x").unwrap();
        std::mem::forget(d);
        remove_stale_decoys();
        assert!(!std::path::Path::new(dir).exists());
    }

    #[test]
    fn memfd_refusals_name_the_host_setting() {
        assert_eq!(imp::memfd_refusal(Some(libc::EACCES)), "memfd_noexec");
        assert_eq!(imp::memfd_refusal(Some(libc::EPERM)), "memfd_create_denied");
        assert!(imp::memfd_refusal(Some(libc::EMFILE)).starts_with("memfd_create: "));
    }

    #[test]
    fn memfd_noexec_2_is_a_missing_prerequisite() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        // `vm.memfd_noexec` is per pid namespace; 2 refuses `MFD_EXEC`.
        let strict =
            std::fs::read_to_string("/proc/sys/vm/memfd_noexec").is_ok_and(|v| v.trim() == "2");
        assert_eq!(
            imp::memfd_ready(),
            if strict {
                Err("memfd_noexec".into())
            } else {
                Ok(())
            }
        );
        if !strict {
            return;
        }
        let s = r1(scenario(
            "lnx.test.memfd_noexec",
            vec![Step::MemfdExec {
                program: "/bin/sh".into(),
                hold_secs: 1,
            }],
            60,
        ));
        let mut e = env_r1(&no_drops, &path_exists);
        e.memory_scan = Some(Duration::from_secs(1));
        let r = run_scenario(Uuid::new_v4(), &s, &e);
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing, "{r:?}");
        assert_eq!(r.reason.as_deref(), Some("memfd_noexec"));
        assert!(r.steps.is_empty());
    }

    #[test]
    fn memfd_step_runs_sleep_from_memory_and_needs_the_memory_scan() {
        let _g = registry::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        registry::reset();
        let s = r1(scenario(
            "lnx.test.memfd",
            vec![Step::MemfdExec {
                program: "/bin/sh".into(),
                hold_secs: 1,
            }],
            60,
        ));
        // No memory scan, nothing to prove: refused before anything runs.
        let r = run_scenario(Uuid::new_v4(), &s, &env_r1(&no_drops, &path_exists));
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing);
        assert_eq!(r.reason.as_deref(), Some("memory_scan_disabled"));
        // An interval that does not fit the timeout is refused as well.
        let mut e = env_r1(&no_drops, &path_exists);
        e.memory_scan = Some(Duration::from_secs(120));
        let r = run_scenario(Uuid::new_v4(), &s, &e);
        assert_eq!(r.exec_status, ExecStatus::PrerequisiteMissing, "{r:?}");
        assert!(r.steps.is_empty());
        if imp::memfd_ready().is_err() {
            eprintln!("skipped: no executable memfd here (vm.memfd_noexec=2?)");
            return;
        }

        // The step itself (the scan floor of 30 s is applied by
        // `run_scenario`; here the planned step sleeps 2 s).
        assert!(registry::arm(Uuid::new_v4(), "lnx.test.memfd", 0));
        let watcher = std::thread::spawn(|| {
            let t0 = std::time::Instant::now();
            while t0.elapsed() < Duration::from_secs(3) {
                if let Some(pid) = find_exe("/memfd:trapd-validation").first().copied() {
                    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
                    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
                    // An exec in progress shows the new image before its
                    // arguments: look again.
                    if cmdline.is_empty() {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    let fsize = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
                    return Some((maps, cmdline, fsize));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            None
        });
        let plan = Planned {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 2; :".into()],
            kind: Kind::Memfd { hold_secs: 1 },
        };
        let out = imp::run_step(&plan, Duration::from_secs(10));
        registry::disarm(Duration::ZERO);
        assert_eq!(out.status, ExecStatus::Executed, "{:?}", out.reason);
        assert_eq!(out.exit_code, Some(0));
        let (maps, cmdline, limits) = watcher.join().unwrap().expect("memfd process seen");
        assert_eq!(cmdline, b"sh\x00-c\x00sleep 2; :\x00");
        // The agent's memory scan flags exactly this.
        let hits: Vec<_> = crate::collectors::linux::memscan::parse_maps(&maps)
            .iter()
            .filter_map(crate::collectors::linux::memscan::classify_region)
            .map(|f| f.rule_id)
            .collect();
        assert!(hits.contains(&"memory.memfd_exec"), "{hits:?}\n{maps}");
        // The child still cannot write files.
        let fsize = limits
            .lines()
            .find(|l| l.starts_with("Max file size"))
            .unwrap()
            .split_whitespace()
            .nth(3)
            .unwrap()
            .to_string();
        assert_eq!(fsize, "0");
    }

    #[test]
    fn parent_check_compares_with_the_runner_not_with_init() {
        // An agent that is pid 1 (container entrypoint) still runs steps.
        assert!(!imp::parent_gone(1, 1));
        assert!(!imp::parent_gone(4242, 4242));
        // Reparented to init or to a subreaper: the runner is gone.
        assert!(imp::parent_gone(1, 4242));
        assert!(imp::parent_gone(77, 4242));
    }

    #[test]
    fn decoy_elf_is_tiny_and_valid() {
        let elf = imp::decoy_elf().expect("decoy for this architecture");
        assert!(elf.len() < 160);
        assert_eq!(&elf[..4], b"\x7fELF");
    }

    #[test]
    fn shipped_catalog_resolves_on_this_host() {
        for s in &trapd_validation::catalog::catalog().scenarios {
            for v in &s.variants {
                for step in &v.steps {
                    let chosen = trapd_validation::catalog::required_programs(s)
                        .into_iter()
                        .next();
                    assert!(resolve(step, chosen).is_some(), "{}", s.id);
                }
            }
        }
    }

    #[test]
    fn loopback_connect_passes_address_and_port_as_arguments() {
        let step = Step::ConnectLoopback {
            port: 9,
            addr: trapd_validation::catalog::TEST_INDICATOR_IP,
        };
        let p = resolve(&step, None).unwrap();
        assert_eq!(p.program, "/bin/bash");
        assert_eq!(
            p.args,
            [
                "-c",
                "exec 3<>\"/dev/tcp/$1/$2\"",
                "bash",
                "127.77.77.77",
                "9"
            ]
        );
        let step = Step::ConnectLoopback {
            port: 22,
            addr: std::net::Ipv4Addr::LOCALHOST,
        };
        assert_eq!(
            &resolve(&step, None).unwrap().args[3..],
            ["127.0.0.1", "22"]
        );
    }
}
