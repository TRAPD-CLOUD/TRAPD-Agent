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
use trapd_validation::catalog::{Scenario, Step, REQUIRED_PROGRAM};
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
    if !cfg!(target_os = "linux") {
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
        match resolve(step, chosen_program) {
            Some(p) if (env.exists)(&p.program) => plan.push(p),
            Some(p) => {
                return refuse(
                    result,
                    ExecStatus::PrerequisiteMissing,
                    format!("program:{}", p.program),
                )
            }
            None => return refuse(result, ExecStatus::SpawnFailed, "unresolvable_step".into()),
        }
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
        let outcome = imp::run_step(step, remaining);
        any_spawned |= outcome.pid.is_some();
        cleanup_ok &= outcome.cleaned;
        result.steps.push(StepRecord {
            step: step_no,
            pid: outcome.pid,
            process_start_time: outcome.start,
            exe: step.program.clone(),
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

/// A step reduced to one `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub program: String,
    pub args: Vec<String>,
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
            })
        }
        Step::OpenClose { path } => Some(Planned {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), ": < \"$1\"".into(), "sh".into(), path.clone()],
        }),
        Step::ConnectLoopback { port } => Some(Planned {
            program: "/bin/bash".into(),
            args: vec![
                "-c".into(),
                "exec 3<>\"/dev/tcp/127.0.0.1/$1\"".into(),
                "bash".into(),
                port.to_string(),
            ],
        }),
    }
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
    use super::{registry, ExecStatus, Planned, StepOutcome};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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

        let filter = seccomp_filter();
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        let prog_addr = &prog as *const libc::sock_fprog as usize;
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
                if libc::getppid() == 1 {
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
            out.status = if super::super::policy_killed(pid) {
                ExecStatus::KilledByPolicy
            } else {
                ExecStatus::BlockedExternal
            };
            out.reason = Some(format!("signal {sig}"));
        }
        out
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::{ExecStatus, Planned, StepOutcome};
    use std::time::Duration;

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
}
