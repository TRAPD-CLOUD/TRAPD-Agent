//! Kernel-observed attempts to take over the agent's own processes.
//!
//! The eBPF syscall collector reports every `ptrace(2)` and
//! `process_vm_writev(2)` call and every writable `open` of a path. This module
//! decides which of those target the agent, its guard or its watchdog and turns
//! them into one `selfprotect.process_injection` finding:
//!
//! * `ptrace` `ATTACH`/`SEIZE` (debugger attach) and the write requests
//!   (`POKE*`, `SET*REGS`, `SETREGSET`),
//! * `process_vm_writev` into the agent,
//! * a writable open of `/proc/<agent pid>/mem` (or `.../task/<tid>/mem`).
//!
//! Why a finding and not only the generic `process/ptrace` telemetry: a root
//! attacker with `CAP_SYS_PTRACE` is not stopped by `PR_SET_DUMPABLE=0` or Yama
//! scope 1, and the `TracerPid` poll of `process_integrity` misses an
//! attach/inject/detach that finishes between two ticks (field test, `strace -p`).
//!
//! Detection only. Blocking would need the BPF LSM (`lsm=...,bpf`), which
//! stock Ubuntu/Debian/RHEL kernels do not enable, or killing the caller from
//! eBPF (`bpf_send_signal`), which a root attacker outruns and which would kill
//! an administrator's debugger. Yama scope 3 (`kernel.yama.ptrace_scope=3`)
//! is the existing host-level control for hosts that can give up ptrace.
//!
//! Limits: the `/proc/<pid>/mem` match is on the path string the caller passed,
//! so a relative open (`chdir("/proc/<pid>"); open("mem")`) or a read-only open
//! is not seen here (read-only opens are filtered in the kernel for volume).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::schema::{AgentEvent, DetectionData, EventAction, EventClass, EventData, Severity};

pub const RULE_ID: &str = "selfprotect.process_injection";

/// `request` the eBPF side writes for a `process_vm_writev` call on the ptrace
/// ring. Must match `PROCESS_VM_WRITEV_REQUEST` in trapd-agent-ebpf/src/ptrace.rs.
pub const PROCESS_VM_WRITEV_REQUEST: u32 = 0xFFFF_0001;

/// Same actor, target and technique closer than this is one finding.
const DEDUP: Duration = Duration::from_secs(60);
const MAX_TRACKED: usize = 1024;

/// How the agent was accessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Technique {
    PtraceAttach,
    PtraceWrite,
    ProcessVmWritev,
    ProcMemWrite,
}

impl Technique {
    pub fn as_str(self) -> &'static str {
        match self {
            Technique::PtraceAttach => "ptrace_attach",
            Technique::PtraceWrite => "ptrace_write",
            Technique::ProcessVmWritev => "process_vm_writev",
            Technique::ProcMemWrite => "proc_mem_write",
        }
    }
}

/// The technique of a ptrace-ring `request`, or `None` for requests that
/// neither attach nor write (PEEK*, GETREGS, CONT, DETACH, ...).
pub fn classify_request(request: u32) -> Option<Technique> {
    match request {
        // PTRACE_ATTACH, PTRACE_SEIZE
        16 | 0x4206 => Some(Technique::PtraceAttach),
        // POKETEXT, POKEDATA, POKEUSER, SETREGS, SETFPREGS, SETREGSET
        4 | 5 | 6 | 13 | 15 | 0x4205 => Some(Technique::PtraceWrite),
        PROCESS_VM_WRITEV_REQUEST => Some(Technique::ProcessVmWritev),
        _ => None,
    }
}

/// Whether open(2) flags can write (`O_WRONLY` or `O_RDWR`).
pub fn writable(flags: u64) -> bool {
    flags & 3 != 0
}

/// The pid named by `/proc/<pid>/mem` or `/proc/<pid>/task/<tid>/mem` (the
/// thread id when given, since that is the task whose memory is opened).
/// `self`/`thread-self` and anything else return `None`.
pub fn proc_mem_target(path: &str) -> Option<u32> {
    let rest = path.strip_prefix("/proc/")?;
    let parts: Vec<&str> = rest
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let num = |s: &str| s.parse::<u32>().ok().filter(|p| *p > 0);
    match parts.as_slice() {
        [pid, "mem"] => num(pid),
        [pid, "task", tid, "mem"] => num(pid).and(num(tid)),
        _ => None,
    }
}

/// Thread-group id of `pid` (a thread id maps to its process).
fn tgid_of(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:").and_then(|v| v.trim().parse().ok()))
}

/// Pids of the agent's own processes: this one, the verified guard, the watchdog.
pub fn protected_pids() -> Vec<u32> {
    let mut pids = vec![std::process::id()];
    pids.extend(super::guard::agent_link::verified_guard_pid());
    pids.extend(super::watchdog::pid());
    pids
}

/// The protected pid `target` belongs to (directly or as one of its threads).
pub fn protected_target(target: u32, protected: &[u32]) -> Option<u32> {
    if target == 0 {
        return None;
    }
    if protected.contains(&target) {
        return Some(target);
    }
    tgid_of(target).filter(|t| protected.contains(t))
}

/// Who did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
}

/// Rate limit per (actor, target, technique).
#[derive(Default)]
pub struct Tracker {
    seen: HashMap<(u32, u32, Technique), Instant>,
}

impl Tracker {
    /// The finding for this access, or `None` when the actor is itself one of
    /// the agent's processes or the same access was reported within [`DEDUP`].
    pub fn check(
        &mut self,
        now: Instant,
        actor: &Actor,
        target: u32,
        technique: Technique,
        protected: &[u32],
    ) -> Option<DetectionData> {
        if protected.contains(&actor.pid) {
            return None;
        }
        let key = (actor.pid, target, technique);
        if self
            .seen
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < DEDUP)
        {
            return None;
        }
        if self.seen.len() >= MAX_TRACKED {
            self.seen.retain(|_, t| now.duration_since(*t) < DEDUP);
            if self.seen.len() >= MAX_TRACKED {
                self.seen.clear();
            }
        }
        self.seen.insert(key, now);
        Some(finding(actor, target, technique))
    }
}

pub fn finding(actor: &Actor, target: u32, technique: Technique) -> DetectionData {
    let what = match technique {
        Technique::PtraceAttach => "attached to it with ptrace",
        Technique::PtraceWrite => "wrote its memory or registers with ptrace",
        Technique::ProcessVmWritev => "wrote its memory with process_vm_writev",
        Technique::ProcMemWrite => "opened its /proc/<pid>/mem for writing",
    };
    DetectionData {
        rule_id: RULE_ID.into(),
        title: "Process accessed the TRAPD agent's memory".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1055".into()),
        confidence: 90,
        subject: format!("pid:{target}"),
        detail: format!(
            "Process {} (pid {}, uid {}) {what} (agent process pid {target}). \
             This can be used to inject code into or silence the agent.",
            actor.comm, actor.pid, actor.uid
        ),
        evidence: serde_json::json!({
            "technique": technique.as_str(),
            "actor_pid": actor.pid,
            "actor_uid": actor.uid,
            "actor_comm": actor.comm,
            "target_pid": target,
        }),
        ..Default::default()
    }
}

pub fn event(agent_id: &str, hostname: &str, data: DetectionData) -> AgentEvent {
    AgentEvent::new(
        agent_id.to_string(),
        hostname.to_string(),
        EventClass::Detection,
        EventAction::Detected,
        Severity::High,
        EventData::Detection(Box::new(data)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(pid: u32) -> Actor {
        Actor {
            pid,
            uid: 0,
            comm: "strace".into(),
        }
    }

    #[test]
    fn attach_seize_and_writes_are_classified_reads_are_not() {
        assert_eq!(classify_request(16), Some(Technique::PtraceAttach));
        assert_eq!(classify_request(0x4206), Some(Technique::PtraceAttach));
        for r in [4, 5, 6, 13, 15, 0x4205] {
            assert_eq!(classify_request(r), Some(Technique::PtraceWrite), "{r}");
        }
        assert_eq!(
            classify_request(PROCESS_VM_WRITEV_REQUEST),
            Some(Technique::ProcessVmWritev)
        );
        // TRACEME, PEEKDATA, GETREGS, CONT, DETACH, INTERRUPT
        for r in [0, 2, 12, 7, 17, 0x4207] {
            assert_eq!(classify_request(r), None, "{r}");
        }
    }

    #[test]
    fn proc_mem_paths_are_parsed() {
        assert_eq!(proc_mem_target("/proc/1234/mem"), Some(1234));
        assert_eq!(proc_mem_target("/proc/1234/task/1240/mem"), Some(1240));
        assert_eq!(proc_mem_target("/proc//1234/./mem"), Some(1234));
        assert_eq!(proc_mem_target("/proc/self/mem"), None);
        assert_eq!(proc_mem_target("/proc/1234/environ"), None);
        assert_eq!(proc_mem_target("/proc/1234/mem/x"), None);
        assert_eq!(proc_mem_target("/proc/0/mem"), None);
        assert_eq!(proc_mem_target("/tmp/proc/1234/mem"), None);
        assert_eq!(proc_mem_target("mem"), None);
    }

    #[test]
    fn only_writable_opens_count() {
        assert!(!writable(0)); // O_RDONLY
        assert!(writable(1));
        assert!(writable(2));
        assert!(writable(0o2 | 0o2000000)); // O_RDWR|O_CLOEXEC
    }

    #[test]
    fn a_thread_of_a_protected_process_is_protected() {
        let me = std::process::id();
        assert_eq!(protected_target(me, &[me]), Some(me));
        // A second thread of this test process resolves to our tgid.
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            tx.send(nix::unistd::gettid().as_raw() as u32).unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let tid = rx.recv().unwrap();
        assert_ne!(tid, me);
        assert_eq!(protected_target(tid, &[me]), Some(me));
        h.join().unwrap();
        assert_eq!(protected_target(0, &[me]), None);
        assert_eq!(protected_target(1, &[me]), None);
    }

    #[test]
    fn a_foreign_attach_is_a_high_finding_once_per_window() {
        let mut t = Tracker::default();
        let now = Instant::now();
        let d = t
            .check(now, &actor(999), 42, Technique::PtraceAttach, &[42])
            .expect("finding");
        assert_eq!(d.rule_id, RULE_ID);
        assert_eq!(d.evidence["technique"], "ptrace_attach");
        assert_eq!(d.evidence["actor_comm"], "strace");
        assert_eq!(d.evidence["target_pid"], 42);
        let ev = event("a", "h", d);
        assert_eq!(ev.severity, Severity::High);

        assert!(t
            .check(now, &actor(999), 42, Technique::PtraceAttach, &[42])
            .is_none());
        // A different technique by the same actor is new information.
        assert!(t
            .check(now, &actor(999), 42, Technique::ProcMemWrite, &[42])
            .is_some());
        // After the window it is reported again.
        assert!(t
            .check(now + DEDUP, &actor(999), 42, Technique::PtraceAttach, &[42])
            .is_some());
    }

    #[test]
    fn the_agents_own_processes_are_not_actors() {
        let mut t = Tracker::default();
        // e.g. the watchdog or guard touching the agent.
        assert!(t
            .check(
                Instant::now(),
                &actor(7),
                42,
                Technique::PtraceAttach,
                &[42, 7]
            )
            .is_none());
    }
}
