//! eBPF-backed exec tracer for Linux.
//!
//! Attaches to the `sched/sched_process_exec` tracepoint and delivers one
//! [`ExecEventData`] per successful `execve(2)` call — catching short-lived
//! processes (reverse shells, loaders, one-shot scripts) that the 3-second
//! polling collector would miss entirely.
//!
//! ## Setup
//!
//! 1. Build the eBPF program:  `cargo xtask build-ebpf --release`
//! 2. Install the binary:       `cp target/bpfel-unknown-none/release/trapd-agent-exec /usr/lib/trapd-agent/`
//! 3. Run the agent as root (or grant CAP_BPF + CAP_PERFMON).
//!
//! The collector logs a warning and exits cleanly if the eBPF binary is not
//! found or if the required capabilities are missing — all other collectors
//! continue running.
//!
//! ## Kernel requirements
//!
//! | Feature             | Minimum kernel |
//! |---------------------|---------------|
//! | sched_process_exec  | 4.11          |
//! | RingBuf map         | 5.8           |
//! | CAP_BPF (unprivileged) | 5.8        |

use std::fs;

use anyhow::{Context, Result};
use async_trait::async_trait;
use aya::{
    maps::{Array, RingBuf},
    programs::TracePoint,
    Ebpf,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use tracing::{info, warn};
use trapd_platform::procstart::{canonical_start_time, raw_start_time};

use super::kernel_btf::{self, Field, FieldType};
use crate::collectors::Collector;
use crate::schema::{AgentEvent, EventAction, EventClass, EventData, ExecEventData, Severity};
use crate::telemetry::limits::{truncate_str, Truncation, MAX_CMDLINE_BYTES};
use crate::telemetry::metrics::{metrics, CollectorMode};
use crate::telemetry::{Enrichment, EnrichmentError};

/// Source name stamped on every event this collector produces.
const SOURCE: &str = "ebpf_exec";

// ── Kernel↔Userspace struct layout ───────────────────────────────────────────
// Must be kept in sync with `ExecEvent` in trapd-agent-ebpf/src/main.rs.

const COMM_LEN: usize = 16;
const FILENAME_LEN: usize = 256;
const PRELOAD_LEN: usize = 256;
const ARGS_BUF: usize = 1024 + 256;

/// `args_flags` bits, as set by `capture_argv` in trapd-agent-ebpf/src/exec.rs.
const ARGS_PRESENT: u32 = 1;
const ARGS_TRUNCATED: u32 = 2;
const ARGS_FROM_IMAGE: u32 = 4;

#[repr(C)]
struct RawExecEvent {
    pid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    comm: [u8; COMM_LEN],
    filename: [u8; FILENAME_LEN],
    filename_len: u32,
    ld_preload_len: u32,
    ld_preload: [u8; PRELOAD_LEN],
    args_len: u32,
    args_flags: u32,
    args: [u8; ARGS_BUF],
}

/// What `ExecEvent` appends to the fixed part after start time, exec time and
/// mount namespace: the start time of `ppid`, as an index of `tail_u64`.
const EXEC_PARENT_START: usize = 3;

/// Members `sched_process_exec` needs to read argv from the new process image,
/// in `EXEC_LAYOUT` slot order (trapd-agent-ebpf/src/exec.rs). The bounds match
/// the eBPF side, which ignores larger offsets.
const EXEC_ARGV_FIELDS: [Field; 3] = [
    Field {
        structure: "task_struct",
        member: "mm",
        ty: FieldType::Pointer,
        max_offset: 16384,
    },
    Field {
        structure: "mm_struct",
        member: "arg_start",
        ty: FieldType::Int(8),
        max_offset: 4096,
    },
    Field {
        structure: "mm_struct",
        member: "arg_end",
        ty: FieldType::Int(8),
        max_offset: 4096,
    },
];

/// Members the exec tracer follows to the inode number of the mount namespace,
/// in `EXEC_NS_LAYOUT` slot order, with the bounds of the eBPF side.
const EXEC_NS_FIELDS: [Field; 4] = [
    Field {
        structure: "task_struct",
        member: "nsproxy",
        ty: FieldType::Pointer,
        max_offset: 16384,
    },
    Field {
        structure: "nsproxy",
        member: "mnt_ns",
        ty: FieldType::Pointer,
        max_offset: 1024,
    },
    Field {
        structure: "mnt_namespace",
        member: "ns",
        ty: FieldType::Struct("ns_common"),
        max_offset: 1024,
    },
    Field {
        structure: "ns_common",
        member: "inum",
        ty: FieldType::Int(4),
        max_offset: 1024,
    },
];

/// Let the exec tracer report the mount namespace. Without BTF or with an
/// older eBPF object it stays unknown, and an exited process gets no hash.
fn enable_mount_namespace(bpf: &mut Ebpf, offsets: Option<[u32; 4]>) {
    let Some(offsets) = offsets else {
        return;
    };
    let Some(mut layout) = bpf
        .map_mut("EXEC_NS_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return;
    };
    // Activation slot last, as for the argv layout.
    if offsets
        .iter()
        .enumerate()
        .all(|(i, offset)| layout.set(i as u32, *offset, 0).is_ok())
    {
        let _ = layout.set(4, 1, 0);
    }
}

/// Where a path of the mount namespace `mnt_ns` can be opened from here: the
/// agent's own root, or the host's through PID 1. The service runs in a mount
/// namespace of its own (`ProtectSystem=strict`), so programs of the host are
/// normally in the second one. `None` for containers and when unknown.
fn namespace_root(mnt_ns: Option<u64>) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    let mnt_ns = mnt_ns?;
    [
        ("/proc/self/ns/mnt", ""),
        ("/proc/1/ns/mnt", "/proc/1/root"),
    ]
    .into_iter()
    .find(|(ns, _)| fs::metadata(ns).is_ok_and(|m| m.ino() == mnt_ns))
    .map(|(_, root)| root)
}

/// Hand the eBPF exec tracer the verified offsets so it reads argv from the
/// new process image instead of capturing it at execve entry. Returns whether
/// that is active; without BTF, or with an older eBPF object, the entry capture
/// stays in use.
fn enable_argv_from_image(bpf: &mut Ebpf, offsets: Option<[u32; 3]>) -> bool {
    let Some(offsets) = offsets else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("EXEC_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    // Offsets first, the activation slot last: the programs are attached
    // later, but never let a partial layout look valid.
    offsets
        .iter()
        .enumerate()
        .all(|(i, offset)| layout.set(i as u32, *offset, 0).is_ok())
        && layout.set(3, 1, 0).is_ok()
}

/// A command line captured by the eBPF exec tracer.
struct KernelArgv {
    cmdline: (String, Option<Truncation>),
    /// Taken from the new image at exec: the bytes `/proc/<pid>/cmdline`
    /// serves, so for a script the interpreter line.
    from_image: bool,
    /// The tracer's read budget cut it short.
    truncated: bool,
}

/// The argv the kernel saw at exec, if the tracer captured it.
fn kernel_argv(raw: &RawExecEvent) -> Option<KernelArgv> {
    if raw.args_flags & ARGS_PRESENT == 0 {
        return None;
    }
    let len = (raw.args_len as usize).min(ARGS_BUF);
    let truncated = raw.args_flags & ARGS_TRUNCATED != 0;
    let from_image = raw.args_flags & ARGS_FROM_IMAGE != 0;
    // The entry capture caps every argument individually, so any argument (not
    // only the last) may end inside a multibyte character; the image read only
    // cuts the end.
    let (text, truncation) = join_args(&raw.args[..len], truncated, truncated && !from_image);
    (!text.is_empty()).then_some(KernelArgv {
        cmdline: (text, truncation),
        from_image,
        truncated,
    })
}

/// The argument vector as the kernel read it from the new image, every argument
/// followed by a NUL. `None` when it was cut or captured before the exec.
fn whole_argv(raw: &RawExecEvent) -> Option<&[u8]> {
    const PRESENT_FROM_IMAGE: u32 = ARGS_PRESENT | ARGS_FROM_IMAGE;
    if raw.args_flags & (PRESENT_FROM_IMAGE | ARGS_TRUNCATED) != PRESENT_FROM_IMAGE {
        return None;
    }
    raw.args
        .get(..raw.args_len as usize)
        .filter(|bytes| bytes.ends_with(&[0]))
}

/// SHA-256 of [`whole_argv`]. Unlike the joined command line it stands for one
/// argv only, whatever the arguments contain.
///
/// Only when `cmdline`, the reported command line, shows every argument as it
/// was: the hash of an argv with a redacted credential would let anyone who
/// reads the event test guesses of that credential.
fn argv_sha256(raw: &RawExecEvent, cmdline: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let argv = whole_argv(raw)?;
    let args = std::str::from_utf8(argv).ok()?.split('\0');
    let plain = args.filter(|arg| !arg.is_empty()).collect::<Vec<_>>();
    (plain.join(" ") == cmdline).then(|| hex::encode(Sha256::digest(argv)))
}

/// Whether the command line built from the kernel's capture stands for
/// exactly one argument vector: read whole from the new image, and no
/// argument that the join would drop or blur. [`join_args`] leaves out an
/// argument that is empty or not UTF-8, and an argument with white space
/// reads like several, so `perl -e <code>\xff script` and an `argv[0]` of
/// `"perl script"` would both come out as `perl script`. With none of those,
/// splitting the command line at its spaces gives the argv back.
///
/// Empty arguments at the very end are the exception: the join drops them too,
/// but what is left still names the same program, script and arguments before
/// them. `dpkg` starts a package script this way on a first installation
/// (`postinst configure ""`).
fn argv_is_exact(raw: &RawExecEvent) -> bool {
    let Some(bytes) = whole_argv(raw).filter(|b| b.ends_with(&[0])) else {
        return false;
    };
    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    bytes[..end].split(|&b| b == 0).all(|arg| {
        std::str::from_utf8(arg).is_ok_and(|arg| {
            !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c.is_control())
        })
    })
}

/// Pick the command line.
///
/// A complete argv read from the new image wins: it is what `/proc` would
/// serve, taken before the process could exit or rewrite it, while a `/proc`
/// read can come back cut short when the process exits halfway through.
/// A truncated image read is completed from `/proc` only when `/proc` still
/// starts with it, so a process cannot swap in another command line by
/// rewriting its argv after exec. Otherwise `/proc` is preferred because it
/// reflects what the process runs (the entry capture sees a script's own argv,
/// not the interpreter line). A process that already exited
/// leaves `/proc/<pid>/cmdline` empty or missing; then the kernel's argv is
/// used instead (issue #218).
fn choose_cmdline(
    proc: impl FnOnce() -> Result<(String, Option<Truncation>), EnrichmentError>,
    kernel: Option<KernelArgv>,
) -> Result<(String, Option<Truncation>), EnrichmentError> {
    if let Some(k) = kernel.as_ref().filter(|k| k.from_image && !k.truncated) {
        return Ok(k.cmdline.clone());
    }
    match (proc(), kernel) {
        (Ok(p), Some(k)) if k.from_image => Ok(
            if p.0.len() > k.cmdline.0.len() && p.0.starts_with(&k.cmdline.0) {
                p
            } else {
                k.cmdline
            },
        ),
        (Ok(p), _) if !p.0.is_empty() => Ok(p),
        (_, Some(k)) => Ok(k.cmdline),
        (proc, None) => proc,
    }
}

// ── Collector ─────────────────────────────────────────────────────────────────

/// Publishes the exec argv source for exactly as long as the exec tracer runs.
struct ExecArgvCoverage;
impl ExecArgvCoverage {
    fn publish(from_image: bool) -> Self {
        crate::telemetry::coverage::update(|c| c.exec_argv_from_image = Some(from_image));
        Self
    }
}
impl Drop for ExecArgvCoverage {
    fn drop(&mut self) {
        crate::telemetry::coverage::update(|c| c.exec_argv_from_image = None);
    }
}

/// eBPF exec tracer.
///
/// Call [`EbpfExecCollector::is_available`] before spawning to check whether
/// the eBPF binary has been installed. The binary is searched in order:
///
/// 1. `$TRAPD_EBPF_PATH` (env override)
/// 2. `/usr/lib/trapd-agent/trapd-agent-exec` (system install)
/// 3. `/usr/local/lib/trapd-agent/trapd-agent-exec`
/// 4. Next to the agent binary (`trapd-agent-exec` sibling)
/// 5. `../../target/bpfel-unknown-none/release/trapd-agent-exec` (dev workspace)
pub struct EbpfExecCollector {
    ebpf_path: Option<String>,
}

impl EbpfExecCollector {
    pub fn new() -> Self {
        Self {
            ebpf_path: Self::locate_binary(),
        }
    }

    /// Returns `true` when the eBPF binary was found at one of the search paths.
    ///
    /// Capability checks happen lazily at load time — if the binary is present
    /// but CAP_BPF is missing, [`Collector::run`] will return an error with a
    /// clear message.
    pub fn is_available(&self) -> bool {
        self.ebpf_path.is_some()
    }

    pub(super) fn locate_binary() -> Option<String> {
        // Sibling of the running agent binary (installed layout)
        let sibling = std::env::current_exe().ok().and_then(|p| {
            p.parent()
                .map(|d| d.join("trapd-agent-exec").to_string_lossy().into_owned())
        });

        let candidates: &[Option<String>] = &[
            std::env::var("TRAPD_EBPF_PATH").ok(),
            Some("/usr/lib/trapd-agent/trapd-agent-exec".into()),
            Some("/usr/local/lib/trapd-agent/trapd-agent-exec".into()),
            sibling,
            // Workspace dev path (relative to agent/ crate root)
            Some("../../target/bpfel-unknown-none/release/trapd-agent-exec".into()),
        ];

        candidates
            .iter()
            .flatten()
            .find(|p| std::path::Path::new(p).exists())
            .cloned()
    }
}

impl Default for EbpfExecCollector {
    fn default() -> Self {
        Self::new()
    }
}

// ── /proc enrichment helpers ─────────────────────────────────────────────────

/// Extract a NUL-terminated C-style string from a byte slice.
fn cstr(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Read PPid from `/proc/<pid>/status`.
///
/// Returns why the read failed rather than a bare `0`, because `0` is
/// indistinguishable from "the kernel reported PPid 0" and would quietly
/// reparent an orphan onto the swapper task.
/// Absolute path outside the kernel's pseudo filesystems (`/dev/fd/N`,
/// `/proc/self/fd/N` resolve in the reader's own fd table, not the caller's).
fn is_plain_absolute(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("/dev/") && !path.starts_with("/proc/")
}

/// Whether the exec path string names the executed file in the agent's own
/// mount namespace. Only then is a path lookup equivalent to the image (and,
/// for `#!` scripts, the script itself rather than the interpreter).
fn exec_path_names_image(pid: u32, path: &str) -> bool {
    if !is_plain_absolute(path) {
        return false;
    }
    match (
        fs::read_link(format!("/proc/{pid}/ns/mnt")),
        fs::read_link("/proc/self/ns/mnt"),
    ) {
        (Ok(theirs), Ok(ours)) => theirs == ours,
        // Unknown namespace: do not trust the path.
        _ => false,
    }
}

pub(super) fn proc_ppid(pid: u32) -> Result<u32, EnrichmentError> {
    let status = crate::collectors::read_text_capped(format!("/proc/{pid}/status"), 256 * 1024)
        .map_err(|e| EnrichmentError::from_io(&e))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or(EnrichmentError::ParseFailed)
}

/// What `/proc` said about the parent of a process, in the order it was read.
#[derive(Debug, Clone, Copy, Default)]
struct ParentReads {
    /// Field 22 of the child's `stat` before the reads below, unconverted: it
    /// tells a change of owner even where it has no canonical value.
    child_before: Option<u64>,
    ppid: Option<u32>,
    parent_start: Option<u64>,
    /// `ppid` read once more, after `parent_start`.
    ppid_again: Option<u32>,
    /// `child_before` once more, after all of it.
    child_after: Option<u64>,
}

impl ParentReads {
    /// The parent of the process that started at `child`, as far as proven:
    /// its PID, and its start time.
    ///
    /// The PID counts unless `/proc` showed another owner of the child's PID.
    /// Where `/proc` start times cannot be converted to host ticks (`to_host`),
    /// they cannot be held against `child`; the PID then counts while its owner
    /// did not change during the reads.
    /// The start time belongs to the process that PID meant when the parent
    /// was still there afterwards (a child whose parent exits is given another
    /// one, so an unchanged `ppid` says it had not), or when it is older than
    /// the child, which no later owner of the parent's PID can be. Otherwise
    /// it may be that of a later owner and stays unknown.
    fn bind(
        self,
        child: Option<u64>,
        to_host: impl Fn(u64) -> Option<u64>,
    ) -> (Option<u32>, Option<u64>) {
        let unchanged = self.child_after == self.child_before;
        let same_child = self.child_before.is_some_and(|raw| match to_host(raw) {
            Some(start) => child == Some(start) && (unchanged || self.child_after.is_none()),
            None => unchanged,
        });
        let Some(ppid) = self.ppid.filter(|_| same_child) else {
            return (None, None);
        };
        let parent_still_there = unchanged && self.ppid_again == Some(ppid);
        let start = if parent_still_there {
            self.parent_start.filter(|start| *start > 0)
        } else {
            crate::telemetry::identity::parent_generation_before_child(child, self.parent_start)
        };
        (Some(ppid), start.filter(|_| ppid > 0))
    }
}

/// The parent the kernel recorded with the exec, else what `/proc` says. The
/// kernel read it while the child ran the exec, so it holds for a child that is
/// gone by now, and for one whose parent exited since and which `/proc` shows
/// under another one. Its start time stays unknown where it names two
/// processes; `/proc` cannot tell them apart either.
fn parent_at_exec(
    kernel_ppid: u32,
    kernel_start_ns: Option<u64>,
    ticks: impl FnOnce(i32, u64) -> Option<u64>,
    from_proc: impl FnOnce() -> (Option<u32>, Option<u64>),
) -> (Option<u32>, Option<u64>) {
    match kernel_start_ns.filter(|_| kernel_ppid > 0) {
        Some(ns) => (Some(kernel_ppid), ticks(kernel_ppid as i32, ns)),
        None => from_proc(),
    }
}

/// Read full argv from `/proc/<pid>/cmdline` (NUL-separated, joined with spaces).
///
/// Capped at [`MAX_CMDLINE_BYTES`]; the returned [`Truncation`] is `Some` when
/// the command line was longer, so a consumer can tell a complete command line
/// from its prefix. An argv beyond the read budget keeps its prefix; its
/// `original_length` is then a lower bound.
pub(super) fn proc_cmdline(pid: u32) -> Result<(String, Option<Truncation>), EnrichmentError> {
    let (bytes, overflowed) =
        crate::collectors::read_prefix(format!("/proc/{pid}/cmdline"), CMDLINE_READ_BYTES)
            .map_err(|e| EnrichmentError::from_io(&e))?;
    Ok(join_cmdline(&bytes, overflowed))
}

const CMDLINE_READ_BYTES: usize = 64 * 1024;

fn join_cmdline(bytes: &[u8], overflowed: bool) -> (String, Option<Truncation>) {
    join_args(bytes, overflowed, false)
}

/// Join NUL-separated arguments. With `overflowed`, the valid UTF-8 prefix of
/// the final argument is kept; with `prefix_every_arg`, that applies to every
/// argument (each was capped on its own).
fn join_args(
    bytes: &[u8],
    overflowed: bool,
    prefix_every_arg: bool,
) -> (String, Option<Truncation>) {
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let last = parts.len().saturating_sub(1);
    let joined = parts
        .iter()
        .enumerate()
        .filter_map(|(i, part)| match std::str::from_utf8(part) {
            Ok(s) => Some(s),
            // The read cap may split a multibyte character of the final
            // argument; keep its valid prefix instead of dropping it.
            Err(e) if overflowed && (prefix_every_arg || i == last) => {
                std::str::from_utf8(&part[..e.valid_up_to()]).ok()
            }
            Err(_) => None,
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    // Credentials are replaced here, before the line exists anywhere else:
    // every Linux exec, process and file-access command line is built by
    // this join, so none reaches the spool, the log or the backend unredacted.
    let joined = trapd_schema::redact_unix::args(&joined).join(" ");
    let (text, truncation) = truncate_str(&joined, MAX_CMDLINE_BYTES);
    if overflowed {
        let original = joined.len().max(bytes.len()).saturating_add(1);
        return (text.clone(), Some(Truncation::new(original, text.len())));
    }
    (text, truncation)
}

/// Resolve the `/proc/<pid>/cwd` symlink to an absolute path.
fn proc_cwd(pid: u32) -> Result<String, EnrichmentError> {
    fs::read_link(format!("/proc/{pid}/cwd"))
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| EnrichmentError::from_io(&e))
}

/// Extract a short (12-char) container ID from /proc/<pid>/cgroup, if any.
///
/// Handles Docker, containerd, and Kubernetes cgroup paths:
///   `/docker/<64hex>`
///   `/system.slice/docker-<64hex>.scope`
///   `/kubepods/…/<64hex>`
fn proc_container_id(pid: u32) -> Option<String> {
    let cgroup =
        crate::collectors::read_text_capped(format!("/proc/{pid}/cgroup"), 64 * 1024).ok()?;
    for line in cgroup.lines() {
        // Format: `<hierarchy>:<subsystems>:<path>`
        let path = line.splitn(3, ':').nth(2)?;

        // Skip root cgroup (no container)
        if path == "/" {
            continue;
        }

        // Walk path segments looking for 12–64 char hex strings.
        // Strip common prefixes used by runtimes.
        for segment in path.split('/') {
            let candidate = segment
                .trim_end_matches(".scope")
                .trim_start_matches("docker-")
                .trim_start_matches("containerd-")
                .trim_start_matches("crio-");

            if candidate.len() >= 12
                && candidate.len() <= 64
                && candidate.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Some(candidate[..12].to_string());
            }
        }
    }
    None
}

/// Resolve UID to username via /etc/passwd.
fn proc_username(uid: u32) -> String {
    crate::collectors::read_text_capped("/etc/passwd", 512 * 1024)
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            let mut fields = line.splitn(7, ':');
            let name = fields.next()?;
            let _ = fields.next(); // password
            let u = fields.next()?.parse::<u32>().ok()?;
            (u == uid).then(|| name.to_string())
        })
        .unwrap_or_else(|| format!("uid:{uid}"))
}

// ── Collector impl ────────────────────────────────────────────────────────────

#[async_trait]
impl Collector for EbpfExecCollector {
    fn name(&self) -> &'static str {
        "EbpfExecCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let result = self.run_ebpf(tx, agent_id, hostname).await;
        if let Err(e) = &result {
            // Process telemetry now comes from /proc polling alone. A refusal by
            // the perf policy is named (and logged once with its remedy).
            if !super::perf_sysctl::report_attach_failure(e) {
                set_process_sensor("polling");
            }
        }
        result.map_err(super::host_limits::ebpf_error)
    }
}

/// `coverage.process_sensor`: which source process telemetry comes from.
fn set_process_sensor(sensor: &str) {
    crate::telemetry::coverage::update(|c| c.process_sensor = Some(sensor.into()));
}

impl EbpfExecCollector {
    async fn run_ebpf(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        let path = self
            .ebpf_path
            .as_deref()
            .context("eBPF binary not found — run `cargo xtask build-ebpf --release` and copy to /usr/lib/trapd-agent/")?;

        let bytes = fs::read(path).with_context(|| format!("cannot read eBPF binary: {path}"))?;

        // Load ELF bytecode into the kernel
        let mut bpf = super::tracepoint_layout::load(&bytes).context(
            "failed to load eBPF program — requires Linux ≥ 5.8 and CAP_BPF (run as root)",
        )?;

        let argv_from_image =
            enable_argv_from_image(&mut bpf, kernel_btf::running_offsets(&EXEC_ARGV_FIELDS));
        enable_mount_namespace(&mut bpf, kernel_btf::running_offsets(&EXEC_NS_FIELDS));
        if argv_from_image {
            info!("exec command lines are read from the new process image (kernel BTF)");
        } else {
            warn!("kernel BTF layout for exec argv unavailable; command lines are captured at execve entry");
        }
        if !super::task_layout::enable_start_time(&mut bpf) {
            warn!("kernel BTF layout for the task start time unavailable; exited decoy readers stay unattributed");
        }
        // Owned by this collector: cleared when run() returns, attach failures included.
        let _argv_coverage = ExecArgvCoverage::publish(argv_from_image);

        // Load + attach sched_process_exec (fires after successful exec)
        {
            let prog: &mut TracePoint = bpf
                .program_mut("sched_process_exec")
                .context("sched_process_exec not found in eBPF binary")?
                .try_into()
                .context("sched_process_exec is not a TracePoint")?;
            prog.load()
                .context("BPF verifier rejected sched_process_exec")?;
            prog.attach("sched", "sched_process_exec")
                .context("failed to attach to sched/sched_process_exec")?;
        }

        // Load + attach sys_enter_execve (fires before exec; scans envp for LD_PRELOAD)
        {
            let prog: &mut TracePoint = bpf
                .program_mut("sys_enter_execve")
                .context("sys_enter_execve not found in eBPF binary")?
                .try_into()
                .context("sys_enter_execve is not a TracePoint")?;
            prog.load()
                .context("BPF verifier rejected sys_enter_execve")?;
            prog.attach("syscalls", "sys_enter_execve")
                .context("failed to attach to syscalls/sys_enter_execve")?;
        }

        // sys_enter_execveat only captures argv; without it execveat(2) falls
        // back to /proc for the command line, so a failure is not fatal.
        if let Some(prog) = bpf.program_mut("sys_enter_execveat") {
            let attached = <&mut TracePoint>::try_from(prog)
                .map_err(anyhow::Error::from)
                .and_then(|p| {
                    p.load()?;
                    p.attach("syscalls", "sys_enter_execveat")?;
                    Ok(())
                });
            if let Err(e) = attached {
                warn!(
                    "sys_enter_execveat not attached, execveat argv comes from /proc only: {e:#}"
                );
            }
        }

        // Clears the entry capture of a failed exec. Only the entry capture
        // needs it, and an older eBPF object has no such program.
        if let Some(prog) = bpf
            .program_mut("exec_argv_exit")
            .filter(|_| !argv_from_image)
        {
            let attached = <&mut TracePoint>::try_from(prog)
                .map_err(anyhow::Error::from)
                .and_then(|p| {
                    p.load()?;
                    p.attach("syscalls", "sys_exit_execve")?;
                    p.attach("syscalls", "sys_exit_execveat")?;
                    Ok(())
                });
            if let Err(e) = attached {
                warn!("exec_argv_exit not attached, failed execs keep their argv until evicted: {e:#}");
            }
        }

        // Open the ring buffer map (shared by both tracepoints above)
        let ring_buf = RingBuf::try_from(
            bpf.map_mut("EXEC_EVENTS")
                .context("EXEC_EVENTS map not found in eBPF binary")?,
        )
        .context("failed to open EXEC_EVENTS ring buffer")?;

        // Wrap in AsyncFd so we can await readability without busy-polling
        let mut async_fd =
            AsyncFd::new(ring_buf).context("failed to create AsyncFd for ring buffer")?;

        info!(
            path = %path,
            "eBPF exec tracer attached to sched/sched_process_exec"
        );
        metrics().add_collector_mode(CollectorMode::Ebpf);
        set_process_sensor("ebpf");

        // Self-exclusion: drop the agent's own exec events.
        let agent_pid = std::process::id();

        loop {
            // Sleep until the kernel signals data in the ring buffer
            let mut guard = async_fd.readable_mut().await?;
            let rb = guard.get_inner_mut();

            let mut drained = false;

            for _ in 0..64 {
                let Some(item) = rb.next() else {
                    drained = true;
                    break;
                };
                let bytes: &[u8] = &item;

                if bytes.len() < std::mem::size_of::<RawExecEvent>() {
                    metrics().event_dropped(crate::telemetry::DropReason::InternalError);
                    warn!(
                        got = bytes.len(),
                        want = std::mem::size_of::<RawExecEvent>(),
                        "short eBPF event — skipping"
                    );
                    continue;
                }

                // SAFETY: eBPF program writes a correctly-sized, C-repr struct.
                let raw: RawExecEvent =
                    unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const RawExecEvent) };

                metrics().ebpf_event_received();

                let pid = raw.pid;
                if pid == agent_pid {
                    continue;
                } // self-exclusion
                let mut exe = cstr(&raw.filename).to_string();
                let comm = cstr(&raw.comm).to_string();

                // The kernel's own answer to "this PID exists", recorded before
                // any /proc read, so the rootkit sweep can compare it against
                // what procfs is willing to admit later.
                crate::rootkit::kernel_view::kernel_view().record_process(pid as i32, &comm);

                // The kernel record is already complete and will ship whatever
                // happens below. Everything from here is /proc enrichment, and a
                // short-lived process — exactly the kind the eBPF tracer exists
                // to catch — may well be gone already. Each failure is recorded
                // against its field instead of discarding the event.
                let enrich_started = std::time::Instant::now();
                let mut notes = Enrichment::new();

                // The start time distinguishes this process from a later one
                // that reuses its PID. The kernel recorded it with the exec;
                // /proc, read after the fact, may already show such a later
                // process and answers only for an eBPF object or a kernel
                // that does not provide it.
                let start_of = crate::telemetry::identity::process_start_time;
                let tail = bytes.get(std::mem::size_of::<RawExecEvent>()..);
                let start_ns = super::recent_exec::tail_u64(tail, 0).unwrap_or(0);
                let raw_start_before = raw_start_time(pid as i32);
                let proc_start_before = raw_start_before.and_then(canonical_start_time);
                // A kernel answer of "two processes share this" is final:
                // /proc shows the same tick for both.
                let process_start_time = if start_ns > 0 {
                    super::recent_exec::start_ticks(pid as i32, start_ns)
                } else {
                    proc_start_before
                };
                if process_start_time.is_none() {
                    // Read but not convertible to host ticks, shared by two
                    // processes, or gone.
                    let reason = match raw_start_before {
                        Some(_) => EnrichmentError::Unsupported,
                        None => EnrichmentError::ProcessExited,
                    };
                    notes.fail("process_start_time", reason);
                }

                let ppid = proc_ppid(pid);
                let parent_start = match ppid {
                    Ok(ppid) if ppid > 0 => start_of(ppid as i32),
                    _ => None,
                };
                let from_proc = || {
                    ParentReads {
                        child_before: raw_start_before,
                        ppid: ppid.ok(),
                        parent_start,
                        ppid_again: proc_ppid(pid).ok(),
                        child_after: raw_start_time(pid as i32),
                    }
                    .bind(process_start_time, canonical_start_time)
                };
                let (bound_ppid, parent_start_time) = parent_at_exec(
                    raw.ppid,
                    super::recent_exec::tail_u64(tail, EXEC_PARENT_START),
                    super::recent_exec::start_ticks,
                    from_proc,
                );
                if bound_ppid.is_none() {
                    notes.fail("ppid", ppid.err().unwrap_or(EnrichmentError::ProcessExited));
                }
                let ppid = bound_ppid.unwrap_or(0);

                let mut cmdline_truncation = None;
                let cmdline = match choose_cmdline(|| proc_cmdline(pid), kernel_argv(&raw)) {
                    Ok((value, truncation)) => {
                        cmdline_truncation = truncation.clone();
                        notes.truncated("cmdline", truncation);
                        value
                    }
                    Err(e) => {
                        notes.fail("cmdline", e);
                        String::new()
                    }
                };
                if cmdline.is_empty() {
                    crate::telemetry::coverage::update(|c| {
                        c.exec_cmdline_missing = c.exec_cmdline_missing.saturating_add(1)
                    });
                }

                // Kept before the slower enrichment below: a decoy read by this
                // process can be reported within the same millisecond, and by
                // then /proc may have nothing left to say about it. An LD_PRELOAD
                // record is sent at execve entry: it names the image the caller
                // asked for, which the exec may never become, so it must not
                // replace what is known about the caller.
                if raw.ld_preload_len == 0 {
                    use super::recent_exec::{proc_reads_are_of, tail_u64, ExecSnapshot};
                    // The parent PID, and at times the command line, were read
                    // from /proc/<pid> above. If that PID changed owner before
                    // or during those reads they describe another process, and
                    // the record would bind them to this one's start time. Keep
                    // them only when /proc showed this generation around the
                    // reads; otherwise keep what the kernel captured itself.
                    // Both branches below then hold exactly this argv: the
                    // one the kernel read from the new image, before the
                    // program ran.
                    let cmdline_at_exec = argv_is_exact(&raw);
                    let (ppid, (cmdline, cmdline_truncation)) =
                        if proc_reads_are_of(start_ns, proc_start_before, start_of(pid as i32)) {
                            (ppid as i32, (cmdline.clone(), cmdline_truncation))
                        } else {
                            let kernel = kernel_argv(&raw).map(|k| k.cmdline).unwrap_or_default();
                            (0, kernel)
                        };
                    let argv_sha256 = argv_sha256(&raw, &cmdline);
                    super::recent_exec::record(
                        pid as i32,
                        ExecSnapshot {
                            ppid,
                            comm: comm.clone(),
                            exe: exe.clone(),
                            cmdline,
                            cmdline_truncation,
                            cmdline_at_exec,
                            argv_sha256,
                            start_ns,
                            exec_ns: tail_u64(tail, 1).unwrap_or(0),
                        },
                    );
                }

                let cwd = match proc_cwd(pid) {
                    Ok(v) => v,
                    Err(e) => {
                        notes.fail("cwd", e);
                        String::new()
                    }
                };

                let container_id = proc_container_id(pid);
                let username = proc_username(raw.uid);

                let ld_preload = if raw.ld_preload_len > 0 {
                    Some(cstr(&raw.ld_preload).to_string())
                } else {
                    None
                };

                // Telemetry-depth enrichment (P1): loaded-library inventory,
                // curated environment, decoded interpreter scripts and
                // container/K8s context — best-effort from /proc, on the blocking
                // pool. The eBPF-supplied container_id is a fallback if the
                // process exited before /proc could be read.
                let enrich = {
                    let comm = comm.clone();
                    let exe = exe.clone();
                    let cmdline = cmdline.clone();
                    tokio::task::spawn_blocking(move || {
                        crate::collectors::linux::proc_enrich::enrich_exec(
                            pid, &comm, &exe, &cmdline,
                        )
                    })
                    .await
                    .unwrap_or_default()
                };

                // Canonical image hash (cached, size-capped, budgeted per uid)
                // — also feeds IOC hash-matching and the IOA process-tree
                // lineage. `bprm->filename` is the string the caller passed to
                // execve: relative, `/dev/fd/N` or namespace-relative paths do
                // not name the executed file here, so those are resolved and
                // hashed through `/proc/<pid>/exe`. Pre-exec LD_PRELOAD records
                // (from sys_enter_execve) have no new image yet and keep the
                // path, which `exehash` only opens when it is a regular file.
                let pre_exec = raw.ld_preload_len > 0;
                let via_proc = !pre_exec && !exec_path_names_image(pid, &exe);
                if via_proc && !is_plain_absolute(&exe) {
                    if let Ok(target) = fs::read_link(format!("/proc/{pid}/exe")) {
                        exe = target.to_string_lossy().into_owned();
                    }
                }
                let exe_sha256 = {
                    use super::recent_exec::tail_u64;
                    let exe = exe.clone();
                    let uid = raw.uid;
                    let exec_ns = tail_u64(tail, 1).unwrap_or(0);
                    let mnt_ns = tail_u64(tail, 2);
                    tokio::task::spawn_blocking(move || {
                        if via_proc {
                            // A process that is already gone leaves no image
                            // behind; the kernel's record then says whether
                            // the path still stands for it.
                            super::exehash::hash_process_image(pid, process_start_time, uid)
                                .or_else(|| {
                                    namespace_root(mnt_ns).and_then(|root| {
                                        super::exehash::hash_exited_image(root, &exe, exec_ns, uid)
                                    })
                                })
                        } else {
                            super::exehash::hash_path_for_uid(&exe, uid)
                        }
                    })
                    .await
                    .ok()
                    .flatten()
                };

                metrics().enrichment_attempt(enrich_started.elapsed().as_millis() as u64);

                let event = AgentEvent::new(
                    agent_id.clone(),
                    hostname.clone(),
                    EventClass::Process,
                    EventAction::Exec,
                    Severity::Info,
                    EventData::ProcessExec(Box::new(ExecEventData {
                        pid: pid as i32,
                        ppid: ppid as i32,
                        uid: raw.uid,
                        gid: raw.gid,
                        username,
                        comm,
                        exe,
                        cmdline,
                        cwd,
                        process_start_time,
                        parent_start_time,
                        // Four fields were attempted from /proc: start time,
                        // ppid, cmdline and cwd.
                        enrichment: notes.finish(4),
                        container_id: enrich.container_id.or(container_id),
                        ld_preload,
                        exe_sha256,
                        suppressed_repeats: None,
                        fork: None,
                        loaded_libraries: enrich.loaded_libraries,
                        env: enrich.env,
                        interpreter: enrich.interpreter,
                        container_runtime: enrich.container_runtime,
                        container_image: enrich.container_image,
                        container_image_digest: enrich.container_image_digest,
                        k8s: enrich.k8s,
                    })),
                )
                .with_source(SOURCE)
                // Hashing and /proc took their time; the exec did not.
                .observed_at(
                    super::recent_exec::tail_u64(tail, 1)
                        .and_then(trapd_platform::procstart::own_monotonic_ns),
                );

                // Deliberately non-blocking: awaiting a full pipeline would stop
                // this loop draining the kernel ring buffer, turning a countable
                // userspace drop into an opaque kernel one.
                if tx.is_closed() {
                    // Pipeline shut down — exit cleanly.
                    return Ok(());
                }
                crate::pipeline::try_emit(&tx, event, SOURCE);
            }

            if drained {
                guard.clear_ready();
            }
        }
    }
}

#[cfg(test)]
mod parent_tests {
    use super::{parent_at_exec, ParentReads};

    #[test]
    fn the_parent_the_kernel_saw_at_the_exec_wins_over_proc() {
        let ticks = |pid, ns| (pid == 7).then_some(ns / 10);
        // The child is gone: /proc knows nothing.
        let gone = || (None, None);
        assert_eq!(
            parent_at_exec(7, Some(400), ticks, gone),
            (Some(7), Some(40))
        );
        // The parent exited since: /proc shows the process that took over.
        let adopted = || (Some(1), Some(1));
        assert_eq!(
            parent_at_exec(7, Some(400), ticks, adopted),
            (Some(7), Some(40))
        );
        // A start time that names two processes names none.
        assert_eq!(
            parent_at_exec(7, Some(400), |_, _| None, adopted),
            (Some(7), None)
        );
    }

    #[test]
    fn without_a_parent_from_the_kernel_proc_answers() {
        let proc = || (Some(9), Some(30));
        let ticks = |_, ns| Some(ns / 10);
        // An older eBPF object, or no BTF.
        assert_eq!(parent_at_exec(0, None, ticks, proc), (Some(9), Some(30)));
        assert_eq!(
            parent_at_exec(0, Some(400), ticks, proc),
            (Some(9), Some(30))
        );
        assert_eq!(parent_at_exec(7, None, ticks, proc), (Some(9), Some(30)));
    }

    /// Child started at tick 100, parent PID 7 at tick 40, nothing changed.
    const STEADY: ParentReads = ParentReads {
        child_before: Some(100),
        ppid: Some(7),
        parent_start: Some(40),
        ppid_again: Some(7),
        child_after: Some(100),
    };

    #[test]
    fn a_parent_that_was_still_there_is_bound_even_within_the_same_tick() {
        assert_eq!(STEADY.bind(Some(100), Some), (Some(7), Some(40)));
        let same_tick = ParentReads {
            parent_start: Some(100),
            ..STEADY
        };
        assert_eq!(same_tick.bind(Some(100), Some), (Some(7), Some(100)));
    }

    #[test]
    fn a_later_owner_of_the_parents_pid_is_not_taken_for_the_parent() {
        // PID 7 exited (the child was given to PID 1) and was reused at 180.
        let reused = ParentReads {
            parent_start: Some(180),
            ppid_again: Some(1),
            ..STEADY
        };
        assert_eq!(reused.bind(Some(100), Some), (Some(7), None));
        // The child is gone too, so nothing says the parent was still there:
        // only a start before the child's proves it.
        let gone = ParentReads {
            ppid_again: None,
            child_after: None,
            ..STEADY
        };
        assert_eq!(gone.bind(Some(100), Some), (Some(7), Some(40)));
        for start in [100, 180] {
            let unproven = ParentReads {
                parent_start: Some(start),
                ..gone
            };
            assert_eq!(unproven.bind(Some(100), Some), (Some(7), None));
        }
    }

    #[test]
    fn reads_of_a_later_owner_of_the_childs_pid_name_no_parent() {
        // The kernel reported tick 100; /proc already shows another process.
        for (before, after) in [
            (Some(250), Some(250)),
            (Some(100), Some(250)),
            (None, Some(250)),
            (None, None),
        ] {
            let other = ParentReads {
                child_before: before,
                child_after: after,
                ..STEADY
            };
            assert_eq!(
                other.bind(Some(100), Some),
                (None, None),
                "{before:?} {after:?}"
            );
        }
        // Without any start time of the child there is nothing to compare.
        assert_eq!(STEADY.bind(None, Some), (None, None));
    }

    #[test]
    fn a_live_process_keeps_its_parent_when_proc_ticks_have_no_host_value() {
        // Time namespace with an offset that cannot be undone: /proc shows
        // 5_100 for the child, the kernel reported 100 (or nothing).
        let shifted = ParentReads {
            child_before: Some(5_100),
            child_after: Some(5_100),
            parent_start: None,
            ..STEADY
        };
        let unconvertible = |_| None;
        for child in [Some(100), None] {
            assert_eq!(shifted.bind(child, unconvertible), (Some(7), None));
        }
        // Another owner of the PID, or none: the reads prove nothing.
        for after in [Some(6_000), None] {
            let changed = ParentReads {
                child_after: after,
                ..shifted
            };
            assert_eq!(changed.bind(Some(100), unconvertible), (None, None));
        }
        let gone = ParentReads {
            child_before: None,
            child_after: None,
            ..shifted
        };
        assert_eq!(gone.bind(Some(100), unconvertible), (None, None));
    }

    #[test]
    fn an_unreadable_or_absent_parent_has_no_start_time() {
        let unreadable = ParentReads {
            parent_start: None,
            ..STEADY
        };
        assert_eq!(unreadable.bind(Some(100), Some), (Some(7), None));
        let none = ParentReads {
            ppid: Some(0),
            ppid_again: Some(0),
            ..STEADY
        };
        assert_eq!(none.bind(Some(100), Some), (Some(0), None));
        let no_ppid = ParentReads {
            ppid: None,
            ..STEADY
        };
        assert_eq!(no_ppid.bind(Some(100), Some), (None, None));
    }

    #[test]
    fn a_live_child_of_this_process_is_bound_to_it() {
        use crate::telemetry::identity::process_start_time;
        use trapd_platform::procstart::{canonical_start_time, raw_start_time};
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id();
        let ppid = super::proc_ppid(pid).ok();
        let own = process_start_time(std::process::id() as i32);
        let reads = ParentReads {
            child_before: raw_start_time(pid as i32),
            ppid,
            parent_start: own,
            ppid_again: super::proc_ppid(pid).ok(),
            child_after: raw_start_time(pid as i32),
        };
        let bound = reads.bind(process_start_time(pid as i32), canonical_start_time);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(own.is_some());
        assert_eq!(bound, (Some(std::process::id()), own));
    }
}

#[cfg(test)]
mod cmdline_tests {

    #[test]
    fn f5_exec_path_trust() {
        let me = std::process::id();
        assert!(super::exec_path_names_image(me, "/usr/bin/true"));
        assert!(!super::exec_path_names_image(me, "./evil"));
        assert!(!super::exec_path_names_image(me, "evil"));
        assert!(!super::exec_path_names_image(me, "/dev/fd/3"));
        assert!(!super::exec_path_names_image(me, "/proc/self/fd/3"));
        // A pid whose namespace cannot be read is never trusted.
        assert!(!super::exec_path_names_image(u32::MAX, "/usr/bin/true"));
    }

    #[test]
    fn oversized_cmdline_keeps_a_marked_prefix() {
        let mut argv = b"python3\0-c\0".to_vec();
        argv.extend(std::iter::repeat_n(b'a', super::CMDLINE_READ_BYTES));
        argv.truncate(super::CMDLINE_READ_BYTES);
        let (text, truncation) = super::join_cmdline(&argv, true);
        assert!(text.starts_with("python3 -c aaa"));
        assert_eq!(text.len(), super::MAX_CMDLINE_BYTES);
        let truncation = truncation.expect("prefix must be marked");
        assert!(truncation.original_length > super::CMDLINE_READ_BYTES - 2);
        assert_eq!(truncation.captured_length, text.len());

        let mut split = b"cat\0".to_vec();
        split.extend_from_slice("ab\u{e4}".as_bytes());
        split.pop(); // cap falls inside the two-byte character
        let (text, truncation) = super::join_cmdline(&split, true);
        assert_eq!(text, "cat ab");
        assert!(truncation.is_some());

        let (short, none) = super::join_cmdline(b"ls\0-l\0", false);
        assert_eq!(short, "ls -l");
        assert!(none.is_none());
    }

    #[test]
    fn joined_command_lines_carry_no_credentials() {
        // Synthetic placeholder values only (TRAPD-Agent#401).
        let (text, _) = super::join_cmdline(b"/usr/bin/mysql\0-uroot\0-pSyn7hetic\0db\0", false);
        assert_eq!(text, "/usr/bin/mysql -uroot -p***redacted*** db");
        let raw = raw_with_args(
            b"sh\0-c\0curl -u admin:Syn7hetic https://h/\0",
            super::ARGS_PRESENT | super::ARGS_FROM_IMAGE,
        );
        let argv = super::kernel_argv(&raw).expect("argv captured");
        assert_eq!(
            argv.cmdline.0,
            "sh -c curl -u admin:***redacted*** https://h/"
        );
    }

    #[test]
    fn kernel_argv_keeps_prefix_of_a_split_inner_argument() {
        let mut args = b"python3\0-c\0".to_vec();
        let mut script = vec![b'a'; 254];
        script.extend_from_slice("\u{e9}".as_bytes());
        script.pop(); // kernel cap cuts the two-byte character
        args.extend_from_slice(&script);
        args.push(0);
        let raw = raw_with_args(&args, super::ARGS_PRESENT | super::ARGS_TRUNCATED);
        let (text, truncation) = super::kernel_argv(&raw).expect("argv captured").cmdline;
        assert_eq!(text, format!("python3 -c {}", "a".repeat(254)));
        assert!(truncation.is_some());
    }

    #[test]
    fn the_argv_hash_tells_apart_what_the_joined_command_line_does_not() {
        const WHOLE: u32 = super::ARGS_PRESENT | super::ARGS_FROM_IMAGE;
        let hash = |args: &[u8], flags| {
            let line = super::join_cmdline(args, false).0;
            super::argv_sha256(&raw_with_args(args, flags), &line)
        };
        // printf 'perl\0-e\0a b\0' | sha256sum
        let one = hash(b"perl\0-e\0a b\0", WHOLE).expect("captured whole");
        assert_eq!(
            one,
            "452f2379cd63b975c5c657a1062c1baa57cd31e45745a6ed0d12dd3af9bb376e"
        );
        // The same command line once joined.
        for other in [
            &b"perl\0-e\0a\0b\0"[..],
            b"perl\0-e a b\0",
            b"perl\0-e\0a b\0\0",
        ] {
            assert_ne!(hash(other, WHOLE).as_ref(), Some(&one));
        }
        // Cut, read before the exec, or not closed by a NUL.
        assert_eq!(hash(b"perl\0", WHOLE | super::ARGS_TRUNCATED), None);
        assert_eq!(hash(b"perl\0", super::ARGS_PRESENT), None);
        assert_eq!(hash(b"perl", WHOLE), None);
        // Not all of it is in the reported line: a redacted credential, an
        // argument that is not UTF-8, another command line.
        let secret = b"mysql\0--password=hunter2\0";
        assert!(!super::join_cmdline(secret, false).0.contains("hunter2"));
        assert_eq!(hash(secret, WHOLE), None);
        assert_eq!(hash(b"perl\0\xff\0", WHOLE), None);
        let raw = raw_with_args(b"perl\0-e\0", WHOLE);
        assert_eq!(super::argv_sha256(&raw, "perl"), None);
    }

    #[test]
    fn only_an_unambiguous_complete_image_argv_is_exact() {
        let image = super::ARGS_PRESENT | super::ARGS_FROM_IMAGE;
        let exact = |args: &[u8], flags| super::argv_is_exact(&raw_with_args(args, flags));
        let real = b"/usr/bin/perl\0/usr/sbin/dpkg-preconfigure\0--apt\0";
        assert!(exact(real, image));
        // Empty arguments at the end do not change what runs.
        let configure = b"/usr/bin/perl\0/usr/share/debconf/frontend\0x.postinst\0configure\0\0";
        assert!(exact(configure, image));
        assert!(exact(b"/usr/bin/perl\0script\0\0\0", image));
        assert!(!exact(configure, image | super::ARGS_TRUNCATED));
        // The joined text of each of these is the same command line.
        assert_eq!(
            super::kernel_argv(&raw_with_args(
                b"/usr/bin/perl\0-eopen(F,q{/etc/shadow})\xff\0/usr/sbin/dpkg-preconfigure\0--apt\0",
                image
            ))
            .unwrap()
            .cmdline
            .0,
            "/usr/bin/perl /usr/sbin/dpkg-preconfigure --apt"
        );
        for forged in [
            // An argument the join drops: not UTF-8, or empty.
            &b"/usr/bin/perl\0-eopen(F,q{/etc/shadow})\xff\0/usr/sbin/dpkg-preconfigure\0--apt\0"[..],
            b"/usr/bin/perl\0\0/usr/sbin/dpkg-preconfigure\0--apt\0",
            b"\0/usr/sbin/dpkg-preconfigure\0",
            b"/usr/bin/perl\0\0/usr/sbin/dpkg-preconfigure\0--apt\0\0",
            b"\0",
            b"\0\0",
            // An argv[0] that reads like the whole command line.
            b"/usr/bin/perl /usr/sbin/dpkg-preconfigure --apt\0-e\0code\0",
            b"/usr/bin/perl\0/usr/sbin/dpkg-preconfigure\t--apt\0",
            b"/usr/bin/perl\0/usr/sbin/dpkg-preconfigure\n--apt\0",
            // No terminator: the capture did not end at an argument boundary.
            b"/usr/bin/perl\0/usr/sbin/dpkg-preconfigure",
            b"",
        ] {
            assert!(!exact(forged, image), "{forged:?}");
        }
        // Not read from the image, or cut.
        assert!(!exact(real, super::ARGS_PRESENT));
        assert!(!exact(real, image | super::ARGS_TRUNCATED));
        assert!(!exact(real, 0));
    }

    fn raw_with_args(args: &[u8], flags: u32) -> super::RawExecEvent {
        // SAFETY: plain-old-data struct; all-zero is a valid value.
        let mut raw: super::RawExecEvent = unsafe { std::mem::zeroed() };
        raw.args[..args.len()].copy_from_slice(args);
        raw.args_len = args.len() as u32;
        raw.args_flags = flags;
        raw
    }

    #[test]
    fn running_kernel_describes_the_exec_argv_fields() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            let offsets = super::kernel_btf::running_offsets(&super::EXEC_ARGV_FIELDS)
                .expect("task_struct.mm and mm_struct.arg_start/arg_end resolve");
            assert!(offsets[2] > offsets[1], "arg_end follows arg_start");
        }
    }

    #[test]
    fn running_kernel_describes_the_mount_namespace_fields() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            super::kernel_btf::running_offsets(&super::EXEC_NS_FIELDS)
                .expect("task_struct.nsproxy down to ns_common.inum resolve");
        }
    }

    #[test]
    fn only_the_own_and_the_host_mount_namespace_have_a_root() {
        use std::os::unix::fs::MetadataExt;
        let own = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino();
        assert_eq!(super::namespace_root(Some(own)), Some(""));
        assert_eq!(super::namespace_root(Some(1)), None, "a container's");
        assert_eq!(super::namespace_root(None), None, "unknown");
    }

    #[test]
    fn raw_exec_event_matches_the_kernel_layout() {
        // 4 x u32, comm, filename, 2 x u32, ld_preload, 2 x u32, args.
        let expected = 16 + 16 + 256 + 8 + 256 + 8 + super::ARGS_BUF;
        assert_eq!(std::mem::size_of::<super::RawExecEvent>(), expected);
    }

    #[test]
    fn kernel_argv_is_read_only_when_the_tracer_captured_it() {
        let raw = raw_with_args(b"cat\0/proc/self/environ\0", super::ARGS_PRESENT);
        let super::KernelArgv {
            cmdline: (text, truncation),
            from_image,
            truncated,
        } = super::kernel_argv(&raw).expect("argv captured");
        assert!(!from_image && !truncated);
        assert_eq!(text, "cat /proc/self/environ");
        assert!(truncation.is_none());

        let absent = raw_with_args(b"cat\0", 0);
        assert!(super::kernel_argv(&absent).is_none());

        let truncated = raw_with_args(
            b"python3\0-c\0aaaa\0",
            super::ARGS_PRESENT | super::ARGS_TRUNCATED,
        );
        let cut = super::kernel_argv(&truncated).unwrap();
        assert!(
            cut.truncated && cut.cmdline.1.is_some(),
            "a cut argv must be marked"
        );

        // A corrupt length never reads past the buffer.
        let mut bad = raw_with_args(b"ls\0", super::ARGS_PRESENT);
        bad.args_len = u32::MAX;
        assert_eq!(super::kernel_argv(&bad).unwrap().cmdline.0, "ls");
    }

    fn argv(text: &str, from_image: bool, truncated: bool) -> Option<super::KernelArgv> {
        Some(super::KernelArgv {
            cmdline: (text.to_string(), None),
            from_image,
            truncated,
        })
    }

    #[test]
    fn proc_wins_and_kernel_argv_fills_in_for_exited_processes() {
        use super::{choose_cmdline, EnrichmentError};
        // Captured at execve entry: a script's own argv, not what runs.
        let kernel = || argv("./x.sh", false, false);

        assert_eq!(
            choose_cmdline(|| Ok(("/bin/sh ./x.sh".to_string(), None)), kernel())
                .unwrap()
                .0,
            "/bin/sh ./x.sh"
        );

        // Exited but not yet reaped: /proc/<pid>/cmdline reads empty.
        assert_eq!(
            choose_cmdline(|| Ok((String::new(), None)), kernel())
                .unwrap()
                .0,
            "./x.sh"
        );
        assert_eq!(
            choose_cmdline(|| Err(EnrichmentError::ProcessExited), kernel())
                .unwrap()
                .0,
            "./x.sh"
        );
        assert!(choose_cmdline(|| Err(EnrichmentError::ProcessExited), None).is_err());
    }

    #[test]
    fn a_complete_image_argv_beats_a_proc_read_cut_by_exit() {
        use super::{choose_cmdline, EnrichmentError, Truncation};
        let full = "/bin/true trapd-argv-probe 14 two words";
        // The process exited between two reads of /proc/<pid>/cmdline.
        let cut_proc = || Ok(("/bin/true trapd-argv-probe 14 tw".to_string(), None));
        assert_eq!(
            choose_cmdline(cut_proc, argv(full, true, false)).unwrap().0,
            full
        );
        // /proc is not even read then.
        let unread = || -> Result<(String, Option<Truncation>), EnrichmentError> {
            panic!("/proc read for a complete image argv")
        };
        assert_eq!(
            choose_cmdline(unread, argv(full, true, false)).unwrap().0,
            full
        );
    }

    #[test]
    fn a_truncated_image_argv_takes_the_longer_of_it_and_proc() {
        use super::{choose_cmdline, EnrichmentError};
        let prefix = "python3 -c aaaa";
        let whole = || Ok(("python3 -c aaaaaaaaaaaa".to_string(), None));
        assert_eq!(
            choose_cmdline(whole, argv(prefix, true, true)).unwrap().0,
            "python3 -c aaaaaaaaaaaa"
        );
        let cut = || Ok(("python3 -c".to_string(), None));
        assert_eq!(
            choose_cmdline(cut, argv(prefix, true, true)).unwrap().0,
            prefix
        );
        let gone = || Err(EnrichmentError::ProcessExited);
        assert_eq!(
            choose_cmdline(gone, argv(prefix, true, true)).unwrap().0,
            prefix
        );
        // argv rewritten after exec: /proc no longer continues what ran.
        let rewritten = || Ok(("/usr/sbin/harmless --a-much-longer-line".to_string(), None));
        assert_eq!(
            choose_cmdline(rewritten, argv(prefix, true, true))
                .unwrap()
                .0,
            prefix
        );
    }
}

#[cfg(test)]
mod tests {
    /// The installed service has a mount namespace of its own. Run it as root
    /// with the same split; programs started in PID 1's namespace get the hash
    /// of the host's file:
    ///   systemd-run --pipe --wait -p ProtectSystem=strict -E TRAPD_EBPF_PATH=... \
    ///     <test binary> --ignored programs_of_the_host_are_hashed_after_their_exit
    #[tokio::test]
    #[ignore = "needs root, eBPF and a mount namespace apart from PID 1's"]
    async fn programs_of_the_host_are_hashed_after_their_exit() {
        use crate::collectors::Collector;
        use crate::schema::EventData;
        const STARTS: usize = 200;
        let ino = |ns: &str| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(ns).unwrap());
        assert_ne!(ino("/proc/self/ns/mnt"), ino("/proc/1/ns/mnt"));
        let (tx, mut rx) = tokio::sync::mpsc::channel(65_536);
        tokio::spawn(async move {
            super::EbpfExecCollector::new()
                .run(tx, "agent".into(), "host".into())
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let host = std::process::Command::new("nsenter")
            .args(["-t", "1", "-m", "sh", "-c"])
            .arg(format!(
                "sha256sum /usr/bin/true; for i in $(seq {STARTS}); do /usr/bin/true; done"
            ))
            .output()
            .unwrap();
        let expected = String::from_utf8(host.stdout).unwrap()[..64].to_string();
        let (mut starts, mut hashed) = (0, 0);
        // A fixed time: other programs of the host keep starting.
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
            let EventData::ProcessExec(exec) = event.data else {
                continue;
            };
            if exec.exe == "/usr/bin/true" {
                starts += 1;
                if let Some(hash) = exec.exe_sha256 {
                    assert_eq!(hash, expected);
                    hashed += 1;
                }
            }
        }
        println!("{hashed} of {starts} starts have a hash");
        assert!(starts >= STARTS * 9 / 10, "{starts} starts seen");
        assert_eq!(hashed, starts);
    }

    /// Programs that exit at once are gone before `/proc` can be read, and so
    /// may be their parent:
    ///   systemd-run --pipe --wait -E TRAPD_EBPF_PATH=... \
    ///     <test binary> --ignored --nocapture short_programs_name_their_parent
    #[tokio::test]
    #[ignore = "needs root and eBPF"]
    async fn short_programs_name_their_parent() {
        use crate::collectors::Collector;
        use crate::schema::EventData;
        const STARTS: usize = 200;
        let (tx, mut rx) = tokio::sync::mpsc::channel(65_536);
        tokio::spawn(async move {
            super::EbpfExecCollector::new()
                .run(tx, "agent".into(), "host".into())
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        // Each shell starts one program in the background and exits before it.
        let mut parents = std::collections::HashSet::new();
        for _ in 0..STARTS {
            let mut shell = std::process::Command::new("/bin/sh")
                .args(["-c", "/usr/bin/true trapd-parent-probe & :"])
                .spawn()
                .unwrap();
            parents.insert(shell.id() as i32);
            shell.wait().unwrap();
        }
        let (mut starts, mut named, mut dated) = (0, 0, 0);
        // A fixed time: other programs of the host keep starting.
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
            let EventData::ProcessExec(exec) = event.data else {
                continue;
            };
            if exec.cmdline.ends_with("trapd-parent-probe") && exec.exe == "/usr/bin/true" {
                starts += 1;
                // 1 or a subreaper when the shell was gone before the exec.
                named += usize::from(exec.ppid > 0);
                dated += usize::from(exec.parent_start_time.is_some());
                if exec.ppid > 1 && !parents.contains(&exec.ppid) {
                    println!("adopted by {}", exec.ppid);
                }
            }
        }
        println!("{starts} starts, {named} with a parent, {dated} with its start time");
        assert!(starts >= STARTS * 9 / 10, "{starts} starts seen");
        assert_eq!((named, dated), (starts, starts));
    }
}
