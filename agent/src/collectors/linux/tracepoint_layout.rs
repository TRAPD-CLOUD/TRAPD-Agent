//! Tracepoint record offsets of the running kernel, read from tracefs.
//!
//! The eBPF tracepoint programs read the raw trace record. Its fields follow
//! the common header (`struct trace_entry`), which is 8 bytes upstream but 12
//! on RHEL 9 and its rebuilds: they add `common_preempt_lazy_count`. Fixed
//! offsets therefore read the wrong bytes there (RL1 in the December 2026
//! distribution matrix: exec events without a path, unusable fork events, an
//! empty module name). This module parses each event's `format` file and hands
//! the offsets to the eBPF object as read-only globals before it is loaded
//! (`TP_*` in trapd-agent-ebpf/src/tp.rs). An event whose format cannot be
//! read or does not look as expected keeps the upstream offsets.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use aya::{Btf, Ebpf, EbpfLoader};
use tracing::{debug, info, warn};

/// Where tracefs is mounted, newest location first.
const TRACEFS_ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
/// A format file is a few hundred bytes; anything bigger is not one.
const MAX_FORMAT_BYTES: u64 = 64 * 1024;
/// Must match `MAX_OFFSET` in trapd-agent-ebpf/src/tp.rs.
const MAX_OFFSET: u32 = 512;

/// One field of a tracepoint format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldLayout {
    pub offset: u32,
    pub size: u32,
}

/// Parse a tracefs `format` file into `name -> (offset, size)`.
///
/// Lines look like
/// `\tfield:__data_loc char[] filename;\toffset:12;\tsize:4;\tsigned:1;`; the
/// name is the last word of the declaration without an array suffix.
pub fn parse_format(text: &str) -> BTreeMap<String, FieldLayout> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("field:") else {
            continue;
        };
        let mut decl = None;
        let mut offset = None;
        let mut size = None;
        for (i, part) in rest.split(';').enumerate() {
            let part = part.trim();
            if i == 0 {
                decl = Some(part);
            } else if let Some(v) = part.strip_prefix("offset:") {
                offset = v.parse().ok();
            } else if let Some(v) = part.strip_prefix("size:") {
                size = v.parse().ok();
            }
        }
        let (Some(decl), Some(offset), Some(size)) = (decl, offset, size) else {
            continue;
        };
        let Some(name) = decl.split_whitespace().last() else {
            continue;
        };
        let name = name
            .split('[')
            .next()
            .unwrap_or(name)
            .trim_start_matches('*');
        if !name.is_empty() {
            fields.insert(name.to_string(), FieldLayout { offset, size });
        }
    }
    fields
}

/// Offsets the eBPF programs read, with the upstream layout as default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracepointLayout {
    pub exec_filename: u32,
    pub exec_old_pid: u32,
    pub fork_parent_comm: u32,
    pub fork_parent_pid: u32,
    pub fork_child_comm: u32,
    pub fork_child_pid: u32,
    pub module_taints: u32,
    pub module_name: u32,
    pub syscall_args: u32,
}

impl Default for TracepointLayout {
    fn default() -> Self {
        Self {
            exec_filename: 8,
            exec_old_pid: 16,
            fork_parent_comm: 8,
            fork_parent_pid: 24,
            fork_child_comm: 28,
            fork_child_pid: 44,
            module_taints: 8,
            module_name: 12,
            syscall_args: 16,
        }
    }
}

/// How one event's offsets were obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Read from the kernel's format file.
    Format,
    /// The format file was not there or not readable; upstream offsets kept.
    Unreadable,
    /// The format file did not have the expected fields; upstream offsets kept.
    Unexpected(String),
}

/// Look up `name` with the expected size and a usable offset.
fn field(fields: &BTreeMap<String, FieldLayout>, name: &str, size: u32) -> Result<u32, String> {
    let f = fields
        .get(name)
        .ok_or_else(|| format!("no field `{name}`"))?;
    if f.size != size {
        return Err(format!("`{name}` has size {}, expected {size}", f.size));
    }
    if f.offset >= MAX_OFFSET {
        return Err(format!("`{name}` at offset {} is out of range", f.offset));
    }
    Ok(f.offset)
}

/// Read and interpret one event's format; `None` keeps its upstream offsets.
fn event<T>(
    read: &impl Fn(&str, &str) -> Option<String>,
    system: &str,
    name: &str,
    extract: impl FnOnce(&BTreeMap<String, FieldLayout>) -> Result<T, String>,
) -> (Option<T>, Source) {
    match read(system, name) {
        None => (None, Source::Unreadable),
        Some(text) => match extract(&parse_format(&text)) {
            Ok(value) => (Some(value), Source::Format),
            Err(why) => (None, Source::Unexpected(why)),
        },
    }
}

impl TracepointLayout {
    /// Build the layout from format files. `read(system, event)` returns the
    /// text of `events/<system>/<event>/format`. Each event is taken as a
    /// whole or not at all, so a half-understood format never mixes with
    /// upstream offsets.
    pub fn from_formats(
        read: impl Fn(&str, &str) -> Option<String>,
    ) -> (Self, BTreeMap<&'static str, Source>) {
        let mut layout = Self::default();
        let mut sources = BTreeMap::new();

        let (exec, source) = event(&read, "sched", "sched_process_exec", |f| {
            Ok((field(f, "filename", 4)?, field(f, "old_pid", 4)?))
        });
        sources.insert("sched/sched_process_exec", source);
        if let Some((filename, old_pid)) = exec {
            layout.exec_filename = filename;
            layout.exec_old_pid = old_pid;
        }

        let (fork, source) = event(&read, "sched", "sched_process_fork", |f| {
            Ok((
                field(f, "parent_comm", 16)?,
                field(f, "parent_pid", 4)?,
                field(f, "child_comm", 16)?,
                field(f, "child_pid", 4)?,
            ))
        });
        sources.insert("sched/sched_process_fork", source);
        if let Some((parent_comm, parent_pid, child_comm, child_pid)) = fork {
            layout.fork_parent_comm = parent_comm;
            layout.fork_parent_pid = parent_pid;
            layout.fork_child_comm = child_comm;
            layout.fork_child_pid = child_pid;
        }

        let (module, source) = event(&read, "module", "module_load", |f| {
            Ok((field(f, "taints", 4)?, field(f, "name", 4)?))
        });
        sources.insert("module/module_load", source);
        if let Some((taints, name)) = module {
            layout.module_taints = taints;
            layout.module_name = name;
        }

        // Every syscall tracepoint has the same shape: `int __syscall_nr`,
        // then the 8-byte arguments (enter) or `long ret` (exit). One of each
        // is enough; they must agree.
        let (enter, source) = event(&read, "syscalls", "sys_enter_openat", |f| {
            field(f, "dfd", 8)
        });
        sources.insert("syscalls/sys_enter_openat", source);
        let (exit, source) = event(&read, "syscalls", "sys_exit_openat", |f| {
            let ret = field(f, "ret", 8)?;
            if ret % 8 != 0 {
                return Err(format!("`ret` at unaligned offset {ret}"));
            }
            match enter {
                Some(first) if first != ret => {
                    Err(format!("first argument at {first} but `ret` at {ret}"))
                }
                _ => Ok(ret),
            }
        });
        sources.insert("syscalls/sys_exit_openat", source);
        if let (Some(_), Some(base)) = (enter, exit) {
            layout.syscall_args = base;
        }
        (layout, sources)
    }

    /// The globals to set on the loader. Names match trapd-agent-ebpf/src/tp.rs.
    fn globals(&self) -> [(&'static str, &u32); 9] {
        [
            ("TP_SCHED_EXEC_FILENAME", &self.exec_filename),
            ("TP_SCHED_EXEC_OLD_PID", &self.exec_old_pid),
            ("TP_SCHED_FORK_PARENT_COMM", &self.fork_parent_comm),
            ("TP_SCHED_FORK_PARENT_PID", &self.fork_parent_pid),
            ("TP_SCHED_FORK_CHILD_COMM", &self.fork_child_comm),
            ("TP_SCHED_FORK_CHILD_PID", &self.fork_child_pid),
            ("TP_MODULE_LOAD_TAINTS", &self.module_taints),
            ("TP_MODULE_LOAD_NAME", &self.module_name),
            ("TP_SYSCALL_ARGS", &self.syscall_args),
        ]
    }
}

/// Read `events/<system>/<event>/format` from the first tracefs that has it.
fn read_tracefs(system: &str, event: &str) -> Option<String> {
    use std::io::Read;
    TRACEFS_ROOTS.iter().find_map(|root| {
        let path = format!("{root}/events/{system}/{event}/format");
        let mut text = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX_FORMAT_BYTES)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    })
}

/// The running kernel's layout, read once per process and logged once.
pub fn running() -> &'static TracepointLayout {
    static LAYOUT: OnceLock<TracepointLayout> = OnceLock::new();
    LAYOUT.get_or_init(|| {
        let (layout, sources) = TracepointLayout::from_formats(read_tracefs);
        for (event, source) in &sources {
            match source {
                Source::Format => {}
                // module_load is absent without CONFIG_MODULES; the exec and
                // fork events always exist, so a miss there is worth a warning.
                Source::Unreadable if *event == "module/module_load" => {
                    debug!(
                        event,
                        "tracepoint format not readable; upstream offsets kept"
                    )
                }
                Source::Unreadable => warn!(
                    event,
                    "tracepoint format not readable (tracefs not mounted?); upstream offsets kept"
                ),
                Source::Unexpected(why) => warn!(
                    event,
                    reason = %why,
                    "tracepoint format not as expected; upstream offsets kept"
                ),
            }
        }
        if layout != TracepointLayout::default() {
            info!(
                exec_filename = layout.exec_filename,
                exec_old_pid = layout.exec_old_pid,
                fork_parent_pid = layout.fork_parent_pid,
                fork_child_pid = layout.fork_child_pid,
                module_name = layout.module_name,
                syscall_args = layout.syscall_args,
                "tracepoint record layout differs from upstream; using the kernel's offsets"
            );
        } else {
            debug!("tracepoint record layout is the upstream one");
        }
        layout
    })
}

/// Whether the classic fork tracepoint delivers records the eBPF program can read,
/// as far as the kernel's format file tells.
pub fn fork_record_usable() -> bool {
    let (_, sources) = TracepointLayout::from_formats(read_tracefs);
    fork_usable(&sources)
}

fn fork_usable(sources: &BTreeMap<&'static str, Source>) -> bool {
    !matches!(
        sources.get("sched/sched_process_fork"),
        Some(Source::Unexpected(_))
    )
}

/// Load the agent's eBPF object with the running kernel's tracepoint offsets.
/// Same as `Ebpf::load` otherwise (kernel BTF from sysfs when present). An
/// object built before the offsets became globals loads unchanged.
///
/// The maps that prove who wrote a file take tens of megabytes. Here they are
/// as small as the kernel allows; only [`load_with_proof`] makes them usable.
pub fn load(bytes: &[u8]) -> anyhow::Result<Ebpf> {
    load_sized(bytes, false)
}

/// As [`load`], with room for `file_encryption::Source`.
pub fn load_with_proof(bytes: &[u8]) -> anyhow::Result<Ebpf> {
    load_sized(bytes, true)
}

fn load_sized(bytes: &[u8], proof: bool) -> anyhow::Result<Ebpf> {
    super::ebpf_identity::verify(bytes)?;
    let layout = running();
    let btf = Btf::from_sys_fs().ok();
    let mut loader = EbpfLoader::new();
    loader.btf(btf.as_ref());
    for (name, value) in layout.globals() {
        loader.set_global(name, value, false);
    }
    if !proof {
        for map in super::file_encryption::PROOF_MAPS {
            // A ring buffer gets one page out of this.
            loader.set_max_entries(map, 1);
        }
    }
    Ok(loader.load(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RHEL9: &str = "tests/fixtures/tracefs/rhel9-5.14.0-741.22.1.el9_9";
    const DEBIAN12: &str = "tests/fixtures/tracefs/debian12-6.1.0-58-cloud-amd64";

    fn fixture(dir: &str) -> impl Fn(&str, &str) -> Option<String> + '_ {
        move |system, event| {
            let path = format!(
                "{}/{dir}/{system}__{event}.format",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read_to_string(path).ok()
        }
    }

    fn all_from_format(sources: &BTreeMap<&'static str, Source>) -> bool {
        sources.len() == 5 && sources.values().all(|s| *s == Source::Format)
    }

    #[test]
    fn parses_a_stock_format() {
        let text = fixture(DEBIAN12)("sched", "sched_process_exec").unwrap();
        let f = parse_format(&text);
        assert_eq!(f["common_type"], FieldLayout { offset: 0, size: 2 });
        assert_eq!(f["common_pid"], FieldLayout { offset: 4, size: 4 });
        assert_eq!(f["filename"], FieldLayout { offset: 8, size: 4 });
        assert_eq!(
            f["pid"],
            FieldLayout {
                offset: 12,
                size: 4
            }
        );
        assert_eq!(
            f["old_pid"],
            FieldLayout {
                offset: 16,
                size: 4
            }
        );
        assert!(!f.contains_key("common_preempt_lazy_count"));
    }

    #[test]
    fn parses_the_rhel9_format_with_common_preempt_lazy_count() {
        let text = fixture(RHEL9)("sched", "sched_process_exec").unwrap();
        let f = parse_format(&text);
        assert_eq!(
            f["common_preempt_lazy_count"],
            FieldLayout { offset: 8, size: 1 }
        );
        assert_eq!(
            f["filename"],
            FieldLayout {
                offset: 12,
                size: 4
            }
        );
        assert_eq!(
            f["old_pid"],
            FieldLayout {
                offset: 20,
                size: 4
            }
        );
    }

    #[test]
    fn array_and_pointer_fields_are_named_without_decoration() {
        let f = parse_format(
            "\tfield:char parent_comm[16];\toffset:12;\tsize:16;\tsigned:1;\n\
             \tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;\n\
             \tfield:const char *const * argv;\toffset:32;\tsize:8;\tsigned:0;\n\
             print fmt: \"comm=%s\", REC->parent_comm\n",
        );
        assert_eq!(
            f["parent_comm"],
            FieldLayout {
                offset: 12,
                size: 16
            }
        );
        assert_eq!(
            f["filename"],
            FieldLayout {
                offset: 24,
                size: 8
            }
        );
        assert_eq!(
            f["argv"],
            FieldLayout {
                offset: 32,
                size: 8
            }
        );
        assert_eq!(f.len(), 3);
    }

    #[test]
    fn a_stock_kernel_gets_the_upstream_layout() {
        let (layout, sources) = TracepointLayout::from_formats(fixture(DEBIAN12));
        assert!(all_from_format(&sources), "{sources:?}");
        assert_eq!(layout, TracepointLayout::default());
    }

    #[test]
    fn rhel9_moves_every_sched_and_module_field_by_four_bytes() {
        let (layout, sources) = TracepointLayout::from_formats(fixture(RHEL9));
        assert!(all_from_format(&sources), "{sources:?}");
        assert_eq!(
            layout,
            TracepointLayout {
                exec_filename: 12,
                exec_old_pid: 20,
                fork_parent_comm: 12,
                fork_parent_pid: 28,
                fork_child_comm: 32,
                fork_child_pid: 48,
                module_taints: 12,
                module_name: 16,
                // `int __syscall_nr` at 12 still leaves the 8-byte arguments at 16.
                syscall_args: 16,
            }
        );
    }

    #[test]
    fn unreadable_formats_keep_the_upstream_offsets() {
        let (layout, sources) = TracepointLayout::from_formats(|_, _| None);
        assert_eq!(layout, TracepointLayout::default());
        assert!(sources.values().all(|s| *s == Source::Unreadable));
        assert!(fork_usable(&sources));
    }

    #[test]
    fn an_unexpected_event_falls_back_alone() {
        let rhel = fixture(RHEL9);
        // A kernel that turned the fork comms into __data_loc strings.
        let (layout, sources) = TracepointLayout::from_formats(|system, event| {
            let text = rhel(system, event)?;
            Some(if event == "sched_process_fork" {
                text.replace(
                    "char parent_comm[16];\toffset:12;\tsize:16;",
                    "__data_loc char[] parent_comm;\toffset:12;\tsize:4;",
                )
            } else {
                text
            })
        });
        assert!(matches!(
            sources["sched/sched_process_fork"],
            Source::Unexpected(ref why) if why.contains("parent_comm")
        ));
        assert!(!fork_usable(&sources), "reported as working");
        let stock = TracepointLayout::default();
        assert_eq!(layout.fork_parent_comm, stock.fork_parent_comm);
        assert_eq!(layout.fork_child_pid, stock.fork_child_pid);
        // The other events still use the kernel's offsets.
        assert_eq!(layout.exec_filename, 12);
        assert_eq!(layout.module_name, 16);
    }

    #[test]
    fn a_bigger_header_moves_the_syscall_arguments() {
        let shifted = |_: &str, event: &str| -> Option<String> {
            let first = if event == "sys_enter_openat" {
                "int dfd"
            } else {
                "long ret"
            };
            Some(format!(
                "\tfield:int __syscall_nr;\toffset:16;\tsize:4;\tsigned:1;\n\
                 \tfield:{first};\toffset:24;\tsize:8;\tsigned:1;\n"
            ))
        };
        let (layout, sources) = TracepointLayout::from_formats(shifted);
        assert_eq!(sources["syscalls/sys_exit_openat"], Source::Format);
        assert_eq!(layout.syscall_args, 24);
    }

    #[test]
    fn disagreeing_syscall_formats_keep_the_default() {
        let (layout, sources) = TracepointLayout::from_formats(|_, event| {
            let (name, offset) = if event == "sys_enter_openat" {
                ("int dfd", 16)
            } else {
                ("long ret", 24)
            };
            Some(format!(
                "\tfield:{name};\toffset:{offset};\tsize:8;\tsigned:1;\n"
            ))
        });
        assert!(matches!(
            sources["syscalls/sys_exit_openat"],
            Source::Unexpected(_)
        ));
        assert_eq!(layout.syscall_args, 16);
    }

    #[test]
    fn offsets_out_of_range_are_rejected() {
        let (layout, sources) = TracepointLayout::from_formats(|_, event| {
            (event == "sched_process_exec").then(|| {
                "\tfield:__data_loc char[] filename;\toffset:4096;\tsize:4;\tsigned:1;\n\
                 \tfield:pid_t old_pid;\toffset:20;\tsize:4;\tsigned:1;\n"
                    .to_string()
            })
        });
        assert!(matches!(
            sources["sched/sched_process_exec"],
            Source::Unexpected(_)
        ));
        assert_eq!(layout.exec_filename, 8);
        assert_eq!(layout.exec_old_pid, 16);
    }

    #[test]
    fn global_names_match_the_ebpf_object() {
        let src = include_str!("../../../../trapd-agent-ebpf/src/tp.rs");
        let layout = TracepointLayout::default();
        for (name, value) in layout.globals() {
            let decl = format!("static {name}: u32 = {value};");
            assert!(src.contains(&decl), "tp.rs lacks `{decl}`");
        }
    }
}
