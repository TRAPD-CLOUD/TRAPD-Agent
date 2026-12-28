//! Tell the eBPF side where a task's start time lives, from the running
//! kernel's BTF. With it, exec and honeytoken events carry the start time of
//! the process they are about, which is what tells a process from a later
//! owner of the same PID.
use aya::{maps::Array, Ebpf};

use super::kernel_btf::{self, Field, FieldType};

const fn start_field(member: &'static str) -> [Field; 1] {
    [Field {
        structure: "task_struct",
        member,
        ty: FieldType::Int(8),
        // Matches MAX_TASK_OFFSET in trapd-agent-ebpf/src/task.rs.
        max_offset: 16384,
    }]
}

/// The boot-based start time behind `/proc/<pid>/stat` field 22:
/// `start_boottime` since Linux 5.5, `real_start_time` before.
const CANDIDATES: [[Field; 1]; 2] = [
    start_field("start_boottime"),
    start_field("real_start_time"),
];

/// The thread group leader: the task whose start time is the process's.
const GROUP_LEADER: [Field; 1] = [Field {
    structure: "task_struct",
    member: "group_leader",
    ty: FieldType::Pointer,
    max_offset: 16384,
}];

const fn field(structure: &'static str, member: &'static str, ty: FieldType) -> Field {
    Field {
        structure,
        member,
        ty,
        max_offset: 16384,
    }
}

/// From a task to the file it runs and to its parent, in the order of
/// `TASK_LAYOUT` slots 3 to 10 (trapd-agent-ebpf/src/task.rs).
const IMAGE: [Field; 8] = [
    field("task_struct", "mm", FieldType::Pointer),
    field("mm_struct", "exe_file", FieldType::Pointer),
    field("file", "f_inode", FieldType::Pointer),
    field("inode", "i_ino", FieldType::Int(8)),
    field("inode", "i_sb", FieldType::Pointer),
    field("super_block", "s_dev", FieldType::Int(4)),
    field("task_struct", "real_parent", FieldType::Pointer),
    field("task_struct", "tgid", FieldType::Int(4)),
];

/// Let events name the program file and the parent of their process. Best
/// effort: without it (older eBPF object, a kernel whose BTF lacks a field) a
/// reader that has exited and never exec'd stays without a program path.
fn enable_image(bpf: &mut Ebpf) -> bool {
    let Some(offsets) = kernel_btf::running_offsets(&IMAGE) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("TASK_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    // The offsets first, the activation slot last.
    (3u32..)
        .zip(offsets)
        .all(|(slot, offset)| layout.set(slot, offset, 0).is_ok())
        && layout.set(11, 1, 0).is_ok()
}

/// Mode and owner of the program file, slots 14 and 15.
const IMAGE_OWNER: [Field; 2] = [
    field("inode", "i_mode", FieldType::Int(2)),
    // `kuid_t`
    Field {
        structure: "inode",
        member: "i_uid",
        ty: FieldType::Anonymous32,
        max_offset: 16384,
    },
];

/// Let setuid events say whether the calling program was setuid root. Needs
/// the image fields; an older object has no slots 14 to 16.
fn enable_image_owner(bpf: &mut Ebpf) -> bool {
    let Some([mode, uid]) = kernel_btf::running_offsets(&IMAGE_OWNER) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("TASK_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    layout.set(14, mode, 0).is_ok()
        && layout.set(15, uid, 0).is_ok()
        && layout.set(16, 1, 0).is_ok()
}

/// From a task to the mount its root directory is the top of.
const ROOT: [Field; 7] = [
    field("task_struct", "fs", FieldType::Pointer),
    field("fs_struct", "root", FieldType::Struct("path")),
    field("path", "mnt", FieldType::Pointer),
    field("path", "dentry", FieldType::Pointer),
    field("vfsmount", "mnt_root", FieldType::Pointer),
    field("mount", "mnt", FieldType::Struct("vfsmount")),
    field("mount", "mnt_id", FieldType::Int(4)),
];

/// `TASK_LAYOUT` slots 17 to 21: `task_struct.fs`, `fs->root.mnt`,
/// `fs->root.dentry`, `vfsmount.mnt_root`, and from the `vfsmount` within a
/// `mount` to its id.
fn root_slots([fs, root, mnt, dentry, top, inner, id]: [u32; 7]) -> Option<[u32; 5]> {
    Some([
        fs,
        root.checked_add(mnt)?,
        root.checked_add(dentry)?,
        top,
        id.checked_sub(inner)?,
    ])
}

/// Let file events say which root directory their process has (see
/// [`super::mount_view`]). An older object has no slots 17 to 22.
fn enable_root(bpf: &mut Ebpf) -> bool {
    let Some(slots) = kernel_btf::running_offsets(&ROOT).and_then(root_slots) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("TASK_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    (17u32..)
        .zip(slots)
        .all(|(slot, offset)| layout.set(slot, offset, 0).is_ok())
        && layout.set(22, 1, 0).is_ok()
}

/// From a task to the directory a relative path starts from: the current one
/// or an open descriptor.
const START: [Field; 17] = [
    field("task_struct", "fs", FieldType::Pointer),
    field("fs_struct", "pwd", FieldType::Struct("path")),
    field("path", "mnt", FieldType::Pointer),
    field("path", "dentry", FieldType::Pointer),
    field("dentry", "d_inode", FieldType::Pointer),
    field("inode", "i_sb", FieldType::Pointer),
    field("inode", "i_ino", FieldType::Int(8)),
    field("inode", "i_generation", FieldType::Int(4)),
    field("super_block", "s_magic", FieldType::Int(8)),
    field("super_block", "s_dev", FieldType::Int(4)),
    field("mount", "mnt_id", FieldType::Int(4)),
    field("task_struct", "files", FieldType::Pointer),
    field("files_struct", "fdt", FieldType::Pointer),
    field("fdtable", "max_fds", FieldType::Int(4)),
    field("fdtable", "fd", FieldType::Pointer),
    field("file", "f_path", FieldType::Struct("path")),
    field("mount", "mnt", FieldType::Struct("vfsmount")),
];

/// `START_LAYOUT` slots 0 to 15: the offsets of [`START`], the mount id counted
/// from the `vfsmount` the kernel hands around.
fn start_slots(offsets: [u32; 17]) -> Option<[u32; 16]> {
    let mut slots: [u32; 16] = offsets[..16].try_into().ok()?;
    slots[10] = slots[10].checked_sub(offsets[16])?;
    Some(slots)
}

/// Let file events say where a relative path starts (see
/// [`super::watched_dirs`]). An older object has no such map.
fn enable_start_dir(bpf: &mut Ebpf) -> bool {
    let Some(slots) = kernel_btf::running_offsets(&START).and_then(start_slots) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("START_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    (0u32..)
        .zip(slots)
        .all(|(slot, offset)| layout.set(slot, offset, 0).is_ok())
        && layout.set(16, 1, 0).is_ok()
}

/// The task id, which differs from `tgid` for a thread.
const PID: [Field; 1] = [field("task_struct", "pid", FieldType::Int(4))];

/// Let the fork sensor read parent and child from their tasks. Sets everything
/// it needs itself, so it does not depend on the image fields: a kernel that
/// lacks one of those still reports forks with start times.
pub fn enable_fork(bpf: &mut Ebpf) -> bool {
    const TGID: [Field; 1] = [field("task_struct", "tgid", FieldType::Int(4))];
    if !enable_start_time(bpf) {
        return false;
    }
    let (Some([tgid]), Some([pid])) = (
        kernel_btf::running_offsets(&TGID),
        kernel_btf::running_offsets(&PID),
    ) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("TASK_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    // The activation slot last. An older object has no slots 12 and 13.
    layout.set(10, tgid, 0).is_ok()
        && layout.set(12, pid, 0).is_ok()
        && layout.set(13, 1, 0).is_ok()
}

fn start_offset(resolve: impl Fn(&[Field; 1]) -> Option<[u32; 1]>) -> Option<u32> {
    CANDIDATES
        .iter()
        .find_map(&resolve)
        .map(|[offset]| offset)
        .filter(|offset| *offset != 0)
}

/// Fill `TASK_LAYOUT` of a loaded object. Returns whether its events will
/// carry start times; without BTF, or with an older eBPF object, they do not
/// and process generations stay unknown.
pub fn enable_start_time(bpf: &mut Ebpf) -> bool {
    let Some(offset) = start_offset(kernel_btf::running_offsets) else {
        return false;
    };
    let Some([leader]) = kernel_btf::running_offsets(&GROUP_LEADER).filter(|[o]| *o != 0) else {
        return false;
    };
    let Some(mut layout) = bpf
        .map_mut("TASK_LAYOUT")
        .and_then(|m| Array::<_, u32>::try_from(m).ok())
    else {
        return false;
    };
    // The offsets first, the activation slot last.
    let enabled = layout.set(0, offset, 0).is_ok()
        && layout.set(2, leader, 0).is_ok()
        && layout.set(1, 1, 0).is_ok();
    if enabled && !(enable_image(bpf) && enable_image_owner(bpf)) {
        tracing::debug!("program file identity not available for eBPF events");
    }
    if enabled && !enable_root(bpf) {
        tracing::warn!(
            "root directory of writers not available: short-lived writers stay unnamed in file events"
        );
    }
    if enabled && !enable_start_dir(bpf) {
        tracing::warn!(
            "start directory of relative paths not available: their writers stay unnamed"
        );
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_older_member_name_is_used_when_the_current_one_is_missing() {
        let old_kernel =
            |fields: &[Field; 1]| (fields[0].member == "real_start_time").then_some([2408]);
        assert_eq!(start_offset(old_kernel), Some(2408));
        let current =
            |fields: &[Field; 1]| (fields[0].member == "start_boottime").then_some([2416]);
        assert_eq!(start_offset(current), Some(2416));
        assert_eq!(start_offset(|_| None), None);
        // Offset 0 is the eBPF side's "unset".
        assert_eq!(start_offset(|_| Some([0])), None);
    }

    #[test]
    fn the_running_kernel_describes_the_program_file() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            let offsets = kernel_btf::running_offsets(&IMAGE).expect("all eight fields");
            // mm and real_parent lie well inside task_struct, never at its start.
            assert!(offsets[0] != 0 && offsets[6] != 0 && offsets[7] != 0);
            kernel_btf::running_offsets(&IMAGE_OWNER).expect("inode mode and owner");
            let [pid] = kernel_btf::running_offsets(&PID).expect("pid");
            assert!(pid != 0 && pid != offsets[7]);
            let root = kernel_btf::running_offsets(&ROOT).expect("root directory");
            let [fs, mnt, dentry, ..] = root_slots(root).expect("the id follows the vfsmount");
            assert!(fs != 0 && mnt != dentry);
            let start = kernel_btf::running_offsets(&START).expect("start directory");
            let slots = start_slots(start).expect("the id follows the vfsmount");
            assert!(slots[0] == fs && slots[11] != 0 && slots[10] != 0);
        }
    }

    #[test]
    fn the_running_kernel_describes_the_start_time() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            assert!(start_offset(kernel_btf::running_offsets).is_some());
            assert!(kernel_btf::running_offsets(&GROUP_LEADER).is_some_and(|[o]| o != 0));
        }
    }
}
