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
    layout.set(0, offset, 0).is_ok()
        && layout.set(2, leader, 0).is_ok()
        && layout.set(1, 1, 0).is_ok()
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
    fn the_running_kernel_describes_the_start_time() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            assert!(start_offset(kernel_btf::running_offsets).is_some());
            assert!(kernel_btf::running_offsets(&GROUP_LEADER).is_some_and(|[o]| o != 0));
        }
    }
}
