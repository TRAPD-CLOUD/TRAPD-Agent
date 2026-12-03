//! Real-Time Response helpers. The platform-neutral core (output capping,
//! memory-region ordering, bounded script runner) lives in `trapd-response`;
//! only the Linux `/proc/<pid>/maps` selection stays here because it parses
//! with the memory-scan collector.

pub use trapd_response::rtr::*;

#[cfg(target_os = "linux")]
use crate::collectors::linux::memscan;

/// Select which memory regions to dump for a `CollectProcessMemory`, given the
/// process's `/proc/<pid>/maps`. Only **readable** regions are eligible.
#[cfg(target_os = "linux")]
pub fn dumpable_regions(maps: &str, max_total: u64) -> Vec<(u64, u64)> {
    let regions = memscan::parse_maps(maps)
        .iter()
        .filter(|r| r.perms.contains('r'))
        .map(|r| MemRegion {
            start: r.start,
            end: r.end,
            anon_exec: r.perms.contains('x') && r.path.is_empty(),
        })
        .collect();
    order_regions(regions, max_total)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn dumpable_regions_prioritises_anon_exec_and_respects_budget() {
        // A file-backed text segment (readable) and an anonymous RWX region.
        let maps = "\
55a000000000-55a000002000 r-xp 00000000 08:01 1 /usr/bin/bash
7f0000000000-7f0000001000 rwxp 00000000 00:00 0
7f0000002000-7f0000003000 ---p 00000000 00:00 0 ";
        // Budget smaller than the first (anon-exec) region: only it is taken,
        // truncated to the budget; the non-readable region is excluded.
        let regions = dumpable_regions(maps, 0x800);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0], (0x7f0000000000, 0x7f0000000800));
    }

    #[test]
    fn dumpable_regions_excludes_unreadable() {
        let maps = "7f0000002000-7f0000003000 ---p 00000000 00:00 0 ";
        assert!(dumpable_regions(maps, 0x10000).is_empty());
    }
}
