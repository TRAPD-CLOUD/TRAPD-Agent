//! Windows process-memory region facts shared by the response primitives
//! (`winproc`) and the memory-injection rules in the agent
//! (`collectors::win_mem_rules`). Platform-neutral so the rules compile and
//! are tested on every host.

// Win32 memory constants, spelled out so the rules compile and are tested on
// every platform.
pub const MEM_PRIVATE: u32 = 0x0002_0000;
pub const MEM_MAPPED: u32 = 0x0004_0000;
pub const MEM_IMAGE: u32 = 0x0100_0000;

pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

/// One committed region of a target process, as `VirtualQueryEx` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinRegion {
    pub base: u64,
    pub size: u64,
    /// `MEM_PRIVATE`, `MEM_MAPPED` or `MEM_IMAGE`.
    pub kind: u32,
    /// `PAGE_*` protection flags.
    pub protect: u32,
}

impl WinRegion {
    pub fn is_executable(&self) -> bool {
        self.protect
            & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
            != 0
    }

    /// Whether `address` lies inside this region.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address - self.base < self.size
    }

    pub fn is_writable_executable(&self) -> bool {
        self.protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0
    }

    /// Candidate for inspection: executable and not backed by an image on disk.
    pub fn is_unbacked_executable(&self) -> bool {
        self.is_executable() && self.kind != MEM_IMAGE
    }

    pub fn describe(&self) -> String {
        let prot = if self.is_writable_executable() {
            "rwx"
        } else if self.protect & PAGE_EXECUTE_READ != 0 {
            "r-x"
        } else {
            "--x"
        };
        let kind = match self.kind {
            MEM_PRIVATE => "private",
            MEM_MAPPED => "mapped",
            _ => "other",
        };
        format!(
            "{:#x}-{:#x} {prot} <{kind}>",
            self.base,
            self.base.saturating_add(self.size)
        )
    }
}

/// Whether the first bytes of a region form a PE image: `MZ`, and an `e_lfanew`
/// that points inside the buffer at `PE\0\0`. A bare `MZ` is not enough — it is
/// two arbitrary bytes.
pub fn looks_like_pe(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    e_lfanew >= 0x40
        && e_lfanew <= head.len().saturating_sub(4)
        && &head[e_lfanew..e_lfanew + 4] == b"PE\0\0"
}
