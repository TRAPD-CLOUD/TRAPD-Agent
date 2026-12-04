//! Resolve the small inode walk from the running kernel's BTF, never guessed offsets.
use super::kernel_btf::{self, Field, FieldType};

const fn field(structure: &'static str, member: &'static str, ty: FieldType) -> Field {
    Field {
        structure,
        member,
        ty,
        max_offset: 4096,
    }
}

/// Order matches `HONEYTOKEN_LAYOUT` slots 0..6 in trapd-agent-ebpf/src/file_open.rs.
const FIELDS: [Field; 6] = [
    field("path", "dentry", FieldType::Pointer),
    field("dentry", "d_inode", FieldType::Pointer),
    field("inode", "i_ino", FieldType::Int(8)),
    field("inode", "i_sb", FieldType::Pointer),
    field("super_block", "s_dev", FieldType::Int(4)),
    field("file", "f_flags", FieldType::Int(4)),
];

pub fn running_offsets() -> Option<[u32; 6]> {
    kernel_btf::running_offsets(&FIELDS)
}

pub fn inode_key(device: u64, inode: u64) -> [u64; 2] {
    // Linux kernel dev_t (12:20) differs from the userspace stat encoding.
    [
        ((libc::major(device) as u64) << 20) | libc::minor(device) as u64,
        inode,
    ]
}

#[cfg(test)]
fn resolve(bytes: &[u8]) -> Result<[u32; 6], &'static str> {
    kernel_btf::resolve(bytes, &FIELDS)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(ino: u32) -> Vec<u8> {
        let mut strings = vec![0];
        let mut types = Vec::new();
        let mut add = |name: &str, kind: u32, size: u32, members: Vec<(&str, u32, u32)>| {
            let named = strings.len() as u32;
            strings.extend(name.bytes());
            strings.push(0);
            for value in [named, (kind << 24) | members.len() as u32, size] {
                types.extend(value.to_le_bytes());
            }
            if kind == 1 {
                types.extend(0u32.to_le_bytes());
            }
            for (field, id, offset) in members {
                let n = strings.len() as u32;
                strings.extend(field.bytes());
                strings.push(0);
                for value in [n, id, offset * 8] {
                    types.extend(value.to_le_bytes());
                }
            }
        };
        add("u64", 1, 8, vec![]);
        add("u32", 1, 4, vec![]);
        add("", 2, 0, vec![]);
        add("path", 4, 16, vec![("dentry", 3, 8)]);
        add("dentry", 4, 192, vec![("d_inode", 3, 48)]);
        add("inode", 4, 640, vec![("i_ino", 1, ino), ("i_sb", 3, 56)]);
        add("super_block", 4, 1600, vec![("s_dev", 2, 16)]);
        add("file", 4, 256, vec![("f_flags", 2, 64)]);
        let mut b = vec![0x9f, 0xeb, 1, 0];
        for value in [
            24u32,
            0,
            types.len() as u32,
            types.len() as u32,
            strings.len() as u32,
        ] {
            b.extend(value.to_le_bytes());
        }
        b.extend(types);
        b.extend(strings);
        b
    }
    #[test]
    fn kernel_inode_layout_is_resolved_instead_of_assumed() {
        assert_eq!(resolve(&fixture(80)).unwrap(), [8, 48, 80, 56, 16, 64]);
        assert_eq!(resolve(&fixture(64)).unwrap()[2], 64);
    }
    #[test]
    fn corrupt_unaligned_or_missing_btf_never_claims_coverage() {
        assert!(resolve(&fixture(81)).is_err());
        assert!(resolve(&[]).is_err());
        let mut b = fixture(80);
        b.truncate(b.len() - 3);
        assert!(resolve(&b).is_err());
    }
    #[test]
    fn different_filesystems_cannot_share_an_inode_key() {
        assert_ne!(
            inode_key(libc::makedev(8, 1), 10),
            inode_key(libc::makedev(8, 2), 10)
        );
        assert_eq!(inode_key(libc::makedev(8, 1), 10), [(8 << 20) | 1, 10]);
    }
    #[test]
    fn current_kernel_btf_resolves_when_present() {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            assert!(running_offsets().is_some());
        }
    }
}
