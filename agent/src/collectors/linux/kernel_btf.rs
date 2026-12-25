//! Resolve kernel struct member offsets from the running kernel's BTF instead
//! of guessing them. Aya 0.13 does not expose struct members; this bounded
//! reader handles BTF v1 records and nothing else.
//!
//! A member may sit inside an anonymous struct or union (for example
//! `mm_struct.arg_start`, which newer kernels wrap so `cpu_bitmap` stays last);
//! such members are found through the anonymous members and their offsets add up.
use std::ops::Range;

const MAX_BTF: usize = 16 * 1024 * 1024;
const MAX_TYPES: usize = 1_000_000;
/// Anonymous struct/union levels followed below the named structure.
const MAX_NESTING: usize = 4;
/// typedef/volatile/const/restrict/type_tag links followed to a member's type.
const MAX_MODIFIERS: usize = 16;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;

/// The type a member must have, so a renamed or retyped field is rejected
/// instead of read with the wrong width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// A pointer; the agent only runs on 64-bit kernels.
    Pointer,
    /// An integer of exactly this many bytes.
    Int(u32),
    /// An embedded struct of this name.
    Struct(&'static str),
    /// An embedded struct of 4 bytes without a name of its own, as `kuid_t` is
    /// (`typedef struct { uid_t val; } kuid_t`).
    Anonymous32,
}

impl FieldType {
    fn width(self) -> u32 {
        match self {
            // An embedded struct that holds pointers is aligned like one.
            FieldType::Pointer | FieldType::Struct(_) => 8,
            FieldType::Anonymous32 => 4,
            FieldType::Int(bytes) => bytes,
        }
    }
}

/// One member to resolve: `structure.member`, with its expected type and the
/// largest byte offset the eBPF side accepts for it.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub structure: &'static str,
    pub member: &'static str,
    pub ty: FieldType,
    pub max_offset: u32,
}

/// Offsets of `fields` in the running kernel, or `None` when BTF is missing,
/// unreadable or does not describe every field unambiguously.
pub fn running_offsets<const N: usize>(fields: &[Field; N]) -> Option<[u32; N]> {
    use std::io::Read;
    let file = std::fs::File::open("/sys/kernel/btf/vmlinux").ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BTF as u64 + 1).read_to_end(&mut bytes).ok()?;
    resolve(&bytes, fields).ok()
}

struct Type {
    kind: u32,
    name: u32,
    kind_flag: bool,
    /// `size` for structs, unions and ints; the referenced type id otherwise.
    size_or_type: u32,
    /// Byte range of the member records (structs and unions only).
    members: Range<usize>,
}

struct Btf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    /// Index `id - 1`: type ids start at 1, 0 is void.
    records: Vec<Type>,
}

fn word(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at.checked_add(4).ok_or("offset overflow")?)
            .ok_or("truncated BTF")?
            .try_into()
            .map_err(|_| "word size")?,
    ))
}

impl<'a> Btf<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BTF || bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err("unsupported BTF header");
        }
        let header = word(bytes, 4)? as usize;
        if header < 24 || header > bytes.len() {
            return Err("invalid header size");
        }
        let type_start = header
            .checked_add(word(bytes, 8)? as usize)
            .ok_or("type offset")?;
        let type_end = type_start
            .checked_add(word(bytes, 12)? as usize)
            .ok_or("type length")?;
        let string_start = header
            .checked_add(word(bytes, 16)? as usize)
            .ok_or("string offset")?;
        let string_end = string_start
            .checked_add(word(bytes, 20)? as usize)
            .ok_or("string length")?;
        let types = bytes.get(type_start..type_end).ok_or("type section")?;
        let strings = bytes
            .get(string_start..string_end)
            .ok_or("string section")?;
        if type_end > string_start {
            return Err("overlapping sections");
        }
        let mut records = Vec::new();
        let mut at = 0;
        while at < types.len() {
            if records.len() >= MAX_TYPES {
                return Err("too many types");
            }
            let name = word(types, at)?;
            let info = word(types, at + 4)?;
            let size_or_type = word(types, at + 8)?;
            let kind = (info >> 24) & 31;
            let count = (info & 65535) as usize;
            let extra = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count.checked_mul(12).ok_or("member length")?,
                6 | 13 => count.checked_mul(8).ok_or("member length")?,
                2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
                _ => return Err("unknown BTF kind"),
            };
            let body = at.checked_add(12).ok_or("record length")?;
            let end = body.checked_add(extra).ok_or("record length")?;
            if end > types.len() {
                return Err("truncated record");
            }
            let members = if kind == KIND_STRUCT || kind == KIND_UNION {
                body..end
            } else {
                0..0
            };
            records.push(Type {
                kind,
                name,
                kind_flag: info >> 31 != 0,
                size_or_type,
                members,
            });
            at = end;
        }
        Ok(Btf {
            types,
            strings,
            records,
        })
    }

    fn name(&self, offset: u32) -> Result<&'a str, &'static str> {
        let tail = self.strings.get(offset as usize..).ok_or("string index")?;
        let end = tail
            .iter()
            .take(257)
            .position(|b| *b == 0)
            .ok_or("unterminated name")?;
        std::str::from_utf8(&tail[..end]).map_err(|_| "invalid name")
    }

    fn get(&self, id: u32) -> Result<&Type, &'static str> {
        self.records
            .get(id.checked_sub(1).ok_or("void type")? as usize)
            .ok_or("type reference")
    }

    /// Follow typedef/volatile/const/restrict/type_tag links to the real type.
    fn strip(&self, mut id: u32) -> Result<&Type, &'static str> {
        for _ in 0..MAX_MODIFIERS {
            let ty = self.get(id)?;
            match ty.kind {
                8 | 9 | 10 | 11 | 18 => id = ty.size_or_type,
                _ => return Ok(ty),
            }
        }
        Err("type chain too long")
    }

    /// Every `(byte offset, type id)` of `member` in `ty`, looking through
    /// anonymous struct/union members.
    fn find(
        &self,
        ty: &Type,
        member: &str,
        base: u32,
        depth: usize,
        out: &mut Vec<(u32, u32)>,
    ) -> Result<(), &'static str> {
        for start in ty.members.clone().step_by(12) {
            let name = self.name(word(self.types, start)?)?;
            let member_type = word(self.types, start + 4)?;
            let bits = word(self.types, start + 8)?;
            // With kind_flag the top byte is a bitfield size; the rest is the offset.
            let bit_offset = if ty.kind_flag {
                if bits >> 24 != 0 && name == member {
                    return Err("bitfield layout");
                }
                bits & 0x00ff_ffff
            } else {
                bits
            };
            if !bit_offset.is_multiple_of(8) {
                if name == member {
                    return Err("bitfield layout");
                }
                continue;
            }
            let offset = base.checked_add(bit_offset / 8).ok_or("offset overflow")?;
            if name == member {
                out.push((offset, member_type));
            } else if name.is_empty() && depth < MAX_NESTING {
                let inner = self.strip(member_type)?;
                if inner.kind == KIND_STRUCT || inner.kind == KIND_UNION {
                    self.find(inner, member, offset, depth + 1, out)?;
                }
            }
        }
        Ok(())
    }

    fn resolve_field(&self, field: &Field) -> Result<u32, &'static str> {
        let mut found = Vec::new();
        for ty in &self.records {
            if ty.kind == KIND_STRUCT && self.name(ty.name)? == field.structure {
                let before = found.len();
                self.find(ty, field.member, 0, 0, &mut found)?;
                let width = field.ty.width();
                for (offset, _) in &found[before..] {
                    if *offset > field.max_offset
                        || u64::from(*offset) + u64::from(width) > u64::from(ty.size_or_type)
                        || !offset.is_multiple_of(width)
                    {
                        return Err("invalid field bounds");
                    }
                }
            }
        }
        let [(offset, member_type)] = found[..] else {
            return Err(if found.is_empty() {
                "missing layout field"
            } else {
                "ambiguous structure"
            });
        };
        let ty = self.strip(member_type)?;
        let matches = match field.ty {
            FieldType::Pointer => ty.kind == KIND_PTR,
            FieldType::Int(bytes) => ty.kind == KIND_INT && ty.size_or_type == bytes,
            FieldType::Struct(name) => ty.kind == KIND_STRUCT && self.name(ty.name)? == name,
            FieldType::Anonymous32 => {
                ty.kind == KIND_STRUCT && ty.size_or_type == 4 && self.name(ty.name)?.is_empty()
            }
        };
        if !matches {
            return Err("unexpected field type");
        }
        Ok(offset)
    }
}

/// Resolve `fields` in the BTF blob `bytes`; any doubt is an error.
pub fn resolve<const N: usize>(
    bytes: &[u8],
    fields: &[Field; N],
) -> Result<[u32; N], &'static str> {
    let btf = Btf::parse(bytes)?;
    let mut offsets = [0; N];
    for (slot, field) in offsets.iter_mut().zip(fields) {
        *slot = btf.resolve_field(field)?;
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A BTF member: name, type id, byte offset.
    type Member<'a> = (&'a str, u32, u32);

    /// Minimal BTF v1 blob builder; type ids follow insertion order from 1.
    #[derive(Default)]
    struct Builder {
        strings: Vec<u8>,
        types: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Builder {
                strings: vec![0],
                types: Vec::new(),
            }
        }

        fn string(&mut self, s: &str) -> u32 {
            if s.is_empty() {
                return 0;
            }
            let at = self.strings.len() as u32;
            self.strings.extend(s.bytes());
            self.strings.push(0);
            at
        }

        fn add(&mut self, name: &str, kind: u32, size: u32, members: &[Member]) -> &mut Self {
            let named = self.string(name);
            for value in [named, (kind << 24) | members.len() as u32, size] {
                self.types.extend(value.to_le_bytes());
            }
            if kind == KIND_INT {
                self.types.extend(0u32.to_le_bytes());
            }
            for (field, id, offset) in members {
                let n = self.string(field);
                for value in [n, *id, offset * 8] {
                    self.types.extend(value.to_le_bytes());
                }
            }
            self
        }

        fn build(&self) -> Vec<u8> {
            let mut b = vec![0x9f, 0xeb, 1, 0];
            for value in [
                24u32,
                0,
                self.types.len() as u32,
                self.types.len() as u32,
                self.strings.len() as u32,
            ] {
                b.extend(value.to_le_bytes());
            }
            b.extend(&self.types);
            b.extend(&self.strings);
            b
        }
    }

    const ARG_START: Field = Field {
        structure: "mm_struct",
        member: "arg_start",
        ty: FieldType::Int(8),
        max_offset: 4096,
    };
    const ARG_END: Field = Field {
        member: "arg_end",
        ..ARG_START
    };
    const TASK_MM: Field = Field {
        structure: "task_struct",
        member: "mm",
        ty: FieldType::Pointer,
        max_offset: 16384,
    };

    /// ids: 1 u64, 2 ptr, 3 anonymous inner struct, 4 mm_struct, 5 task_struct.
    fn kernel(arg_start_type: u32, inner_offset: u32) -> Vec<u8> {
        Builder::new()
            .add("long unsigned int", KIND_INT, 8, &[])
            .add("", KIND_PTR, 0, &[])
            .add(
                "",
                KIND_STRUCT,
                1024,
                &[
                    ("mmap_base", 1, 0),
                    ("arg_start", arg_start_type, 384),
                    ("arg_end", 1, 392),
                ],
            )
            .add(
                "mm_struct",
                KIND_STRUCT,
                1344,
                &[("", 3, inner_offset), ("cpu_bitmap", 1, 1336)],
            )
            .add(
                "task_struct",
                KIND_STRUCT,
                13760,
                &[("pid", 1, 8), ("mm", 2, 2360)],
            )
            .build()
    }

    #[test]
    fn members_inside_anonymous_structs_add_their_offsets() {
        assert_eq!(
            resolve(&kernel(1, 0), &[TASK_MM, ARG_START, ARG_END]).unwrap(),
            [2360, 384, 392]
        );
        assert_eq!(resolve(&kernel(1, 64), &[ARG_START]).unwrap(), [448]);
    }

    #[test]
    fn a_retyped_member_is_rejected() {
        // arg_start as a pointer instead of unsigned long.
        assert_eq!(
            resolve(&kernel(2, 0), &[ARG_START]),
            Err("unexpected field type")
        );
        assert_eq!(
            resolve(
                &kernel(1, 0),
                &[Field {
                    ty: FieldType::Int(4),
                    ..ARG_START
                }]
            ),
            Err("unexpected field type")
        );
    }

    #[test]
    fn offsets_beyond_the_ebpf_bound_are_rejected() {
        assert_eq!(
            resolve(
                &kernel(1, 0),
                &[Field {
                    max_offset: 256,
                    ..ARG_START
                }]
            ),
            Err("invalid field bounds")
        );
    }

    #[test]
    fn a_member_found_twice_is_ambiguous() {
        let btf = Builder::new()
            .add("long unsigned int", KIND_INT, 8, &[])
            .add("", KIND_STRUCT, 16, &[("arg_start", 1, 0)])
            .add("", KIND_UNION, 16, &[("arg_start", 1, 8)])
            .add("mm_struct", KIND_STRUCT, 64, &[("", 2, 0), ("", 3, 16)])
            .build();
        assert_eq!(resolve(&btf, &[ARG_START]), Err("ambiguous structure"));
    }

    #[test]
    fn missing_members_and_corrupt_blobs_resolve_nothing() {
        let missing = Field {
            member: "env_start",
            ..ARG_START
        };
        assert_eq!(
            resolve(&kernel(1, 0), &[missing]),
            Err("missing layout field")
        );
        assert!(resolve(&[], &[ARG_START]).is_err());
        let mut b = kernel(1, 0);
        b.truncate(b.len() - 3);
        assert!(resolve(&b, &[ARG_START]).is_err());
    }

    #[test]
    fn named_struct_members_are_not_searched() {
        // Only anonymous members are transparent; a named member's struct is not
        // part of the outer structure's namespace.
        let btf = Builder::new()
            .add("long unsigned int", KIND_INT, 8, &[])
            .add("inner", KIND_STRUCT, 16, &[("arg_start", 1, 0)])
            .add("mm_struct", KIND_STRUCT, 64, &[("named", 2, 0)])
            .build();
        assert_eq!(resolve(&btf, &[ARG_START]), Err("missing layout field"));
    }
}
