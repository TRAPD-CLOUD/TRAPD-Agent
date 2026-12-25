//! Integrity of the AMSI and ETW entry points in *other* processes (gap G13).
//!
//! In-memory AMSI/ETW bypasses overwrite the first bytes of
//! `amsi.dll!AmsiScanBuffer`, `ntdll.dll!EtwEventWrite` or
//! `ntdll.dll!NtTraceEvent` (an early `ret`, a `mov eax, E_INVALIDARG; ret`, or
//! a jump to attacker code), so script content is never scanned and the
//! process stops reporting its own ETW events. The agent's self-protection
//! already checks these prologues in its *own* process; this module decides
//! the same question for any process that loaded `amsi.dll` (the ones that
//! run script content: PowerShell, the CLR, WSH, Office macros).
//!
//! Pure: `win_api_check` compares the bytes, `windows/memscan.rs` reads the
//! process and the files; the decisions here are unit-tested on every CI host.
//!
//! Hooks of other security products: an EDR that inline-hooks
//! `AmsiScanBuffer` also changes its prologue, always to a jump that ends in
//! its own DLL. Such a change is excused by the module the jump *lands in*
//! ([`hook_trust`]): a signed file in a protected program directory, or an
//! operator-listed directory (`TRAPD_API_HOOK_ALLOW`, `;`-separated) only
//! administrators can write. The module's name alone never counts. A jump into
//! unbacked memory, into code that returns at once, into the hooked module
//! itself, an early return, or any other byte change is never excused.

// Compiled everywhere so the rules are tested on every CI platform; only the
// Windows scanner calls them.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashSet;
use std::hash::Hash;

use crate::schema::{DetectionData, Severity};

/// Bytes of `function` compared with the image on disk. `NtTraceEvent` is a
/// system call stub: 24 bytes cover it up to its `ret`.
pub fn prologue_len(function: &str) -> usize {
    if function == "NtTraceEvent" {
        24
    } else {
        16
    }
}

pub const RULE_AMSI: &str = "evasion.amsi_patched";
pub const RULE_ETW: &str = "evasion.etw_patched";

/// Stand in for a function in findings about the damaged headers of a module.
pub const AMSI_HEADER: &str = "amsi.dll image header";
pub const NTDLL_HEADER: &str = "ntdll.dll image header";

/// The header "function" of a watched module.
pub fn header_of(module: &str) -> &'static str {
    if module == "amsi.dll" {
        AMSI_HEADER
    } else {
        NTDLL_HEADER
    }
}

/// The same for a signal about the number of copies. Names of their own, so
/// that a signal about a header does not stand in for it.
pub const AMSI_COPIES: &str = "amsi.dll image copies";
pub const NTDLL_COPIES: &str = "ntdll.dll image copies";

/// The copies "function" of a watched module.
pub fn copies_of(module: &str) -> &'static str {
    if module == "amsi.dll" {
        AMSI_COPIES
    } else {
        NTDLL_COPIES
    }
}

/// `patch` value for more copies of a system module than one scan compares:
/// context, not proof.
pub const MANY_COPIES: &str = "many_copies";
/// `patch` values of findings about a header (see `win_api_check`).
pub const HEADER_DAMAGED: &str = "header_damaged";
pub const EXPORTS_DAMAGED: &str = "export_table_damaged";
/// The loaded build is not that of the file, and the file was not replaced
/// since: context, not proof.
pub const BUILD_MISMATCH: &str = "build_mismatch";

/// Whether `path` is a module of that name in the system directories, given
/// the Windows directory in the form of [`TrustRoots::windows`].
pub fn is_system_module(path: &str, windows: &str) -> bool {
    let n = normalize(path);
    let Some(rest) = n.strip_prefix(windows).filter(|_| !windows.is_empty()) else {
        return false;
    };
    ["system32\\", "syswow64\\"]
        .iter()
        .filter_map(|d| rest.strip_prefix(d))
        .any(|name| WATCHED.iter().any(|(m, _)| *m == name))
}

pub fn rule_for(function: &str) -> &'static str {
    if matches!(function, "AmsiScanBuffer" | AMSI_HEADER | AMSI_COPIES) {
        RULE_AMSI
    } else {
        RULE_ETW
    }
}

/// `(module file name, exported function)` pairs that are compared.
pub const WATCHED: &[(&str, &str)] = &[
    ("amsi.dll", "AmsiScanBuffer"),
    ("ntdll.dll", "EtwEventWrite"),
    ("ntdll.dll", "NtTraceEvent"),
];

/// Environment variable with the operator allowlist of hook-module path
/// prefixes (other security products), `;`-separated.
pub const HOOK_ALLOW_ENV: &str = "TRAPD_API_HOOK_ALLOW";

/// Lower-case file name of a Windows path.
pub fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Only processes that loaded `amsi.dll` are compared.
pub fn loads_amsi<'a>(mut module_paths: impl Iterator<Item = &'a str>) -> bool {
    module_paths.any(|p| file_name(p) == "amsi.dll")
}

/// Where a jump at the start of a function goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jump {
    /// Target address encoded in the instruction.
    Direct(u64),
    /// The target is the pointer stored at `slot`.
    Indirect { slot: u64 },
}

/// Decodes the x86-64 jump forms used by inline hooks and bypass patches at
/// address `at`. `None` when the bytes do not start with one of them.
pub fn decode_jump(code: &[u8], at: u64) -> Option<Jump> {
    let i32_at = |o: usize| -> Option<i64> {
        Some(i64::from(i32::from_le_bytes(
            code.get(o..o + 4)?.try_into().ok()?,
        )))
    };
    let u64_at = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(code.get(o..o + 8)?.try_into().ok()?))
    };
    let rel = |len: u64, d: i64| at.wrapping_add(len).wrapping_add(d as u64);
    match code {
        // jmp rel32
        [0xE9, ..] => Some(Jump::Direct(rel(5, i32_at(1)?))),
        // jmp rel8
        [0xEB, d, ..] => Some(Jump::Direct(rel(2, i64::from(*d as i8)))),
        // jmp qword [rip+disp32]
        [0xFF, 0x25, ..] => Some(Jump::Indirect {
            slot: rel(6, i32_at(2)?),
        }),
        // mov rax, imm64 ; jmp rax
        [0x48, 0xB8, ..] if code.get(10..12) == Some(&[0xFF, 0xE0]) => {
            Some(Jump::Direct(u64_at(2)?))
        }
        // mov r10/r11, imm64 ; jmp r10/r11
        [0x49, 0xBA, ..] if code.get(10..13) == Some(&[0x41, 0xFF, 0xE2]) => {
            Some(Jump::Direct(u64_at(2)?))
        }
        [0x49, 0xBB, ..] if code.get(10..13) == Some(&[0x41, 0xFF, 0xE3]) => {
            Some(Jump::Direct(u64_at(2)?))
        }
        // push imm32 ; mov dword [rsp+4], imm32 ; ret
        [0x68, _, _, _, _, 0xC7, 0x44, 0x24, 0x04, ..] if code.get(13) == Some(&0xC3) => Some(
            Jump::Direct((i32_at(9)? as u32 as u64) << 32 | i32_at(1)? as u32 as u64),
        ),
        // push imm32 ; ret (the immediate is sign-extended)
        [0x68, _, _, _, _, 0xC3, ..] => Some(Jump::Direct(i32_at(1)? as u64)),
        _ => None,
    }
}

/// As [`decode_jump`] for 32-bit code.
pub fn decode_jump32(code: &[u8], at: u64) -> Option<Jump> {
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(code.get(o..o + 4)?.try_into().ok()?))
    };
    let rel = |len: u32, d: u32| u64::from((at as u32).wrapping_add(len).wrapping_add(d));
    match code {
        [0xE9, ..] => Some(Jump::Direct(rel(5, u32_at(1)?))),
        [0xEB, d, ..] => Some(Jump::Direct(rel(2, i32::from(*d as i8) as u32))),
        // jmp dword [disp32]: absolute, unlike in 64-bit code
        [0xFF, 0x25, ..] => Some(Jump::Indirect {
            slot: u64::from(u32_at(2)?),
        }),
        // mov eax, imm32 ; jmp eax
        [0xB8, _, _, _, _, 0xFF, 0xE0, ..] | [0x68, _, _, _, _, 0xC3, ..] => {
            Some(Jump::Direct(u64::from(u32_at(1)?)))
        }
        _ => None,
    }
}

/// The function returns before doing its work: `ret`, `ret n`, or a result
/// register set to a constant followed by `ret` (the classic
/// `mov eax, 0x80070057 ; ret` AMSI bypass and `xor eax, eax ; ret`), also
/// behind leading `nop`s. Valid for 32- and 64-bit code.
pub fn is_early_return(code: &[u8]) -> bool {
    let nops = code.iter().take_while(|b| **b == 0x90).count();
    let code = &code[nops..];
    let rest_is_ret = |o: usize| {
        matches!(code.get(o), Some(0xC3) | Some(0xC2)) || code.get(o..o + 2) == Some(&[0xF3, 0xC3])
    };
    if rest_is_ret(0) {
        return true;
    }
    match code {
        // xor eax, eax (31 C0 / 33 C0), sub eax, eax (29 C0 / 2B C0)
        [0x31 | 0x33 | 0x29 | 0x2B, 0xC0, ..] => rest_is_ret(2),
        // the same on rax
        [0x48, 0x31 | 0x33 | 0x29 | 0x2B, 0xC0, ..] => rest_is_ret(3),
        // push imm8 ; pop rax
        [0x6A, _, 0x58, ..] => rest_is_ret(3),
        // mov eax, imm32
        [0xB8, ..] => rest_is_ret(5),
        // mov rax, imm32 (sign-extended) / mov rax, imm64
        [0x48, 0xC7, 0xC0, ..] => rest_is_ret(7),
        [0x48, 0xB8, ..] => rest_is_ret(10),
        _ => false,
    }
}

/// Normalized lower-case directory prefixes from the operator allowlist.
///
/// Unset or empty means only signed modules in protected program directories are
/// excused. Customers opt in per product whose hook module is not signed. Each entry must be an absolute directory with
/// at least two path components below a drive (`C:\Program Files\VendorEDR`)
/// or a UNC share; a trailing `\` is added so `...\VendorEDR` never matches
/// `...\VendorEDR-evil\`. Drive roots, relative paths, `..` and entries
/// under `\Windows\` (where any hook target would be excused) are dropped.
pub fn parse_hook_allow(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(';')
        .filter_map(|s| normalize_allow_entry(s.trim()))
        .collect()
}

fn normalize_allow_entry(entry: &str) -> Option<String> {
    let mut p = entry.to_ascii_lowercase().replace('/', "\\");
    if !p.ends_with('\\') {
        p.push('\\');
    }
    let rest = if let Some(r) = p.strip_prefix("\\\\") {
        // UNC: \\server\share\dir\ -> needs server, share and one dir.
        r
    } else {
        let b = p.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return None;
        }
        &p[3..]
    };
    let parts: Vec<&str> = rest.split('\\').filter(|c| !c.is_empty()).collect();
    let min = if p.starts_with("\\\\") { 3 } else { 2 };
    if parts.len() < min
        || parts.iter().any(|c| *c == ".." || *c == ".")
        || rest.contains("\\\\")
        || (min == 2 && parts[0] == "windows")
    {
        return None;
    }
    Some(p)
}

fn normalize(path: &str) -> String {
    let p = path.to_ascii_lowercase().replace('/', "\\");
    for prefix in [r"\\?\", r"\??\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    p
}

fn user_writable(path: &str) -> bool {
    let p = normalize(path);
    [
        "\\users\\",
        "\\temp\\",
        "\\programdata\\",
        "\\appdata\\",
        "\\downloads\\",
        "\\public\\",
    ]
    .iter()
    .any(|d| p.contains(d))
}

/// Whether a hook into a module is another product's business.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTrust {
    /// Security product: excused.
    Product,
    /// A write-protected, signed file below the Windows directory. Some
    /// products and Windows hot patches live there, but so do thousands of
    /// functions an attacker could jump to instead of the scan: reported as
    /// context, not as an alert.
    System,
    Untrusted,
}

/// Places the trust decision depends on.
#[derive(Debug, Clone, Default)]
pub struct TrustRoots {
    /// Operator allowlist ([`parse_hook_allow`]).
    pub allow: Vec<String>,
    /// Program directories, lower case with a trailing `\`.
    pub programs: Vec<String>,
    /// The Windows directory, same form.
    pub windows: String,
}

impl TrustRoots {
    pub fn new(allow: Vec<String>, programs: &[Option<String>], windows: Option<String>) -> Self {
        let dir = |p: &String| {
            let p = normalize(p);
            let p = p.trim_end_matches('\\');
            (p.len() > 3).then(|| format!("{p}\\"))
        };
        Self {
            allow,
            programs: programs.iter().flatten().filter_map(dir).collect(),
            windows: windows.as_ref().and_then(dir).unwrap_or_default(),
        }
    }
}

/// Trust in the module file at `path` as the target of a hook.
///
/// * `intact`: the code at the jump target equals the file (`None`: the file
///   could not be read). Trust in a file says nothing about overwritten memory.
/// * `write_locked`: only administrators can change the file and its directory.
/// * `signed_protected`: the file carries a valid signature and it and every
///   directory above it are write-protected.
pub fn hook_trust(
    path: &str,
    intact: Option<bool>,
    roots: &TrustRoots,
    write_locked: &dyn Fn(&str) -> bool,
    signed_protected: &dyn Fn(&str) -> bool,
) -> HookTrust {
    let n = normalize(path);
    if intact == Some(false) || n.split('\\').any(|c| c == "..") {
        return HookTrust::Untrusted;
    }
    let below = |dirs: &[String]| {
        dirs.iter()
            .any(|d| !d.is_empty() && n.starts_with(d.as_str()))
    };
    if !user_writable(path) && below(&roots.allow) && write_locked(path) {
        return HookTrust::Product;
    }
    let program = below(&roots.programs);
    let system = !roots.windows.is_empty() && n.starts_with(&roots.windows);
    if intact != Some(true) || !(program || system) || !signed_protected(path) {
        return HookTrust::Untrusted;
    }
    if program {
        HookTrust::Product
    } else {
        HookTrust::System
    }
}

/// Where the code at the start of a function goes, after following jumps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// It does not start with a jump.
    NoJump,
    /// Too many jumps, or a circle.
    Unresolved,
    /// Memory no image backs (or none at all).
    Unbacked,
    /// Code of the hooked module itself.
    SameModule,
    /// Another module, but the time for this process was used up before its
    /// file could be checked.
    Unchecked { path: String },
    /// Another module. `returns`: the code there returns at once.
    Module {
        path: String,
        intact: Option<bool>,
        returns: bool,
    },
}

/// What a prologue difference means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Inline hook into a trusted security product module.
    ExcusedHook { module: String },
    Tampered {
        patch: &'static str,
        /// Module the jump lands in (`None`: not a jump, or unbacked memory).
        target_module: Option<String>,
    },
}

/// Decides one prologue whose bytes differ from the file. `trust` is asked
/// only for a jump that lands in another module (see [`hook_trust`]).
pub fn judge(
    actual: &[u8],
    landing: &Landing,
    trust: &dyn Fn(&str, Option<bool>) -> HookTrust,
) -> Verdict {
    let tampered = |patch, target: Option<&String>| Verdict::Tampered {
        patch,
        target_module: target.cloned(),
    };
    if is_early_return(actual) {
        return tampered("early_return", None);
    }
    match landing {
        Landing::NoJump => tampered("modified", None),
        Landing::Unresolved => tampered("jump_unresolved", None),
        Landing::Unbacked => tampered("jump_to_unbacked_memory", None),
        Landing::SameModule => tampered("jump_inside_module", None),
        Landing::Unchecked { path } => tampered("jump_target_unchecked", Some(path)),
        Landing::Module {
            path,
            returns: true,
            ..
        } => tampered("jump_to_return", Some(path)),
        Landing::Module { path, intact, .. } => match trust(path, *intact) {
            HookTrust::Product => Verdict::ExcusedHook {
                module: path.clone(),
            },
            HookTrust::System => tampered("jump_to_system_module", Some(path)),
            HookTrust::Untrusted => tampered("jump_to_module", Some(path)),
        },
    }
}

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

fn trusted_trustee(t: &str) -> bool {
    matches!(t, "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544") || t == TRUSTED_INSTALLER
}

/// Rights that let a trustee change a file or add files to a directory.
fn grants_write(rights: &str) -> bool {
    const WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA / ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / ADD_SUBDIRECTORY
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).map_or(true, |m| m & WRITE_MASK != 0);
    }
    if rights.is_empty() || !rights.len().is_multiple_of(2) {
        return true; // unparsable: fail closed
    }
    rights.as_bytes().chunks(2).any(|t| {
        matches!(
            t,
            b"GA" | b"GW" | b"FA" | b"FW" | b"WD" | b"WO" | b"SD" | b"DC" | b"LC" | b"DT"
        )
    })
}

/// Whether an owner + DACL SDDL string (as `winacl::get_file_security`
/// renders it) lets only SYSTEM, Administrators and TrustedInstaller modify
/// the object: the owner is one of them (an owner has implicit WRITE_DAC),
/// and every allow ACE that applies to the object and grants a write right
/// names one of them. Inherit-only ACEs do not apply to the object itself.
/// A null DACL, unknown ACE types or unparsable rights fail closed.
pub fn sddl_is_write_locked(sddl: &str) -> bool {
    let Some(owner_at) = sddl.find("O:") else {
        return false;
    };
    let after = &sddl[owner_at + 2..];
    let end = ["G:", "D:", "S:"]
        .iter()
        .filter_map(|m| after.find(m))
        .min()
        .unwrap_or(after.len());
    if !trusted_trustee(&after[..end]) {
        return false;
    }
    let Some(dacl_at) = sddl.find("D:") else {
        return false;
    };
    let dacl = &sddl[dacl_at + 2..];
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    if dacl.contains("NO_ACCESS_CONTROL") {
        return false;
    }
    let Some(first) = dacl.find('(') else {
        return true; // empty DACL: nobody has access
    };
    for ace in dacl[first..].split(')').filter(|a| !a.trim().is_empty()) {
        let f: Vec<&str> = ace.trim_start_matches('(').split(';').collect();
        if f.len() < 6 {
            return false;
        }
        match f[0] {
            "D" | "OD" => continue, // deny ACEs only take rights away
            "A" => {}
            _ if trusted_trustee(f[5]) => continue,
            _ => return false,
        }
        if f[1].contains("IO") {
            continue;
        }
        if grants_write(f[2]) && !trusted_trustee(f[5]) {
            return false;
        }
    }
    true
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Facts about one tampered prologue, for the detection.
pub struct TamperFacts<'a> {
    pub pid: i32,
    pub process_name: &'a str,
    pub module_path: &'a str,
    pub function: &'static str,
    /// Bytes the file prescribes; `None` when no matching file was found and
    /// the patch was recognised by its form alone.
    pub expected: Option<&'a [u8]>,
    /// Offset of the first differing byte.
    pub offset: usize,
    pub actual: &'a [u8],
    pub wow64: bool,
    pub trigger: Option<&'static str>,
    /// For [`MANY_COPIES`]: how many.
    pub copies: Option<usize>,
}

/// Confidence of a patch form. Below 50 the finding is a context signal, not
/// an alert (`sensor_policy`).
fn confidence(patch: &str) -> u8 {
    match patch {
        "early_return" | "jump_to_unbacked_memory" | "jump_to_return" | "jump_inside_module" => 90,
        "jump_to_module" => 65,
        "jump_to_system_module" | "jump_target_unchecked" => 45,
        BUILD_MISMATCH | MANY_COPIES => 40,
        _ => 75,
    }
}

/// Detection for a [`Verdict::Tampered`]; `None` for any other verdict.
pub fn detection(f: &TamperFacts<'_>, verdict: &Verdict) -> Option<(Severity, DetectionData)> {
    let Verdict::Tampered {
        patch,
        target_module,
    } = verdict
    else {
        return None;
    };
    let rule = rule_for(f.function);
    let amsi = rule == RULE_AMSI;
    let module = file_name(f.module_path);
    let header = matches!(f.function, AMSI_HEADER | NTDLL_HEADER);
    let differs = if f.expected.is_some() {
        "differ from the file on disk"
    } else {
        "are not those of the original function"
    };
    Some((
        Severity::High,
        DetectionData {
            rule_id: rule.into(),
            title: match (header, amsi) {
                _ if *patch == MANY_COPIES && amsi => "Unusually many copies of amsi.dll mapped",
                _ if *patch == MANY_COPIES => "Unusually many copies of ntdll.dll mapped",
                _ if *patch == BUILD_MISMATCH && amsi => {
                    "Loaded amsi.dll is another build than its file"
                }
                _ if *patch == BUILD_MISMATCH => "Loaded ntdll.dll is another build than its file",
                (true, true) => "Header of amsi.dll damaged in memory",
                (true, false) => "Header of ntdll.dll damaged in memory",
                (false, true) => "AMSI scan function patched in memory",
                (false, false) => "ETW write function patched in memory",
            }
            .into(),
            category: "evasion".into(),
            mitre_tactic: Some("TA0005 Defense Evasion".into()),
            // T1562.001 (disable security tools: AMSI), T1562.006 (indicator
            // blocking: ETW).
            mitre_technique: Some(if amsi { "T1562.001" } else { "T1562.006" }.into()),
            confidence: confidence(patch),
            subject: format!("pid {} ({})", f.pid, f.process_name),
            detail: if *patch == MANY_COPIES {
                format!(
                    "PID {} ({}): {} system copies of {} are mapped, more than one scan compares ({})",
                    f.pid,
                    f.process_name,
                    f.copies.unwrap_or(0),
                    module,
                    patch
                )
            } else if *patch == BUILD_MISMATCH {
                format!(
                    "PID {} ({}): the header of {} in memory names another build than the file, which was not replaced since ({})",
                    f.pid, f.process_name, module, patch
                )
            } else if header {
                format!(
                    "PID {} ({}): the headers of {} in memory are no longer valid ({})",
                    f.pid, f.process_name, module, patch
                )
            } else {
                format!(
                    "PID {} ({}): the first bytes of {}!{} {} ({})",
                    f.pid, f.process_name, module, f.function, differs, patch
                )
            },
            evidence: serde_json::json!({
                "pid": f.pid,
                "comm": f.process_name,
                "module": f.module_path,
                "function": f.function,
                "patch": patch,
                "jump_target_module": target_module,
                "first_difference": f.offset,
                "expected": f.expected.map(hex),
                "actual": hex(f.actual),
                "wow64": f.wow64,
                "trigger": f.trigger,
                "copies": f.copies,
            }),
            ..Default::default()
        },
    ))
}

/// Whether a finding with `key` is emitted. A key already in `seen` is not.
/// Past the per-sweep `budget` (`emitted >= budget`) the finding is dropped
/// (counted as rate-limited) *without* recording the key, so it is reported
/// by a later sweep instead of being suppressed forever. `seen` is bounded by
/// `cap` (cleared and counted when full).
pub fn admit<K: Eq + Hash>(
    seen: &mut HashSet<K>,
    key: K,
    emitted: usize,
    budget: usize,
    cap: usize,
) -> bool {
    if seen.contains(&key) {
        return false;
    }
    if emitted >= budget {
        crate::telemetry::metrics::metrics()
            .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
        return false;
    }
    if seen.len() >= cap {
        seen.clear();
        crate::telemetry::metrics::metrics().state_capacity_dropped(1);
    }
    seen.insert(key);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const AMSI_ORIG: [u8; 16] = [
        0x4c, 0x8b, 0xdc, 0x49, 0x89, 0x5b, 0x08, 0x49, 0x89, 0x6b, 0x10, 0x49, 0x89, 0x73, 0x18,
        0x57,
    ];

    fn with_prefix(prefix: &[u8]) -> Vec<u8> {
        let mut v = AMSI_ORIG.to_vec();
        v[..prefix.len()].copy_from_slice(prefix);
        v
    }

    fn tampered(patch: &'static str, target: Option<&str>) -> Verdict {
        Verdict::Tampered {
            patch,
            target_module: target.map(str::to_string),
        }
    }

    fn into(path: &str) -> Landing {
        Landing::Module {
            path: path.into(),
            intact: Some(true),
            returns: false,
        }
    }

    /// Verdict on a hook into `path` with these roots; the file is signed and
    /// locked as stated.
    fn hook(path: &str, roots: &TrustRoots, locked: bool, signed: bool) -> Verdict {
        let hooked = with_prefix(&[0xE9, 0, 0, 0, 0]);
        judge(&hooked, &into(path), &|p, intact| {
            hook_trust(p, intact, roots, &|_| locked, &|_| signed)
        })
    }

    fn roots(allow: &str) -> TrustRoots {
        TrustRoots::new(
            parse_hook_allow(Some(allow)),
            &[
                Some(r"C:\Program Files".into()),
                None,
                Some(r"C:\Program Files (x86)\".into()),
            ],
            Some(r"C:\WINDOWS".into()),
        )
    }

    #[test]
    fn classic_amsi_bypass_is_an_early_return() {
        // mov eax, 0x80070057 ; ret
        let patched = with_prefix(&[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]);
        assert_eq!(decode_jump(&patched, 0x7ff0_0000_1000), None);
        assert_eq!(
            judge(&patched, &Landing::NoJump, &|_, _| HookTrust::Product),
            tampered("early_return", None)
        );
        for p in [
            &[0xC3][..],
            &[0x31, 0xC0, 0xC3],
            &[0x48, 0x33, 0xC0, 0xC3],
            &[0xC2, 0x14, 0x00],
            &[0x90, 0x90, 0xC3],
            &[0x2B, 0xC0, 0xC3],
            &[0x6A, 0x00, 0x58, 0xC3],
            &[0xF3, 0xC3],
            &[0x48, 0xC7, 0xC0, 1, 0, 0, 0, 0xC3],
            &[0x48, 0xB8, 1, 0, 0, 0, 0, 0, 0, 0, 0xC3],
            // 32-bit: mov eax, 0x80070057 ; ret 0x18
            &[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC2, 0x18, 0x00],
        ] {
            assert!(is_early_return(&with_prefix(p)), "{p:x?}");
        }
        // `mov eax, imm` without a following ret is ordinary code.
        assert!(!is_early_return(&with_prefix(&[0xB8, 1, 0, 0, 0, 0x90])));
        assert!(!is_early_return(&AMSI_ORIG));
        assert!(!is_early_return(&[]));
        assert!(!is_early_return(&[0x90; 16]));
        assert!(!is_early_return(&[0xB8, 1]));
    }

    #[test]
    fn decodes_hook_jump_forms() {
        let at = 0x7ffa_0000_1000u64;
        assert_eq!(
            decode_jump(&[0xE9, 0xFB, 0x0F, 0, 0], at),
            Some(Jump::Direct(at + 5 + 0xFFB))
        );
        assert_eq!(
            decode_jump(&[0xE9, 0xFB, 0xFF, 0xFF, 0xFF], at),
            Some(Jump::Direct(at))
        );
        assert_eq!(decode_jump(&[0xEB, 0xFE], at), Some(Jump::Direct(at)));
        assert_eq!(
            decode_jump(&[0xFF, 0x25, 0, 0, 0, 0], at),
            Some(Jump::Indirect { slot: at + 6 })
        );
        let mut movjmp = vec![0x48, 0xB8];
        movjmp.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        movjmp.extend_from_slice(&[0xFF, 0xE0]);
        assert_eq!(
            decode_jump(&movjmp, at),
            Some(Jump::Direct(0x1122_3344_5566_7788))
        );
        let mut r11 = vec![0x49, 0xBB];
        r11.extend_from_slice(&0x42u64.to_le_bytes());
        r11.extend_from_slice(&[0x41, 0xFF, 0xE3]);
        assert_eq!(decode_jump(&r11, at), Some(Jump::Direct(0x42)));
        assert_eq!(
            decode_jump(&[0x68, 0x00, 0x10, 0x40, 0x00, 0xC3], at),
            Some(Jump::Direct(0x0040_1000))
        );
        // The immediate of `push` is sign-extended to 64 bits.
        assert_eq!(
            decode_jump(&[0x68, 0, 0, 0, 0x80, 0xC3], at),
            Some(Jump::Direct(0xffff_ffff_8000_0000))
        );
        assert_eq!(
            decode_jump(
                &[0x68, 0x78, 0x56, 0x34, 0x12, 0xC7, 0x44, 0x24, 0x04, 0xfa, 0x7f, 0, 0, 0xC3],
                at
            ),
            Some(Jump::Direct(0x7ffa_1234_5678))
        );
        // Truncated or ordinary code.
        assert_eq!(decode_jump(&[0xE9, 0x00], at), None);
        assert_eq!(decode_jump(&[0x48, 0xB8, 0, 0], at), None);
        assert_eq!(decode_jump(&AMSI_ORIG, at), None);
    }

    #[test]
    fn decodes_32_bit_jump_forms() {
        let at = 0x7700_1000u64;
        for (code, want) in [
            (&[0xE9, 0xFB, 0x0F, 0, 0][..], Jump::Direct(at + 5 + 0xFFB)),
            (&[0xE9, 0, 0, 0, 0x90], Jump::Direct(0x0700_1005)),
            (&[0xEB, 0xF9], Jump::Direct(at - 5)),
            (
                &[0xFF, 0x25, 0, 0x20, 0x40, 0],
                Jump::Indirect { slot: 0x40_2000 },
            ),
            (
                &[0xB8, 0, 0x20, 0x40, 0x80, 0xFF, 0xE0],
                Jump::Direct(0x8040_2000),
            ),
            (
                &[0x68, 0, 0x20, 0x40, 0x80, 0xC3],
                Jump::Direct(0x8040_2000),
            ),
        ] {
            assert_eq!(decode_jump32(code, at), Some(want), "{code:x?}");
        }
        for code in [
            &[][..],
            &[0xE9, 0],
            &[0xFF, 0x25, 1],
            &[0xB8, 0, 0, 0, 0, 0xC3],
        ] {
            assert_eq!(decode_jump32(code, at), None, "{code:x?}");
        }
    }

    #[test]
    fn only_allowlisted_security_product_hooks_are_excused() {
        let allow = r" D:\Vendor\EDR\ ; x ;D:/Sec/Hooks";
        assert_eq!(
            parse_hook_allow(Some(allow)),
            [r"d:\vendor\edr\", r"d:\sec\hooks\"]
        );
        let listed = roots(allow);
        let edr = r"D:\Vendor\EDR\hook64.dll";
        // Listed and locked: no signature needed.
        assert_eq!(
            hook(edr, &listed, true, false),
            Verdict::ExcusedHook { module: edr.into() }
        );
        // Same jump into an unlisted module, or into a user-writable copy.
        let other = r"D:\Other\x.dll";
        assert_eq!(
            hook(other, &listed, true, true),
            tampered("jump_to_module", Some(other))
        );
        let planted = r"C:\Users\bob\AppData\Local\x.dll";
        let allow_all = TrustRoots {
            allow: vec![r"c:\".to_string()],
            ..Default::default()
        };
        assert_eq!(
            hook(planted, &allow_all, true, true),
            tampered("jump_to_module", Some(planted))
        );
        // An allowlisted path whose file or directory non-admins can write
        // is not trusted.
        assert_eq!(
            hook(edr, &listed, false, false),
            tampered("jump_to_module", Some(edr))
        );
    }

    #[test]
    fn signed_modules_in_protected_program_directories_are_excused() {
        let none = roots("");
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        assert_eq!(
            hook(edr, &none, false, true),
            Verdict::ExcusedHook { module: edr.into() }
        );
        // The name and the place are not enough.
        assert_eq!(
            hook(edr, &none, true, false),
            tampered("jump_to_module", Some(edr))
        );
        // A signature is not enough either.
        for elsewhere in [
            r"C:\Users\bob\hook64.dll",
            r"C:\Program FilesX\VendorEDR\hook64.dll",
            r"C:\Program Files\..\Users\bob\hook64.dll",
            r"\\server\Program Files\VendorEDR\hook64.dll",
        ] {
            assert_eq!(
                hook(elsewhere, &none, true, true),
                tampered("jump_to_module", Some(elsewhere))
            );
        }
        // Windows' own files hold functions an attacker can jump to.
        let system = r"C:\Windows\System32\kernel32.dll";
        assert_eq!(
            hook(system, &none, true, true),
            tampered("jump_to_system_module", Some(system))
        );
        // Unknown roots excuse nothing.
        assert_eq!(
            hook(
                edr,
                &TrustRoots::new(vec![], &[None, Some("C:\\".into())], None),
                true,
                true
            ),
            tampered("jump_to_module", Some(edr))
        );
    }

    #[test]
    fn overwritten_code_of_a_trusted_module_is_not_trusted() {
        let listed = roots(r"C:\Program Files\VendorEDR");
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        let trust = |intact| hook_trust(edr, intact, &listed, &|_| true, &|_| true);
        assert_eq!(trust(Some(true)), HookTrust::Product);
        assert_eq!(trust(Some(false)), HookTrust::Untrusted);
        // A product may deny reading its file; the operator vouches for it.
        assert_eq!(trust(None), HookTrust::Product);
        assert_eq!(
            hook_trust(edr, None, &roots(""), &|_| true, &|_| true),
            HookTrust::Untrusted
        );
    }

    #[test]
    fn landings_that_no_trust_excuses() {
        let hooked = with_prefix(&[0xE9, 0, 0, 0, 0]);
        let all = |_: &str, _: Option<bool>| HookTrust::Product;
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        for (landing, want) in [
            (Landing::NoJump, tampered("modified", None)),
            (Landing::Unresolved, tampered("jump_unresolved", None)),
            (Landing::Unbacked, tampered("jump_to_unbacked_memory", None)),
            (Landing::SameModule, tampered("jump_inside_module", None)),
            (
                Landing::Unchecked { path: edr.into() },
                tampered("jump_target_unchecked", Some(edr)),
            ),
            (
                Landing::Module {
                    path: edr.into(),
                    intact: Some(true),
                    returns: true,
                },
                tampered("jump_to_return", Some(edr)),
            ),
        ] {
            assert_eq!(judge(&hooked, &landing, &all), want);
        }
        assert_eq!(
            judge(&with_prefix(&[0xC3]), &into(edr), &all),
            tampered("early_return", None)
        );
    }

    #[test]
    fn hook_allowlist_is_empty_by_default_and_rejects_broad_entries() {
        assert!(parse_hook_allow(None).is_empty());
        assert!(parse_hook_allow(Some("")).is_empty());
        assert!(parse_hook_allow(Some(" ; ;")).is_empty());
        for bad in [
            r"c:\",
            r"C:",
            r"c:\program files",
            r"c:\windows\system32",
            r"program files\vendor",
            r"\program files\vendor",
            r"c:\program files\..\users",
            r"c:\program files\\vendor",
            r"\\server\share",
            r"*",
        ] {
            assert!(parse_hook_allow(Some(bad)).is_empty(), "{bad} accepted");
        }
        assert_eq!(
            parse_hook_allow(Some(r"\\srv\share\edr")),
            [r"\\srv\share\edr\"]
        );
        // Prefix match stops at a directory boundary.
        let sibling = r"D:\Vendor\EDR-evil\x.dll";
        assert_eq!(
            hook(sibling, &roots(r"D:\Vendor\EDR"), true, true),
            tampered("jump_to_module", Some(sibling))
        );
        // With the default (empty) list an unsigned vendor hook is reported.
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        assert_eq!(
            hook(edr, &roots(""), true, false),
            tampered("jump_to_module", Some(edr))
        );
    }

    fn facts<'a>(function: &'static str, actual: &'a [u8]) -> TamperFacts<'a> {
        TamperFacts {
            pid: 4242,
            process_name: "powershell.exe",
            module_path: r"C:\Windows\System32\amsi.dll",
            function,
            expected: Some(&AMSI_ORIG),
            offset: 0,
            actual,
            wow64: false,
            trigger: Some("csc_under_powershell"),
            copies: None,
        }
    }

    #[test]
    fn detection_carries_evidence_and_technique() {
        let patched = with_prefix(&[0xC3]);
        let v = judge(&patched, &Landing::NoJump, &|_, _| HookTrust::Untrusted);
        let (sev, d) = detection(&facts("AmsiScanBuffer", &patched), &v).expect("tampered");
        assert_eq!(sev, Severity::High);
        assert_eq!(d.rule_id, "evasion.amsi_patched");
        assert_eq!(d.mitre_technique.as_deref(), Some("T1562.001"));
        assert_eq!(d.evidence["pid"], 4242);
        assert_eq!(d.evidence["patch"], "early_return");
        assert_eq!(d.evidence["function"], "AmsiScanBuffer");
        assert_eq!(d.evidence["first_difference"], 0);
        assert_eq!(d.evidence["actual"].as_str().unwrap()[..2], *"c3");
        assert_eq!(d.evidence["expected"].as_str().unwrap()[..2], *"4c");
        for function in ["EtwEventWrite", "NtTraceEvent"] {
            let (_, d) = detection(&facts(function, &patched), &v).unwrap();
            assert_eq!(d.rule_id, "evasion.etw_patched");
            assert_eq!(d.mitre_technique.as_deref(), Some("T1562.006"));
        }
        let excused = Verdict::ExcusedHook { module: "x".into() };
        assert!(detection(&facts("EtwEventWrite", &[]), &excused).is_none());
    }

    /// What the local policy makes of the findings: an uncatalogued rule would
    /// silently become a low signal.
    #[test]
    fn findings_are_alerts_except_jumps_into_windows_files() {
        use crate::schema::DetectionMode;
        let classify = |patch| {
            let v = tampered(patch, None);
            let (severity, d) = detection(&facts("NtTraceEvent", &[0xE9]), &v).unwrap();
            let mut event = crate::schema::AgentEvent::new(
                "a".into(),
                "h".into(),
                crate::schema::EventClass::Detection,
                crate::schema::EventAction::Detected,
                severity,
                crate::schema::EventData::Detection(Box::new(d)),
            );
            crate::detection::sensor_policy::classify(&mut event);
            let crate::schema::EventData::Detection(d) = event.data else {
                unreachable!()
            };
            (event.severity, d.mode)
        };
        for patch in [
            "early_return",
            "modified",
            "jump_to_module",
            HEADER_DAMAGED,
            EXPORTS_DAMAGED,
        ] {
            assert_eq!(
                classify(patch),
                (Severity::High, Some(DetectionMode::Alert)),
                "{patch}"
            );
        }
        for patch in [
            "jump_to_system_module",
            "jump_target_unchecked",
            BUILD_MISMATCH,
            MANY_COPIES,
        ] {
            assert_eq!(
                classify(patch),
                (Severity::Low, Some(DetectionMode::Signal)),
                "{patch}"
            );
        }
    }

    #[test]
    fn only_the_system_directories_hold_system_modules() {
        let windows = roots("").windows;
        for path in [
            r"C:\Windows\System32\amsi.dll",
            r"\\?\C:\WINDOWS\SysWOW64\NTDLL.dll",
        ] {
            assert!(is_system_module(path, &windows), "{path}");
        }
        for path in [
            r"C:\Windows\Temp\amsi.dll",
            r"C:\Windows\System32\x\amsi.dll",
            r"C:\Windows\System32\kernel32.dll",
            r"C:\x\Windows\System32\amsi.dll",
            r"D:\Windows\System32\amsi.dll",
        ] {
            assert!(!is_system_module(path, &windows), "{path}");
        }
        assert!(!is_system_module(r"System32\amsi.dll", ""));
    }

    #[test]
    fn header_findings_belong_to_the_rule_of_their_module() {
        let v = tampered(HEADER_DAMAGED, None);
        for (module, rule) in [("amsi.dll", RULE_AMSI), ("ntdll.dll", RULE_ETW)] {
            let (_, d) = detection(&facts(header_of(module), &[0; 16]), &v).unwrap();
            assert_eq!(d.rule_id, rule);
            assert!(d.title.contains(module), "{}", d.title);
            assert_eq!(d.evidence["patch"], "header_damaged");
        }
    }

    #[test]
    fn amsi_presence() {
        assert!(loads_amsi(
            [
                r"C:\Windows\System32\ntdll.dll",
                r"C:\WINDOWS\system32\AMSI.DLL"
            ]
            .into_iter()
        ));
        assert!(!loads_amsi([r"C:\Windows\System32\ntdll.dll"].into_iter()));
    }

    const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    #[test]
    fn write_lock_requires_admin_owner_and_no_foreign_write_aces() {
        // Typical Program Files DLL: TrustedInstaller owner, users read/execute.
        let ok = format!(
            "O:{TI}G:{TI}D:PAI(A;;FA;;;{TI})(A;;0x1200a9;;;BA)(A;;0x1200a9;;;SY)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AC)"
        );
        assert!(sddl_is_write_locked(&ok));
        assert!(sddl_is_write_locked(
            "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)"
        ));
        // Users may write / modify / change the DACL.
        for ace in [
            "(A;;FW;;;BU)",
            "(A;;0x1301bf;;;AU)",
            "(A;;WD;;;WD)",
            "(A;;GA;;;S-1-5-21-1-2-3-1001)",
            "(A;;0x2;;;BU)",
        ] {
            assert!(
                !sddl_is_write_locked(&format!("O:BAD:(A;;FA;;;SY){ace}")),
                "{ace}"
            );
        }
        // Untrusted owner (implicit WRITE_DAC), null DACL, missing parts.
        assert!(!sddl_is_write_locked("O:S-1-5-21-1-2-3-1001D:(A;;FA;;;SY)"));
        assert!(!sddl_is_write_locked("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!sddl_is_write_locked("O:BA"));
        assert!(!sddl_is_write_locked(""));
        // Conditional/object ACEs for other trustees fail closed.
        assert!(!sddl_is_write_locked("O:BAD:(XA;;0x1200a9;;;BU;(x))"));
    }

    #[test]
    fn over_budget_findings_are_not_remembered() {
        let mut seen = HashSet::new();
        assert!(admit(&mut seen, 1, 0, 1, 8));
        assert!(!admit(&mut seen, 1, 0, 1, 8), "already reported");
        // Budget exhausted: dropped, and not marked as seen.
        assert!(!admit(&mut seen, 2, 1, 1, 8));
        assert!(!seen.contains(&2));
        // A later sweep with budget left reports it.
        assert!(admit(&mut seen, 2, 0, 1, 8));
        // Cap bounds the set.
        assert!(admit(&mut seen, 3, 0, 9, 2));
        assert_eq!(seen.len(), 1);
    }
}
