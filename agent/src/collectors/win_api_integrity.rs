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
//! Pure: the Windows memory scanner reads the module list, the on-disk image
//! and the in-memory bytes; the decisions here are unit-tested on every CI
//! host. Also home of the small queue that lets other collectors ask for an
//! immediate scan of one process (instead of a shorter sweep interval).
//!
//! Hooks of other security products: an EDR that inline-hooks
//! `AmsiScanBuffer` also changes its prologue, always to a jump into its own
//! DLL. Such a change is excused only when the jump target lies in a module
//! whose full path starts with an operator-listed prefix
//! (`TRAPD_API_HOOK_ALLOW`, `;`-separated) and that is not in a
//! user-writable location. A jump into unbacked memory, an early return, or
//! any other byte change is never excused.

// Compiled everywhere so the rules are tested on every CI platform; only the
// Windows scanner calls them.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Mutex, OnceLock};

use crate::schema::{DetectionData, Severity};

/// Bytes of each prologue compared with the image on disk.
pub const PROLOGUE: usize = 16;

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
    /// `jmp [rip+disp32]`: the target is the 8-byte pointer at `slot`.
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
        // push imm32 ; ret
        [0x68, _, _, _, _, 0xC3, ..] => Some(Jump::Direct(i32_at(1)? as u32 as u64)),
        _ => None,
    }
}

/// The function returns before doing its work: `ret`, `ret n`, or a result
/// register set to a constant followed by `ret` (the classic
/// `mov eax, 0x80070057 ; ret` AMSI bypass and `xor eax, eax ; ret`).
pub fn is_early_return(code: &[u8]) -> bool {
    let rest_is_ret = |o: usize| matches!(code.get(o), Some(0xC3) | Some(0xC2));
    match code {
        [0xC3, ..] | [0xC2, ..] => true,
        // xor eax, eax (31 C0 / 33 C0)
        [0x31, 0xC0, ..] | [0x33, 0xC0, ..] => rest_is_ret(2),
        // xor rax, rax (48 31 C0 / 48 33 C0)
        [0x48, 0x31, 0xC0, ..] | [0x48, 0x33, 0xC0, ..] => rest_is_ret(3),
        // mov eax, imm32
        [0xB8, ..] => rest_is_ret(5),
        _ => false,
    }
}

/// Normalized lower-case directory prefixes from the operator allowlist.
///
/// Secure default: unset or empty means **no** hook is ever excused. Customers
/// opt in per security product. Each entry must be an absolute directory with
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

/// What a prologue difference means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Intact,
    /// Inline hook into an allowlisted security product module.
    ExcusedHook {
        module: String,
    },
    Tampered {
        patch: &'static str,
        /// Module the jump lands in (`None`: not a jump, or unbacked memory).
        target_module: Option<String>,
    },
}

/// Decides one prologue. `jump_target_module` is the full path of the module
/// that contains the resolved jump target, if the change is a jump and the
/// target lies in a loaded module.
pub fn judge(
    expected: &[u8],
    actual: &[u8],
    jump: Option<Jump>,
    jump_target_module: Option<&str>,
    allow: &[String],
    write_locked: &dyn Fn(&str) -> bool,
) -> Verdict {
    if expected == actual {
        return Verdict::Intact;
    }
    if is_early_return(actual) {
        return Verdict::Tampered {
            patch: "early_return",
            target_module: None,
        };
    }
    if jump.is_none() {
        return Verdict::Tampered {
            patch: "modified",
            target_module: None,
        };
    }
    match jump_target_module {
        None => Verdict::Tampered {
            patch: "jump_to_unbacked_memory",
            target_module: None,
        },
        Some(m) => {
            let n = normalize(m);
            if !user_writable(m)
                && allow.iter().any(|a| n.starts_with(a.as_str()))
                && write_locked(m)
            {
                Verdict::ExcusedHook {
                    module: m.to_string(),
                }
            } else {
                Verdict::Tampered {
                    patch: "jump_to_module",
                    target_module: Some(m.to_string()),
                }
            }
        }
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
    pub expected: &'a [u8],
    pub actual: &'a [u8],
    pub trigger: Option<&'static str>,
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
    let (severity, confidence) = match *patch {
        "early_return" | "jump_to_unbacked_memory" => (Severity::High, 90),
        "jump_to_module" => (Severity::Medium, 65),
        _ => (Severity::High, 75),
    };
    let amsi = f.function == "AmsiScanBuffer";
    let module = file_name(f.module_path);
    Some((
        severity,
        DetectionData {
            rule_id: "memory.api_patched".into(),
            title: if amsi {
                "AMSI scan function patched in memory".into()
            } else {
                "ETW write function patched in memory".into()
            },
            category: "memory".into(),
            mitre_tactic: Some("TA0005 Defense Evasion".into()),
            // T1562.001 (disable security tools: AMSI), T1562.006 (indicator
            // blocking: ETW).
            mitre_technique: Some(if amsi { "T1562.001" } else { "T1562.006" }.into()),
            confidence,
            subject: format!("pid {} ({})", f.pid, f.process_name),
            detail: format!(
                "PID {} ({}): the first bytes of {}!{} differ from the file on disk ({})",
                f.pid, f.process_name, module, f.function, patch
            ),
            evidence: serde_json::json!({
                "pid": f.pid,
                "comm": f.process_name,
                "module": f.module_path,
                "function": f.function,
                "patch": patch,
                "jump_target_module": target_module,
                "expected": hex(f.expected),
                "actual": hex(f.actual),
                "trigger": f.trigger,
            }),
            ..Default::default()
        },
    ))
}

// ── Triggered single-process scans ─────────────────────────────────────────

/// Why a single process should be scanned now.
pub const TRIGGER_COMPILER_UNDER_POWERSHELL: &str = "csc_under_powershell";

/// Pending triggered scans are bounded; extra requests are dropped (counted).
const MAX_PENDING: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanRequest {
    pub pid: i32,
    pub process_start_time: u64,
    pub reason: &'static str,
}

fn queue() -> &'static Mutex<VecDeque<ScanRequest>> {
    static Q: OnceLock<Mutex<VecDeque<ScanRequest>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn push(q: &mut VecDeque<ScanRequest>, r: ScanRequest, cap: usize) -> bool {
    if r.pid <= 4 || r.process_start_time == 0 {
        return false;
    }
    if q.iter()
        .any(|p| p.pid == r.pid && p.process_start_time == r.process_start_time)
    {
        return true;
    }
    if q.len() >= cap {
        return false;
    }
    q.push_back(r);
    true
}

/// Ask the memory scanner to scan one process generation soon. Returns
/// whether the request is queued (false: invalid or the queue is full).
pub fn request_scan(r: ScanRequest) -> bool {
    let Ok(mut q) = queue().lock() else {
        return false;
    };
    let ok = push(&mut q, r, MAX_PENDING);
    if !ok {
        crate::telemetry::metrics::metrics().state_capacity_dropped(1);
    }
    ok
}

fn pop(q: &mut VecDeque<ScanRequest>, max: usize) -> Vec<ScanRequest> {
    let n = q.len().min(max);
    q.drain(..n).collect()
}

/// Takes at most `max` pending requests (oldest first); the rest stay queued
/// for the next call.
pub fn take_requests(max: usize) -> Vec<ScanRequest> {
    queue()
        .lock()
        .map(|mut q| pop(&mut q, max))
        .unwrap_or_default()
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

/// `csc.exe` started by PowerShell: `Add-Type` compiling C#, the usual way
/// to load an AMSI/ETW patch. The PowerShell parent is the process to scan.
pub fn is_compiler_under_powershell(child_exe: &str, parent_exe: Option<&str>) -> bool {
    file_name(child_exe) == "csc.exe"
        && parent_exe
            .map(file_name)
            .is_some_and(|p| p == "powershell.exe" || p == "pwsh.exe" || p == "powershell_ise.exe")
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

    #[test]
    fn identical_bytes_are_intact() {
        assert_eq!(
            judge(&AMSI_ORIG, &AMSI_ORIG, None, None, &[], &|_| true),
            Verdict::Intact
        );
    }

    #[test]
    fn classic_amsi_bypass_is_an_early_return() {
        // mov eax, 0x80070057 ; ret
        let patched = with_prefix(&[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]);
        let jump = decode_jump(&patched, 0x7ff0_0000_1000);
        assert_eq!(jump, None);
        let v = judge(&AMSI_ORIG, &patched, jump, None, &[], &|_| true);
        assert_eq!(
            v,
            Verdict::Tampered {
                patch: "early_return",
                target_module: None
            }
        );
        for p in [
            &[0xC3][..],
            &[0x31, 0xC0, 0xC3],
            &[0x48, 0x33, 0xC0, 0xC3],
            &[0xC2, 0x14, 0x00],
        ] {
            assert!(is_early_return(&with_prefix(p)), "{p:x?}");
        }
        // `mov eax, imm` without a following ret is ordinary code.
        assert!(!is_early_return(&with_prefix(&[0xB8, 1, 0, 0, 0, 0x90])));
        assert!(!is_early_return(&AMSI_ORIG));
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
        // Truncated or ordinary code.
        assert_eq!(decode_jump(&[0xE9, 0x00], at), None);
        assert_eq!(decode_jump(&[0x48, 0xB8, 0, 0], at), None);
        assert_eq!(decode_jump(&AMSI_ORIG, at), None);
    }

    #[test]
    fn only_allowlisted_security_product_hooks_are_excused() {
        let allow = parse_hook_allow(Some(r" C:\Program Files\VendorEDR\ ; x ;D:/Sec/Hooks"));
        assert_eq!(allow, [r"c:\program files\vendoredr\", r"d:\sec\hooks\"]);
        let hooked = with_prefix(&[0xE9, 0, 0, 0, 0]);
        let jump = decode_jump(&hooked, 0x1000);
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        assert_eq!(
            judge(&AMSI_ORIG, &hooked, jump, Some(edr), &allow, &|_| true),
            Verdict::ExcusedHook { module: edr.into() }
        );
        // Same jump into an unlisted module, or into a user-writable copy.
        let other = r"C:\Program Files\Other\x.dll";
        assert_eq!(
            judge(&AMSI_ORIG, &hooked, jump, Some(other), &allow, &|_| true),
            Verdict::Tampered {
                patch: "jump_to_module",
                target_module: Some(other.into())
            }
        );
        let planted = r"C:\Users\bob\AppData\Local\x.dll";
        let allow_all = vec![r"c:\".to_string()];
        assert!(matches!(
            judge(
                &AMSI_ORIG,
                &hooked,
                jump,
                Some(planted),
                &allow_all,
                &|_| true
            ),
            Verdict::Tampered { .. }
        ));
        // An allowlisted path whose file or directory non-admins can write
        // is not trusted.
        assert!(matches!(
            judge(&AMSI_ORIG, &hooked, jump, Some(edr), &allow, &|_| false),
            Verdict::Tampered {
                patch: "jump_to_module",
                ..
            }
        ));
        // Jump into memory no module backs is never excused.
        assert_eq!(
            judge(&AMSI_ORIG, &hooked, jump, None, &allow, &|_| true),
            Verdict::Tampered {
                patch: "jump_to_unbacked_memory",
                target_module: None
            }
        );
        // An early return is never excused, whatever the allowlist says.
        assert!(matches!(
            judge(
                &AMSI_ORIG,
                &with_prefix(&[0xC3]),
                None,
                Some(edr),
                &allow,
                &|_| true
            ),
            Verdict::Tampered {
                patch: "early_return",
                ..
            }
        ));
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
        let allow = parse_hook_allow(Some(r"C:\Program Files\VendorEDR"));
        let hooked = with_prefix(&[0xE9, 0, 0, 0, 0]);
        let jump = decode_jump(&hooked, 0x1000);
        let sibling = r"C:\Program Files\VendorEDR-evil\x.dll";
        assert!(matches!(
            judge(&AMSI_ORIG, &hooked, jump, Some(sibling), &allow, &|_| true),
            Verdict::Tampered { .. }
        ));
        // With the default (empty) list even a real vendor hook is reported.
        let edr = r"C:\Program Files\VendorEDR\hook64.dll";
        assert!(matches!(
            judge(&AMSI_ORIG, &hooked, jump, Some(edr), &[], &|_| true),
            Verdict::Tampered { .. }
        ));
    }

    #[test]
    fn detection_carries_evidence_and_technique() {
        let patched = with_prefix(&[0xC3]);
        let v = judge(&AMSI_ORIG, &patched, None, None, &[], &|_| true);
        let (sev, d) = detection(
            &TamperFacts {
                pid: 4242,
                process_name: "powershell.exe",
                module_path: r"C:\Windows\System32\amsi.dll",
                function: "AmsiScanBuffer",
                expected: &AMSI_ORIG,
                actual: &patched,
                trigger: Some(TRIGGER_COMPILER_UNDER_POWERSHELL),
            },
            &v,
        )
        .expect("tampered");
        assert_eq!(sev, Severity::High);
        assert_eq!(d.rule_id, "memory.api_patched");
        assert_eq!(d.mitre_technique.as_deref(), Some("T1562.001"));
        assert_eq!(d.evidence["pid"], 4242);
        assert_eq!(d.evidence["patch"], "early_return");
        assert_eq!(d.evidence["actual"].as_str().unwrap()[..2], *"c3");
        assert!(detection(
            &TamperFacts {
                pid: 1,
                process_name: "",
                module_path: "",
                function: "EtwEventWrite",
                expected: &[],
                actual: &[],
                trigger: None
            },
            &Verdict::Intact
        )
        .is_none());
    }

    #[test]
    fn amsi_presence_and_trigger_rule() {
        assert!(loads_amsi(
            [
                r"C:\Windows\System32\ntdll.dll",
                r"C:\WINDOWS\system32\AMSI.DLL"
            ]
            .into_iter()
        ));
        assert!(!loads_amsi([r"C:\Windows\System32\ntdll.dll"].into_iter()));
        assert!(is_compiler_under_powershell(
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        ));
        assert!(is_compiler_under_powershell(
            r"csc.exe",
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe")
        ));
        assert!(!is_compiler_under_powershell(
            r"csc.exe",
            Some(r"C:\x\devenv.exe")
        ));
        assert!(!is_compiler_under_powershell(r"csc.exe", None));
        assert!(!is_compiler_under_powershell(
            r"cmd.exe",
            Some("powershell.exe")
        ));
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

    #[test]
    fn taking_requests_keeps_the_remainder_queued() {
        let mut q = VecDeque::new();
        for pid in 100..106 {
            assert!(push(
                &mut q,
                ScanRequest {
                    pid,
                    process_start_time: 1,
                    reason: TRIGGER_COMPILER_UNDER_POWERSHELL
                },
                32
            ));
        }
        let first: Vec<i32> = pop(&mut q, 4).iter().map(|r| r.pid).collect();
        assert_eq!(first, [100, 101, 102, 103]);
        assert_eq!(q.len(), 2);
        let rest: Vec<i32> = pop(&mut q, 4).iter().map(|r| r.pid).collect();
        assert_eq!(rest, [104, 105]);
        assert!(q.is_empty());
    }

    #[test]
    fn scan_queue_is_bounded_and_deduplicated() {
        let mut q = VecDeque::new();
        let r = |pid| ScanRequest {
            pid,
            process_start_time: 7,
            reason: TRIGGER_COMPILER_UNDER_POWERSHELL,
        };
        assert!(push(&mut q, r(100), 2));
        assert!(push(&mut q, r(100), 2));
        assert_eq!(q.len(), 1);
        assert!(push(&mut q, r(101), 2));
        assert!(!push(&mut q, r(102), 2));
        assert!(!push(&mut q, r(4), 2), "reserved pid");
        assert!(!push(
            &mut q,
            ScanRequest {
                pid: 500,
                process_start_time: 0,
                reason: ""
            },
            8
        ));
        assert_eq!(q.len(), 2);
    }
}
