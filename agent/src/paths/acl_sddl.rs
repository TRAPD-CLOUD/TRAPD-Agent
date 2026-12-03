//! Expected SDDL strings and registry paths of the agent's own service, keys and
//! directories, plus a small portable SDDL reader. Dependency-free (std only) so
//! that `paths` can apply the directory descriptors without reaching into
//! `selfprotect`; `selfprotect::acl_policy` re-exports everything here and adds
//! the drift findings on top.

// Compiled on Linux for its unit tests only; the runtime that uses every item
// is Windows-only.
#![cfg_attr(not(windows), allow(dead_code))]

/// `HKLM\SOFTWARE\TRAPD\Agent` value the MSI writes when installed with
/// `TRAPD_LEGACY_ACLS=1`. The key is protected like everything else the MSI
/// writes, so in hardened mode an administrator cannot set it to mute drift
/// findings.
pub const LEGACY_MARKER_KEY: &str = "SOFTWARE\\TRAPD\\Agent";
pub const LEGACY_MARKER_VALUE: &str = "LegacyAcls";

// ── Service ───────────────────────────────────────────────────────────────────
// Service-specific rights: CC query config, DC change config, LC query status,
// SW enumerate dependents, RP start, WP stop, DT pause, LO interrogate,
// CR user-defined control.

/// SYSTEM full; Administrators query, start, interrogate, read and send the
/// user-defined control that asks the service to look at a maintenance
/// request (it verifies the token itself); no stop, no config change, no
/// delete, no DACL/owner change; interactive/service accounts query only.
pub const SERVICE_DACL_SDDL: &str = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;RC;;;OW)";
/// What earlier releases installed. Rollback target of `TRAPD_LEGACY_ACLS=1`.
pub const SERVICE_DACL_LEGACY_SDDL: &str = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

// ── Registry ──────────────────────────────────────────────────────────────────

/// Service key (`Services\trapd-agent`, inherited by `Parameters`) and the
/// agent configuration key (`SOFTWARE\TRAPD\Agent`): SYSTEM full, Administrators
/// read. The same descriptor the MSI applies to the values it writes.
pub const REGISTRY_KEY_SDDL: &str = "D:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;RC;;;OW)";
/// Previous descriptor (Administrators full control). Rollback only.
pub const REGISTRY_KEY_LEGACY_SDDL: &str = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";

pub const SERVICE_KEY_PATH: &str = "SYSTEM\\CurrentControlSet\\Services\\trapd-agent";
/// Where the SCM keeps the service DACL; its change notification is the only
/// one the service DACL has.
pub const SERVICE_SECURITY_KEY_PATH: &str =
    "SYSTEM\\CurrentControlSet\\Services\\trapd-agent\\Security";
/// The guard service (`trapd-guard`, phase 09 L2) carries the same service
/// descriptor and service-key descriptor as the agent.
pub const GUARD_SERVICE_NAME: &str = "trapd-guard";
pub const GUARD_SERVICE_KEY_PATH: &str = "SYSTEM\\CurrentControlSet\\Services\\trapd-guard";
pub const AGENT_KEY_PATH: &str = "SOFTWARE\\TRAPD\\Agent";

// ── Directories ───────────────────────────────────────────────────────────────

/// Data, config and state/log directories: SYSTEM full, Administrators read and
/// execute, no access for standard users (they hold secrets and keys). These
/// are the strings `Package.wxs` applies.
pub const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)(A;OICI;RC;;;OW)";
/// Install directory (program binaries and the pairing helper, nothing secret):
/// as `DIR_SDDL` plus read and execute for standard users, as Program Files
/// normally grants. Users need it to start the unelevated "Pair this computer"
/// shortcut, which reads `pair.ps1` before it elevates. No write for anyone but
/// SYSTEM. `Package.wxs` applies this string to `INSTALLFOLDER` only.
// Applied by `Package.wxs`, not by the agent; the constant pins that string in tests.
#[cfg_attr(windows, allow(dead_code))]
pub const INSTALL_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;RC;;;OW)";
/// `<state>\maintenance\requests`: Administrators may only add a file
/// (`FILE_ADD_FILE | SYNCHRONIZE`, on the directory itself, not inherited); they
/// cannot list, read, replace or delete requests. The service verifies every
/// token itself, so this only keeps the directory from being a free-for-all.
pub const REQUESTS_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;;0x100002;;;BA)(A;OICI;RC;;;OW)";
/// Previous descriptor of the data directories (Administrators full control).
pub const DATA_DIR_LEGACY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Program Files default as it applied to the install directory before.
pub const INSTALL_DIR_LEGACY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

// ── SDDL reader ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ace {
    pub kind: char,
    pub flags: String,
    pub mask: u32,
    pub sid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDacl {
    pub protected: bool,
    pub aces: Vec<Ace>,
}

/// Value of an SDDL rights token (`CC`, `KR`, `FA`, ...) or `0x` hex number.
fn right_value(token: &str) -> Option<u32> {
    Some(match token {
        "CC" => 0x1,
        "DC" => 0x2,
        "LC" => 0x4,
        "SW" => 0x8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "SD" => 0x1_0000,
        "RC" => 0x2_0000,
        "WD" => 0x4_0000,
        "WO" => 0x8_0000,
        "GA" => 0x1000_0000,
        "GX" => 0x2000_0000,
        "GW" => 0x4000_0000,
        "GR" => 0x8000_0000,
        "FA" => 0x001F_01FF,
        "FR" => 0x0012_0089,
        "FW" => 0x0012_0116,
        "FX" => 0x0012_00A0,
        "KA" => 0x000F_003F,
        "KR" | "KX" => 0x0002_0019,
        "KW" => 0x0002_0006,
        _ => return None,
    })
}

fn parse_rights(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    let mut mask = 0u32;
    for i in (0..s.len()).step_by(2) {
        mask |= right_value(&s[i..i + 2])?;
    }
    Some(mask)
}

/// Parse the `D:` part of an SDDL string. Allow ACEs only; anything else
/// (deny, audit, conditional, object ACEs) is `None` so that it never compares
/// equal to the expected descriptor.
pub fn parse_dacl(sddl: &str) -> Option<ParsedDacl> {
    let start = sddl.find("D:")?;
    let rest = &sddl[start + 2..];
    // Stop at a following SACL section.
    let rest = rest.split("S:").next().unwrap_or(rest);
    let header_end = rest.find('(').unwrap_or(rest.len());
    let header = &rest[..header_end];
    let protected = header.contains('P');
    let mut aces = Vec::new();
    for part in rest[header_end..].split('(').skip(1) {
        let body = part.strip_suffix(')')?;
        let f: Vec<&str> = body.split(';').collect();
        if f.len() != 6 || f[0] != "A" || !f[3].is_empty() || !f[4].is_empty() {
            return None;
        }
        aces.push(Ace {
            kind: 'A',
            flags: f[1].to_string(),
            mask: parse_rights(f[2])?,
            sid: f[5].to_ascii_uppercase(),
        });
    }
    aces.sort();
    Some(ParsedDacl { protected, aces })
}

/// Whether the DACL in `actual` is the one in `expected`. `ACE` order is
/// irrelevant (allow ACEs only), rights letters and hex masks compare equal.
/// The protected-from-inheritance bit counts only where the object kind keeps
/// it (registry keys, files); the service control manager does not.
pub fn dacl_matches(actual: &str, expected: &str, check_protected: bool) -> bool {
    match (parse_dacl(actual), parse_dacl(expected)) {
        (Some(a), Some(e)) => a.aces == e.aces && (!check_protected || a.protected == e.protected),
        _ => false,
    }
}

/// The owner of an SDDL string (`O:<sid>`), if any.
pub fn owner_of(sddl: &str) -> Option<String> {
    let rest = sddl.strip_prefix("O:")?;
    // The owner ends at the next section marker (`G:`, `D:`, `S:`). SID aliases
    // such as `SY` contain those letters, so only a letter followed by ':' counts.
    let bytes = rest.as_bytes();
    let end = (0..bytes.len().saturating_sub(1))
        .find(|&i| matches!(bytes[i], b'G' | b'D' | b'S') && bytes[i + 1] == b':')?;
    Some(rest[..end].to_string())
}
