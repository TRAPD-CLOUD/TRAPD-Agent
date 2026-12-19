//! Credentials in PowerShell text: a command line of `powershell`/`pwsh`,
//! an inline `-Command` script or a decoded `-EncodedCommand`.
//!
//! Recognised, each value replaced by [`MARKER`] and the name kept:
//! - an assignment to a secret-named variable or hashtable key:
//!   `$Password = 'x'`, `$env:API_TOKEN="x"`, `@{ApiKey='x'}`;
//! - an `Authorization` (or `Proxy-Authorization`) key, keeping the scheme:
//!   `-Headers @{Authorization='Bearer x'}`;
//! - the literal of `ConvertTo-SecureString 'x' -AsPlainText -Force`.
//!
//! A value that is no literal (`$cred.Password`, `(Get-Secret x)`, `[x]`) is
//! code, not a credential, and stays. `-Password x` parameters are covered by
//! [`crate::redact_unix`]. Linear in the input; borrowed when nothing matches.

use std::borrow::Cow;
use std::ops::Range;

pub use crate::redact::MARKER;

/// Cheap prefilter: every rule needs one of these (ASCII, case-insensitive).
const HINTS: [&[u8]; 6] = [
    b"pass",
    b"secret",
    b"token",
    b"key",
    b"auth",
    b"securestring",
];

const SECURE_STRING: &str = "convertto-securestring";

fn contains_ci(text: &[u8], needle: &[u8]) -> bool {
    text.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Whether `program` (a path, maybe with `.exe`) is PowerShell.
pub fn is_powershell(program: &str) -> bool {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let base = base.trim_matches('"').to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    base == "pwsh" || base == "powershell" || base.starts_with("pwsh-")
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_authorization(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("proxy-authorization")
}

/// The name written right before `eq` (`$scope:Name`, `'Name'`, `Name`).
fn name_before(bytes: &[u8], eq: usize) -> Option<(usize, usize)> {
    let mut end = eq;
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    if end > 0 && matches!(bytes[end - 1], b'\'' | b'"') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_name_byte(bytes[start - 1]) {
        start -= 1;
    }
    (start < end).then_some((start, end))
}

/// Range of the literal value starting at `at` (after skipping blanks); `None`
/// when the value is code (variable, sub-expression, cast) or empty.
fn literal_at(text: &str, mut at: usize) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
        at += 1;
    }
    let first = *bytes.get(at)?;
    let range = match first {
        b'\'' | b'"' => {
            // `\"` on a Windows command line quotes a PowerShell string.
            let start = at + 1;
            let end = text[start..]
                .find(first as char)
                .map_or(text.len(), |e| start + e);
            let end = if end > start && bytes[end - 1] == b'\\' {
                end - 1
            } else {
                end
            };
            start..end
        }
        b'\\' if bytes.get(at + 1) == Some(&b'"') => {
            let start = at + 2;
            let end = text[start..].find("\\\"").map_or(text.len(), |e| start + e);
            start..end
        }
        b'$' | b'(' | b'[' | b'@' | b'{' | b'-' => return None,
        _ => {
            let end = text[at..]
                .find(|c: char| c.is_whitespace() || matches!(c, ';' | '}' | ')' | '|' | ','))
                .map_or(text.len(), |e| at + e);
            at..end
        }
    };
    (range.start < range.end).then_some(range)
}

fn assignments(text: &str, out: &mut Vec<Range<usize>>) {
    let bytes = text.as_bytes();
    for (eq, _) in text.match_indices('=') {
        // `==`, `!=`, `<=`, `>=`, `+=` and friends are no assignment of a literal.
        let prev = eq.checked_sub(1).map(|p| bytes[p]);
        if matches!(
            prev,
            Some(b'=' | b'!' | b'<' | b'>' | b'+' | b'*' | b'/' | b'%')
        ) || bytes.get(eq + 1) == Some(&b'=')
        {
            continue;
        }
        let Some((start, end)) = name_before(bytes, eq) else {
            continue;
        };
        let name = &text[start..end];
        let auth = is_authorization(name);
        if !auth && !crate::redact_unix::is_secret_name(name) {
            continue;
        }
        let Some(mut value) = literal_at(text, eq + 1) else {
            continue;
        };
        if auth {
            // Keep a scheme word (`Bearer`, `Basic`) before the credential.
            let v = &text[value.clone()];
            if let Some(sp) = v.find(' ') {
                if crate::redact_unix::is_scheme(&v[..sp]) && sp + 1 < v.len() {
                    value.start += sp + 1;
                }
            }
        }
        out.push(value);
    }
}

fn secure_strings(text: &str, out: &mut Vec<Range<usize>>) {
    let lower = text.to_ascii_lowercase();
    for (at, _) in lower.match_indices(SECURE_STRING) {
        let mut pos = at + SECURE_STRING.len();
        // The literal is the first operand; switches (`-AsPlainText`,
        // `-Force`) may come first, `-String` names it.
        for _ in 0..4 {
            let rest = &text[pos..];
            let skipped = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            pos += skipped;
            let rest = &text[pos..];
            if rest.starts_with('-') {
                let len = rest.find([' ', '\t']).unwrap_or(rest.len());
                pos += len;
                continue;
            }
            if let Some(value) = literal_at(text, pos) {
                out.push(value);
            }
            break;
        }
    }
}

/// Byte ranges of the credentials in PowerShell `text`.
pub fn ranges(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    if !HINTS.iter().any(|h| contains_ci(text.as_bytes(), h)) {
        return out;
    }
    assignments(text, &mut out);
    if contains_ci(text.as_bytes(), SECURE_STRING.as_bytes()) {
        secure_strings(text, &mut out);
    }
    out
}

/// `text` with `ranges` (in any order, maybe overlapping) replaced by
/// [`MARKER`]; borrowed when there are none.
pub fn replace(text: &str, mut ranges: Vec<Range<usize>>) -> Cow<'_, str> {
    if ranges.is_empty() {
        return Cow::Borrowed(text);
    }
    ranges.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for r in ranges {
        if r.end <= copied {
            continue;
        }
        let start = r.start.max(copied);
        out.push_str(&text[copied..start]);
        out.push_str(MARKER);
        copied = r.end;
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// PowerShell `text` with its credentials replaced by [`MARKER`].
pub fn redact(text: &str) -> Cow<'_, str> {
    replace(text, ranges(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "Syn7hetic-Value";

    fn red(text: &str) -> String {
        redact(text).into_owned()
    }

    #[test]
    fn secret_variable_assignments_are_redacted() {
        for (input, expected) in [
            (
                format!("$Password = '{S}'"),
                format!("$Password = '{MARKER}'"),
            ),
            (
                format!("$password=\"{S}\";Connect"),
                format!("$password=\"{MARKER}\";Connect"),
            ),
            (
                format!("$env:API_TOKEN = {S}; x"),
                format!("$env:API_TOKEN = {MARKER}; x"),
            ),
            (
                format!("$script:dbPassword='{S}'"),
                format!("$script:dbPassword='{MARKER}'"),
            ),
            (
                format!("@{{ApiKey='{S}'; Name='n'}}"),
                format!("@{{ApiKey='{MARKER}'; Name='n'}}"),
            ),
        ] {
            assert_eq!(red(&input), expected);
        }
    }

    #[test]
    fn securestring_literal_is_redacted() {
        for (input, expected) in [
            (
                format!("ConvertTo-SecureString '{S}' -AsPlainText -Force"),
                format!("ConvertTo-SecureString '{MARKER}' -AsPlainText -Force"),
            ),
            (
                format!("convertto-securestring -AsPlainText -Force -String \"{S}\""),
                format!("convertto-securestring -AsPlainText -Force -String \"{MARKER}\""),
            ),
            (
                format!("(ConvertTo-SecureString {S} -AsPlainText -Force)"),
                format!("(ConvertTo-SecureString {MARKER} -AsPlainText -Force)"),
            ),
        ] {
            assert_eq!(red(&input), expected);
        }
    }

    #[test]
    fn authorization_header_keeps_the_scheme() {
        assert_eq!(
            red(&format!(
                "iwr https://h -Headers @{{Authorization='Bearer {S}'}}"
            )),
            format!("iwr https://h -Headers @{{Authorization='Bearer {MARKER}'}}")
        );
        assert_eq!(
            red(&format!("-Headers @{{\"Authorization\" = \"{S}\"}}")),
            format!("-Headers @{{\"Authorization\" = \"{MARKER}\"}}")
        );
        assert_eq!(
            red(&format!(
                r#"powershell -c "iwr -Headers @{{Authorization=\"Basic {S}\"}}""#
            )),
            format!(r#"powershell -c "iwr -Headers @{{Authorization=\"Basic {MARKER}\"}}""#)
        );
    }

    #[test]
    fn code_and_harmless_text_stay() {
        for text in [
            "$Password = $cred.GetNetworkCredential().Password",
            "$token = (Get-Secret -Name api)",
            "$key = [Convert]::FromBase64String($b)",
            "ConvertTo-SecureString $plain -AsPlainText -Force",
            "if ($Password -eq $null) { exit 1 }",
            "if ($apiKey == 'x') {}",
            "$path = 'C:\\Windows\\System32'; Get-ChildItem -Recurse",
            "Get-Process | Where-Object { $_.CPU -gt 10 }",
            "$Passwordless = 1",
        ] {
            assert_eq!(red(text), text);
        }
    }

    #[test]
    fn odd_input_does_not_panic() {
        for text in [
            "$Password=".to_string(),
            "$Password='".into(),
            "=\"".into(),
            "ConvertTo-SecureString".into(),
            "ConvertTo-SecureString -a -b -c -d -e".into(),
            format!("$Pässword = 'ü{S}\u{3000}'"),
            "$token\u{00a0}= 'x'".into(),
            "Authorization=\\\"".into(),
            "$Password = 'x'; ".repeat(10_000),
        ] {
            let _ = red(&text);
        }
    }

    #[test]
    fn powershell_program_names() {
        for p in [
            "pwsh",
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE",
            "/usr/bin/pwsh-preview",
        ] {
            assert!(is_powershell(p), "{p}");
        }
        for p in ["sh", "powershell_ise.exe", "pwshx"] {
            assert!(!is_powershell(p), "{p}");
        }
    }
}
