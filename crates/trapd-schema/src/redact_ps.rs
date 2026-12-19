//! Credentials in PowerShell text: a command line of `powershell`/`pwsh`,
//! an inline `-Command` script or a decoded `-EncodedCommand`.
//!
//! Recognised, each value replaced by [`MARKER`] and the name kept:
//! - an assignment to a secret-named variable or hashtable key:
//!   `$Password = 'x'`, `$env:API_TOKEN="x"`, `@{ApiKey='x'}`;
//! - an `Authorization` (or `Proxy-Authorization`) key, keeping the scheme:
//!   `-Headers @{Authorization='Bearer x'}`;
//! - a secret-named parameter: `-Password 'x'`, `-ApiKey:x`;
//! - the literal of `ConvertTo-SecureString 'x' -AsPlainText -Force`, also
//!   `-String:'x'` and the pipeline form `'x' | ConvertTo-SecureString`.
//!
//! Escaped quotes (`''`, `""`, `` `" ``) stay inside the literal. A value
//! that is no literal (`$cred.Password`, `(Get-Secret x)`, `[x]`) is code,
//! not a credential, and stays. Linear in the input; borrowed when nothing
//! matches.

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

/// Whether `text` names PowerShell anywhere (a nested `pwsh -c` too).
pub fn mentions_powershell(text: &str) -> bool {
    contains_ci(text.as_bytes(), b"powershell") || contains_ci(text.as_bytes(), b"pwsh")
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
            let start = at + 1;
            start..quoted_end(bytes, start, first)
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

/// End of a literal opened by `quote` at `start - 1`: the closing quote,
/// skipping doubled quotes and (in `"…"`) backtick escapes. `\"` closes a
/// string quoted as `\"…\"` on a Windows command line.
fn quoted_end(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if quote == b'"' && b == b'`' {
            i += 2;
            continue;
        }
        if b == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            if quote == b'"' && i > start && bytes[i - 1] == b'\\' {
                return i - 1;
            }
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// `-Password 'x'`, `-ApiKey:x`: a parameter with a secret name.
fn parameters(text: &str, out: &mut Vec<Range<usize>>) {
    let bytes = text.as_bytes();
    for (dash, _) in text.match_indices('-') {
        if dash > 0
            && !matches!(
                bytes[dash - 1],
                b' ' | b'\t' | b'(' | b'{' | b';' | b'"' | b'\''
            )
        {
            continue;
        }
        let name_end = text[dash + 1..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(text.len(), |e| dash + 1 + e);
        let name = &text[dash + 1..name_end];
        if name.is_empty() || !crate::redact_unix::is_secret_name(name) {
            continue;
        }
        let value_at = match bytes.get(name_end) {
            Some(b':') => name_end + 1,
            Some(b' ' | b'\t') => name_end,
            _ => continue,
        };
        if let Some(value) = literal_at(text, value_at) {
            out.push(value);
        }
    }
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
                if let Some(colon) = rest[..len].find(':') {
                    if let Some(value) = literal_at(text, pos + colon + 1) {
                        out.push(value);
                    }
                    break;
                }
                pos += len;
                continue;
            }
            if let Some(value) = literal_at(text, pos) {
                out.push(value);
            }
            break;
        }
        if let Some(value) = piped_literal(text, at) {
            out.push(value);
        }
    }
}

/// `'x' | ConvertTo-SecureString`: the quoted literal piped into the cmdlet
/// starting at `cmdlet`.
fn piped_literal(text: &str, cmdlet: usize) -> Option<Range<usize>> {
    let before = text[..cmdlet].trim_end_matches([' ', '\t']);
    let before = before.strip_suffix('|')?.trim_end_matches([' ', '\t']);
    let bytes = before.as_bytes();
    let quote = *bytes.last()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    // Walk back to the opening quote, stepping over doubled quotes.
    let mut i = bytes.len() - 1;
    loop {
        let open = before[..i].rfind(quote as char)?;
        if open > 0 && bytes[open - 1] == quote {
            i = open - 1;
            continue;
        }
        return (open + 1 < bytes.len() - 1).then_some(open + 1..bytes.len() - 1);
    }
}

/// Byte ranges of the credentials in PowerShell `text`.
pub fn ranges(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    if !HINTS.iter().any(|h| contains_ci(text.as_bytes(), h)) {
        return out;
    }
    assignments(text, &mut out);
    parameters(text, &mut out);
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

    #[test]
    fn escaped_quotes_stay_inside_the_literal() {
        for (text, want) in [
            ("$Password = 'it''s-x'; Run", "$Password = '[MARK]'; Run"),
            (
                r#"$Password = "a""b`"c"; Run"#,
                r#"$Password = "[MARK]"; Run"#,
            ),
        ] {
            assert_eq!(redact(text), want.replace("[MARK]", MARKER), "{text}");
        }
    }

    #[test]
    fn piped_and_colon_bound_securestrings_are_redacted() {
        for (text, want) in [
            (
                format!("'{S}' | ConvertTo-SecureString -AsPlainText -Force"),
                format!("'{MARKER}' | ConvertTo-SecureString -AsPlainText -Force"),
            ),
            (
                format!("ConvertTo-SecureString -String:'{S}' -AsPlainText -Force"),
                format!("ConvertTo-SecureString -String:'{MARKER}' -AsPlainText -Force"),
            ),
        ] {
            assert_eq!(redact(&text), want);
        }
    }

    #[test]
    fn secret_parameters_are_redacted() {
        for (text, want) in [
            (
                format!("New-LocalUser -Name x -Password '{S}'"),
                format!("New-LocalUser -Name x -Password '{MARKER}'"),
            ),
            (
                format!("Connect-X -ApiKey:{S} -Verbose"),
                format!("Connect-X -ApiKey:{MARKER} -Verbose"),
            ),
        ] {
            assert_eq!(redact(&text), want);
        }
        for kept in [
            "Connect-X -Password $cred.Password",
            "Get-Item -Path C:\\keys -Recurse",
            "Set-X -Password (Read-Host -AsSecureString)",
        ] {
            assert_eq!(redact(kept), kept);
        }
    }

    #[test]
    fn powershell_is_mentioned_anywhere() {
        assert!(mentions_powershell("bash -c \"pwsh -c 'x'\""));
        assert!(mentions_powershell("C:\\Windows\\PowerShell.exe"));
        assert!(!mentions_powershell("bash -c 'ls'"));
    }
}
