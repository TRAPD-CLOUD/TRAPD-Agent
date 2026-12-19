//! Base64 blobs that carry a credential past the text redactors.
//!
//! `echo <b64> | base64 -d | sh` and `powershell -EncodedCommand <b64>` hide
//! a script from every rule that reads the command line. A blob whose decoded
//! text holds a credential (by the rules of [`crate::redact_unix`] and
//! [`crate::redact_ps`]), also in a nested blob, is replaced by [`MARKER`].
//! Blobs that decode to binary (hashes, keys of no known form) stay.
//!
//! Work is bounded: every decode and scan is charged to a caller's budget,
//! and a blob that cannot be checked within it (too long, budget spent, still
//! decodable at the last nesting level) is masked, never passed on unchecked.

use std::borrow::Cow;
use std::ops::Range;

pub use crate::redact::MARKER;

/// Longest blob decoded (8 KiB of text). A longer one is masked.
pub const MAX_BLOB_CHARS: usize = 8 * 1024 / 3 * 4;

/// Nesting levels of base64 looked into (`echo B64(echo B64(secret) | …)`).
/// A blob still decodable at the last level is masked.
pub const BLOB_DEPTH: usize = 3;

/// Bytes decoded or scanned per redacted command line. Sized so the worst
/// case stays near 2 ms (agent `redaction_bench`).
pub const WORK_BUDGET: usize = 16 * 1024;

/// Shortest token taken for a blob.
const MIN_BLOB_CHARS: usize = 16;

/// Separators around a blob in shell or PowerShell text.
pub fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\'' | '"' | '`' | '(' | ')' | ',' | '|' | ';' | '&' | '<' | '>'
        )
}

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Long enough, only from the base64 alphabet, with some letters so a long
/// number is not mistaken for base64.
pub fn is_blob_like(s: &str) -> bool {
    s.len() >= MIN_BLOB_CHARS && s.bytes().all(is_b64) && s.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Cheap prefilter: a run of base64 characters long enough to be a blob.
fn may_hold_blob(text: &str) -> bool {
    let mut run = 0;
    for b in text.bytes() {
        run = if is_b64(b) { run + 1 } else { 0 };
        if run >= MIN_BLOB_CHARS {
            return true;
        }
    }
    false
}

/// Decode a blob (whole quads) to text when it is a script: printable
/// ASCII/UTF-8 or UTF-16LE (what PowerShell `-EncodedCommand` takes). The
/// caller bounds the length.
pub fn decode(blob: &str) -> Option<String> {
    use base64::Engine as _;
    let quads = &blob[..blob.len() / 4 * 4];
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(quads)
        .ok()?;
    utf16le_text(&bytes).or_else(|| mostly_printable(&bytes))
}

fn mostly_printable(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
        .count();
    ((printable as f64) / (bytes.len() as f64) >= 0.85)
        .then(|| String::from_utf8_lossy(bytes).into_owned())
}

/// UTF-16LE text whose code units are mostly ASCII, as PowerShell encodes
/// `-EncodedCommand`.
fn utf16le_text(bytes: &[u8]) -> Option<String> {
    // A trailing odd byte is no code unit; ignore it.
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|u| u16::from_le_bytes(*u)).collect();
    if units.len() < 2 {
        return None;
    }
    let ascii = units.iter().filter(|&&u| u != 0 && u < 0x80).count();
    if (ascii as f64) / (units.len() as f64) < 0.85 {
        return None;
    }
    mostly_printable(String::from_utf16_lossy(&units).as_bytes())
}

/// Whether decoded text holds a credential by any of the shared rules.
fn holds_secret(text: &str) -> bool {
    matches!(crate::redact_unix::script(text), Cow::Owned(_))
        || matches!(crate::redact_unix::source(text), Cow::Owned(_))
        || !crate::redact_ps::ranges(text).is_empty()
}

/// Byte ranges of the blobs in `text` to mask.
fn secret_blobs(text: &str, depth: usize, budget: &mut usize) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    if !may_hold_blob(text) {
        return ranges;
    }
    let mut word_at = 0;
    // Offsets from the separators themselves: whitespace may be wider than
    // one byte.
    for (sep_at, sep) in text
        .match_indices(is_separator)
        .chain(std::iter::once((text.len(), "")))
    {
        let tok = &text[word_at..sep_at];
        let start = word_at;
        word_at = sep_at + sep.len();
        // `NAME=<b64>` / `-Flag:<b64>`: `=` is base64 padding only at the end.
        let mut at = 0;
        if let Some(eq) = tok.find(['=', ':']) {
            if !tok[eq..].bytes().all(|b| b == b'=') {
                at = eq + 1;
            }
        }
        let blob = &tok[at..];
        if !is_blob_like(blob) {
            continue;
        }
        let range = start + at..start + tok.len();
        // Decoding plus the scans of the decoded text.
        let cost = blob.len() / 4 * 3 * 3;
        if blob.len() > MAX_BLOB_CHARS || cost > *budget {
            ranges.push(range);
            continue;
        }
        *budget -= cost;
        let Some(decoded) = decode(blob) else {
            continue;
        };
        if depth == 0
            || holds_secret(&decoded)
            || !secret_blobs(&decoded, depth - 1, budget).is_empty()
        {
            ranges.push(range);
        }
    }
    ranges
}

/// `text` with every blob that holds a credential, or cannot be checked
/// within `budget`, replaced by [`MARKER`]. Borrowed when nothing matched.
pub fn mask<'a>(text: &'a str, budget: &mut usize) -> Cow<'a, str> {
    let ranges = secret_blobs(text, BLOB_DEPTH, budget);
    crate::redact_ps::replace(text, ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "Syn7hetic-Value";

    fn b64(text: &str) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in text.as_bytes().chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn utf16(text: &str) -> String {
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        // Through a latin-1 string so `b64` sees the raw bytes.
        let mut out = String::new();
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for c in bytes.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn masked(text: &str) -> String {
        let mut budget = WORK_BUDGET;
        mask(text, &mut budget).into_owned()
    }

    #[test]
    fn blob_with_a_credential_is_masked() {
        let blob = b64(&format!("curl -H 'Authorization: Bearer {S}' https://h/x"));
        let out = masked(&format!("sh -c 'echo {blob} | base64 -d | sh'"));
        assert!(!out.contains(&blob), "{out}");
        assert!(out.contains(MARKER) && out.contains("base64 -d"), "{out}");
    }

    #[test]
    fn powershell_encoded_command_with_a_credential_is_masked() {
        let blob = utf16(&format!("$Password = '{S}'; Connect-X"));
        let out = masked(&format!("powershell.exe -NoProfile -EncodedCommand {blob}"));
        assert_eq!(
            out,
            format!("powershell.exe -NoProfile -EncodedCommand {MARKER}")
        );
    }

    #[test]
    fn assigned_and_nested_blobs_are_masked() {
        let inner = b64(&format!("mysql -p{S} db"));
        let outer = b64(&format!("echo {inner} | base64 -d | sh"));
        assert_eq!(masked(&format!("P={outer}")), format!("P={MARKER}"));
    }

    #[test]
    fn harmless_and_binary_blobs_stay() {
        for text in [
            format!("echo {} | base64 -d | sh", b64("uname -a; id; ls -la /tmp")),
            "sha256sum e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            "git checkout 3f786850e387550fdab836ed7e6dc881de23001b".into(),
            "--checksum=sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==".into(),
            "/usr/lib/x86_64-linux-gnu/libLLVMAArch64CodeGen.so".into(),
        ] {
            assert_eq!(masked(&text), text);
        }
    }

    #[test]
    fn unchecked_blobs_are_masked() {
        let long = "QUFB".repeat(MAX_BLOB_CHARS / 4 + 1);
        assert_eq!(masked(&format!("x {long}")), format!("x {MARKER}"));
        let blob = b64("uname -a; id; ls -la /tmp");
        let mut budget = 0;
        assert_eq!(mask(&blob, &mut budget), MARKER);
        let mut deep = format!("mysql -p{S}");
        for _ in 0..=BLOB_DEPTH {
            deep = format!("echo {} | base64 -d | sh", b64(&deep));
        }
        assert!(masked(&deep).contains(MARKER));
    }

    #[test]
    fn odd_input_does_not_panic() {
        for text in [
            "é".repeat(5000),
            "A".repeat(100_000),
            format!("ü{}ü", b64("\u{3000}password=\u{00a0}x")),
            "====================".into(),
            String::new(),
        ] {
            let _ = masked(&text);
        }
    }
}
