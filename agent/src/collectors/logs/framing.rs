//! Line framing, max-size enforcement, and multiline aggregation.
//!
//! Physical lines are cut at `max_line_bytes` so a missing newline in a
//! multi-gigabyte write cannot grow the buffer without bound. Logical records
//! are then assembled by either:
//!
//! * a start-of-record regex ([`MultilineAggregator`]) — Java stacks, Postgres;
//! * the auditd event-id aggregator ([`AuditAggregator`]) — `SYSCALL` +
//!   `EXECVE` + `PATH` + `EOE` share one `msg=audit(epoch:serial)`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::Regex;

use crate::config::MultilineConfig;

/// One physical line (or truncated-without-newline chunk) from a reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLine {
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub original_len: usize,
    /// Bytes consumed from the file, including line terminators.
    pub consumed_len: usize,
}

impl RawLine {
    pub fn as_str(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

/// Split `data` into physical lines, honouring `max_line`.
///
/// Incomplete trailing data (no newline yet) is returned as `rest` so the
/// caller can prepend it to the next read. A chunk that hits `max_line`
/// without a newline is emitted as a truncated record; subsequent bytes up to
/// the next newline are discarded (so a hostile 100 MiB line becomes one
/// marked event plus a skip, not a memory bomb). `skipping` carries that state
/// across calls: the tail of an overlong line must never surface as a record
/// of its own, or a writer could forge a line by padding a prefix past the cap.
/// Bytes skipped in this call are counted in the next emitted line's
/// `consumed_len` so the caller's offsets stay exact.
pub fn frame_bytes(
    data: &[u8],
    max_line: usize,
    rest: &mut Vec<u8>,
    skipping: &mut bool,
) -> Vec<RawLine> {
    rest.extend_from_slice(data);
    let mut out = Vec::new();
    let mut skipped = 0usize;
    loop {
        if *skipping {
            match rest.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    rest.drain(..=pos);
                    skipped += pos + 1;
                    *skipping = false;
                }
                None => {
                    rest.clear();
                    break;
                }
            }
        }
        if let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = rest.drain(..=pos).collect();
            // Drop the newline; keep a trailing `\r` off CRLF.
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let original = line.len();
            let truncated = line.len() > max_line;
            if truncated {
                line = cut_utf8(&line, max_line);
            }
            out.push(RawLine {
                original_len: original,
                consumed_len: pos + 1 + std::mem::take(&mut skipped),
                truncated,
                bytes: line,
            });
            continue;
        }
        // No newline in the buffer.
        if rest.len() > max_line {
            let original = rest.len();
            let cut = cut_utf8(rest, max_line);
            out.push(RawLine {
                bytes: cut,
                truncated: true,
                original_len: original,
                consumed_len: original + std::mem::take(&mut skipped),
            });
            // Discard the rest of the monster line, in later reads too.
            rest.clear();
            *skipping = true;
        }
        break;
    }
    out
}

fn cut_utf8(bytes: &[u8], max: usize) -> Vec<u8> {
    if bytes.len() <= max {
        return bytes.to_vec();
    }
    let mut end = max;
    while end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    bytes[..end].to_vec()
}

/// Regex-based multiline stitcher.
pub struct MultilineAggregator {
    start: Option<Regex>,
    negate: bool,
    max_lines: usize,
    max_bytes: usize,
    timeout: Duration,
    buf: Vec<String>,
    bytes: usize,
    last: Instant,
}

impl MultilineAggregator {
    pub fn new(cfg: &MultilineConfig) -> Self {
        let start = Regex::new(&cfg.start).ok();
        Self {
            start,
            negate: cfg.negate,
            max_lines: cfg.max_lines.max(1),
            max_bytes: cfg.max_bytes.max(1),
            timeout: Duration::from_millis(cfg.timeout_ms.max(1)),
            buf: Vec::new(),
            bytes: 0,
            last: Instant::now(),
        }
    }

    /// Feed one physical line. Returns a completed logical record when the
    /// new line starts a new event (or the buffer is full).
    pub fn push(&mut self, line: &str) -> Option<String> {
        let is_start = self.is_start(line);
        if is_start && !self.buf.is_empty() {
            let flushed = self.take();
            self.append(line);
            return flushed;
        }
        self.append(line);
        if self.buf.len() >= self.max_lines || self.bytes >= self.max_bytes {
            return self.take();
        }
        None
    }

    /// Flush if the idle timeout has elapsed.
    pub fn poll_timeout(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        if self.last.elapsed() >= self.timeout {
            return self.take();
        }
        None
    }

    pub fn has_pending(&self) -> bool {
        !self.buf.is_empty()
    }

    pub fn flush(&mut self) -> Option<String> {
        self.take()
    }

    fn is_start(&self, line: &str) -> bool {
        let Some(re) = &self.start else {
            return true;
        };
        let matched = re.is_match(line);
        if self.negate {
            !matched
        } else {
            matched
        }
    }

    fn append(&mut self, line: &str) {
        self.bytes = self.bytes.saturating_add(line.len() + 1);
        self.buf.push(line.to_string());
        self.last = Instant::now();
    }

    fn take(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        self.bytes = 0;
        Some(std::mem::take(&mut self.buf).join("\n"))
    }
}

/// IIS and http.sys write the W3C Extended Log Format: a `#Fields:` directive
/// names the columns, and every data line carries only values. The column order
/// is configurable per site, so a line cannot be interpreted on its own.
///
/// This framer remembers the latest `#Fields:` directive and turns each data
/// line into a flat JSON object keyed by column name, which the stateless `iis`
/// parser then understands. Directives and other `#` comment lines produce no
/// record.
#[derive(Default)]
pub struct W3cAggregator {
    fields: Arc<Vec<String>>,
}

impl W3cAggregator {
    pub fn restore_fields(&mut self, fields: Arc<Vec<String>>) {
        self.fields = fields;
    }

    pub fn push(&mut self, line: &str) -> Vec<String> {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("#Fields:") {
            self.fields = Arc::new(rest.split_whitespace().map(str::to_string).collect());
            return Vec::new();
        }
        if line.is_empty() || line.starts_with('#') {
            return Vec::new();
        }
        let values: Vec<&str> = line.split(' ').collect();
        let names: Vec<&str> = self.fields.iter().map(String::as_str).collect();
        if names.len() != values.len() {
            // A malformed or truncated line keeps its original text.
            return vec![line.to_string()];
        }
        let mut map = serde_json::Map::new();
        for (name, value) in names.iter().zip(&values) {
            // `-` is the format's "no value".
            if *value != "-" {
                map.insert((*name).to_string(), serde_json::Value::from(*value));
            }
        }
        match serde_json::to_string(&serde_json::Value::Object(map)) {
            Ok(json) => vec![json],
            Err(_) => vec![line.to_string()],
        }
    }

    pub fn flush(&mut self) -> Option<String> {
        None
    }
}

/// Groups consecutive audit records that share `msg=audit(epoch:serial)`.
pub struct AuditAggregator {
    current_id: Option<String>,
    bytes: usize,
    buf: Vec<String>,
    max_lines: usize,
}

impl AuditAggregator {
    pub fn new(max_lines: usize) -> Self {
        Self {
            current_id: None,
            bytes: 0,
            buf: Vec::new(),
            max_lines: max_lines.max(1),
        }
    }

    pub fn push(&mut self, line: &str) -> Vec<String> {
        let id = audit_event_id(line);
        let is_eoe = line.contains("type=EOE");
        let mut out = Vec::new();
        if let Some(id) = id {
            if self.current_id.as_deref() != Some(id.as_str()) {
                if let Some(previous) = self.take() {
                    out.push(previous);
                }
                self.current_id = Some(id);
            }
            self.bytes = self.bytes.saturating_add(line.len() + 1);
            self.buf.push(line.to_string());
            if is_eoe || self.bytes >= 64 * 1024 || self.buf.len() >= self.max_lines {
                if let Some(current) = self.take() {
                    out.push(current);
                }
            }
        } else {
            if let Some(previous) = self.take() {
                out.push(previous);
            }
            out.push(line.to_string());
        }
        out
    }

    pub fn has_pending(&self) -> bool {
        !self.buf.is_empty()
    }

    pub fn flush(&mut self) -> Option<String> {
        self.take()
    }

    fn take(&mut self) -> Option<String> {
        self.current_id = None;
        self.bytes = 0;
        if self.buf.is_empty() {
            return None;
        }
        Some(std::mem::take(&mut self.buf).join("\n"))
    }
}

/// Extract `epoch:serial` from `msg=audit(1712345678.123:456)`.
pub fn audit_event_id(line: &str) -> Option<String> {
    let rest = line.split("msg=audit(").nth(1)?;
    let id = rest.split(')').next()?;
    if id.is_empty() {
        return None;
    }
    Some(id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_newlines_and_strips_crlf() {
        let mut rest = Vec::new();
        let lines = frame_bytes(b"a\nb\r\nc\n", 1024, &mut rest, &mut false);
        assert_eq!(
            lines.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn holds_incomplete_trailing_line() {
        let mut rest = Vec::new();
        let lines = frame_bytes(b"hello", 1024, &mut rest, &mut false);
        assert!(lines.is_empty());
        assert_eq!(rest, b"hello");
        let lines = frame_bytes(b" world\nnext", 1024, &mut rest, &mut false);
        assert_eq!(lines[0].as_str(), "hello world");
        assert_eq!(rest, b"next");
    }

    #[test]
    fn truncates_oversized_line_without_newline() {
        let mut rest = Vec::new();
        let lines = frame_bytes(&[b'x'; 100], 16, &mut rest, &mut false);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].truncated);
        assert_eq!(lines[0].bytes.len(), 16);
        assert!(rest.is_empty());
    }

    #[test]
    fn the_tail_of_an_overlong_line_is_never_a_record_of_its_own() {
        // A writer pads a prefix past the cap so a forged sshd line would
        // otherwise start a fresh record in the next read.
        let mut rest = Vec::new();
        let mut skipping = false;
        let head = frame_bytes(&[b'x'; 100], 16, &mut rest, &mut skipping);
        assert_eq!(head.len(), 1);
        assert!(head[0].truncated);
        assert!(frame_bytes(&[b'y'; 50], 16, &mut rest, &mut skipping).is_empty());
        let forged = b"<34>Oct 10 13:55:36 host sshd[1]: Accepted\nnext\n";
        let lines = frame_bytes(forged, 1024, &mut rest, &mut skipping);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].bytes, b"next");
        // Offsets stay exact: the skipped tail is accounted to the next line.
        let tail = forged.len() - b"next\n".len();
        assert_eq!(lines[0].consumed_len, tail + 5);
        assert!(!skipping);
    }

    #[test]
    fn an_overlong_line_ending_in_the_same_read_resyncs_at_once() {
        let mut rest = Vec::new();
        let mut skipping = false;
        let mut data = vec![b'x'; 40];
        data.extend_from_slice(b"\nok\n");
        let lines = frame_bytes(&data, 16, &mut rest, &mut skipping);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].truncated);
        assert_eq!(lines[1].bytes, b"ok");
        assert_eq!(
            lines.iter().map(|l| l.consumed_len).sum::<usize>(),
            data.len()
        );
    }

    #[test]
    fn postgres_multiline_stitches_until_next_timestamp() {
        let mut ml = MultilineAggregator::new(&MultilineConfig::postgres());
        assert!(ml
            .push("2024-01-15 12:00:00.000 UTC [1] LOG:  SELECT")
            .is_none());
        assert!(ml.push("    FROM users").is_none());
        let rec = ml
            .push("2024-01-15 12:00:01.000 UTC [1] LOG:  COMMIT")
            .unwrap();
        assert!(rec.contains("SELECT"));
        assert!(rec.contains("FROM users"));
        assert!(!rec.contains("COMMIT"));
    }

    #[test]
    fn audit_aggregator_groups_by_event_id() {
        let mut a = AuditAggregator::new(32);
        let s1 = "type=SYSCALL msg=audit(1.0:9): syscall=59 comm=\"bash\"";
        let s2 = "type=EXECVE msg=audit(1.0:9): argc=2 a0=\"bash\"";
        let s3 = "type=SYSCALL msg=audit(1.0:10): syscall=2";
        assert!(a.push(s1).is_empty());
        let flushed = a.push(s2);
        assert!(flushed.is_empty());
        let rec = a.push(s3).pop().unwrap();
        assert!(rec.contains("SYSCALL"));
        assert!(rec.contains("EXECVE"));
        assert!(rec.contains("msg=audit(1.0:9)"));
    }

    #[test]
    fn audit_event_id_parses() {
        assert_eq!(
            audit_event_id("type=SYSCALL msg=audit(1712345678.123:456): foo").as_deref(),
            Some("1712345678.123:456")
        );
    }

    #[test]
    fn w3c_lines_become_keyed_records_using_the_latest_fields_directive() {
        let mut a = W3cAggregator::default();
        assert!(a
            .push("#Software: Microsoft Internet Information Services 10.0")
            .is_empty());
        assert!(a
            .push("#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)")
            .is_empty());
        let out = a.push(
            "2026-10-08 12:00:01 203.0.113.9 GET /admin/login.aspx 401 Mozilla/5.0+(Windows)",
        );
        assert_eq!(out.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(v["c-ip"], "203.0.113.9");
        assert_eq!(v["cs-method"], "GET");
        assert_eq!(v["sc-status"], "401");
        assert_eq!(v["cs(User-Agent)"], "Mozilla/5.0+(Windows)");
        // A new directive (log rolled over, site reconfigured) takes effect.
        a.push("#Fields: date time c-ip");
        let out = a.push("2026-10-08 12:00:02 198.51.100.1");
        let v: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(v["c-ip"], "198.51.100.1");
        assert!(v.get("cs-method").is_none());
    }

    #[test]
    fn w3c_dash_values_are_omitted_and_mismatched_lines_stay_raw() {
        let mut a = W3cAggregator::default();
        a.push("#Fields: date time c-ip cs-username");
        let out = a.push("2026-10-08 12:00:01 203.0.113.9 -");
        let v: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
        assert!(v.get("cs-username").is_none());
        // Wrong column count: never guess, keep the original text.
        let bad = "2026-10-08 12:00:01 203.0.113.9";
        assert_eq!(a.push(bad), vec![bad.to_string()]);
    }

    #[test]
    fn w3c_without_a_header_keeps_raw_data_instead_of_guessing_the_column_order() {
        let mut a = W3cAggregator::default();
        let line = "2026-10-08 12:00:01 10.0.0.5 GET /a - 443 - 203.0.113.9 curl/8 - 200 0 0 12";
        assert_eq!(a.push(line), vec![line.to_string()]);
        assert_eq!(a.push("one two three"), vec!["one two three".to_string()]);
    }
}
