//! On-disk layout of the segmented spool.
//!
//! The queue lives in a directory of segment files next to the legacy journal
//! path: `queue.journal` → `queue.d/seg-<id>.journal`. Every segment uses the
//! record framing of [`super::journal`] unchanged (header, CRC, torn tail).
//!
//! Removals (acknowledged, rejected or evicted entries) and retry counters are
//! never written into the segment itself. They go to a small sidecar next to
//! it, `seg-<id>.acks`, framed the same way. A segment whose entries are all
//! gone is unlinked together with its sidecar; a segment that is mostly dead
//! is rewritten once (temp file, fsync, rename) and its sidecar dropped. No
//! operation rewrites more than one segment's live records at a time, so the
//! cost of reclaiming space no longer scales with the size of the queue.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::warn;

use super::journal::{self, FrameOutcome, JournalRecord, LineRead, RecordOutcome};
use crate::telemetry::limits::MAX_RECORD_BYTES;

/// A segment is closed and a new one started once it reaches this size.
pub(super) const SEGMENT_TARGET_BYTES: u64 = 8 * 1024 * 1024;

/// Same ceiling the legacy replay used for one journal file.
const MAX_SEGMENT_FILE_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// Sidecars are small; anything beyond this is not ours.
const MAX_SIDECAR_BYTES: u64 = 256 * 1024 * 1024;

/// Directory holding the segments for the legacy journal path `journal`.
pub(super) fn segment_dir(journal: &Path) -> PathBuf {
    journal.with_extension("d")
}

pub(super) fn segment_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("seg-{id:010}.journal"))
}

pub(super) fn sidecar_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("seg-{id:010}.acks"))
}

/// Segment ids present in `dir`, ascending. Leftover temp files of an
/// interrupted rewrite are removed; sidecars without a segment are removed.
pub(super) fn list_segments(dir: &Path) -> io::Result<Vec<u32>> {
    let mut ids = Vec::new();
    let mut sidecars = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.contains(".tmp") {
            let _ = std::fs::remove_file(entry.path());
            continue;
        }
        let Some(rest) = name.strip_prefix("seg-") else {
            continue;
        };
        if let Some(id) = rest.strip_suffix(".journal").and_then(|n| n.parse().ok()) {
            ids.push(id);
        } else if let Some(id) = rest.strip_suffix(".acks").and_then(|n| n.parse().ok()) {
            sidecars.push(id);
        }
    }
    ids.sort_unstable();
    for id in sidecars {
        if ids.binary_search(&id).is_err() {
            let _ = std::fs::remove_file(sidecar_path(dir, id));
        }
    }
    Ok(ids)
}

/// fsync a directory so creates, renames and unlinks in it are durable.
pub(super) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// One valid record found by [`scan`].
pub(super) struct ScanItem {
    /// Byte offset of the record's line in the file.
    pub offset: u64,
    /// Line length including its newline.
    pub len: u32,
    pub record: Box<JournalRecord>,
}

/// Classification of everything [`scan`] did not return as a record.
#[derive(Debug, Default)]
pub(super) struct ScanStats {
    pub corrupt: u64,
    pub torn: u64,
    /// Intact records written by a newer build (B-0027 D3). They stay in
    /// the file; the caller must keep the file and count them.
    pub incompatible: u64,
    /// Line bytes of those records.
    pub incompatible_bytes: u64,
    /// Highest sequence number among them, so new records never reuse one.
    pub incompatible_max_seq: u64,
    /// Sequence number (when readable) and line bytes of each such record,
    /// so the caller can leave out those its sidecar already removed.
    pub incompatible_items: Vec<(Option<u64>, u64)>,
    /// The file header names a newer format: nothing in it was parsed and
    /// the whole file must be kept.
    pub newer_format: Option<u32>,
    /// File offset just past the last newline-terminated line.
    pub good_end: u64,
    /// No blank line after the header (written by pre-budget agents).
    pub legacy_layout: bool,
    /// Reading stopped early on an I/O error.
    pub read_error: bool,
    /// Offset of a final record that decoded completely but lacks its
    /// newline (an append interrupted after the payload). It is reported
    /// with the length it has once the terminator is restored; the caller
    /// must append the newline or cut the record off.
    pub unterminated_from: Option<u64>,
}

/// Counts consumed bytes so the scanner knows each line's offset.
struct Counting<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

/// Read a journal-format file and hand every valid record to `on_record`.
///
/// Sequence numbers must strictly increase within one file and stay below
/// `i64::MAX`; a record that violates this is counted as corrupt. `log`
/// controls the per-record warnings, so a dry run does not log twice.
pub(super) fn scan(
    path: &Path,
    log: bool,
    mut on_record: impl FnMut(ScanItem),
) -> io::Result<ScanStats> {
    let file = crate::paths::open_bounded_regular(path, MAX_SEGMENT_FILE_BYTES)?;
    let mut reader = BufReader::new(Counting { inner: file, n: 0 });
    let mut line = Vec::with_capacity(4096);
    let mut stats = ScanStats {
        legacy_layout: true,
        ..ScanStats::default()
    };
    let mut first_line = true;
    let mut after_header = false;
    let mut max_seq = 0u64;

    loop {
        let start = reader.get_ref().n - reader.buffer().len() as u64;
        let outcome = match journal::read_line_bounded(&mut reader, MAX_RECORD_BYTES, &mut line) {
            Ok(o) => o,
            Err(e) => {
                if log {
                    warn!(error = %e, path = %path.display(), "spool: journal read failed — stopping recovery here");
                }
                stats.read_error = true;
                break;
            }
        };
        let end = reader.get_ref().n - reader.buffer().len() as u64;
        match outcome {
            LineRead::Eof => break,
            LineRead::Overlong => {
                stats.corrupt += 1;
                stats.good_end = end;
                continue;
            }
            LineRead::Complete => stats.good_end = end,
            LineRead::Unterminated => {}
        }
        let terminated = outcome == LineRead::Complete;

        // The header identifies the format; skip it rather than parsing it
        // as a record.
        if first_line {
            first_line = false;
            if line == journal::JOURNAL_HEADER.as_bytes() {
                after_header = true;
                continue;
            }
            if let Some(v) = journal::header_version(&line).filter(|&v| v > journal::JOURNAL_FORMAT)
            {
                // A newer layout may frame records differently; reading it on a
                // guess could misclassify every record as corrupt.
                if log {
                    warn!(format = v, path = %path.display(), "spool: segment from a newer agent — keeping it unread");
                }
                stats.newer_format = Some(v);
                stats.incompatible_max_seq = newer_format_max_seq(&mut reader, &mut line);
                break;
            }
        }
        if after_header {
            // Writers using the resident budget put a blank line after the
            // header. Previous agents already accept blank journal records.
            stats.legacy_layout = !line.is_empty();
            after_header = false;
        }

        match journal::decode(&line, terminated) {
            RecordOutcome::Valid(rec) => {
                if rec.seq <= max_seq || rec.seq > i64::MAX as u64 {
                    stats.corrupt += 1;
                    continue;
                }
                max_seq = rec.seq;
                // Like the legacy journal, a complete record survives a lost
                // terminator; its length includes the newline to be restored.
                let mut len = end - start;
                if !terminated {
                    stats.unterminated_from = Some(start);
                    len += 1;
                }
                on_record(ScanItem {
                    offset: start,
                    len: len as u32,
                    record: rec,
                });
            }
            RecordOutcome::TruncatedTail => stats.torn += 1,
            RecordOutcome::Incompatible { why, seq } => {
                if log {
                    warn!(
                        reason = ?why,
                        "spool: journal record from a newer agent — keeping it unread"
                    );
                }
                stats.incompatible += 1;
                stats.incompatible_bytes += end - start;
                let seq = seq.filter(|&s| s <= i64::MAX as u64);
                stats.incompatible_items.push((seq, end - start));
                if let Some(seq) = seq {
                    stats.incompatible_max_seq = stats.incompatible_max_seq.max(seq);
                    max_seq = max_seq.max(seq);
                }
            }
            RecordOutcome::Corrupt(why) => {
                if log {
                    warn!(reason = why, path = %path.display(), "spool: corrupt journal record discarded");
                }
                stats.corrupt += 1;
            }
            RecordOutcome::Blank => {}
        }
    }
    Ok(stats)
}

/// Read and decode the record stored at `offset`.
/// Highest sequence number in a segment of a newer format, read without
/// understanding that format: every line is searched for a `"seq":<n>`
/// field. Each later [`journal::JOURNAL_FORMAT`] must keep that field in
/// every newline-framed record, so a rolled-back build never hands out a
/// sequence number the newer build already used.
fn newer_format_max_seq(reader: &mut impl BufRead, line: &mut Vec<u8>) -> u64 {
    let mut max = 0u64;
    loop {
        match journal::read_line_bounded(reader, MAX_RECORD_BYTES, line) {
            Ok(LineRead::Eof) | Err(_) => return max,
            Ok(LineRead::Overlong) => continue,
            Ok(LineRead::Complete | LineRead::Unterminated) => {}
        }
        if let Some(seq) = seq_field(line).filter(|&s| s <= i64::MAX as u64) {
            max = max.max(seq);
        }
    }
}

/// The first `"seq":<digits>` value in `line`, if any.
fn seq_field(line: &[u8]) -> Option<u64> {
    const KEY: &[u8] = b"\"seq\":";
    let at = line.windows(KEY.len()).position(|w| w == KEY)? + KEY.len();
    let digits: &[u8] = &line[at..];
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&digits[..n]).ok()?.parse().ok()
}

pub(super) fn read_record_at(file: &File, offset: u64, len: u32) -> io::Result<JournalRecord> {
    if len as usize > MAX_RECORD_BYTES + 32 || len < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record length out of range",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    read_exact_at(file, &mut buf, offset)?;
    if buf.pop() != Some(b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record is not newline-terminated",
        ));
    }
    match journal::decode(&buf, true) {
        RecordOutcome::Valid(rec) => Ok(*rec),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("record no longer decodes: {other:?}"),
        )),
    }
}

/// Positional read that leaves no shared cursor behind, so readers need only
/// `&File`.
#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Open a segment for random reads.
pub(super) fn open_segment(path: &Path) -> io::Result<File> {
    crate::paths::open_bounded_regular(path, MAX_SEGMENT_FILE_BYTES)
}

/// One line of a removal sidecar.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SidecarRecord {
    /// Entries that left the queue (acked, rejected, evicted).
    Removed(Vec<u64>),
    /// Latest delivery attempt counts, so backoff survives a restart.
    Attempts(Vec<(u64, u32)>),
}

/// The state a sidecar applies to its segment.
#[derive(Debug, Default)]
pub(super) struct Sidecar {
    pub removed: HashSet<u64>,
    pub attempts: HashMap<u64, u32>,
}

/// Read a sidecar. A missing file is empty; damaged lines are skipped with a
/// warning — the worst outcome is a duplicate delivery, never a lost event.
pub(super) fn read_sidecar(path: &Path) -> Sidecar {
    let mut out = Sidecar::default();
    let file = match crate::paths::open_bounded_regular(path, MAX_SIDECAR_BYTES) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return out,
        Err(e) => {
            warn!(error = %e, path = %path.display(), "spool: cannot read removal sidecar — entries may be redelivered");
            return out;
        }
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut damaged = 0u32;
    loop {
        let outcome = match journal::read_line_bounded(&mut reader, MAX_RECORD_BYTES, &mut line) {
            Ok(LineRead::Eof) | Err(_) => break,
            Ok(LineRead::Overlong) => {
                damaged += 1;
                continue;
            }
            Ok(o) => o,
        };
        match journal::decode_frame(&line, outcome == LineRead::Complete) {
            FrameOutcome::Payload(p) => match serde_json::from_slice::<SidecarRecord>(p) {
                Ok(SidecarRecord::Removed(seqs)) => out.removed.extend(seqs),
                Ok(SidecarRecord::Attempts(pairs)) => out.attempts.extend(pairs),
                Err(_) => damaged += 1,
            },
            FrameOutcome::Corrupt(_) => damaged += 1,
            FrameOutcome::TruncatedTail | FrameOutcome::Blank => {}
        }
    }
    if damaged > 0 {
        warn!(
            damaged,
            path = %path.display(),
            "spool: damaged removal sidecar lines skipped — affected entries may be redelivered"
        );
    }
    out
}

/// Append records to a sidecar and fsync it.
/// Returns the number of bytes appended.
pub(super) fn append_sidecar(path: &Path, records: &[SidecarRecord]) -> io::Result<u64> {
    let mut buf = Vec::new();
    for r in records {
        buf.extend(journal::encode_frame(&serde_json::to_vec(r)?));
    }
    let mut f = super::spool::open_private_append(path)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    Ok(buf.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("trapd_segments_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sidecar_round_trips_and_ignores_a_torn_tail() {
        let dir = temp_dir();
        let path = sidecar_path(&dir, 1);
        append_sidecar(
            &path,
            &[
                SidecarRecord::Removed(vec![1, 2]),
                SidecarRecord::Attempts(vec![(3, 4)]),
            ],
        )
        .unwrap();
        // Torn final line.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(b"0000abcd 99 {\"remo").unwrap();
        let s = read_sidecar(&path);
        assert_eq!(s.removed, HashSet::from([1, 2]));
        assert_eq!(s.attempts.get(&3), Some(&4));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn listing_ignores_foreign_files_and_drops_orphans() {
        let dir = temp_dir();
        std::fs::write(segment_path(&dir, 2), b"").unwrap();
        std::fs::write(segment_path(&dir, 1), b"").unwrap();
        std::fs::write(sidecar_path(&dir, 7), b"").unwrap();
        std::fs::write(dir.join("seg-0000000003.journal.tmp.1"), b"").unwrap();
        std::fs::write(dir.join("notes.txt"), b"").unwrap();
        assert_eq!(list_segments(&dir).unwrap(), vec![1, 2]);
        assert!(!sidecar_path(&dir, 7).exists());
        assert!(!dir.join("seg-0000000003.journal.tmp.1").exists());
        assert!(dir.join("notes.txt").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
