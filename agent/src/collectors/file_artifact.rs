//! Content-based recognition of dump and hive files written on Windows (G17).
//!
//! The file-actor ETW session (`windows/etw.rs`, Kernel-File) names the
//! process behind every file create/overwrite and write. This module decides
//! which of those files get their first bytes read and what the bytes mean:
//! a minidump (`MDMP`) or a registry hive (`regf`) is reported whatever the
//! file is called and wherever it lives, so `C:\Windows\Temp\x.txt` holding a
//! LSASS dump is seen like `lsass.dmp`.
//!
//! Pure and bounded; the Windows side supplies the clock and the read
//! ([`read_header`] there). A touched path waits until no further touch came
//! for [`SETTLE_MS`] (the writer is done) but at most [`MAX_WAIT_MS`] after
//! its first touch, or until the writer's handle is cleaned up. Each probe is
//! one open and an 8-byte read; at most [`PROBES_PER_SEC`] per second, the
//! rest stay queued. Pending paths and reported files are bounded; every
//! overflow is counted.
//!
//! Not verified on a Windows host: the timing of the writes of
//! `MiniDumpWriteDump` and `RegSaveKey` against the settle window, and the
//! CPU cost of the probes (see the PR notes for #305).

use std::collections::HashMap;
use std::sync::Arc;

use crate::schema::{FileContentKind, ProcessLineage};

/// Quiet time after the last touch before the content is read.
pub const SETTLE_MS: u64 = 2_000;
/// Latest probe after the first touch, even while writes continue.
pub const MAX_WAIT_MS: u64 = 10_000;
/// Probes per second (one open + 8-byte read each).
pub const PROBES_PER_SEC: usize = 50;
/// Paths waiting for a probe.
pub const MAX_PENDING: usize = 512;
/// Remembered reports, so a file rewritten in place is not reported again.
pub const MAX_REPORTED: usize = 2048;
/// How long a reported (path, kind) stays suppressed.
pub const REPORT_TTL_MS: u64 = 10 * 60_000;
/// Bytes read from the start of the file.
pub const HEADER_LEN: usize = 8;
// The probe must read enough for every signature `classify` checks.
const _: () = assert!(HEADER_LEN >= 6);

/// `MINIDUMP_SIGNATURE` and the low word of `MINIDUMP_VERSION`.
const MDMP: &[u8; 4] = b"MDMP";
const MDMP_VERSION: u16 = 0xA793;
const REGF: &[u8; 4] = b"regf";

/// Kind proven by the leading bytes, if any.
pub fn classify(header: &[u8]) -> Option<FileContentKind> {
    if header.len() >= 6
        && &header[..4] == MDMP
        && u16::from_le_bytes([header[4], header[5]]) == MDMP_VERSION
    {
        return Some(FileContentKind::Minidump);
    }
    if header.len() >= 4 && &header[..4] == REGF {
        return Some(FileContentKind::RegistryHive);
    }
    None
}

/// A path worth reading: an absolute path on a drive letter (`C:\...`), so
/// named pipes, raw devices and UNC/network paths (which may block) are never
/// opened. Device paths that `device_to_dos` could not map stay unmapped and
/// are skipped here too.
pub fn probe_candidate(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !path.ends_with('\\')
        && !path.contains("::")
}

/// The kernel (`System`, pid 4) and the idle process flush live hives and
/// page files; their writes are not a process creating an artifact.
pub fn writer_eligible(pid: i32) -> bool {
    pid > 4
}

/// A file ready to be read.
#[derive(Debug, Clone)]
pub struct Probe {
    pub path: String,
    pub actor: Option<Arc<ProcessLineage>>,
}

#[derive(Debug)]
struct Pending {
    path: String,
    actor: Option<Arc<ProcessLineage>>,
    first_ms: u64,
    last_ms: u64,
    closed: bool,
}

/// Debounced, bounded queue of touched files plus the report memory.
#[derive(Debug, Default)]
pub struct ArtifactProbes {
    /// Lower-cased path → pending probe.
    pending: HashMap<String, Pending>,
    /// (lower-cased path, kind) → time reported.
    reported: HashMap<(String, FileContentKind), u64>,
    /// Pending paths dropped because the queue was full.
    pub pending_overflows: u64,
}

impl ArtifactProbes {
    /// A file was created/overwritten or written (`closed == false`) or its
    /// writer's handle was cleaned up (`closed == true`). The latest write
    /// names the actor; a cleanup sets it only for a path not yet pending.
    pub fn note(
        &mut self,
        path: &str,
        actor: Option<Arc<ProcessLineage>>,
        closed: bool,
        now_ms: u64,
    ) {
        if !probe_candidate(path) {
            return;
        }
        let key = path.to_lowercase();
        if let Some(p) = self.pending.get_mut(&key) {
            if closed {
                // A cleanup only makes the path ready: the handle may be an
                // older one than the latest write, so it never changes the
                // writer of a pending path.
                p.closed = true;
                return;
            }
            p.last_ms = now_ms;
            // The latest write decides: an unidentified writer clears an
            // earlier actor rather than leaving it on content it may not
            // have written.
            p.actor = actor;
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending_overflows += 1;
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            return;
        }
        self.pending.insert(
            key,
            Pending {
                path: path.to_string(),
                actor,
                first_ms: now_ms,
                last_ms: now_ms,
                closed,
            },
        );
    }

    /// Paths whose probe is due, oldest first, at most `budget`. The rest
    /// stay queued for the next call.
    pub fn due(&mut self, now_ms: u64, budget: usize) -> Vec<Probe> {
        let mut ready: Vec<(u64, String)> = self
            .pending
            .iter()
            .filter(|(_, p)| {
                p.closed
                    || now_ms.saturating_sub(p.last_ms) >= SETTLE_MS
                    || now_ms.saturating_sub(p.first_ms) >= MAX_WAIT_MS
            })
            .map(|(k, p)| (p.first_ms, k.clone()))
            .collect();
        ready.sort();
        ready
            .into_iter()
            .take(budget)
            .filter_map(|(_, k)| self.pending.remove(&k))
            .map(|p| Probe {
                path: p.path,
                actor: p.actor,
            })
            .collect()
    }

    /// Record a recognised file; `false` when the same path was already
    /// reported as this kind within [`REPORT_TTL_MS`].
    pub fn first_report(&mut self, path: &str, kind: FileContentKind, now_ms: u64) -> bool {
        let key = (path.to_lowercase(), kind);
        if let Some(at) = self.reported.get(&key) {
            if now_ms.saturating_sub(*at) < REPORT_TTL_MS {
                return false;
            }
        }
        if self.reported.len() >= MAX_REPORTED {
            self.reported
                .retain(|_, at| now_ms.saturating_sub(*at) < REPORT_TTL_MS);
            if self.reported.len() >= MAX_REPORTED {
                // At worst a repeated report, never a lost one.
                crate::telemetry::metrics::metrics()
                    .state_capacity_dropped(self.reported.len() as u64);
                self.reported.clear();
            }
        }
        self.reported.insert(key, now_ms);
        true
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

/// Most FileObjects with a remembered writer.
pub const MAX_WRITERS: usize = 8192;

/// FileObject -> lineage of its last writer, verified (PID generation older
/// than the record) when the touch was handled. A cleanup is attributed only
/// through this map, never by looking the PID up again: by then the PID may
/// belong to another process.
#[derive(Debug, Default)]
pub struct Writers {
    map: HashMap<u64, Arc<ProcessLineage>>,
}

impl Writers {
    /// A create/write touch; `None` (writer not established) forgets any
    /// earlier writer, so a later cleanup stays unattributed.
    pub fn touched(&mut self, object: u64, actor: Option<Arc<ProcessLineage>>) {
        match actor {
            Some(actor) => {
                if self.map.len() >= MAX_WRITERS && !self.map.contains_key(&object) {
                    crate::telemetry::metrics::metrics()
                        .state_capacity_dropped(self.map.len() as u64);
                    self.map.clear();
                }
                self.map.insert(object, actor);
            }
            None => {
                self.map.remove(&object);
            }
        }
    }

    /// The handle was cleaned up: its verified writer, if any.
    pub fn closed(&mut self, object: u64) -> Option<Arc<ProcessLineage>> {
        self.map.remove(&object)
    }
}

/// The filesystem event for a recognised file.
pub fn artifact_event(
    path: String,
    kind: FileContentKind,
    actor: Option<Arc<ProcessLineage>>,
) -> crate::schema::FilesystemEventData {
    let actor = actor.map(|a| (*a).clone());
    crate::schema::FilesystemEventData {
        path,
        operation: crate::schema::FilesystemOperation::Created,
        source: crate::schema::FilesystemSource::Realtime,
        integrity: crate::schema::IntegrityStatus::NotChecked,
        expected_hash: None,
        actual_hash: None,
        size_delta: None,
        actor_evidence: actor
            .is_some()
            .then_some(crate::schema::FileActorEvidence::Kernel),
        actor,
        change_summary: None,
        content_kind: Some(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lineage(pid: i32) -> Arc<ProcessLineage> {
        Arc::new(ProcessLineage {
            pid,
            process_start_time: Some(1),
            uid: 0,
            gid: 0,
            username: String::new(),
            comm: "rundll32.exe".into(),
            exe: Some("C:\\Windows\\System32\\rundll32.exe".into()),
            cmdline: None,
            ancestors: Vec::new(),
        })
    }

    #[test]
    fn magic_is_recognised_independent_of_name() {
        assert_eq!(
            classify(b"MDMP\x93\xa7\x00\x00"),
            Some(FileContentKind::Minidump)
        );
        assert_eq!(
            classify(b"regf\x01\x00\x00\x00"),
            Some(FileContentKind::RegistryHive)
        );
        assert_eq!(classify(b"regf"), Some(FileContentKind::RegistryHive));
        // Wrong minidump version, other formats, short or empty reads.
        assert_eq!(classify(b"MDMP\x00\x00\x00\x00"), None);
        assert_eq!(classify(b"MDMP"), None);
        assert_eq!(classify(b"MZ\x90\x00\x03\x00"), None);
        assert_eq!(classify(b"PAGEDU64"), None);
        assert_eq!(classify(b"REGF\x00\x00"), None);
        assert_eq!(classify(b""), None);
    }

    #[test]
    fn only_local_drive_paths_are_read() {
        assert!(probe_candidate("C:\\Windows\\Temp\\x.txt"));
        assert!(probe_candidate("d:\\a"));
        assert!(!probe_candidate("\\\\server\\share\\x.dmp"));
        assert!(!probe_candidate("\\Device\\NamedPipe\\x"));
        assert!(!probe_candidate("\\Device\\Mup\\srv\\x"));
        assert!(!probe_candidate("C:\\dir\\"));
        assert!(!probe_candidate("C:\\"));
        assert!(!probe_candidate("C:\\a.txt::$DATA"));
        assert!(!writer_eligible(4));
        assert!(!writer_eligible(0));
        assert!(writer_eligible(812));
    }

    #[test]
    fn probe_waits_for_quiet_close_or_max_wait() {
        let mut q = ArtifactProbes::default();
        q.note("C:\\Windows\\Temp\\a.bin", Some(lineage(10)), false, 0);
        assert!(q.due(SETTLE_MS - 1, 10).is_empty());
        // Ongoing writes keep it waiting, up to MAX_WAIT_MS.
        for t in (1_000..MAX_WAIT_MS).step_by(1_000) {
            q.note("c:\\windows\\temp\\A.BIN", Some(lineage(11)), false, t);
            assert!(q.due(t, 10).is_empty(), "t={t}");
        }
        let due = q.due(MAX_WAIT_MS, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].path, "C:\\Windows\\Temp\\a.bin");
        // The last writer is the actor.
        assert_eq!(due[0].actor.as_ref().unwrap().pid, 11);
        assert_eq!(q.pending_len(), 0);

        q.note("C:\\b", Some(lineage(1)), false, 100);
        assert_eq!(q.due(100 + SETTLE_MS, 10).len(), 1);

        // A cleaned-up handle makes it due at once.
        q.note("C:\\c", Some(lineage(7)), false, 0);
        q.note("C:\\c", Some(lineage(7)), true, 1);
        let due = q.due(1, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].actor.as_ref().unwrap().pid, 7);

        // Cleanup of an older handle does not replace the latest writer.
        q.note("C:\\e", Some(lineage(20)), false, 0);
        q.note("C:\\e", Some(lineage(21)), false, 1);
        q.note("C:\\e", Some(lineage(20)), true, 2);
        let due = q.due(2, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].actor.as_ref().unwrap().pid, 21);

        // An unidentified later touch clears the earlier actor.
        q.note("C:\\d", Some(lineage(8)), false, 0);
        q.note("C:\\d", None, false, 1);
        let due = q.due(SETTLE_MS + 1, 10);
        assert_eq!(due.len(), 1);
        assert!(due[0].actor.is_none());
    }

    #[test]
    fn queue_and_budget_are_bounded() {
        let mut q = ArtifactProbes::default();
        for i in 0..MAX_PENDING + 5 {
            q.note(&format!("C:\\f{i}"), None, false, i as u64);
        }
        assert_eq!(q.pending_len(), MAX_PENDING);
        assert_eq!(q.pending_overflows, 5);
        let first = q.due(1_000_000, PROBES_PER_SEC);
        assert_eq!(first.len(), PROBES_PER_SEC);
        // Oldest first.
        assert_eq!(first[0].path, "C:\\f0");
        assert_eq!(q.pending_len(), MAX_PENDING - PROBES_PER_SEC);
        // Ignored paths never take a slot.
        let mut q = ArtifactProbes::default();
        q.note("\\\\srv\\x", None, false, 0);
        assert_eq!(q.pending_len(), 0);
    }

    #[test]
    fn reports_are_deduplicated_per_path_and_kind() {
        let mut q = ArtifactProbes::default();
        let k = FileContentKind::Minidump;
        assert!(q.first_report("C:\\x.dmp", k, 0));
        assert!(!q.first_report("c:\\X.DMP", k, 1_000));
        assert!(q.first_report("C:\\x.dmp", FileContentKind::RegistryHive, 1_000));
        assert!(q.first_report("C:\\x.dmp", k, REPORT_TTL_MS));
        for i in 0..MAX_REPORTED + 1 {
            q.first_report(&format!("C:\\{i}"), k, REPORT_TTL_MS);
        }
        assert!(q.reported.len() <= MAX_REPORTED);
    }

    #[test]
    fn cleanup_uses_the_writer_verified_at_touch_time() {
        let mut w = Writers::default();
        w.touched(1, Some(lineage(10)));
        assert_eq!(w.closed(1).unwrap().pid, 10);
        assert!(w.closed(1).is_none());
        // A later touch whose writer could not be established (e.g. its PID
        // generation was not provable) leaves the cleanup unattributed.
        w.touched(2, Some(lineage(10)));
        w.touched(2, None);
        assert!(w.closed(2).is_none());
        // Unknown object: no writer.
        assert!(w.closed(3).is_none());
        for i in 0..MAX_WRITERS as u64 + 1 {
            w.touched(i, Some(lineage(1)));
        }
        assert!(w.map.len() <= MAX_WRITERS);
    }

    #[test]
    fn event_carries_kind_and_kernel_actor() {
        let e = artifact_event(
            "C:\\Windows\\Temp\\x.txt".into(),
            FileContentKind::Minidump,
            Some(lineage(42)),
        );
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["content_kind"], "minidump");
        assert_eq!(v["actor"]["pid"], 42);
        assert_eq!(v["actor"]["process_start_time"], 1);
        assert_eq!(v["actor_evidence"], "kernel");
        assert_eq!(v["operation"], "created");
        let none = artifact_event("C:\\h".into(), FileContentKind::RegistryHive, None);
        let v = serde_json::to_value(&none).unwrap();
        assert_eq!(v["content_kind"], "registry_hive");
        assert!(v.get("actor").is_none());
    }
}
