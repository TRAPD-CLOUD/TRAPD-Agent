//! Bounds how often the same withheld block is reported.
//!
//! A rule that only monitors matches again on every flow and every exec, where
//! an enforced block would have ended the traffic. The first match is always
//! reported; repeats within [`WINDOW`] are counted, and the count is reported
//! with the next match or, when none follows, on its own.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::audit::AuditRecord;

const WINDOW: Duration = Duration::from_secs(60);
/// Matches tracked at once. The oldest makes room, with its count reported.
const MAX_TRACKED: usize = 1024;

struct Tracked {
    since: Instant,
    repeats: u64,
    /// The last reported match, repeated with the final count.
    record: AuditRecord,
}

impl Tracked {
    fn summary(self) -> Option<AuditRecord> {
        (self.repeats > 0).then(|| {
            let seconds = WINDOW.as_secs();
            self.record.summarize_repeats(self.repeats, seconds)
        })
    }
}

#[derive(Default)]
pub(super) struct WithheldReports(HashMap<String, Tracked>);

impl WithheldReports {
    /// Take a match in; returns what is to be reported now. `key` identifies
    /// rule, target and process.
    pub(super) fn admit(
        &mut self,
        key: String,
        record: AuditRecord,
        now: Instant,
    ) -> Vec<AuditRecord> {
        let mut reports = Vec::new();
        let mut repeats = 0;
        if let Some(tracked) = self.0.get_mut(&key) {
            if now.duration_since(tracked.since) < WINDOW {
                tracked.repeats += 1;
                return reports;
            }
            repeats = tracked.repeats;
        } else if self.0.len() >= MAX_TRACKED {
            let oldest = self.0.iter().min_by_key(|(_, t)| t.since);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                reports.extend(self.0.remove(&oldest).and_then(Tracked::summary));
            }
        }
        self.0.insert(
            key,
            Tracked {
                since: now,
                repeats: 0,
                record: record.clone(),
            },
        );
        reports.push(record.suppressed_repeats(repeats));
        reports
    }

    /// Forget matches whose window is over and report their counts.
    pub(super) fn flush(&mut self, now: Instant) -> Vec<AuditRecord> {
        let over: Vec<String> = self
            .0
            .iter()
            .filter(|(_, t)| now.duration_since(t.since) >= WINDOW)
            .map(|(key, _)| key.clone())
            .collect();
        over.iter()
            .filter_map(|key| self.0.remove(key)?.summary())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventAction, Severity};

    fn record() -> AuditRecord {
        AuditRecord::ok(
            EventAction::Detected,
            Severity::High,
            "network_alert",
            "203.0.113.7",
            "r",
        )
        .details(serde_json::json!({ "block_withheld": "time_uncertain" }))
    }

    /// `suppressed_repeats` of each report; `None` where it is absent.
    fn counts(reports: &[AuditRecord]) -> Vec<Option<u64>> {
        reports
            .iter()
            .map(|r| r.detail("suppressed_repeats").and_then(|v| v.as_u64()))
            .collect()
    }

    #[test]
    fn repeats_are_counted_and_the_count_is_always_reported() {
        let mut reports = WithheldReports::default();
        let start = Instant::now();
        assert_eq!(counts(&reports.admit("a".into(), record(), start)), [None]);
        for _ in 0..500 {
            assert!(reports.admit("a".into(), record(), start).is_empty());
        }
        // Another process or address is a first match of its own.
        assert_eq!(counts(&reports.admit("b".into(), record(), start)), [None]);
        assert!(reports.flush(start + WINDOW / 2).is_empty());

        // With the next match ...
        let later = start + WINDOW;
        assert_eq!(
            counts(&reports.admit("a".into(), record(), later)),
            [Some(500)]
        );
        assert!(reports.admit("a".into(), record(), later).is_empty());
        // ... or on its own. "b" had no repeat, so there is nothing to say.
        assert_eq!(counts(&reports.flush(later + WINDOW)), [Some(1)]);
        assert!(reports.0.is_empty());
    }

    #[test]
    fn a_full_table_drops_neither_first_matches_nor_counts() {
        let mut reports = WithheldReports::default();
        let start = Instant::now();
        reports.admit("oldest".into(), record(), start);
        reports.admit("oldest".into(), record(), start);
        let now = start + Duration::from_secs(1);
        for i in 1..MAX_TRACKED {
            assert_eq!(reports.admit(i.to_string(), record(), now).len(), 1);
        }
        let evicting = reports.admit("one more".into(), record(), now);
        assert_eq!(counts(&evicting), [Some(1), None]);
        assert_eq!(reports.0.len(), MAX_TRACKED);
    }
}
