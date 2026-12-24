//! Fewer events for the backend from the same observations (Linux).
//!
//! The stage sits behind everything on the host that looks at events: the
//! collector's own detections, validation marks, the sensor policy, prevention
//! with its flight recorder, and the local audit log see every event, whatever
//! is switched on here. In front of it nothing changes; behind it are the local
//! mirror, the SIEM forwarder and the spool.
//!
//! Everything is **off by default** and switched on per host in `agent.env`:
//!
//! * `TRAPD_FOLD_FORKS=1`: see [`fork`].
//!
//! An event that is withheld took a sequence number, so it is counted
//! under a `merged_report:` key of `pipeline.filtered_by_reason`, which is what
//! the backend's delivery report explains gaps with. Events held when the
//! agent is killed are lost like everything else in memory; at an orderly stop
//! they are sent.
//!
//! Which events are needed for what: `docs/investigations/event-volume.md`.

use std::time::{Duration, Instant};

use crate::schema::AgentEvent;

pub mod fork;

/// What is switched on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub forks: bool,
}

impl Settings {
    pub fn from_env() -> Self {
        Self {
            forks: crate::env_truthy("TRAPD_FOLD_FORKS"),
        }
    }
}

#[derive(Default)]
pub struct Reducer {
    /// Calendar minute of the newest event so far.
    minute: i64,
    forks: Option<fork::ForkFolder>,
}

impl Reducer {
    pub fn new(settings: &Settings) -> Self {
        Self {
            minute: i64::MIN,
            forks: settings.forks.then(fork::ForkFolder::default),
        }
    }

    /// Pass a batch through. The order of what comes out is the order of what
    /// went in, except that a held fork leaves late.
    pub fn process(&mut self, batch: Vec<AgentEvent>, now: Instant) -> Vec<AgentEvent> {
        let Some(forks) = self.forks.as_mut() else {
            return batch;
        };
        let mut out = Vec::with_capacity(batch.len());
        for event in batch {
            if let Some(left) = turn(&mut self.minute, &event) {
                forks.new_minute(left, now, &mut out);
            }
            forks.process(event, now, &mut out);
        }
        out
    }

    /// When [`Self::flush_due`] has something to do next.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.forks.as_ref()?.next_deadline()
    }

    pub fn flush_due(&mut self, now: Instant) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        if let Some(forks) = self.forks.as_mut() {
            forks.flush_due(now, &mut out);
        }
        out
    }

    /// Everything still held, for an orderly stop.
    pub fn flush_all(&mut self) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        if let Some(forks) = self.forks.as_mut() {
            forks.flush_all(&mut out);
        }
        out
    }
}

/// Move on to the minute of `event` if it is a new one; how long that minute lasts.
/// What is held of the last minute has to leave first: the backend's volume
/// baseline counts events per minute and is done with one when the next begins.
fn turn(minute: &mut i64, event: &AgentEvent) -> Option<Duration> {
    let millis = event.timestamp.timestamp_millis();
    let new = millis.div_euclid(60_000);
    if new <= *minute {
        return None;
    }
    *minute = new;
    Some(Duration::from_millis(
        60_000 - millis.rem_euclid(60_000).unsigned_abs(),
    ))
}

#[cfg(test)]
mod replay_tests;
