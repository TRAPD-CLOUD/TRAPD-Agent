//! How long an indicator of compromise may be used for *blocking*
//! (TRAPD ADR B-0029 D9/D10, B-0041 D5/D6).
//!
//! An indicator loses its blocking authorization with age, because addresses
//! and domains get reassigned. It never loses its value for monitoring: a rule
//! that may not block still matches and is reported.
//!
//! | Indicator                          | Blocking authorization         |
//! |------------------------------------|--------------------------------|
//! | IP address, network                | 24 h                           |
//! | Domain                             | 7 days                         |
//! | File hash, trusted origin          | no fixed expiry, revocable     |
//! | File hash, other origin            | 30 days                        |
//!
//! The durations are the provisional defaults of the ADR. A time-limited
//! authorization needs proof of the current time. Without it the answer is
//! always "monitor", never "block". Rules on process names, paths, parent/child
//! pairs and ports are policy, not indicators that age; they are not decided
//! here (B-0041 D6: a valid policy keeps running when time is uncertain).

use chrono::{DateTime, Duration, Utc};

/// What the agent can prove about the current time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeTrust {
    /// No fresh signed time response since boot or restore, or a clock jump
    /// since the last one.
    Uncertain,
    /// A fresh signed time response exists. `effective_now` is
    /// `max(wall clock, signed lower bound)` as B-0041 D5 defines it; the wall
    /// clock alone never qualifies.
    Proven { effective_now: DateTime<Utc> },
}

/// Indicator types with their own blocking authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndicatorKind {
    /// A single address or a network.
    Address,
    Domain,
    FileHash,
}

/// Where a rule set comes from, as far as it matters for blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Provenance {
    /// Own analyst or curated feed (B-0029 D9). The operator-managed local
    /// policy file counts as such.
    pub trusted_origin: bool,
    /// When the blocking authorization began, from a signed statement.
    pub authorized_from: Option<DateTime<Utc>>,
}

/// Why a block rule only monitors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorReason {
    TimeUncertain,
    Expired,
    /// Time is known, but not when the authorization began.
    StartUnknown,
}

impl MonitorReason {
    /// Stable code for event details.
    pub fn code(self) -> &'static str {
        match self {
            Self::TimeUncertain => "time_uncertain",
            Self::Expired => "ioc_expired",
            Self::StartUnknown => "ioc_start_unknown",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::TimeUncertain => {
                "the agent has no proof of the current time, so the indicator is monitored only"
            }
            Self::Expired => "the indicator's blocking authorization expired",
            Self::StartUnknown => {
                "the start of the indicator's blocking authorization is not known"
            }
        }
    }
}

/// A start slightly ahead of the proven time is clock skew, not a future
/// authorization (provisional warning threshold of B-0029 D10).
const START_SKEW_MINUTES: i64 = 5;

/// How long an indicator may block; `None` means no fixed expiry.
pub fn blocking_lifetime(kind: IndicatorKind, trusted_origin: bool) -> Option<Duration> {
    match (kind, trusted_origin) {
        (IndicatorKind::Address, _) => Some(Duration::hours(24)),
        (IndicatorKind::Domain, _) => Some(Duration::days(7)),
        (IndicatorKind::FileHash, true) => None,
        (IndicatorKind::FileHash, false) => Some(Duration::days(30)),
    }
}

/// Whether an indicator may block right now. `Err` names why it only monitors.
pub fn authorize_block(
    kind: IndicatorKind,
    provenance: Provenance,
    time: TimeTrust,
) -> Result<(), MonitorReason> {
    let Some(lifetime) = blocking_lifetime(kind, provenance.trusted_origin) else {
        return Ok(());
    };
    let TimeTrust::Proven { effective_now } = time else {
        return Err(MonitorReason::TimeUncertain);
    };
    let start = provenance
        .authorized_from
        .filter(|start| *start - effective_now <= Duration::minutes(START_SKEW_MINUTES))
        .ok_or(MonitorReason::StartUnknown)?;
    if effective_now - start < lifetime {
        Ok(())
    } else {
        Err(MonitorReason::Expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hours: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + Duration::hours(hours)
    }
    fn proven(hours: i64) -> TimeTrust {
        TimeTrust::Proven {
            effective_now: at(hours),
        }
    }
    fn from_start(trusted_origin: bool) -> Provenance {
        Provenance {
            trusted_origin,
            authorized_from: Some(at(0)),
        }
    }

    #[test]
    fn each_type_blocks_until_its_own_lifetime_ends() {
        for (kind, trusted, hours) in [
            (IndicatorKind::Address, false, 24),
            (IndicatorKind::Address, true, 24),
            (IndicatorKind::Domain, false, 7 * 24),
            (IndicatorKind::Domain, true, 7 * 24),
            (IndicatorKind::FileHash, false, 30 * 24),
        ] {
            let p = from_start(trusted);
            assert_eq!(authorize_block(kind, p, proven(hours - 1)), Ok(()));
            // The end itself is already expired.
            for later in [hours, hours + 1, hours * 100] {
                assert_eq!(
                    authorize_block(kind, p, proven(later)),
                    Err(MonitorReason::Expired),
                    "{kind:?} after {later} h"
                );
            }
        }
    }

    #[test]
    fn uncertain_time_never_authorizes_a_time_limited_block() {
        for (kind, trusted_origin) in [
            (IndicatorKind::Address, true),
            (IndicatorKind::Address, false),
            (IndicatorKind::Domain, true),
            (IndicatorKind::Domain, false),
            (IndicatorKind::FileHash, false),
        ] {
            for authorized_from in [None, Some(at(0)), Some(Utc::now())] {
                let p = Provenance {
                    trusted_origin,
                    authorized_from,
                };
                assert_eq!(
                    authorize_block(kind, p, TimeTrust::Uncertain),
                    Err(MonitorReason::TimeUncertain)
                );
            }
        }
    }

    #[test]
    fn a_trusted_hash_does_not_depend_on_time() {
        let p = Provenance {
            trusted_origin: true,
            authorized_from: None,
        };
        for time in [TimeTrust::Uncertain, proven(0), proven(1_000_000)] {
            assert_eq!(authorize_block(IndicatorKind::FileHash, p, time), Ok(()));
        }
    }

    #[test]
    fn a_missing_or_future_start_does_not_authorize() {
        let missing = Provenance::default();
        let future = from_start(false);
        for (p, time) in [(missing, proven(0)), (future, proven(-1))] {
            assert_eq!(
                authorize_block(IndicatorKind::Address, p, time),
                Err(MonitorReason::StartUnknown)
            );
        }
        // Skew within the tolerance is accepted.
        let skewed = TimeTrust::Proven {
            effective_now: at(0) - Duration::minutes(4),
        };
        assert_eq!(
            authorize_block(IndicatorKind::Address, future, skewed),
            Ok(())
        );
    }
}
