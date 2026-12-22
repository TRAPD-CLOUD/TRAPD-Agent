//! Trusted time lower bound (B-0041 D5).
//!
//! The bound is signed server time plus elapsed monotonic time. It is never
//! higher than true time: elapsed time is counted from the *receipt* of the
//! response, reduced by [`DRIFT_DIVISOR`] for a monotonic clock that runs
//! fast, and only within one boot. After a reboot the stored value stands
//! still. The monotonic source counts suspend (`CLOCK_BOOTTIME`,
//! `GetTickCount64`), so a suspended host does not fall behind.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use trapd_sig::policy_trust::RecoveryTime;

/// One part in this many of the elapsed time is not credited (0.1 %, ten times
/// the drift NTP tolerates).
const DRIFT_DIVISOR: u64 = 1000;
/// Wall and monotonic clock may drift apart by this much before time counts as
/// uncertain; same threshold as the clock-jump detection.
pub const JUMP_THRESHOLD_MS: i64 = 120_000;
/// How far the stored anchor may fall behind the one in memory.
const PERSIST_EVERY_MS: u64 = 10 * 60 * 1000;

/// What the clocks of this host say. Injected for tests.
pub trait Clock: Send {
    fn wall(&self) -> DateTime<Utc>;
    /// Monotonic milliseconds since boot, including suspend.
    fn boot_ms(&self) -> u64;
    fn boot_id(&self) -> Option<String>;
}

/// A lower bound and the moment it was true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeAnchor {
    /// Unix seconds.
    pub server_time: i64,
    pub boot_id: Option<String>,
    pub boot_ms: u64,
}

impl TimeAnchor {
    /// The bound now. Without the same known boot no elapsed time is credited.
    fn bound(&self, clock: &dyn Clock) -> i64 {
        let boot = clock.boot_id();
        if boot.is_none() || boot != self.boot_id {
            return self.server_time;
        }
        let elapsed = clock.boot_ms().saturating_sub(self.boot_ms);
        let credited = (elapsed - elapsed.div_ceil(DRIFT_DIVISOR)) / 1000;
        self.server_time
            .saturating_add(i64::try_from(credited).unwrap_or(0))
    }
}

/// The last signed response of this process, while it counts as fresh.
#[derive(Debug, Clone, Copy)]
struct Fresh {
    server_time: i64,
    /// Wall minus monotonic clock at receipt.
    offset_ms: i64,
}

/// Time as the decisions see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TimeView {
    /// `max(wall clock, lower bound)`, Unix seconds.
    pub effective: i64,
    pub lower_bound: Option<i64>,
    /// Server time of the current fresh response; `None` = time uncertain.
    pub fresh_signed: Option<i64>,
}

impl TimeView {
    pub fn effective_at(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.effective, 0).unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    /// A signed time strictly newer than `issued_at`.
    pub fn proves_newer_than(&self, issued_at: i64) -> bool {
        self.fresh_signed.is_some_and(|t| t > issued_at)
    }
}

impl From<TimeView> for RecoveryTime {
    fn from(t: TimeView) -> Self {
        RecoveryTime {
            effective: t.effective,
            lower_bound: t.lower_bound,
            fresh_signed: t.fresh_signed,
        }
    }
}

/// In-memory part of the time state. Freshness is deliberately not persisted:
/// after a restart, reboot or restore time is uncertain until a new response.
#[derive(Debug, Default)]
pub struct TimeState {
    challenge: Option<String>,
    fresh: Option<Fresh>,
    anchor: Option<TimeAnchor>,
}

fn offset_ms(clock: &dyn Clock) -> i64 {
    clock.wall().timestamp_millis() - i64::try_from(clock.boot_ms()).unwrap_or(i64::MAX)
}

impl TimeState {
    pub fn new(stored: Option<TimeAnchor>) -> Self {
        Self {
            anchor: stored,
            ..Self::default()
        }
    }

    /// A new nonce; an unanswered older one becomes invalid.
    pub fn new_challenge(&mut self) -> String {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        self.challenge = Some(nonce.clone());
        nonce
    }

    /// The outstanding nonce, which is spent by asking for it.
    pub fn take_challenge(&mut self) -> Option<String> {
        self.challenge.take()
    }

    pub fn view(&mut self, clock: &dyn Clock) -> TimeView {
        if let Some(fresh) = self.fresh {
            let moved = offset_ms(clock).saturating_sub(fresh.offset_ms);
            if moved.saturating_abs() > JUMP_THRESHOLD_MS {
                self.fresh = None;
            }
        }
        let lower_bound = self.anchor.as_ref().map(|a| a.bound(clock));
        let wall = clock.wall().timestamp();
        TimeView {
            effective: lower_bound.map_or(wall, |b| b.max(wall)),
            lower_bound,
            fresh_signed: self.fresh.map(|f| f.server_time),
        }
    }

    /// The anchor a verified response leads to. It never lowers the bound.
    pub fn anchor_for(&self, server_time: i64, clock: &dyn Clock) -> TimeAnchor {
        let known = self.anchor.as_ref().map(|a| a.bound(clock));
        TimeAnchor {
            server_time: known.map_or(server_time, |k| k.max(server_time)),
            boot_id: clock.boot_id(),
            boot_ms: clock.boot_ms(),
        }
    }

    /// Whether `next` has to reach the disk now. Within one boot a stale
    /// anchor only makes the bound after a reboot a little lower.
    pub fn must_persist(stored: Option<&TimeAnchor>, next: &TimeAnchor) -> bool {
        stored.is_none_or(|s| {
            s.boot_id != next.boot_id
                || s.boot_id.is_none()
                || next.boot_ms.saturating_sub(s.boot_ms) >= PERSIST_EVERY_MS
                || next.boot_ms < s.boot_ms
        })
    }

    pub fn adopt(&mut self, anchor: TimeAnchor, server_time: i64, clock: &dyn Clock) {
        self.anchor = Some(anchor);
        self.fresh = Some(Fresh {
            server_time,
            offset_ms: offset_ms(clock),
        });
    }

    pub fn anchor(&self) -> Option<&TimeAnchor> {
        self.anchor.as_ref()
    }
}
