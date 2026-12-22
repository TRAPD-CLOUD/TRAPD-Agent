//! Durable record of the firewall drops the IoC policy installed.
//!
//! Firewall rules outlive the agent process, the policy that caused them and
//! the time an indicator may block. Without a record of which drops came from
//! a rule match, an outdated one could not be told apart from a block an
//! operator ordered, and would stay for good. An entry is written before its
//! drop is installed, so a crash in between leaves a record too many, never a
//! drop nobody knows about.
//!
//! Versions before this record left none. Until a family is marked as
//! checked, its blocks of unknown origin still have to be dealt with once (see
//! `engine::ioc_blocks`). The mark is per address family because iptables may
//! be unable to read one of them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;

/// Upper bound of the record file read at start.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

pub fn path() -> PathBuf {
    crate::paths::state_dir().join("ioc_blocks.json")
}

/// One installed drop with what it was matched on, so the match can be
/// repeated against the current policy and time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocBlock {
    pub addr: IpAddr,
    pub rule_id: String,
    /// Destination port of the flow; none for inbound flows and DNS answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Queried name when a DNS answer caused the drop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qname: Option<String>,
    pub installed_at: DateTime<Utc>,
    /// The rule was an indicator, not a policy rule such as a port.
    #[serde(default)]
    pub indicator: bool,
    /// The rule came with a signed `update_policy`, not from the local file.
    #[serde(default)]
    pub signed_policy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    legacy_checked_ipv4: bool,
    legacy_checked_ipv6: bool,
    /// Blocks of unknown origin found by that check and not lifted yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    legacy: Vec<IpAddr>,
    blocks: Vec<IocBlock>,
}

impl State {
    /// Nothing recorded and nothing left to look for.
    fn checked() -> Self {
        Self {
            legacy_checked_ipv4: true,
            legacy_checked_ipv6: true,
            ..Self::default()
        }
    }
}

/// Pause after a failed lift: doubles from one minute up to an hour.
const RETRY_FIRST: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(60 * 60);

pub struct IocBlocks {
    /// `None` keeps the record in memory (tests).
    path: Option<PathBuf>,
    state: State,
    /// Why the record was lost, until it was reported, and whether a copy of
    /// it was kept.
    damage: Option<(String, bool)>,
    /// Lifts that failed: how often, and when to try again.
    failures: HashMap<IpAddr, (u32, Instant)>,
}

impl IocBlocks {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: State::checked(),
            damage: None,
            failures: HashMap::new(),
        }
    }

    /// Only a missing record means that a version without it ran before. A
    /// damaged one tells nothing about the origin of installed blocks: lifting
    /// them could remove an operator's, so all of them stay and the caller
    /// reports it (see [`Self::take_damage`]).
    pub fn load(path: &Path) -> Self {
        let mut damage = None;
        let mut state = State::default();
        match crate::paths::bounded_regular_bytes(path, MAX_FILE_BYTES) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(read) => state = read,
                Err(error) => {
                    let copy = path.with_extension("json.damaged");
                    let copied = crate::paths::write_atomic(&copy, &bytes, 0o600);
                    if let Err(error) = &copied {
                        warn!(%error, "could not keep a copy of the damaged IoC block record");
                    }
                    damage = Some((format!("damaged: {error}"), copied.is_ok()));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => damage = Some((format!("unreadable: {error}"), false)),
        }
        if damage.is_some() {
            state = State::checked();
        }
        Self {
            path: Some(path.to_path_buf()),
            state,
            damage,
            failures: HashMap::new(),
        }
    }

    /// Why the record was lost at start. Returned once; a record that was
    /// copied is then replaced, so the next start does not find it again.
    pub fn take_damage(&mut self) -> Option<String> {
        let (why, copied) = self.damage.take()?;
        if copied {
            if let Err(error) = self.save() {
                warn!(%error, "could not replace the damaged IoC block record");
            }
        }
        Some(why)
    }

    pub fn list(&self) -> &[IocBlock] {
        &self.state.blocks
    }

    /// Whether blocks from before this record were looked up, (IPv4, IPv6).
    pub fn legacy_checked(&self) -> (bool, bool) {
        (
            self.state.legacy_checked_ipv4,
            self.state.legacy_checked_ipv6,
        )
    }

    /// Blocks from before this record that still have to be lifted.
    pub fn legacy(&self) -> &[IpAddr] {
        &self.state.legacy
    }

    /// Record a drop before it is installed. On failure nothing is recorded and
    /// the caller must not install it.
    pub fn record(&mut self, block: IocBlock) -> Result<()> {
        self.change(|state| {
            state.blocks.retain(|b| b.addr != block.addr);
            state.blocks.push(block);
        })
    }

    /// Forget a drop that is gone or now belongs to an operator command.
    pub fn forget(&mut self, addr: IpAddr) {
        self.failures.remove(&addr);
        let state = &mut self.state;
        let before = state.blocks.len() + state.legacy.len();
        state.blocks.retain(|b| b.addr != addr);
        state.legacy.retain(|a| *a != addr);
        if state.blocks.len() + state.legacy.len() != before {
            if let Err(error) = self.save() {
                warn!(%error, %addr, "could not update the IoC block record");
            }
        }
    }

    /// Complete the check for blocks from before this record: `found` are the
    /// ones to lift. Blocks that appear later are not among them, whatever
    /// happens to the lifts.
    pub fn set_legacy(&mut self, checked: (bool, bool), found: Vec<IpAddr>) -> Result<()> {
        self.change(|state| {
            (state.legacy_checked_ipv4, state.legacy_checked_ipv6) = checked;
            state.legacy.extend(found);
        })
    }

    /// Whether a lift of `addr` may be tried now.
    pub fn lift_due(&self, addr: IpAddr, now: Instant) -> bool {
        self.failures
            .get(&addr)
            .is_none_or(|(_, retry_at)| now >= *retry_at)
    }

    /// Note a failed lift; true for the first failure of `addr`.
    pub fn lift_failed(&mut self, addr: IpAddr, now: Instant) -> bool {
        let (failures, retry_at) = self.failures.entry(addr).or_insert((0, now));
        let pause = RETRY_FIRST.saturating_mul(1 << (*failures).min(6));
        *retry_at = now + pause.min(RETRY_MAX);
        *failures += 1;
        *failures == 1
    }

    /// Apply a change only if it can be stored.
    fn change(&mut self, apply: impl FnOnce(&mut State)) -> Result<()> {
        let before = self.state.clone();
        apply(&mut self.state);
        let saved = self.save();
        if saved.is_err() {
            self.state = before;
        }
        saved
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        crate::paths::write_atomic(path, &serde_json::to_vec(&self.state)?, 0o600)
            .context("write the IoC block record")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(addr: &str) -> IocBlock {
        IocBlock {
            addr: addr.parse().unwrap(),
            rule_id: "r".into(),
            port: Some(443),
            qname: None,
            installed_at: Utc::now(),
            indicator: true,
            signed_policy: true,
        }
    }

    #[test]
    fn records_survive_a_restart_and_only_a_missing_file_is_unchecked() {
        let dir = tempfile_dir();
        let path = dir.join("ioc_blocks.json");
        let mut blocks = IocBlocks::load(&path);
        assert_eq!(blocks.legacy_checked(), (false, false));
        blocks
            .set_legacy((true, false), vec!["203.0.113.9".parse().unwrap()])
            .unwrap();
        assert_eq!(blocks.take_damage(), None);
        blocks.record(block("203.0.113.7")).unwrap();
        blocks.record(block("203.0.113.8")).unwrap();
        blocks.forget("203.0.113.7".parse().unwrap());

        let again = IocBlocks::load(&path);
        assert_eq!(again.legacy_checked(), (true, false));
        assert_eq!(again.list(), blocks.list());
        assert_eq!(again.list().len(), 1);
        assert_eq!(again.legacy(), blocks.legacy());

        // `{}` is valid JSON, but not a record this agent wrote.
        for content in ["{broken", "", "{}"] {
            std::fs::write(&path, content).unwrap();
            // A crash before the report must not turn this into a first start.
            drop(IocBlocks::load(&path));
            let mut damaged = IocBlocks::load(&path);
            assert_eq!(damaged.legacy_checked(), (true, true), "{content}");
            assert!(damaged.list().is_empty() && damaged.legacy().is_empty());
            assert!(damaged.take_damage().is_some());
            assert!(damaged.take_damage().is_none(), "reported once");
            let copy = std::fs::read_to_string(dir.join("ioc_blocks.json.damaged"));
            assert_eq!(copy.unwrap(), content);
        }
        let mut repaired = IocBlocks::load(&path);
        assert_eq!(repaired.take_damage(), None);
        assert_eq!(repaired.legacy_checked(), (true, true));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unwritable_record_refuses_the_block() {
        let dir = tempfile_dir();
        // A directory in place of the file cannot be replaced by a file.
        let path = dir.join("ioc_blocks.json");
        std::fs::create_dir_all(path.join("x")).unwrap();
        let mut blocks = IocBlocks::load(&path);
        assert!(blocks.record(block("203.0.113.7")).is_err());
        assert!(blocks.list().is_empty());
        assert!(blocks.take_damage().unwrap().contains("unreadable"));

        // Without a stored list of found blocks the check is not complete.
        let mut blocks = IocBlocks {
            state: State::default(),
            ..blocks
        };
        let found = vec!["203.0.113.7".parse().unwrap()];
        assert!(blocks.set_legacy((true, true), found).is_err());
        assert_eq!(blocks.legacy_checked(), (false, false));
        assert!(blocks.legacy().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failing_lift_is_retried_less_and_less_often() {
        let addr = "203.0.113.7".parse().unwrap();
        let mut blocks = IocBlocks::in_memory();
        let mut now = Instant::now();
        assert!(blocks.lift_due(addr, now));
        assert!(blocks.lift_failed(addr, now), "first failure is reported");
        for minutes in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
            let pause = Duration::from_secs(minutes * 60);
            assert!(!blocks.lift_due(addr, now + pause - Duration::from_secs(1)));
            now += pause;
            assert!(blocks.lift_due(addr, now), "{minutes} min");
            assert!(!blocks.lift_failed(addr, now));
        }
        blocks.forget(addr);
        assert!(blocks.lift_due(addr, now));
    }

    fn tempfile_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("trapd-ioc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
