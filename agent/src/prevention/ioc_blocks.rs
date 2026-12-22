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

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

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
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    legacy_checked_ipv4: bool,
    #[serde(default)]
    legacy_checked_ipv6: bool,
    #[serde(default)]
    blocks: Vec<IocBlock>,
}

pub struct IocBlocks {
    /// `None` keeps the record in memory (tests).
    path: Option<PathBuf>,
    state: State,
    /// Addresses whose lift already failed and was reported.
    reported_failures: HashSet<IpAddr>,
}

impl IocBlocks {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: State {
                legacy_checked_ipv4: true,
                legacy_checked_ipv6: true,
                blocks: Vec::new(),
            },
            reported_failures: HashSet::new(),
        }
    }

    /// A missing or unreadable record means the origin of installed blocks is
    /// unknown, exactly as after an update from a version without it.
    pub fn load(path: &Path) -> Self {
        let state = match crate::paths::bounded_regular_bytes(path, MAX_FILE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                warn!(%error, "IoC block record is damaged; treating installed blocks as unrecorded");
                State::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(error) => {
                warn!(%error, "IoC block record is unreadable; treating installed blocks as unrecorded");
                State::default()
            }
        };
        Self {
            path: Some(path.to_path_buf()),
            state,
            reported_failures: HashSet::new(),
        }
    }

    pub fn list(&self) -> &[IocBlock] {
        &self.state.blocks
    }

    /// Whether blocks from before this record were dealt with, (IPv4, IPv6).
    pub fn legacy_checked(&self) -> (bool, bool) {
        (
            self.state.legacy_checked_ipv4,
            self.state.legacy_checked_ipv6,
        )
    }

    /// Record a drop before it is installed. On failure nothing is recorded and
    /// the caller must not install it.
    pub fn record(&mut self, block: IocBlock) -> Result<()> {
        self.state.blocks.retain(|b| b.addr != block.addr);
        self.state.blocks.push(block);
        let saved = self.save();
        if saved.is_err() {
            self.state.blocks.pop();
        }
        saved
    }

    /// Forget a drop that is gone or now belongs to an operator command.
    pub fn forget(&mut self, addr: IpAddr) {
        self.reported_failures.remove(&addr);
        let before = self.state.blocks.len();
        self.state.blocks.retain(|b| b.addr != addr);
        if self.state.blocks.len() != before {
            if let Err(error) = self.save() {
                warn!(%error, %addr, "could not update the IoC block record");
            }
        }
    }

    pub fn set_legacy_checked(&mut self, (ipv4, ipv6): (bool, bool)) -> Result<()> {
        let before = self.legacy_checked();
        (
            self.state.legacy_checked_ipv4,
            self.state.legacy_checked_ipv6,
        ) = (ipv4, ipv6);
        let saved = self.save();
        if saved.is_err() {
            (
                self.state.legacy_checked_ipv4,
                self.state.legacy_checked_ipv6,
            ) = before;
        }
        saved
    }

    /// Whether this is the first failure to lift the block of `addr`.
    pub fn first_failure(&mut self, addr: IpAddr) -> bool {
        self.reported_failures.insert(addr)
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
        }
    }

    #[test]
    fn records_survive_a_restart_and_a_missing_or_damaged_file_is_unchecked() {
        let dir = tempfile_dir();
        let path = dir.join("ioc_blocks.json");
        let mut blocks = IocBlocks::load(&path);
        assert_eq!(blocks.legacy_checked(), (false, false));
        blocks.set_legacy_checked((true, false)).unwrap();
        blocks.record(block("203.0.113.7")).unwrap();
        blocks.record(block("203.0.113.8")).unwrap();
        blocks.forget("203.0.113.7".parse().unwrap());

        let again = IocBlocks::load(&path);
        assert_eq!(again.legacy_checked(), (true, false));
        assert_eq!(again.list(), blocks.list());
        assert_eq!(again.list().len(), 1);

        std::fs::write(&path, b"{broken").unwrap();
        let damaged = IocBlocks::load(&path);
        assert_eq!(damaged.legacy_checked(), (false, false));
        assert!(damaged.list().is_empty());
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
        assert!(blocks.set_legacy_checked((true, true)).is_err());
        assert_eq!(blocks.legacy_checked(), (false, false));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn tempfile_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("trapd-ioc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
