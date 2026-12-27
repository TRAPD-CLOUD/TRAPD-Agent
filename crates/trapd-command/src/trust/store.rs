//! Durable home of the trust records: one file per agent identity in the
//! protected directory, replaced atomically (temp file, fsync, rename, fsync
//! of the directory).

use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use trapd_platform::paths::{bounded_regular_bytes, write_atomic};
use trapd_sig::{RootSet, SignedEnvelope};

use super::control_keys::{self, ControlKeys};
use super::record::{Consumed, ConsumedKind, ConsumedState, LegacyConfig, TrustRecord};
use crate::commands::NonceRecord;

const PREFIX: &str = "policy-trust-";
const LOCK_FILE: &str = "policy-trust.lock";
/// A config is at most 4 MiB; escaping can at most double what surrounds it.
const MAX_RECORD_BYTES: u64 = 12 * 1024 * 1024;
const MAX_LEGACY_BYTES: u64 = 8 * 1024 * 1024;
/// Records of former identities are kept, so that pairing back and forth never
/// resets one. The number is bounded because the agent chooses its identity.
const MAX_IDENTITIES: usize = 16;

/// The replay state of agents before the trust record, read exactly once.
#[derive(Debug, Clone)]
pub struct LegacyFiles {
    pub config_issued_at: PathBuf,
    pub command_nonces: PathBuf,
}

/// Names the files of `agent_id`; hashed because the id is input.
pub(super) fn identity_hash(agent_id: &str) -> String {
    let digest = Sha256::digest(agent_id.as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn file_name(agent_id: &str) -> String {
    format!("{PREFIX}{}.json", identity_hash(agent_id))
}

pub fn record_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(file_name(agent_id))
}

/// Read-only access, also for the unprivileged reader: `Ok(None)` only when no
/// record exists. Everything else that is not a valid record is an error.
pub fn read(dir: &Path, agent_id: &str) -> Result<Option<TrustRecord>> {
    match bounded_regular_bytes(&record_path(dir, agent_id), MAX_RECORD_BYTES) {
        Ok(bytes) => TrustRecord::decode(&bytes, agent_id).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("cannot read the trust record"),
    }
}

/// Number of identities with a record in `dir`.
pub fn identities(dir: &Path) -> Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).context("cannot list the trust directory"),
    };
    let mut n = 0;
    for entry in entries {
        let name = entry
            .context("cannot list the trust directory")?
            .file_name();
        let name = name.to_string_lossy();
        n += usize::from(name.starts_with(PREFIX) && name.ends_with(".json"));
    }
    Ok(n)
}

/// Durably replaces a file as a whole. Returns only once the new content is on
/// disk; on an error either the old or the new content is there, never a mix.
pub type Replace = fn(&Path, &[u8]) -> Result<()>;

fn replace_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes, 0o600)
}

/// Exclusive writer of the trust directory.
pub struct RecordStore {
    dir: PathBuf,
    /// The one operating system primitive a commit depends on; replaced by
    /// tests to fail like Windows does.
    pub(super) replace: Replace,
    /// Held for the lifetime of the store: a second writer would decide on a
    /// stale copy and could confirm the same nonce twice.
    _lock: std::fs::File,
}

impl RecordStore {
    /// `dir` must exist and be private to the caller.
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))
            .context("cannot open the trust record lock")?;
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("another process owns the trust record"))?;
        // Temp files of a writer that was killed before its rename.
        for entry in std::fs::read_dir(dir).context("cannot list the trust directory")? {
            let entry = entry.context("cannot list the trust directory")?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if [PREFIX, control_keys::PREFIX]
                .iter()
                .any(|p| name.starts_with(&format!(".{p}")))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            replace: replace_private,
            _lock: lock,
        })
    }

    /// The record of `agent_id`, created (and committed) if there is none.
    /// The replay state of older agents is copied only into the very first
    /// record of this host; afterwards those files mean nothing.
    pub fn load_or_create(&self, agent_id: &str, legacy: &LegacyFiles) -> Result<TrustRecord> {
        ensure!(
            !agent_id.is_empty() && agent_id.len() <= 128,
            "invalid agent id"
        );
        if let Some(record) = read(&self.dir, agent_id)? {
            return Ok(record);
        }
        let known = identities(&self.dir)?;
        if known >= MAX_IDENTITIES {
            bail!("too many agent identities on this host");
        }
        let mut record = TrustRecord::new(agent_id);
        if known == 0 {
            record.legacy = legacy_config(&legacy.config_issued_at)?;
            record.consumed = legacy_nonces(&legacy.command_nonces)?;
        }
        self.commit(&record)?;
        Ok(record)
    }

    /// Returns only after the record is durable.
    pub fn commit(&self, record: &TrustRecord) -> Result<()> {
        let bytes = serde_json::to_vec(record)?;
        ensure!(
            bytes.len() as u64 <= MAX_RECORD_BYTES,
            "trust record exceeds its size limit"
        );
        (self.replace)(&record_path(&self.dir, &record.agent_id), &bytes)
            .context("cannot commit the trust record")
    }

    pub fn control_keys(&self, agent_id: &str, root: Option<&RootSet>) -> control_keys::Stored {
        control_keys::load(&self.dir, agent_id, root)
    }

    /// Make a verified and admitted delegation durable, then its floor. If only
    /// the first write happens, the new delegation is in force and the floor
    /// follows with the next delivery.
    pub fn commit_control_keys(
        &self,
        agent_id: &str,
        delegation: &SignedEnvelope,
        keys: &ControlKeys,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(delegation)?;
        ensure!(
            bytes.len() <= control_keys::MAX_BYTES,
            "control key delegation exceeds its size limit"
        );
        (self.replace)(&control_keys::delegation_path(&self.dir, agent_id), &bytes)
            .context("cannot commit the control key delegation")?;
        self.commit_control_floor(agent_id, keys)
    }

    /// No-op when it is up to date.
    pub fn commit_control_floor(&self, agent_id: &str, keys: &ControlKeys) -> Result<()> {
        if control_keys::floor_is_current(&self.dir, agent_id, keys) {
            return Ok(());
        }
        (self.replace)(
            &control_keys::floor_path(&self.dir, agent_id),
            &serde_json::to_vec(keys.floor())?,
        )
        .context("cannot commit the control key floor")
    }
}

fn legacy_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match bounded_regular_bytes(path, MAX_LEGACY_BYTES) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("cannot read the previous replay state"),
    }
}

fn legacy_config(path: &Path) -> Result<Option<LegacyConfig>> {
    // Lenient about unknown fields, like the reader it replaces.
    #[derive(Deserialize)]
    struct Old {
        issued_at: DateTime<Utc>,
        #[serde(default)]
        config: Option<Value>,
    }
    let Some(bytes) = legacy_bytes(path)? else {
        return Ok(None);
    };
    let old: Old =
        serde_json::from_slice(&bytes).context("previous config replay state is corrupt")?;
    Ok(Some(LegacyConfig {
        issued_at: old.issued_at,
        config: old.config,
    }))
}

fn legacy_nonces(path: &Path) -> Result<Vec<Consumed>> {
    let Some(bytes) = legacy_bytes(path)? else {
        return Ok(Vec::new());
    };
    let old: Vec<NonceRecord> =
        serde_json::from_slice(&bytes).context("previous command replay state is corrupt")?;
    Ok(old
        .into_iter()
        .map(|n| Consumed {
            kind: ConsumedKind::Command,
            nonce: n.nonce.simple().to_string(),
            action_id: n.command_id,
            action: None,
            expires_at: n.expires_at.timestamp(),
            // Their outcome is the result outbox's business, as before.
            state: ConsumedState::Finished,
        })
        .collect())
}
