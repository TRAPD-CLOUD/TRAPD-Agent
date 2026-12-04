use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::{Error, VerifierPolicy};

/// Persistence for the highest policy epoch ever accepted. The agent supplies
/// the storage (a file in its private state dir); tests use
/// [`MemoryEpochStore`].
pub trait EpochStore {
    /// Highest accepted epoch, `0` if none was ever stored.
    fn load(&self) -> io::Result<u64>;
    /// Durably record `epoch` (only ever called with a higher value).
    fn store(&self, epoch: u64) -> io::Result<()>;
}

/// Accept `policy` only if its epoch is not below the persisted one, and
/// persist a higher epoch **before** the policy is used. Fails closed: if the
/// store cannot be read or written, the policy is refused.
pub fn admit_policy(store: &dyn EpochStore, policy: &VerifierPolicy) -> Result<(), Error> {
    let current = store.load().map_err(|e| Error::EpochStore(e.to_string()))?;
    if policy.epoch < current {
        return Err(Error::EpochDowngrade {
            offered: policy.epoch,
            current,
        });
    }
    if policy.epoch > current {
        store
            .store(policy.epoch)
            .map_err(|e| Error::EpochStore(e.to_string()))?;
    }
    Ok(())
}

/// In-memory store (tests, short-lived tools).
#[derive(Debug, Default)]
pub struct MemoryEpochStore(Mutex<u64>);

impl MemoryEpochStore {
    pub fn new(epoch: u64) -> Self {
        MemoryEpochStore(Mutex::new(epoch))
    }
}

impl EpochStore for MemoryEpochStore {
    fn load(&self) -> io::Result<u64> {
        Ok(*self.0.lock().unwrap_or_else(|p| p.into_inner()))
    }
    fn store(&self, epoch: u64) -> io::Result<()> {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = epoch;
        Ok(())
    }
}

/// File-backed store: one decimal number, replaced atomically
/// (write temp, fsync, rename). A missing file means epoch 0; a present but
/// unparsable file is an error (fail closed, never silently back to 0).
#[derive(Debug, Clone)]
pub struct FileEpochStore {
    path: PathBuf,
}

impl FileEpochStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileEpochStore { path: path.into() }
    }
}

impl EpochStore for FileEpochStore {
    fn load(&self) -> io::Result<u64> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => s
                .trim()
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "corrupt epoch file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    fn store(&self, epoch: u64) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            writeln!(f, "{epoch}")?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            // Best effort: make the rename durable on filesystems that need it.
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}
