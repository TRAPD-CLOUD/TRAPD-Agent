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
        // A fresh name opened with `create_new` (O_EXCL): it never follows a
        // planted symlink and two concurrent writers never share a temp file.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{}.{seq}.tmp", std::process::id()));
        let tmp = self.path.with_file_name(name);
        let written = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            writeln!(f, "{epoch}")?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        if let Some(dir) = self.path.parent() {
            // Best effort: make the rename durable on filesystems that need it.
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod file_store_tests {
    use super::*;

    #[test]
    fn store_roundtrips_and_leaves_no_temp_files() {
        let dir = std::env::temp_dir().join(format!("trapd_epoch_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = FileEpochStore::new(dir.join("epoch"));
        assert_eq!(store.load().unwrap(), 0);
        store.store(7).unwrap();
        store.store(9).unwrap();
        assert_eq!(store.load().unwrap(), 9);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_never_writes_through_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("trapd_epoch_ln_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep").unwrap();
        // The old code wrote to the predictable `<path>.tmp`.
        std::os::unix::fs::symlink(&victim, dir.join("epoch.tmp")).unwrap();
        FileEpochStore::new(dir.join("epoch")).store(3).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
