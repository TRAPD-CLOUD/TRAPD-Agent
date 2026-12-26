//! The pin of this installation's own root (B-0020 §2, §8 "local path").
//!
//! It is the trust anchor of recovery and of delegated control keys, unrelated
//! to the vendor's root, which signs releases. An administrator or a package places the public root set as
//! `installation-root.json` in the root-owned release key directory. The helper
//! copies it into the trust directory at first use; from then on only the copy
//! counts, so a later file cannot replace the root. Both directories are
//! read-only for the agent. No root is ever taken from a message.
//!
//! Not built, because its ceremony does not exist yet: introduction over the
//! config channel, replacement with the root recovery key (B-0020 §1a).

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use trapd_sig::RootSet;

const FILE: &str = "installation-root.json";
const MAX_BYTES: u64 = 64 * 1024;

pub fn pinned(trust_dir: &Path, release_dir: &Path) -> Result<Option<RootSet>> {
    let pin = trust_dir.join(FILE);
    if let Some(bytes) = read_protected(&pin)? {
        return parse(&bytes).map(Some);
    }
    let Some(bytes) = read_protected(&release_dir.join(FILE))? else {
        return Ok(None);
    };
    let root = parse(&bytes)?;
    crate::paths::write_atomic(&pin, &bytes, 0o600).context("cannot pin the installation root")?;
    tracing::info!(key_ids = ?root.key_ids(), "installation root pinned");
    Ok(Some(root))
}

/// The root that is already pinned. For readers that cannot or must not pin one.
pub fn stored(trust_dir: &Path) -> Result<Option<RootSet>> {
    read_protected(&trust_dir.join(FILE))?
        .map(|bytes| parse(&bytes))
        .transpose()
}

fn parse(bytes: &[u8]) -> Result<RootSet> {
    let root = RootSet::from_json(bytes)
        .map_err(|e| anyhow::anyhow!("the installation root is invalid: {e}"))?;
    ensure!(!root.is_empty(), "the installation root names no key");
    let vendor = crate::update::trust_state::vendor_root_key_ids()?;
    ensure!(
        !root.key_ids().iter().any(|id| vendor.contains(id)),
        "the vendor's release root cannot be an installation root"
    );
    Ok(root)
}

/// A regular file that only root can change, in a directory of the same kind.
fn read_protected(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match crate::paths::open_bounded_regular(path, MAX_BYTES) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("cannot read the installation root"),
    };
    let owner = nix::unistd::geteuid().as_raw();
    let dir = path.parent().context("installation root path")?;
    for meta in [file.metadata()?, std::fs::symlink_metadata(dir)?] {
        ensure!(
            meta.uid() == owner && meta.mode() & 0o022 == 0,
            "the installation root is not protected: it and its directory must \
             belong to root and be writable by nobody else"
        );
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use trapd_sig::{Ed25519Signer, PartSigner, SlhDsaSigner};

    use super::*;

    struct Dirs(PathBuf);

    impl Dirs {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("trapd-root-{}", uuid::Uuid::new_v4()));
            for d in ["trust", "release"] {
                std::fs::create_dir_all(root.join(d)).unwrap();
                mode(&root.join(d), 0o755);
            }
            Self(root)
        }
        fn offer(&self, json: &str) {
            let path = self.0.join("release").join(FILE);
            std::fs::write(&path, json).unwrap();
            mode(&path, 0o644);
        }
        fn pinned(&self) -> Result<Option<RootSet>> {
            pinned(&self.0.join("trust"), &self.0.join("release"))
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn root(seed: u8) -> RootSet {
        let s = [seed; 24];
        let parts: [Box<dyn PartSigner>; 2] = [
            Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
            Box::new(Ed25519Signer::from_seed(&[seed; 32])),
        ];
        RootSet::from_keys(vec![parts
            .iter()
            .map(|p| (p.alg(), p.public_key()))
            .collect()])
        .unwrap()
    }

    #[test]
    fn the_first_root_stays_whatever_is_offered_later() {
        let dirs = Dirs::new();
        assert!(dirs.pinned().unwrap().is_none(), "nothing pinned");
        dirs.offer(&root(1).to_json());
        let trust = dirs.0.join("trust");
        assert!(stored(&trust).unwrap().is_none(), "an offer is not a pin");
        assert_eq!(dirs.pinned().unwrap().unwrap().key_ids(), root(1).key_ids());
        dirs.offer(&root(2).to_json());
        assert_eq!(dirs.pinned().unwrap().unwrap().key_ids(), root(1).key_ids());
        assert_eq!(
            stored(&trust).unwrap().unwrap().key_ids(),
            root(1).key_ids()
        );
        // A damaged pin is an error, never a reason to pin again.
        std::fs::write(dirs.0.join("trust").join(FILE), "{").unwrap();
        assert!(dirs.pinned().is_err());
    }

    #[test]
    fn an_unprotected_empty_or_linked_root_is_refused() {
        let dirs = Dirs::new();
        let file = dirs.0.join("release").join(FILE);
        dirs.offer(r#"{"format":"trapd/root-set/v1","keys":[]}"#);
        assert!(dirs.pinned().is_err());
        dirs.offer(&root(1).to_json());
        mode(&file, 0o664);
        assert!(dirs.pinned().is_err());
        mode(&file, 0o644);
        mode(&dirs.0.join("release"), 0o777);
        assert!(dirs.pinned().is_err());
        mode(&dirs.0.join("release"), 0o755);
        std::fs::rename(&file, dirs.0.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(dirs.0.join("elsewhere"), &file).unwrap();
        assert!(dirs.pinned().is_err());
        assert!(!dirs.0.join("trust").join(FILE).exists());
    }
}
