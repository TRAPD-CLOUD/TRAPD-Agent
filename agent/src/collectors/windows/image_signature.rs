//! Hash and signature verdict of a started image.

use std::collections::HashMap;
use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::collectors::etw_map::signature_is_checked;
use crate::inventory::windows_drivers::embedded_signature_valid_of;
use crate::telemetry::image_hash::{hash_image, stream_sha256, HashOutcome, MAX_IMAGE_HASH_BYTES};

pub(super) const VALID: &str = "valid_embedded";
pub(super) const UNVERIFIED: &str = "unverified";

/// Bound on remembered verdicts; the memory is reset when it is full.
const MAX_VERDICTS: usize = 1024;

fn verdicts() -> &'static Mutex<HashMap<String, &'static str>> {
    static VERDICTS: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    VERDICTS.get_or_init(Mutex::default)
}

/// Hash the image and, outside the system and program folders, verify its
/// embedded signature. Blocking.
pub(super) fn hash_and_signature(path: &Path) -> (HashOutcome, Option<&'static str>) {
    let hash = hash_image(path);
    let signature = match hash.digest() {
        Some(digest) if signature_is_checked(&path.to_string_lossy()) => verdict(path, digest),
        // Without a digest a verdict would not say which file it is about.
        _ => None,
    };
    (hash, signature)
}

fn verdict(path: &Path, digest: &str) -> Option<&'static str> {
    if let Ok(known) = verdicts().lock() {
        if let Some(verdict) = known.get(digest) {
            return Some(verdict);
        }
    }
    let verdict = verify(path, digest)?;
    if let Ok(mut known) = verdicts().lock() {
        if known.len() >= MAX_VERDICTS {
            crate::telemetry::metrics::metrics().state_capacity_dropped(known.len() as u64);
            known.clear();
        }
        known.insert(digest.to_owned(), verdict);
    }
    Some(verdict)
}

/// The path can name another file by now: a running image can be renamed and a
/// signed one put in its place. The signature is therefore verified on an open
/// handle and counts only if the bytes behind that handle have `digest`. The
/// handle shares everything, so it never blocks a program that replaces itself.
fn verify(path: &Path, digest: &str) -> Option<&'static str> {
    let mut file = std::fs::File::open(path).ok()?;
    let valid = embedded_signature_valid_of(path, Some(&file));
    file.seek(SeekFrom::Start(0)).ok()?;
    let verified = stream_sha256(&file, MAX_IMAGE_HASH_BYTES).ok()??;
    (verified == digest).then_some(if valid { VALID } else { UNVERIFIED })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsigned_image_in_a_user_folder_is_unverified() {
        let path = std::env::temp_dir().join(format!("trapd-unsigned-{}.exe", std::process::id()));
        std::fs::write(&path, b"MZ not a signed program").unwrap();
        let (hash, signature) = hash_and_signature(&path);
        assert!(hash.digest().is_some());
        assert_eq!(signature, Some(UNVERIFIED));
        // Another file under the same path: the digest no longer fits.
        std::fs::write(&path, b"MZ another program").unwrap();
        assert_eq!(verify(&path, hash.digest().unwrap()), None);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn system_images_are_not_checked() {
        let path = std::env::var("SystemRoot").unwrap() + r"\System32\cmd.exe";
        let (hash, signature) = hash_and_signature(Path::new(&path));
        assert!(hash.digest().is_some());
        assert_eq!(signature, None);
    }
}
