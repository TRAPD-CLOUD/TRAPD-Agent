//! The program a process runs, read for a decision about that process.

use super::local_prevention::{Image, ProcessTarget};

/// Path and SHA-256 of the program `target` runs. What cannot be read is left
/// out; everything is, if the PID belongs to another process by now.
pub fn read(target: ProcessTarget) -> Image {
    let image = read_unchecked(target.pid);
    // After reading: a process that took over the PID meanwhile is noticed.
    let start = trapd_platform::procstart::process_start_time(target.pid);
    if start == Some(target.start_time) {
        image
    } else {
        Image::default()
    }
}

#[cfg(target_os = "linux")]
fn read_unchecked(pid: i32) -> Image {
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        // An update replaced the file of the running program.
        .map(|p| p.strip_suffix(" (deleted)").map(Into::into).unwrap_or(p));
    let sha256 = crate::collectors::linux::exehash::hash_image_for_policy(pid);
    Image { path, sha256 }
}

#[cfg(windows)]
fn read_unchecked(pid: i32) -> Image {
    let path = crate::telemetry::identity::windows_process_image(pid);
    let sha256 = path.as_deref().and_then(sha256_file);
    Image { path, sha256 }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn read_unchecked(_pid: i32) -> Image {
    Image::default()
}

/// Windows keeps the file of a running program from being written, so the path
/// still names what runs.
#[cfg(windows)]
fn sha256_file(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    const MAX_BYTES: u64 = 64 * 1024 * 1024;
    let mut file = std::fs::File::open(path).ok()?.take(MAX_BYTES + 1);
    let mut sha = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            return Some(hex::encode(sha.finalize()));
        }
        size += count as u64;
        if size > MAX_BYTES {
            return None;
        }
        sha.update(&buffer[..count]);
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;

    #[test]
    fn the_image_belongs_to_the_named_process_only() {
        let pid = std::process::id() as i32;
        let start_time = trapd_platform::procstart::process_start_time(pid).unwrap();
        let own = read(ProcessTarget { pid, start_time });
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            own.path.unwrap().to_lowercase(),
            exe.to_str().unwrap().to_lowercase()
        );
        let reused = ProcessTarget {
            pid,
            start_time: start_time + 1,
        };
        assert_eq!(read(reused), Image::default());
    }
}
