//! Persisted UUID per Windows boot (ADR B-0025 D2).
//!
//! Windows has no boot UUID like Linux' `/proc/sys/kernel/random/boot_id`. It
//! has a boot counter ([`OsBoot::counter`]) that named the right boot in every
//! case the lab probes covered (TRAPD#669), but a small counter is not unique
//! and may be reset. So the agent mints a UUID per boot and keeps it in its
//! state directory next to what the OS said about that boot; a later agent
//! process of the same boot reads it back.
//!
//! The one mistake this must not make is to call two boots the same one:
//! process keys of the first would then match processes of the second. Every
//! doubt therefore ends in a new UUID, or in no host identity at all (the
//! caller falls back to a per-process id marked as such). Both only lose a
//! correlation.
//!
//! * The counter alone is not trusted. If it stands still or returns to an
//!   earlier value (registry rollback, reinstall over a kept state directory),
//!   the start time of the boot has to agree as well.
//! * A counter that goes backwards is simply another boot. Restoring a VM
//!   snapshot also restores this file, so the restored boot keeps its UUID: it
//!   *is* that boot, continued twice. No OS source can tell; receivers separate
//!   the two runs by `origin.run_id`.
//! * The file is protected by the state directory (only SYSTEM can write it on
//!   an installed agent), is read bounded and never through a link.
//!
//! The boot before is kept next to it, for log records that were written in it
//! and are read after the restart. Only the boot directly before counts: the
//! agent may have missed others.
//!
//! Decision and file handling are platform-neutral and tested everywhere; only
//! [`current_boot`] talks to Windows.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

const FILE: &str = "boot_identity.json";
const LOCK_FILE: &str = "boot_identity.lock";
const VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 4096;
/// How long a starting agent waits for another one that is minting right now.
const LOCK_ATTEMPTS: u32 = 20;
/// Replacing the file can fail for a moment while a scanner or a reader has it
/// open. Together with the lock this delays the start by little over a second.
const PERSIST_ATTEMPTS: u32 = 4;
const RETRY_PAUSE: Duration = Duration::from_millis(50);
/// Allowed difference between two readings of one boot's start time, in
/// FILETIME ticks (2 s). The probes compared whole seconds, and no host boots
/// twice within this.
const BOOT_TIME_TOLERANCE: u64 = 20_000_000;
/// 2026-01-01 as FILETIME, before this file format existed. A host that booted
/// earlier has a clock that lost its time: every such boot starts at the same
/// firmware default, so the start time could not tell two of them apart.
const EARLIEST_BOOT: u64 = 134_116_992_000_000_000;

/// Whether the persisted identity is used when `TRAPD_PERSISTED_BOOT_ID` is not
/// set. On by decision of the owner (2026-12-28), before the hardware validation
/// of TRAPD#669: standby, hibernate and Fast Startup are unmeasured.
const ENABLED_BY_DEFAULT: bool = true;

/// `TRAPD_PERSISTED_BOOT_ID` as a decision; anything unclear is the default.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn enabled(value: Option<&str>) -> bool {
    match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => ENABLED_BY_DEFAULT,
    }
}

/// What the OS says about the running boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsBoot {
    /// `PrefetchParameters\BootId`.
    pub counter: u32,
    /// Start of the boot as FILETIME, without the clock changes since.
    pub started: u64,
}

impl OsBoot {
    /// `None` unless both values are plausible: with only one of them a reset
    /// or stuck counter could not be noticed.
    pub fn new(counter: Option<u32>, started: Option<u64>) -> Option<Self> {
        Some(Self {
            counter: counter.filter(|c| *c > 0)?,
            started: started.filter(|t| *t >= EARLIEST_BOOT && i64::try_from(*t).is_ok())?,
        })
    }

    fn same_boot(&self, other: &Self) -> bool {
        self.counter == other.counter && self.started.abs_diff(other.started) <= BOOT_TIME_TOLERANCE
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    version: u32,
    boot_id: Uuid,
    boot: OsBoot,
    /// The boot the agent ran in before. Files of older agents have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<Earlier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Earlier {
    boot_id: Uuid,
    boot: OsBoot,
}

impl Record {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let record: Self = serde_json::from_slice(bytes).ok()?;
        (record.version == VERSION
            && !record.boot_id.is_nil()
            && OsBoot::new(Some(record.boot.counter), Some(record.boot.started)).is_some())
        .then_some(record)
    }

    fn load(dir: &Path) -> Option<Self> {
        Self::parse(&crate::paths::bounded_regular_bytes(&dir.join(FILE), MAX_FILE_BYTES).ok()?)
    }
}

/// The UUID a stored record grants the running boot. Anything but a readable
/// record of this very boot grants none.
fn known_id(stored: Option<&Record>, now: &OsBoot) -> Option<Uuid> {
    stored
        .filter(|record| record.boot.same_boot(now))
        .map(|record| record.boot_id)
}

/// The boot directly before `now`: its UUID and its start as FILETIME.
pub fn boot_before(dir: &Path, now: Option<OsBoot>) -> Option<(String, u64)> {
    let now = now?;
    let before = Record::load(dir)
        .filter(|r| r.boot.same_boot(&now))?
        .previous?;
    (!before.boot_id.is_nil()
        && before.boot.counter.checked_add(1) == Some(now.counter)
        && before.boot.started < now.started)
        .then(|| (before.boot_id.to_string(), before.boot.started))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Use a UUID that is already there; never write (CLI verbs, the guard).
    ReadOnly,
    /// Mint and persist one when there is none for this boot (the agent).
    Mint,
}

/// UUID of the boot `now`, or `None` when it cannot be vouched for.
pub fn resolve(dir: &Path, now: Option<OsBoot>, access: Access) -> Option<String> {
    let now = now?;
    let id = match known_id(Record::load(dir).as_ref(), &now) {
        Some(id) => id,
        None if access == Access::ReadOnly => return None,
        None => mint(dir, now)?,
    };
    Some(id.to_string())
}

/// Tries `op` until it succeeds, at most `attempts` times.
fn retry(attempts: u32, mut op: impl FnMut() -> bool) -> bool {
    for attempt in 0..attempts {
        if attempt > 0 {
            std::thread::sleep(RETRY_PAUSE);
        }
        if op() {
            return true;
        }
    }
    false
}

/// Two agents starting together (the service and a console run) must end up
/// with one UUID, so minting happens under a lock and looks again first. A UUID
/// that did not reach the disk is not returned: the next agent process of this
/// boot would mint another, and both would claim to be the host's.
fn mint(dir: &Path, now: OsBoot) -> Option<Uuid> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))
        .ok()?;
    // Released when `lock` is closed, also if the process dies.
    let locked = retry(LOCK_ATTEMPTS, || lock.try_lock().is_ok());
    // Also without the lock: its holder may have written the record by now.
    if let Some(id) = known_id(Record::load(dir).as_ref(), &now) {
        return Some(id);
    }
    if !locked {
        return None;
    }
    let record = Record {
        version: VERSION,
        boot_id: Uuid::new_v4(),
        boot: now,
        previous: Record::load(dir).map(|r| Earlier {
            boot_id: r.boot_id,
            boot: r.boot,
        }),
    };
    let bytes = serde_json::to_vec(&record).ok()?;
    let mut failure = None;
    let persisted = retry(PERSIST_ATTEMPTS, || {
        failure = crate::paths::write_atomic(&dir.join(FILE), &bytes, 0o600).err();
        failure.is_none() && Record::load(dir).as_ref() == Some(&record)
    });
    if !persisted {
        let error = failure.map_or("it reads back differently".into(), |e| format!("{e:#}"));
        tracing::warn!(%error, "cannot persist the boot identity");
        return None;
    }
    Some(record.boot_id)
}

/// The running boot and the one before, on the clock log records are written
/// with. `None` when Windows does not say when it booted.
///
/// A clock set during the boot leaves two candidates, the start as first dated
/// and as it is dated now. A record from between them can be of either boot.
#[cfg(windows)]
pub fn boots() -> Option<&'static Boots> {
    static BOOTS: std::sync::OnceLock<Option<Boots>> = std::sync::OnceLock::new();
    BOOTS
        .get_or_init(|| {
            let (dated_now, bias) = boot_time()?;
            // Without a persisted identity events name no host boot either.
            let before = super::identity::boot_id_is_host_boot()
                .then(|| boot_before(crate::paths::state_dir(), current_boot()))
                .flatten();
            let first_dated = dated_now.wrapping_sub(bias);
            Some(Boots {
                started: (
                    filetime_utc(dated_now.min(first_dated))?,
                    filetime_utc(dated_now.max(first_dated))?,
                ),
                before: before.and_then(|(id, started)| {
                    Some((id, filetime_utc(i64::try_from(started).ok()?)?))
                }),
            })
        })
        .as_ref()
}

/// Tells which boot a log record was written in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boots {
    /// Earliest and latest possible start of the running boot.
    pub started: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    /// Identity and start of the boot directly before.
    pub before: Option<(String, chrono::DateTime<chrono::Utc>)>,
}

impl Boots {
    /// `None` for a record of the running boot, else the identity of the boot it
    /// was written in as far as it is known.
    pub fn earlier(&self, written: chrono::DateTime<chrono::Utc>) -> Option<Option<&str>> {
        (written < self.started.1).then(|| {
            let (id, started) = self.before.as_ref()?;
            (*started <= written && written < self.started.0).then_some(id.as_str())
        })
    }
}

#[cfg(any(windows, test))]
fn filetime_utc(ticks: i64) -> Option<chrono::DateTime<chrono::Utc>> {
    let unix = ticks.checked_sub(116_444_736_000_000_000)?;
    chrono::DateTime::from_timestamp_micros(unix.div_euclid(10))
}

/// Prefetcher boot counter, also the marker of `selfprotect::posture::clock`.
#[cfg(windows)]
pub fn boot_counter() -> Option<u32> {
    use windows_sys::Win32::System::Registry::RRF_SUBKEY_WOW6464KEY;
    crate::collectors::windows::registry::dword(
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        "BootId",
        RRF_SUBKEY_WOW6464KEY,
    )
}

/// Boot start time minus the clock changes made since, so that setting the
/// clock does not look like another boot. Not derived from uptime: TRAPD#669
/// measured that to drift across save/resume. If a Windows version reports it
/// differently, the comparison fails and only continuity is lost.
#[cfg(windows)]
fn boot_started() -> Option<u64> {
    let (dated_now, bias) = boot_time()?;
    u64::try_from(dated_now.wrapping_sub(bias)).ok()
}

/// Boot start time as Windows dates it now, and the clock changes in it.
#[cfg(windows)]
fn boot_time() -> Option<(i64, i64)> {
    use windows_sys::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemTimeOfDayInformation,
    };
    /// `SYSTEM_TIMEOFDAY_INFORMATION`; windows-sys has it as opaque bytes.
    #[repr(C)]
    #[derive(Default)]
    struct TimeOfDay {
        boot_time: i64,
        current_time: i64,
        time_zone_bias: i64,
        time_zone_id: u32,
        reserved: u32,
        boot_time_bias: u64,
        sleep_time_bias: u64,
    }
    let size = std::mem::size_of::<TimeOfDay>() as u32;
    let mut info = TimeOfDay::default();
    let mut returned = 0u32;
    // SAFETY: `info` is a live out buffer of the size passed for this class.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemTimeOfDayInformation,
            (&raw mut info).cast(),
            size,
            &mut returned,
        )
    };
    if status < 0 || returned < size {
        return None;
    }
    Some((info.boot_time, info.boot_time_bias as i64))
}

#[cfg(windows)]
pub fn current_boot() -> Option<OsBoot> {
    OsBoot::new(boot_counter(), boot_started())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 134_420_000_000_000_000;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("trapd-boot-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn boot(counter: u32, started: u64) -> Option<OsBoot> {
        OsBoot::new(Some(counter), Some(started))
    }

    #[test]
    fn only_the_boot_directly_before_is_remembered() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(22, T)).unwrap();
        assert_eq!(boot_before(dir.path(), boot(22, T)), None);
        let next = boot(23, T + 9_000_000_000);
        mint_in(dir.path(), next).unwrap();
        let before = Some((first, T));
        assert_eq!(boot_before(dir.path(), next), before);
        // An agent restart within the boot changes nothing.
        mint_in(dir.path(), next).unwrap();
        assert_eq!(boot_before(dir.path(), next), before);
        // The file is of another boot, or the agent did not see the one before.
        assert_eq!(boot_before(dir.path(), boot(24, T + 18_000_000_000)), None);
        let later = boot(26, T + 27_000_000_000);
        mint_in(dir.path(), later).unwrap();
        assert_eq!(boot_before(dir.path(), later), None);
        assert_eq!(boot_before(dir.path(), None), None);
    }

    #[test]
    fn a_record_is_of_the_boot_it_was_written_in() {
        let at = |s: i64| chrono::DateTime::from_timestamp(1_798_424_000 + s, 0).unwrap();
        let mut boots = Boots {
            started: (at(100), at(100)),
            before: Some(("b".into(), at(0))),
        };
        assert_eq!(boots.earlier(at(100)), None);
        assert_eq!(boots.earlier(at(99)), Some(Some("b")));
        assert_eq!(boots.earlier(at(0)), Some(Some("b")));
        assert_eq!(boots.earlier(at(-1)), Some(None));
        // The clock was set after the start: neither boot is claimed.
        boots.started.1 = at(110);
        assert_eq!(boots.earlier(at(99)), Some(Some("b")));
        assert_eq!(boots.earlier(at(105)), Some(None));
        assert_eq!(boots.earlier(at(110)), None);
        boots.started.1 = at(100);
        boots.before = None;
        assert_eq!(boots.earlier(at(99)), Some(None));
        assert_eq!(boots.earlier(at(101)), None);
    }

    #[test]
    fn a_filetime_becomes_the_same_moment() {
        let at = filetime_utc(134_428_979_625_265_546).unwrap();
        assert_eq!(at.to_rfc3339(), "2026-12-28T02:19:22.526554+00:00");
        assert!(filetime_utc(i64::MIN).is_none());
    }

    fn mint_in(dir: &Path, now: Option<OsBoot>) -> Option<String> {
        resolve(dir, now, Access::Mint)
    }

    #[test]
    fn one_boot_keeps_its_uuid_and_the_next_gets_another() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(22, T)).unwrap();
        assert!(Uuid::parse_str(&first).is_ok());
        // Agent restart, update or rollback within the boot.
        assert_eq!(mint_in(dir.path(), boot(22, T)).unwrap(), first);
        let second = mint_in(dir.path(), boot(23, T + 9_000_000_000)).unwrap();
        assert_ne!(second, first);
        assert_eq!(
            mint_in(dir.path(), boot(23, T + 9_000_000_000)).unwrap(),
            second
        );
        // Only the latest boot is remembered: going back never revives one.
        assert_ne!(mint_in(dir.path(), boot(22, T)).unwrap(), first);
    }

    #[test]
    fn the_same_counter_with_another_boot_time_is_another_boot() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(3, T)).unwrap();
        // A counter that stands still, and one reset and counted up again.
        for started in [
            T + 600_000_000,
            T - 600_000_000,
            T + BOOT_TIME_TOLERANCE + 1,
        ] {
            let id = mint_in(dir.path(), boot(3, started)).unwrap();
            assert_ne!(id, first, "{started}");
            std::fs::remove_file(dir.path().join(FILE)).unwrap();
            assert!(mint_in(dir.path(), boot(3, T)).is_some());
        }
    }

    #[test]
    fn a_reading_within_the_resolution_is_the_same_boot() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(3, T)).unwrap();
        for started in [T + BOOT_TIME_TOLERANCE, T - BOOT_TIME_TOLERANCE] {
            assert_eq!(mint_in(dir.path(), boot(3, started)).unwrap(), first);
        }
    }

    /// Repeated small differences are measured against the first reading, so
    /// they cannot add up to a chain that joins two boots.
    #[test]
    fn the_stored_boot_time_does_not_creep() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(3, T)).unwrap();
        assert_eq!(
            mint_in(dir.path(), boot(3, T + BOOT_TIME_TOLERANCE)).unwrap(),
            first
        );
        assert_ne!(
            mint_in(dir.path(), boot(3, T + 2 * BOOT_TIME_TOLERANCE)).unwrap(),
            first
        );
    }

    /// A restored VM brings back the file together with the counter.
    #[test]
    fn a_snapshot_restore_replays_the_uuid_of_the_restored_boot() {
        let dir = TempDir::new();
        let first = mint_in(dir.path(), boot(22, T)).unwrap();
        let saved = std::fs::read(dir.path().join(FILE)).unwrap();
        assert!(mint_in(dir.path(), boot(23, T + 9_000_000_000)).is_some());
        std::fs::write(dir.path().join(FILE), saved).unwrap();
        assert_eq!(mint_in(dir.path(), boot(22, T)).unwrap(), first);
    }

    #[test]
    fn unusable_metadata_yields_a_new_uuid_and_is_replaced() {
        let old = Uuid::new_v4();
        let valid = Record {
            version: VERSION,
            boot_id: old,
            boot: boot(22, T).unwrap(),
            previous: None,
        };
        let with = |f: fn(&mut Record)| {
            let mut r = valid.clone();
            f(&mut r);
            serde_json::to_vec(&r).unwrap()
        };
        let json = serde_json::to_string(&valid).unwrap();
        let oversized = format!("{json}{}", " ".repeat(MAX_FILE_BYTES as usize));
        for (case, bytes) in [
            ("empty", Vec::new()),
            ("garbage", b"\xff\x00{".to_vec()),
            ("cut short", json.as_bytes()[..json.len() / 2].to_vec()),
            ("oversized", oversized.into_bytes()),
            ("newer version", with(|r| r.version = VERSION + 1)),
            ("version zero", with(|r| r.version = 0)),
            ("nil uuid", with(|r| r.boot_id = Uuid::nil())),
            ("bad uuid", json.replace(&old.to_string(), "x").into_bytes()),
            ("zero counter", with(|r| r.boot.counter = 0)),
        ] {
            let dir = TempDir::new();
            std::fs::write(dir.path().join(FILE), &bytes).unwrap();
            assert_eq!(
                resolve(dir.path(), boot(22, T), Access::ReadOnly),
                None,
                "{case}"
            );
            let id = mint_in(dir.path(), boot(22, T)).expect(case);
            assert_ne!(id, old.to_string(), "{case}");
            assert_eq!(mint_in(dir.path(), boot(22, T)), Some(id), "{case}");
        }
        // The control: the unmodified record is accepted.
        let dir = TempDir::new();
        std::fs::write(dir.path().join(FILE), json).unwrap();
        assert_eq!(mint_in(dir.path(), boot(22, T)), Some(old.to_string()));
    }

    #[test]
    fn an_unreadable_boot_marker_grants_no_host_identity() {
        for (counter, started) in [
            (None, Some(T)),
            (Some(22), None),
            (Some(0), Some(T)),
            (Some(22), Some(0)),
            (Some(22), Some(u64::MAX)),
            // Clock without battery: 1980-01-01 and just before the limit.
            (Some(22), Some(119_600_064_000_000_000)),
            (Some(22), Some(EARLIEST_BOOT - 1)),
        ] {
            assert_eq!(OsBoot::new(counter, started), None);
        }
        assert!(boot(22, EARLIEST_BOOT).is_some());
        let dir = TempDir::new();
        assert_eq!(mint_in(dir.path(), None), None);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn a_uuid_that_cannot_be_persisted_is_not_claimed() {
        let dir = TempDir::new();
        assert_eq!(mint_in(&dir.path().join("missing"), boot(22, T)), None);
        // A directory in the file's place cannot be replaced.
        std::fs::create_dir_all(dir.path().join(FILE).join("x")).unwrap();
        assert_eq!(mint_in(dir.path(), boot(22, T)), None);
    }

    #[test]
    fn read_only_access_never_writes() {
        let dir = TempDir::new();
        assert_eq!(resolve(dir.path(), boot(22, T), Access::ReadOnly), None);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
        let id = mint_in(dir.path(), boot(22, T));
        assert!(id.is_some());
        assert_eq!(resolve(dir.path(), boot(22, T), Access::ReadOnly), id);
        assert_eq!(
            resolve(dir.path(), boot(23, T + 9_000_000_000), Access::ReadOnly),
            None
        );
        assert_eq!(resolve(dir.path(), boot(22, T), Access::ReadOnly), id);
    }

    #[test]
    fn agents_starting_together_agree_on_one_uuid() {
        let dir = TempDir::new();
        let gate = std::sync::Barrier::new(8);
        let ids: Vec<_> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        gate.wait();
                        mint_in(dir.path(), boot(22, T))
                    })
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        // Waiting too long is allowed (no identity claimed), disagreeing is not.
        let stored = Record::load(dir.path()).unwrap().boot_id.to_string();
        assert!(ids.iter().flatten().all(|id| *id == stored), "{ids:?}");
        assert!(ids.iter().any(Option::is_some));
    }

    #[test]
    fn a_held_lock_ends_in_no_identity_instead_of_a_hang() {
        let dir = TempDir::new();
        let lock = std::fs::File::create(dir.path().join(LOCK_FILE)).unwrap();
        lock.lock().unwrap();
        assert_eq!(mint_in(dir.path(), boot(22, T)), None);
        drop(lock);
        assert!(mint_in(dir.path(), boot(22, T)).is_some());
    }

    #[test]
    fn a_record_written_while_waiting_for_the_lock_is_used() {
        let dir = TempDir::new();
        let id = mint_in(dir.path(), boot(22, T)).unwrap();
        let lock = std::fs::File::create(dir.path().join(LOCK_FILE)).unwrap();
        lock.lock().unwrap();
        let waited = |now: Option<OsBoot>| mint(dir.path(), now.unwrap()).map(|id| id.to_string());
        assert_eq!(waited(boot(22, T)), Some(id));
        // The record of another boot is still none.
        assert_eq!(waited(boot(23, T + 9_000_000_000)), None);
    }

    #[test]
    fn a_retry_ends_with_the_first_success_or_the_last_attempt() {
        for (succeeds_at, attempts, done) in [(1, 1, true), (3, 3, true), (9, 4, false)] {
            let mut calls = 0;
            let result = retry(4, || {
                calls += 1;
                calls == succeeds_at
            });
            assert_eq!((calls, result), (attempts, done));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_files_place_is_not_followed() {
        let dir = TempDir::new();
        let elsewhere = TempDir::new();
        let planted = mint_in(elsewhere.path(), boot(22, T)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join(FILE), dir.path().join(FILE)).unwrap();
        let id = mint_in(dir.path(), boot(22, T)).unwrap();
        assert_ne!(id, planted);
        assert_eq!(mint_in(elsewhere.path(), boot(22, T)).unwrap(), planted);
    }

    #[test]
    fn the_boot_is_kept_unless_switched_off() {
        for off in ["0", " false ", "NO", "off"] {
            assert!(!enabled(Some(off)), "{off}");
        }
        for on in [None, Some(""), Some("maybe"), Some("1"), Some("on")] {
            assert!(enabled(on), "{on:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_native_boot_marker_is_stable_within_a_boot() {
        assert!(boot_started().is_some());
        // Not every edition is known to keep the counter; without it there is
        // no host identity.
        if let Some(first) = current_boot() {
            assert!(current_boot().unwrap().same_boot(&first));
        }
    }
}
