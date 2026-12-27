//! Registry persistence watcher: the pure core (watch table, snapshot, diff,
//! storm protection). The Windows collector in `windows/regwatch.rs` supplies
//! the actual registry reads, so everything here replays and is tested on
//! every platform.
//!
//! Approach: poll-and-diff of a fixed table of persistence locations. Polling
//! reuses the same read helpers, handles per-user hives uniformly and learns
//! *what* changed, which a change notification alone cannot say. Latency is
//! cut by `registry_notify.rs`: `RegNotifyChangeKeyValue` registrations on the
//! watched keys wake the poll loop early (the snapshot interval stays as the
//! safety net for hives that load later, keys beyond the handle cap and any
//! notification failure). The diff itself cannot name the writing process or
//! see a value that came and went between two snapshots; `registry_writer.rs`
//! adds both from ETW when that sensor runs.
//!
//! The first installation captures a silent baseline. The Windows collector
//! persists it so later starts report changes made while the agent was stopped.

// Consumed only by the Windows collector; tests cover it on every platform.
#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crate::schema::{EventAction, RegistryEventData};

/// Longest value data kept in an event; longer data is cut on a char boundary.
pub const MAX_VALUE_CHARS: usize = 1024;
/// Loaded user hives watched per poll.
pub const MAX_USERS: usize = 64;
/// Total tracked values; a runaway subtree cannot grow memory unbounded.
pub const MAX_ENTRIES: usize = 50_000;
/// Events per category per [`STORM_WINDOW`]; the rest fold into one summary.
pub const STORM_MAX_PER_WINDOW: u32 = 40;
pub const STORM_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegRoot {
    LocalMachine,
    Users,
}

/// Registry reads the watcher needs. Checked reads distinguish failures from missing keys.
pub trait RegistryReader {
    fn subkeys(&self, root: RegRoot, path: &str) -> Vec<String>;
    /// `(name, rendered data)`; the unnamed value has name `""`.
    fn values(&self, root: RegRoot, path: &str) -> Vec<(String, String)>;
    fn checked_subkeys(&self, root: RegRoot, path: &str) -> Result<Vec<String>, u32> {
        Ok(self.subkeys(root, path))
    }
    fn checked_values(&self, root: RegRoot, path: &str) -> Result<Vec<(String, String)>, u32> {
        Ok(self.values(root, path))
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Scope {
    /// `HKLM\<path>`.
    Machine,
    /// `HKU\<sid>\<path>` for every loaded user hive (the HKCU equivalent).
    User,
    /// `HKU\<sid>_Classes\<path>` (the HKCU\Software\Classes view).
    UserClasses,
}

#[derive(Clone, Copy, Debug)]
pub enum Shape {
    /// Values directly under the key. Empty `names` means all values.
    Values(&'static [&'static str]),
    /// For every subkey, the values of `<subkey>[\child]`.
    Children {
        child: Option<&'static str>,
        names: &'static [&'static str],
    },
}

#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub category: &'static str,
    pub scope: Scope,
    pub path: &'static str,
    pub shape: Shape,
}

const fn spec(category: &'static str, scope: Scope, path: &'static str, shape: Shape) -> Spec {
    Spec {
        category,
        scope,
        path,
        shape,
    }
}

const ALL: Shape = Shape::Values(&[]);
/// The handler command line (unnamed value) and the `DelegateExecute` switch
/// that makes the shell use it.
const UAC_HANDLER: Shape = Shape::Values(&["", "DelegateExecute"]);

/// What gets watched. Machine paths include the `WOW6432Node` twins because a
/// 32-bit writer lands there and the native path would never show it.
pub const SPECS: &[Spec] = &[
    // Run / RunOnce, machine and every loaded user.
    spec(
        "run_key",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ALL,
    ),
    spec(
        "run_key",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ALL,
    ),
    spec(
        "run_key",
        Scope::Machine,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ALL,
    ),
    spec(
        "run_key",
        Scope::Machine,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ALL,
    ),
    spec(
        "run_key",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ALL,
    ),
    spec(
        "run_key",
        Scope::User,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        ALL,
    ),
    spec(
        "run_key",
        Scope::User,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ALL,
    ),
    spec(
        "run_key",
        Scope::User,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ALL,
    ),
    // Logon script and per-user shell override.
    spec(
        "startup_env",
        Scope::User,
        r"Environment",
        Shape::Values(&["UserInitMprLogonScript"]),
    ),
    // Services: image, start type, account, and svchost-hosted DLLs.
    spec(
        "service",
        Scope::Machine,
        r"SYSTEM\CurrentControlSet\Services",
        Shape::Children {
            child: None,
            names: &["ImagePath", "Start", "Type", "ObjectName"],
        },
    ),
    spec(
        "service",
        Scope::Machine,
        r"SYSTEM\CurrentControlSet\Services",
        Shape::Children {
            child: Some("Parameters"),
            names: &["ServiceDll"],
        },
    ),
    // Image File Execution Options: debugger hijack, silent process exit.
    spec(
        "ifeo",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        Shape::Children {
            child: None,
            names: &["Debugger", "GlobalFlag", "VerifierDlls"],
        },
    ),
    spec(
        "ifeo",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
        Shape::Children {
            child: None,
            names: &["MonitorProcess", "ReportingMode"],
        },
    ),
    // Winlogon.
    spec(
        "winlogon",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Shape::Values(&["Shell", "Userinit", "Taskman"]),
    ),
    spec(
        "winlogon",
        Scope::User,
        r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Shape::Values(&["Shell"]),
    ),
    // AppInit_DLLs.
    spec(
        "appinit",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        Shape::Values(&["AppInit_DLLs"]),
    ),
    spec(
        "appinit",
        Scope::Machine,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        Shape::Values(&["AppInit_DLLs"]),
    ),
    // Microsoft Defender exclusions (local and policy) and disable switches.
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
        ALL,
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        Shape::Values(&["DisableAntiSpyware", "DisableAntiVirus"]),
    ),
    spec(
        "defender",
        Scope::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        Shape::Values(&["DisableRealtimeMonitoring", "DisableBehaviorMonitoring"]),
    ),
    // COM hijack: a per-user CLSID registration shadows the machine one.
    spec(
        "com_hijack",
        Scope::UserClasses,
        r"CLSID",
        Shape::Children {
            child: Some("InprocServer32"),
            names: &[""],
        },
    ),
    spec(
        "com_hijack",
        Scope::UserClasses,
        r"CLSID",
        Shape::Children {
            child: Some("LocalServer32"),
            names: &[""],
        },
    ),
    // UAC bypass by shell-handler hijack: an auto-elevating binary (fodhelper,
    // eventvwr, sdclt, ...) resolves these handlers through the per-user
    // classes view first, so a per-user `command` runs elevated without a
    // prompt. The keys do not exist on a clean profile.
    spec(
        "uac_hijack",
        Scope::UserClasses,
        r"ms-settings\Shell\Open\command",
        UAC_HANDLER,
    ),
    spec(
        "uac_hijack",
        Scope::UserClasses,
        r"mscfile\shell\open\command",
        UAC_HANDLER,
    ),
    spec(
        "uac_hijack",
        Scope::UserClasses,
        r"exefile\shell\open\command",
        UAC_HANDLER,
    ),
    spec(
        "uac_hijack",
        Scope::UserClasses,
        r"Folder\shell\open\command",
        UAC_HANDLER,
    ),
    // Scheduled tasks: new top-level task names appear in the TaskCache tree
    // without needing the 4698 audit policy.
    spec(
        "scheduled_task",
        Scope::Machine,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree",
        Shape::Children {
            child: None,
            names: &["Id"],
        },
    ),
];

/// One watched value. Ordered so a snapshot diff is deterministic.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryKey {
    pub category: &'static str,
    pub user_sid: Option<String>,
    pub key_path: String,
    pub value_name: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub entries: BTreeMap<EntryKey, String>,
    /// Baselined user hives; raw scans contain selected loaded users, while
    /// retained snapshots can also contain inactive users.
    pub users: BTreeSet<String>,
    pub unavailable: BTreeSet<String>,
    pub incomplete: bool,
    /// Loaded users excluded by the per-poll cap; not persisted.
    pub omitted_users: usize,
    /// Inactive retained baselines discarded by this poll; not persisted.
    pub evicted_users: usize,
    /// Names this occurrence of the state, see [`encode_next_baseline`].
    /// `None` in baselines of agents that did not write it yet.
    pub epoch: Option<uuid::Uuid>,
}

/// One bounded captured poll awaiting pipeline confirmation. The captured
/// snapshot, storm budget and original event identities move together; later
/// polls must not replace them until every event has been acknowledged.
#[cfg(any(windows, test))]
pub struct PendingRegistryPoll {
    next: Snapshot,
    saved: Vec<u8>,
    gate: StormGate,
    events: Vec<crate::schema::AgentEvent>,
    next_index: usize,
}

#[cfg(any(windows, test))]
impl PendingRegistryPoll {
    pub fn new(
        next: Snapshot,
        saved: Vec<u8>,
        gate: StormGate,
        events: Vec<crate::schema::AgentEvent>,
    ) -> Self {
        Self {
            next,
            saved,
            gate,
            events,
            next_index: 0,
        }
    }

    pub fn into_checkpoint(self) -> anyhow::Result<(Snapshot, Vec<u8>, StormGate)> {
        anyhow::ensure!(
            self.next_index == self.events.len(),
            "registry poll still awaits durable handoff"
        );
        Ok((self.next, self.saved, self.gate))
    }

    pub async fn handoff(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<crate::schema::AgentEvent>,
        durable: bool,
    ) -> anyhow::Result<()> {
        while let Some(event) = self.events.get(self.next_index) {
            if durable {
                crate::pipeline::receipt::send_durable(tx, event.clone()).await?;
            } else {
                tx.send(event.clone())
                    .await
                    .map_err(|_| anyhow::anyhow!("registry pipeline closed"))?;
            }
            self.next_index += 1;
        }
        Ok(())
    }
}

/// Bound both file reads and JSON encoding; raw values retain the existing
/// telemetry truncation and are stored only in the protected agent state dir.
pub const MAX_BASELINE_BYTES: usize = 16 * 1024 * 1024;
const BASELINE_VERSION: u32 = 1;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedBaseline {
    version: u32,
    /// Absent in files of older agents, which load unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<uuid::Uuid>,
    users: BTreeSet<String>,
    unavailable: BTreeSet<String>,
    entries: Vec<SavedEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedEntry {
    category: String,
    user_sid: Option<String>,
    key_path: String,
    value_name: String,
    value: String,
}

fn validate_snapshot(snapshot: &Snapshot) -> anyhow::Result<()> {
    anyhow::ensure!(!snapshot.incomplete, "registry snapshot incomplete");
    anyhow::ensure!(
        snapshot.entries.len() <= MAX_ENTRIES,
        "too many registry entries"
    );
    anyhow::ensure!(snapshot.users.len() <= MAX_USERS, "too many registry users");
    anyhow::ensure!(
        snapshot.users.iter().all(|sid| valid_sid(sid)),
        "invalid registry user"
    );
    let mut raw_bytes = snapshot.users.iter().map(String::len).sum::<usize>()
        + snapshot.unavailable.iter().map(String::len).sum::<usize>();
    anyhow::ensure!(
        snapshot.unavailable.len() <= MAX_ENTRIES
            && raw_bytes <= MAX_BASELINE_BYTES
            && snapshot
                .unavailable
                .iter()
                .all(|prefix| valid_unavailable_prefix(prefix)),
        "invalid registry availability markers"
    );
    for (key, value) in &snapshot.entries {
        raw_bytes = raw_bytes
            .saturating_add(key.key_path.len())
            .saturating_add(key.value_name.len())
            .saturating_add(value.len())
            .saturating_add(key.category.len())
            .saturating_add(key.user_sid.as_ref().map_or(0, String::len));
        anyhow::ensure!(
            raw_bytes <= MAX_BASELINE_BYTES,
            "registry baseline too large"
        );
        anyhow::ensure!(
            key.key_path.encode_utf16().count() <= 32768
                && key.value_name.encode_utf16().count() <= 16383
                && value.chars().count() <= MAX_VALUE_CHARS,
            "registry field too large"
        );
        anyhow::ensure!(
            category_for_path(&key.key_path, &key.value_name) == Some(key.category),
            "invalid registry location"
        );
        let mut parts = key.key_path.split('\\');
        let root = parts.next().unwrap_or_default();
        let hive = parts.next().unwrap_or_default();
        let identity_matches = match &key.user_sid {
            Some(sid) => {
                snapshot.users.contains(sid)
                    && root.eq_ignore_ascii_case("HKU")
                    && (hive == sid || hive == format!("{sid}_Classes"))
            }
            None => root.eq_ignore_ascii_case("HKLM"),
        };
        anyhow::ensure!(identity_matches, "registry user does not match location");
    }
    Ok(())
}

fn valid_unavailable_prefix(path: &str) -> bool {
    if path == "HKU" {
        return true;
    }
    let Some((root, tail)) = path.split_once('\\') else {
        return false;
    };
    let (scope, relative) = if root == "HKLM" {
        (Scope::Machine, tail)
    } else if root == "HKU" {
        let (hive, relative) = tail.split_once('\\').unwrap_or((tail, ""));
        let sid = hive.strip_suffix("_Classes").unwrap_or(hive);
        if !valid_sid(sid) {
            return false;
        }
        if relative.is_empty() {
            return true;
        }
        (
            if hive.ends_with("_Classes") {
                Scope::UserClasses
            } else {
                Scope::User
            },
            relative,
        )
    } else {
        return false;
    };
    SPECS.iter().any(|spec| {
        std::mem::discriminant(&spec.scope) == std::mem::discriminant(&scope)
            && match spec.shape {
                Shape::Values(_) => relative.eq_ignore_ascii_case(spec.path),
                Shape::Children { .. } => below(relative, spec.path),
            }
    })
}

pub(super) fn valid_sid(sid: &str) -> bool {
    sid.len() <= 184
        && is_user_sid(sid)
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

pub fn encode_baseline(snapshot: &Snapshot) -> anyhow::Result<Vec<u8>> {
    validate_snapshot(snapshot)?;
    let saved = SavedBaseline {
        version: BASELINE_VERSION,
        epoch: snapshot.epoch,
        users: snapshot.users.clone(),
        unavailable: snapshot.unavailable.clone(),
        entries: snapshot
            .entries
            .iter()
            .map(|(key, value)| SavedEntry {
                category: key.category.into(),
                user_sid: key.user_sid.clone(),
                key_path: key.key_path.clone(),
                value_name: key.value_name.clone(),
                value: value.clone(),
            })
            .collect(),
    };
    struct Bounded(Vec<u8>);
    impl std::io::Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_BASELINE_BYTES.saturating_sub(self.0.len()) {
                return Err(std::io::Error::other("registry baseline too large"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded(Vec::new());
    serde_json::to_writer(&mut output, &saved)?;
    Ok(output.0)
}

/// Encodes the baseline that follows `committed` and names its epoch.
///
/// An unchanged state keeps its epoch, so the bytes stay equal and nothing is
/// written. A changed one gets a new random epoch: a state that returns (a
/// service start type flipping between two values) must not have the bytes it
/// had before, because [`stable_event_id`] derives from them. Random rather
/// than counted, so that a lost baseline or a restored machine image does not
/// repeat old epochs either.
#[cfg(any(windows, test))]
pub fn encode_next_baseline(
    previous: Option<&Snapshot>,
    committed: Option<&[u8]>,
    next: &mut Snapshot,
) -> anyhow::Result<Vec<u8>> {
    next.epoch = previous.and_then(|previous| previous.epoch);
    let unchanged = encode_baseline(next)?;
    if committed == Some(unchanged.as_slice()) {
        return Ok(unchanged);
    }
    next.epoch = Some(uuid::Uuid::new_v4());
    encode_baseline(next)
}

pub fn decode_baseline(bytes: &[u8]) -> anyhow::Result<Snapshot> {
    anyhow::ensure!(
        bytes.len() <= MAX_BASELINE_BYTES,
        "registry baseline too large"
    );
    let saved: SavedBaseline = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid registry baseline JSON"))?;
    anyhow::ensure!(
        saved.version == BASELINE_VERSION,
        "unsupported registry baseline version"
    );
    anyhow::ensure!(
        saved.entries.len() <= MAX_ENTRIES,
        "too many registry entries"
    );
    let mut snapshot = Snapshot {
        epoch: saved.epoch,
        users: saved.users,
        unavailable: saved.unavailable,
        ..Snapshot::default()
    };
    for entry in saved.entries {
        let category = SPECS
            .iter()
            .find(|s| s.category == entry.category)
            .map(|s| s.category)
            .ok_or_else(|| anyhow::anyhow!("unknown registry category"))?;
        let key = EntryKey {
            category,
            user_sid: entry.user_sid,
            key_path: entry.key_path,
            value_name: entry.value_name,
        };
        anyhow::ensure!(
            snapshot.entries.insert(key, entry.value).is_none(),
            "duplicate registry entry"
        );
    }
    validate_snapshot(&snapshot)?;
    Ok(snapshot)
}

pub fn load_baseline(path: &std::path::Path) -> anyhow::Result<Option<Snapshot>> {
    use std::io::Read;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= MAX_BASELINE_BYTES as u64,
        "registry baseline is not a bounded regular file"
    );
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_BASELINE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    decode_baseline(&bytes).map(Some)
}

fn below(path: &str, prefix: &str) -> bool {
    path.eq_ignore_ascii_case(prefix)
        || (path
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
            && path.as_bytes().get(prefix.len()) == Some(&b'\\'))
}

fn prefix_index(prefixes: &BTreeSet<String>) -> BTreeSet<String> {
    prefixes
        .iter()
        .map(|prefix| prefix.to_ascii_lowercase())
        .collect()
}

/// Check ancestors with logarithmic set lookups instead of scanning every
/// failed scope for every value. Paths and prefixes compare ASCII case-insensitively.
fn unavailable(index: &BTreeSet<String>, path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut ancestor = lower.as_str();
    loop {
        if index.contains(ancestor) {
            return true;
        }
        let Some((parent, _)) = ancestor.rsplit_once('\\') else {
            return false;
        };
        ancestor = parent;
    }
}

/// What a raw scan could not see: its failed scopes and the user hives it did
/// not observe. A value there is retained from the baseline, so its absence
/// in the retained snapshot says nothing about the registry.
#[derive(Clone, Debug, Default)]
pub struct Unread {
    scopes: BTreeSet<String>,
    /// `None`: no scan was restricted to some users (the default).
    observed_users: Option<BTreeSet<String>>,
}

impl Unread {
    /// Taken from the raw scan, before [`retain_unavailable`].
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn of(raw: &Snapshot) -> Self {
        Self {
            scopes: prefix_index(&raw.unavailable),
            observed_users: Some(raw.users.clone()),
        }
    }

    #[cfg(test)]
    pub fn scopes<'a>(scopes: impl IntoIterator<Item = &'a str>, users: &[&str]) -> Self {
        Self {
            scopes: scopes.into_iter().map(str::to_ascii_lowercase).collect(),
            observed_users: Some(users.iter().map(|user| user.to_string()).collect()),
        }
    }

    pub fn covers(&self, key_path: &str, user_sid: Option<&str>) -> bool {
        unavailable(&self.scopes, key_path)
            || user_sid.is_some_and(|sid| {
                self.observed_users
                    .as_ref()
                    .is_some_and(|users| !users.contains(sid))
            })
    }
}

/// Keep offline hives and failed reads so recovery compares against the last
/// known state. Capacity evicts only inactive user baselines, never machine
/// scopes or users protected by a failed root enumeration.
pub fn retain_unavailable(previous: &Snapshot, mut current: Snapshot) -> anyhow::Result<Snapshot> {
    anyhow::ensure!(!current.incomplete, "registry snapshot incomplete");
    let failed_index = prefix_index(&current.unavailable);
    let observed_users = current.users.clone();
    let mut inactive: BTreeSet<String> = if current.unavailable.contains("HKU") {
        BTreeSet::new()
    } else {
        previous
            .users
            .difference(&observed_users)
            .cloned()
            .collect()
    };
    current.users.extend(previous.users.iter().cloned());
    while current.users.len() > MAX_USERS {
        let sid = inactive
            .pop_first()
            .ok_or_else(|| anyhow::anyhow!("too many active registry users"))?;
        evict_user(&mut current, &sid);
    }
    for (key, value) in &previous.entries {
        if key
            .user_sid
            .as_ref()
            .is_some_and(|sid| !current.users.contains(sid))
        {
            continue;
        }
        if key
            .user_sid
            .as_ref()
            .is_some_and(|sid| !observed_users.contains(sid))
            || unavailable(&failed_index, &key.key_path)
        {
            current.entries.insert(key.clone(), value.clone());
        }
    }
    // Mark only scopes that have never had a readable baseline. Failed reads
    // of known scopes retain their values and must still report recovery changes.
    let failed_scopes = std::mem::take(&mut current.unavailable);
    let unknown_index = prefix_index(&previous.unavailable);
    let unknown_originals: BTreeMap<String, &String> = previous
        .unavailable
        .iter()
        .map(|prefix| (prefix.to_ascii_lowercase(), prefix))
        .collect();
    for failed in &failed_scopes {
        if prefix_user(failed).is_some_and(|sid| !previous.users.contains(sid))
            || unavailable(&unknown_index, failed)
        {
            current.unavailable.insert(failed.clone());
        } else {
            let descendants = format!("{}\\", failed.to_ascii_lowercase());
            for (_, unknown) in unknown_originals
                .range(descendants.clone()..)
                .take_while(|(path, _)| path.starts_with(&descendants))
            {
                current.unavailable.insert((*unknown).clone());
            }
        }
    }
    for prefix in &previous.unavailable {
        let hive = prefix
            .strip_prefix("HKU\\")
            .and_then(|path| path.split('\\').next())
            .map(|hive| hive.strip_suffix("_Classes").unwrap_or(hive));
        if hive.is_some_and(|hive| current.users.contains(hive) && !observed_users.contains(hive)) {
            current.unavailable.insert(prefix.clone());
        }
    }
    current
        .unavailable
        .retain(|prefix| prefix_user(prefix).is_none_or(|sid| current.users.contains(sid)));
    // Also account for retained entries, markers and JSON escaping overhead.
    // Drop whole inactive hives until the same persisted artifact bounds fit.
    while let Err(error) = encode_baseline(&current) {
        let Some(sid) = inactive.pop_first() else {
            return Err(error);
        };
        evict_user(&mut current, &sid);
    }
    Ok(current)
}

fn prefix_user(path: &str) -> Option<&str> {
    path.strip_prefix("HKU\\")
        .and_then(|tail| tail.split('\\').next())
        .map(|hive| hive.strip_suffix("_Classes").unwrap_or(hive))
}

fn evict_user(snapshot: &mut Snapshot, sid: &str) {
    if snapshot.users.remove(sid) {
        snapshot.evicted_users += 1;
    }
    snapshot
        .entries
        .retain(|key, _| key.user_sid.as_deref() != Some(sid));
    snapshot
        .unavailable
        .retain(|prefix| prefix_user(prefix) != Some(sid));
}

/// Canonical HKLM/HKU paths only; reuse the watcher table for native audit events.
/// Classify an observed key object without inventing a value write.
pub fn category_for_key_path(path: &str) -> Option<&'static str> {
    category_for_object(path, None)
}

pub fn category_for_path(path: &str, name: &str) -> Option<&'static str> {
    category_for_object(path, Some(name))
}

fn category_for_object(path: &str, name: Option<&str>) -> Option<&'static str> {
    let (root, tail) = path.split_once('\\')?;
    let (scope, relative) = if root.eq_ignore_ascii_case("HKLM") {
        (Scope::Machine, tail)
    } else if root.eq_ignore_ascii_case("HKU") {
        let (hive, relative) = tail.split_once('\\')?;
        if let Some(sid) = hive.strip_suffix("_Classes") {
            if !valid_sid(sid) {
                return None;
            }
            (Scope::UserClasses, relative)
        } else {
            if !valid_sid(hive) {
                return None;
            }
            (Scope::User, relative)
        }
    } else {
        return None;
    };
    // Audit providers sometimes resolve CurrentControlSet to its numbered
    // alias. Preserve the native event path, but classify all configured sets.
    let numbered = relative.split_once('\\').and_then(|(system, rest)| {
        let (set, tail) = rest.split_once('\\')?;
        (system.eq_ignore_ascii_case("SYSTEM")
            && set.len() == 13
            && set
                .get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ControlSet"))
            && set.as_bytes()[10..].iter().all(u8::is_ascii_digit))
        .then(|| format!("SYSTEM\\CurrentControlSet\\{tail}"))
    });
    let relative = numbered.as_deref().unwrap_or(relative);
    let name = name.map(|name| if name == "(Default)" { "" } else { name });
    SPECS.iter().find_map(|spec| {
        if std::mem::discriminant(&spec.scope) != std::mem::discriminant(&scope) {
            return None;
        }
        let matches = match spec.shape {
            Shape::Values(names) => {
                relative.eq_ignore_ascii_case(spec.path)
                    && name.is_none_or(|name| name_wanted(names, name))
            }
            Shape::Children { child, names } => {
                if name.is_none() && relative.eq_ignore_ascii_case(spec.path) {
                    return Some(spec.category);
                }
                if !below(relative, spec.path) || relative.len() <= spec.path.len() {
                    return None;
                }
                let rest = relative.get(spec.path.len() + 1..)?;
                let shape_matches = match child {
                    None => !rest.is_empty() && !rest.contains('\\'),
                    Some(_) if name.is_none() && !rest.is_empty() && !rest.contains('\\') => true,
                    Some(child) => rest.split_once('\\').is_some_and(|(sub, tail)| {
                        !sub.is_empty() && tail.eq_ignore_ascii_case(child)
                    }),
                };
                shape_matches && name.is_none_or(|name| name_wanted(names, name))
            }
        };
        matches.then_some(spec.category)
    })
}

fn name_wanted(names: &[&str], value: &str) -> bool {
    names.is_empty() || names.iter().any(|n| n.eq_ignore_ascii_case(value))
}

/// Render one raw registry value for telemetry. Text types are decoded
/// (`REG_MULTI_SZ` joined with `|`), numbers printed, anything else
/// hex-encoded. The caller truncates. Shared by the snapshot reader and the
/// ETW writer sensor, so both describe the same data with the same text.
pub fn render_value(kind: u32, data: &[u8]) -> String {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const REG_MULTI_SZ: u32 = 7;
    const REG_QWORD: u32 = 11;
    let wide = |bytes: &[u8]| -> Vec<u16> {
        bytes
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let w = wide(data);
            let end = w.iter().position(|c| *c == 0).unwrap_or(w.len());
            String::from_utf16_lossy(&w[..end])
        }
        REG_MULTI_SZ => wide(data)
            .split(|c| *c == 0)
            .filter(|part| !part.is_empty())
            .map(String::from_utf16_lossy)
            .collect::<Vec<_>>()
            .join("|"),
        REG_DWORD if data.len() == 4 => {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string()
        }
        REG_QWORD if data.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(data);
            u64::from_le_bytes(b).to_string()
        }
        _ => data.iter().take(64).map(|b| format!("{b:02x}")).collect(),
    }
}

/// Cut a rendered value to [`MAX_VALUE_CHARS`]. A cut value ends in a marker
/// with a digest of the full text, so a change past the cut point still
/// changes the snapshot and the analyst sees that data was cut (F106).
pub fn truncate_value(v: &str) -> String {
    use sha2::{Digest, Sha256};
    if v.char_indices().nth(MAX_VALUE_CHARS).is_none() {
        return v.to_string();
    }
    let digest = hex::encode(&Sha256::digest(v.as_bytes())[..16]);
    let marker = format!("…[truncated sha256:{digest}]");
    let keep = MAX_VALUE_CHARS - marker.chars().count();
    let end = v.char_indices().nth(keep).map_or(v.len(), |(i, _)| i);
    format!("{}{marker}", &v[..end])
}

/// Prefix of a value name that is not shown verbatim (see
/// [`escaped_value_name`]). U+FFFD never survives in a verbatim name.
const ESCAPED_NAME_PREFIX: &str = "\u{FFFD}utf16:";

/// Lossless text form of a native registry value name (F52). A name that
/// decodes cleanly and holds no U+FFFD is kept as is; any other name
/// (unpaired surrogates, or a literal U+FFFD) becomes the prefix plus the hex
/// of its UTF-16 units. Two different native names therefore never share a
/// snapshot key.
pub fn escaped_value_name(units: &[u16]) -> String {
    match String::from_utf16(units) {
        Ok(name) if !name.contains('\u{FFFD}') => name,
        _ => hex_name(units),
    }
}

/// Never truncated: registry value names are at most 16,383 UTF-16 units, so
/// the escaped form stays bounded (~64 KiB) and two names that differ only
/// in their tail keep distinct snapshot keys.
fn hex_name(units: &[u16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(ESCAPED_NAME_PREFIX.len() + units.len() * 4);
    out.push_str(ESCAPED_NAME_PREFIX);
    for unit in units {
        let _ = write!(out, "{unit:04x}");
    }
    out
}

/// Snapshot key for a value name: the unnamed value is `(Default)`; a value
/// really named `(Default)` is escaped so it cannot hide the unnamed one.
pub(super) fn snapshot_value_name(name: String) -> String {
    if name.is_empty() {
        "(Default)".to_string()
    } else if name == "(Default)" {
        hex_name(&name.encode_utf16().collect::<Vec<_>>())
    } else {
        name
    }
}

/// Interactive-style account SIDs. Excludes `S-1-5-18/19/20` (service
/// accounts, no Run keys of interest) and the `_Classes` companions.
pub(crate) fn is_user_sid(name: &str) -> bool {
    (name.starts_with("S-1-5-21-") || name.starts_with("S-1-12-1-")) && !name.ends_with("_Classes")
}

fn mark_unavailable(snapshot: &mut Snapshot, raw_bytes: &mut usize, prefix: String) {
    if snapshot.incomplete || snapshot.unavailable.contains(&prefix) {
        return;
    }
    if snapshot.unavailable.len() >= MAX_ENTRIES
        || prefix.len() > MAX_BASELINE_BYTES.saturating_sub(*raw_bytes)
    {
        snapshot.incomplete = true;
        return;
    }
    *raw_bytes += prefix.len();
    snapshot.unavailable.insert(prefix);
}

#[cfg(test)]
pub fn snapshot(reader: &dyn RegistryReader, specs: &[Spec]) -> Snapshot {
    snapshot_with_preferred_users(reader, specs, &BTreeSet::new())
}

/// Previously tracked loaded hives keep their baseline even when more than
/// MAX_USERS profiles are loaded. Additional profiles are visibly untracked.
pub fn snapshot_with_preferred_users(
    reader: &dyn RegistryReader,
    specs: &[Spec],
    preferred_users: &BTreeSet<String>,
) -> Snapshot {
    let mut snap = Snapshot::default();
    let mut raw_bytes = 0usize;
    let hives = match reader.checked_subkeys(RegRoot::Users, "") {
        Ok(hives) => hives,
        Err(_) => {
            mark_unavailable(&mut snap, &mut raw_bytes, "HKU".into());
            Vec::new()
        }
    };
    let loaded_users: BTreeSet<String> = hives
        .iter()
        .filter(|sid| is_user_sid(sid))
        .cloned()
        .collect();
    let sids: Vec<String> = loaded_users
        .intersection(preferred_users)
        .chain(loaded_users.difference(preferred_users))
        .take(MAX_USERS)
        .cloned()
        .collect();
    snap.omitted_users = loaded_users.len().saturating_sub(sids.len());
    snap.users = sids.iter().cloned().collect();

    raw_bytes += snap.users.iter().map(String::len).sum::<usize>();
    for s in specs {
        if snap.incomplete {
            break;
        }
        let targets: Vec<(Option<&str>, RegRoot, String, String)> = match s.scope {
            Scope::Machine => vec![(
                None,
                RegRoot::LocalMachine,
                s.path.to_string(),
                format!("HKLM\\{}", s.path),
            )],
            Scope::User => sids
                .iter()
                .map(|sid| {
                    (
                        Some(sid.as_str()),
                        RegRoot::Users,
                        format!("{sid}\\{}", s.path),
                        format!("HKU\\{sid}\\{}", s.path),
                    )
                })
                .collect(),
            Scope::UserClasses => sids
                .iter()
                .filter(|sid| {
                    let loaded = hives.iter().any(|hive| hive == &format!("{sid}_Classes"));
                    if !loaded {
                        mark_unavailable(&mut snap, &mut raw_bytes, format!("HKU\\{sid}_Classes"));
                    }
                    loaded
                })
                .map(|sid| {
                    (
                        Some(sid.as_str()),
                        RegRoot::Users,
                        format!("{sid}_Classes\\{}", s.path),
                        format!("HKU\\{sid}_Classes\\{}", s.path),
                    )
                })
                .collect(),
        };
        for (sid, root, read_path, shown) in targets {
            if snap.incomplete {
                break;
            }
            let mut read = |read_path: &str, shown: &str| {
                if snap.incomplete {
                    return false;
                }
                let names = match s.shape {
                    Shape::Values(n) => n,
                    Shape::Children { names, .. } => names,
                };
                let values = match reader.checked_values(root, read_path) {
                    Ok(values) => values,
                    Err(_) => {
                        mark_unavailable(&mut snap, &mut raw_bytes, shown.to_string());
                        return !snap.incomplete;
                    }
                };
                for (name, data) in values {
                    if name_wanted(names, &name) {
                        if snap.entries.len() >= MAX_ENTRIES {
                            snap.incomplete = true;
                            return false;
                        }
                        let value_name = snapshot_value_name(name);
                        let data = truncate_value(&data);
                        let size = shown.len()
                            + value_name.len()
                            + data.len()
                            + s.category.len()
                            + sid.map_or(0, str::len);
                        if size > MAX_BASELINE_BYTES.saturating_sub(raw_bytes) {
                            snap.incomplete = true;
                            return false;
                        }
                        raw_bytes += size;
                        snap.entries.insert(
                            EntryKey {
                                category: s.category,
                                user_sid: sid.map(str::to_string),
                                key_path: shown.to_string(),
                                value_name,
                            },
                            data,
                        );
                    }
                }
                true
            };
            match s.shape {
                Shape::Values(_) => {
                    read(&read_path, &shown);
                }
                Shape::Children { child, .. } => {
                    let children = match reader.checked_subkeys(root, &read_path) {
                        Ok(children) => children,
                        Err(_) => {
                            mark_unavailable(&mut snap, &mut raw_bytes, shown.clone());
                            continue;
                        }
                    };
                    for sub in children {
                        let (p, d) = match child {
                            Some(c) => (
                                format!("{read_path}\\{sub}\\{c}"),
                                format!("{shown}\\{sub}\\{c}"),
                            ),
                            None => (format!("{read_path}\\{sub}"), format!("{shown}\\{sub}")),
                        };
                        if !read(&p, &d) {
                            break;
                        }
                    }
                }
            }
        }
    }
    if snap.incomplete {
        return snap;
    }
    // A hive can unload during a poll. Discard its partial read and retain
    // the last complete view rather than interpreting missing keys as deletes.
    match reader.checked_subkeys(RegRoot::Users, "") {
        Ok(loaded) => {
            snap.users.retain(|sid| loaded.contains(sid));
            for hive in hives.iter().filter(|hive| !loaded.contains(hive)) {
                mark_unavailable(&mut snap, &mut raw_bytes, format!("HKU\\{hive}"));
            }
        }
        Err(_) => {
            snap.users.clear();
            mark_unavailable(&mut snap, &mut raw_bytes, "HKU".into());
        }
    }
    let failed_index = prefix_index(&snap.unavailable);
    snap.entries.retain(|key, _| {
        !unavailable(&failed_index, &key.key_path)
            && key
                .user_sid
                .as_ref()
                .is_none_or(|sid| snap.users.contains(sid))
    });
    snap
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: EntryKey,
    pub old: Option<String>,
    pub new: Option<String>,
}

impl Change {
    pub fn action(&self) -> EventAction {
        match (&self.old, &self.new) {
            (None, Some(_)) => EventAction::Create,
            (Some(_), None) => EventAction::Delete,
            _ => EventAction::Modify,
        }
    }
}

/// Which entries two snapshots can be compared on: the hive was read in
/// both, and neither read of its scope failed.
pub(super) struct Comparable<'a> {
    old: &'a Snapshot,
    new: &'a Snapshot,
    old_unknown: BTreeSet<String>,
    new_failed: BTreeSet<String>,
}

impl<'a> Comparable<'a> {
    pub(super) fn new(old: &'a Snapshot, new: &'a Snapshot) -> Self {
        Self {
            old,
            new,
            old_unknown: prefix_index(&old.unavailable),
            new_failed: prefix_index(&new.unavailable),
        }
    }

    pub(super) fn check(&self, key: &EntryKey) -> bool {
        !unavailable(&self.old_unknown, &key.key_path)
            && !unavailable(&self.new_failed, &key.key_path)
            && key
                .user_sid
                .as_ref()
                .is_none_or(|sid| self.old.users.contains(sid) && self.new.users.contains(sid))
    }
}

/// Value-level differences. Entries of a user hive that was not loaded in both
/// snapshots are skipped: a logoff/logon would otherwise look like a mass
/// delete followed by a mass create of that user's Run keys.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let comparable = Comparable::new(old, new);
    let comparable = |k: &EntryKey| comparable.check(k);
    let mut out = Vec::new();
    for (k, v) in &new.entries {
        if !comparable(k) {
            continue;
        }
        match old.entries.get(k) {
            None => out.push(Change {
                key: k.clone(),
                old: None,
                new: Some(v.clone()),
            }),
            Some(prev) if prev != v => out.push(Change {
                key: k.clone(),
                old: Some(prev.clone()),
                new: Some(v.clone()),
            }),
            _ => {}
        }
    }
    for (k, v) in &old.entries {
        if comparable(k) && !new.entries.contains_key(k) {
            out.push(Change {
                key: k.clone(),
                old: Some(v.clone()),
                new: None,
            });
        }
    }
    out
}

impl From<&Change> for RegistryEventData {
    fn from(c: &Change) -> Self {
        RegistryEventData {
            key_path: c.key.key_path.clone(),
            value_name: c.key.value_name.clone(),
            category: c.key.category.to_string(),
            user_sid: c.key.user_sid.clone(),
            old_value: c.old.clone(),
            new_value: c.new.clone(),
            rename_from: None,
            suppressed: None,
            pid: None,
            process_start_time: None,
            short_lived: None,
        }
    }
}

#[derive(Clone, Default)]
struct Bucket {
    start: Option<Instant>,
    used: u32,
    suppressed: u32,
}

/// Per-category event budget. A noisy category (an installer writing hundreds
/// of services) cannot starve a quiet, high-value one (IFEO, Winlogon), and
/// what is dropped is reported as one summary instead of silently lost.
#[derive(Clone, Default)]
pub struct StormGate {
    buckets: HashMap<&'static str, Bucket>,
}

impl StormGate {
    pub fn admit(&mut self, category: &'static str, now: Instant) -> bool {
        let b = self.buckets.entry(category).or_default();
        b.start.get_or_insert(now);
        if b.used < STORM_MAX_PER_WINDOW {
            b.used += 1;
            true
        } else {
            b.suppressed = b.suppressed.saturating_add(1);
            false
        }
    }

    /// Close elapsed windows; returns `(category, suppressed)` for those that
    /// dropped events. Call before admitting a poll's changes.
    pub fn flush(&mut self, now: Instant) -> Vec<(&'static str, u32)> {
        let mut out = Vec::new();
        for (cat, b) in self.buckets.iter_mut() {
            if b.start
                .is_some_and(|s| now.duration_since(s) >= STORM_WINDOW)
            {
                if b.suppressed > 0 {
                    out.push((*cat, b.suppressed));
                }
                *b = Bucket::default();
            }
        }
        out.sort();
        out
    }
}

/// Summary event for events dropped by the [`StormGate`].
pub fn storm_event(category: &str, suppressed: u32) -> RegistryEventData {
    RegistryEventData {
        key_path: String::new(),
        value_name: String::new(),
        category: "storm".into(),
        user_sid: None,
        old_value: None,
        new_value: Some(category.to_string()),
        rename_from: None,
        suppressed: Some(suppressed),
        pid: None,
        process_start_time: None,
        short_lived: None,
    }
}

/// Deterministic identity of one registry event.
///
/// A crash between the durable handoff and the baseline write makes the next
/// run regenerate the same changes from the same on-disk baseline. Random
/// UUIDs would make those look like new events to the backend, repeating
/// detections and automatic responses. The id therefore derives from the
/// persisted baseline the change was computed against plus the change itself:
/// a regenerated change repeats its id. A later recurrence (a value flipping
/// back and forth) gets a new one, because every changed baseline carries an
/// epoch of its own ([`encode_next_baseline`]).
///
/// Not for storm summaries: they do not come from the baseline, and the same
/// count can recur while it stays unchanged.
#[cfg(any(windows, test))]
pub fn stable_event_id(
    baseline: &[u8],
    action: EventAction,
    data: &RegistryEventData,
) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"trapd/registry-event/v1\0");
    hasher.update(Sha256::digest(baseline));
    // Serialisation of these plain structs is deterministic (fixed field order).
    hasher.update(serde_json::to_vec(&(action, data)).unwrap_or_default());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// One poll: diff, then rate-limit. Returns the events to emit. The collector
/// plans through `registry_writer::plan_with_writers`, which must return
/// exactly this when it has no writer evidence; this stays as the reference
/// its tests compare against.
#[cfg(test)]
pub fn plan_events(
    old: &Snapshot,
    new: &Snapshot,
    gate: &mut StormGate,
    now: Instant,
) -> Vec<(EventAction, RegistryEventData)> {
    let mut out: Vec<(EventAction, RegistryEventData)> = gate
        .flush(now)
        .into_iter()
        .map(|(cat, n)| (EventAction::Modify, storm_event(cat, n)))
        .collect();
    for c in diff(old, new) {
        if gate.admit(c.key.category, now) {
            out.push((c.action(), RegistryEventData::from(&c)));
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// In-memory registry: path (lowercase-insensitive not needed) -> values.
    #[derive(Default, Clone)]
    pub struct FakeReg {
        pub values: BTreeMap<(RegRoot, String), Vec<(String, String)>>,
        pub keys: BTreeMap<(RegRoot, String), Vec<String>>,
        pub failed_values: BTreeSet<(RegRoot, String)>,
        pub all_values_unreadable: bool,
        pub failed_subkeys: BTreeSet<(RegRoot, String)>,
    }

    impl FakeReg {
        pub fn set(&mut self, root: RegRoot, path: &str, name: &str, data: &str) {
            let vals = self.values.entry((root, path.into())).or_default();
            vals.retain(|(n, _)| n != name);
            vals.push((name.into(), data.into()));
            // Register ancestors so subkey enumeration works.
            let mut parts: Vec<&str> = path.split('\\').collect();
            while let Some(last) = parts.pop() {
                let parent = parts.join("\\");
                let subs = self.keys.entry((root, parent)).or_default();
                if !subs.iter().any(|s| s == last) {
                    subs.push(last.to_string());
                }
            }
        }
        pub fn remove(&mut self, root: RegRoot, path: &str, name: &str) {
            if let Some(v) = self.values.get_mut(&(root, path.to_string())) {
                v.retain(|(n, _)| n != name);
            }
        }
    }

    impl RegistryReader for FakeReg {
        fn subkeys(&self, root: RegRoot, path: &str) -> Vec<String> {
            self.keys
                .get(&(root, path.to_string()))
                .cloned()
                .unwrap_or_default()
        }
        fn values(&self, root: RegRoot, path: &str) -> Vec<(String, String)> {
            self.values
                .get(&(root, path.to_string()))
                .cloned()
                .unwrap_or_default()
        }
        fn checked_values(&self, root: RegRoot, path: &str) -> Result<Vec<(String, String)>, u32> {
            if self.all_values_unreadable || self.failed_values.contains(&(root, path.into())) {
                Err(5)
            } else {
                Ok(self.values(root, path))
            }
        }
        fn checked_subkeys(&self, root: RegRoot, path: &str) -> Result<Vec<String>, u32> {
            if self.failed_subkeys.contains(&(root, path.into())) {
                Err(5)
            } else {
                Ok(self.subkeys(root, path))
            }
        }
    }

    const SID: &str = "S-1-5-21-1-2-3-1001";
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn user_run(reg: &mut FakeReg, name: &str, data: &str) {
        reg.set(RegRoot::Users, &format!("{SID}\\{RUN}"), name, data);
    }

    #[test]
    fn watched_key_objects_classify_without_fabricated_value_names() {
        assert_eq!(
            category_for_key_path(r"HKLM\SYSTEM\CurrentControlSet\Services\demo"),
            Some("service")
        );
        assert_eq!(
            category_for_key_path(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\cmd.exe"
            ),
            Some("ifeo")
        );
        assert_eq!(category_for_key_path(r"HKLM\Unwatched\demo"), None);
    }

    #[test]
    fn persisted_baseline_detects_offline_modifications() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "before");
        let saved = encode_baseline(&snapshot(&reg, SPECS)).unwrap();
        user_run(&mut reg, "persist", "after");
        let baseline = decode_baseline(&saved).unwrap();
        let changes = diff(&baseline, &snapshot(&reg, SPECS));
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].old.as_deref(), Some("before"));
        assert_eq!(changes[0].new.as_deref(), Some("after"));
    }

    #[test]
    fn event_ids_repeat_for_a_regenerated_change_and_differ_otherwise() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "Updater", r"C:\a.exe");
        let old = snapshot(&reg, SPECS);
        let baseline = encode_baseline(&old).unwrap();
        user_run(&mut reg, "Updater", r"C:\b.exe");
        let new = snapshot(&reg, SPECS);
        let ids = |baseline: &[u8]| -> Vec<uuid::Uuid> {
            plan_events(&old, &new, &mut StormGate::default(), Instant::now())
                .iter()
                .map(|(action, data)| stable_event_id(baseline, action.clone(), data))
                .collect()
        };
        // Crash window: the same baseline and change yield the same ids.
        let first = ids(&baseline);
        assert!(!first.is_empty());
        assert_eq!(first, ids(&baseline));
        // The same change against a later baseline (value flipped back and
        // forth) is a new event.
        assert_ne!(first, ids(&encode_baseline(&new).unwrap()));
        // A different change is a different event.
        user_run(&mut reg, "Updater", r"C:\c.exe");
        let other = plan_events(
            &old,
            &snapshot(&reg, SPECS),
            &mut StormGate::default(),
            Instant::now(),
        );
        let other_ids: Vec<_> = other
            .iter()
            .map(|(action, data)| stable_event_id(&baseline, action.clone(), data))
            .collect();
        assert_ne!(first, other_ids);
    }

    #[test]
    fn a_state_that_returns_gives_new_event_ids_but_a_crash_repeats_them() {
        const BITS: &str = r"SYSTEM\CurrentControlSet\Services\BITS";
        let state = |start: &str| {
            let mut reg = FakeReg::default();
            reg.set(RegRoot::LocalMachine, BITS, "Start", start);
            snapshot(&reg, SPECS)
        };
        let id = |previous: &Snapshot, committed: &[u8], next: &Snapshot| {
            let events = plan_events(previous, next, &mut StormGate::default(), Instant::now());
            assert_eq!(events.len(), 1);
            stable_event_id(committed, events[0].0.clone(), &events[0].1)
        };
        let mut previous = state("3");
        let mut committed = encode_next_baseline(None, None, &mut previous).unwrap();
        let mut seen = BTreeSet::new();
        for start in ["2", "3", "2", "3", "2", "3"] {
            let mut next = state(start);
            let event = id(&previous, &committed, &next);
            assert!(seen.insert(event), "the change to {start} reused an id");
            // Crash before the new baseline is written: the next run loads
            // the committed one and regenerates the same event.
            let reloaded = decode_baseline(&committed).unwrap();
            assert_eq!(encode_baseline(&reloaded).unwrap(), committed);
            assert_eq!(event, id(&reloaded, &committed, &next));

            let saved = encode_next_baseline(Some(&previous), Some(&committed), &mut next).unwrap();
            assert_ne!(saved, committed);
            // A poll without a change keeps the epoch: nothing to write.
            let mut idle = state(start);
            assert_eq!(
                encode_next_baseline(Some(&next), Some(&saved), &mut idle).unwrap(),
                saved
            );
            (previous, committed) = (next, saved);
        }
    }

    #[test]
    fn a_baseline_without_an_epoch_loads_and_gets_one_with_the_next_change() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "Updater", "a.exe");
        let old_file = encode_baseline(&snapshot(&reg, SPECS)).unwrap();
        assert!(!String::from_utf8_lossy(&old_file).contains("epoch"));
        let loaded = decode_baseline(&old_file).unwrap();
        // An idle poll after the update leaves the file as it is.
        let mut idle = snapshot(&reg, SPECS);
        assert_eq!(
            encode_next_baseline(Some(&loaded), Some(&old_file), &mut idle).unwrap(),
            old_file
        );
        user_run(&mut reg, "Updater", "b.exe");
        let mut next = snapshot(&reg, SPECS);
        let saved = encode_next_baseline(Some(&loaded), Some(&old_file), &mut next).unwrap();
        assert!(next.epoch.is_some());
        assert_eq!(decode_baseline(&saved).unwrap().epoch, next.epoch);
    }

    #[test]
    fn unloaded_hives_keep_baseline_until_reloaded() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "before");
        let previous = snapshot(&reg, SPECS);
        let absent = snapshot(&FakeReg::default(), SPECS);
        assert!(diff(&previous, &absent).is_empty());
        let retained = retain_unavailable(&previous, absent).unwrap();
        user_run(&mut reg, "persist", "after");
        assert_eq!(diff(&retained, &snapshot(&reg, SPECS)).len(), 1);
    }

    #[test]
    fn corrupt_and_oversized_baselines_are_rejected() {
        assert!(decode_baseline(b"broken").is_err());
        assert!(decode_baseline(br#"{"version":999,"users":[],"entries":[]}"#).is_err());
        assert!(decode_baseline(&vec![b' '; MAX_BASELINE_BYTES + 1]).is_err());
    }

    #[test]
    fn unreadable_keys_do_not_delete_and_recovery_detects_change() {
        let mut reg = FakeReg::default();
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "a",
            "old",
        );
        let old = snapshot(&reg, SPECS);
        let mut failed = Snapshot::default();
        failed
            .unavailable
            .insert(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into());
        assert!(diff(&old, &failed).is_empty());
        let retained = retain_unavailable(&old, failed).unwrap();
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "a",
            "changed",
        );
        assert_eq!(diff(&retained, &snapshot(&reg, SPECS)).len(), 1);
    }

    #[test]
    fn persisted_baseline_file_is_bounded_and_missing_is_first_install() {
        let directory =
            std::env::temp_dir().join(format!("trapd_registry_baseline_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("baseline.json");
        assert!(load_baseline(&path).unwrap().is_none());
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "before");
        crate::paths::write_atomic(
            &path,
            &encode_baseline(&snapshot(&reg, SPECS)).unwrap(),
            0o600,
        )
        .unwrap();
        assert_eq!(load_baseline(&path).unwrap().unwrap().entries.len(), 1);
        std::fs::write(&path, "invalid").unwrap();
        assert!(load_baseline(&path).is_err());
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_BASELINE_BYTES as u64 + 1)
            .unwrap();
        assert!(load_baseline(&path).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn numbered_control_sets_classify_native_registry_events() {
        assert_eq!(
            category_for_path(r"HKLM\SYSTEM\ControlSet001\Services\demo", "ImagePath"),
            Some("service")
        );
        assert_eq!(
            category_for_path(r"HKLM\SYSTEM\ControlSetXYZ\Services\demo", "ImagePath"),
            None
        );
    }

    #[test]
    fn registry_path_category_matches_shapes_and_names() {
        assert_eq!(
            category_for_path(r"HKLM\system\CurrentControlSet\Services\demo", "ImagePath"),
            Some("service")
        );
        assert_eq!(
            category_for_path(
                r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Parameters",
                "ServiceDll"
            ),
            Some("service")
        );
        assert_eq!(
            category_for_path(r"HKLM\SYSTEM\CurrentControlSet\Services\demo", "Unrelated"),
            None
        );
        assert_eq!(
            category_for_path(
                r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Other",
                "ImagePath"
            ),
            None
        );
        assert_eq!(
            category_for_path(
                &format!(r"HKU\{SID}_Classes\CLSID\{{abc}}\InprocServer32"),
                ""
            ),
            Some("com_hijack")
        );
        assert_eq!(
            category_for_path(&format!(r"HKU\{SID}\{RUN}"), "tool"),
            Some("run_key")
        );
    }

    #[test]
    fn failed_registry_reads_retain_values_without_false_deletes() {
        let mut reg = FakeReg::default();
        let machine_run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        reg.set(RegRoot::LocalMachine, machine_run, "a", "old");
        user_run(&mut reg, "b", "old");
        let previous = snapshot(&reg, SPECS);
        reg.failed_values
            .insert((RegRoot::LocalMachine, machine_run.into()));
        reg.failed_subkeys.insert((RegRoot::Users, String::new()));
        let failed = snapshot(&reg, SPECS);
        assert!(diff(&previous, &failed).is_empty());
        let retained = retain_unavailable(&previous, failed).unwrap();
        assert_eq!(retained.entries, previous.entries);
        reg.failed_values.clear();
        reg.failed_subkeys.clear();
        reg.set(RegRoot::LocalMachine, machine_run, "a", "new");
        assert_eq!(diff(&retained, &snapshot(&reg, SPECS)).len(), 1);
    }

    #[test]
    fn oversized_registry_names_cannot_grow_snapshot_past_byte_budget() {
        let mut reg = FakeReg::default();
        reg.values.insert(
            (
                RegRoot::LocalMachine,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            ),
            (0..3000)
                .map(|i| (format!("{i}{}", "x".repeat(8192)), "value".into()))
                .collect(),
        );
        let captured = snapshot(&reg, SPECS);
        assert!(captured.incomplete);
        assert!(captured.entries.len() < 3000);
    }

    #[test]
    fn incomplete_snapshots_cannot_replace_baseline() {
        let mut reg = FakeReg::default();
        reg.values.insert(
            (
                RegRoot::LocalMachine,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            ),
            (0..=MAX_ENTRIES)
                .map(|i| (format!("a{i}"), "x".into()))
                .collect(),
        );
        let oversized = snapshot(&reg, SPECS);
        assert!(oversized.incomplete);
        assert_eq!(oversized.entries.len(), MAX_ENTRIES);
        assert!(retain_unavailable(&Snapshot::default(), oversized.clone()).is_err());
        assert!(encode_baseline(&oversized).is_err());
    }

    #[test]
    fn persisted_baseline_rejects_invalid_fields_and_duplicate_entries() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "before");
        let snapshot = snapshot(&reg, SPECS);
        let encoded = encode_baseline(&snapshot).unwrap();
        let mut saved: SavedBaseline = serde_json::from_slice(&encoded).unwrap();
        saved.entries.push(SavedEntry {
            category: "run_key".into(),
            user_sid: Some(SID.into()),
            key_path: format!(r"HKU\{SID}\{RUN}"),
            value_name: "persist".into(),
            value: "different".into(),
        });
        assert!(decode_baseline(&serde_json::to_vec(&saved).unwrap()).is_err());
        let mut invalid = snapshot;
        invalid
            .entries
            .values_mut()
            .for_each(|value| *value = "a".repeat(MAX_VALUE_CHARS + 1));
        assert!(encode_baseline(&invalid).is_err());
    }

    #[test]
    fn initially_unreadable_scope_gets_silent_baseline_after_restart_and_recovery() {
        let mut reg = FakeReg::default();
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        reg.set(RegRoot::LocalMachine, path, "preexisting", "old");
        reg.failed_values
            .insert((RegRoot::LocalMachine, path.into()));
        let initial = snapshot(&reg, SPECS);
        let initial = decode_baseline(&encode_baseline(&initial).unwrap()).unwrap();
        reg.failed_values.clear();
        let recovered = snapshot(&reg, SPECS);
        assert!(diff(&initial, &recovered).is_empty());
        let baseline = retain_unavailable(&initial, recovered).unwrap();
        reg.set(RegRoot::LocalMachine, path, "preexisting", "new");
        assert_eq!(diff(&baseline, &snapshot(&reg, SPECS)).len(), 1);
    }

    #[test]
    fn unknown_scope_does_not_expand_when_entire_user_root_is_unreadable() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "known", "old");
        let initial = snapshot(&reg, SPECS);
        assert!(initial
            .unavailable
            .iter()
            .any(|scope| scope.contains("_Classes")));
        reg.failed_subkeys.insert((RegRoot::Users, String::new()));
        let failed = retain_unavailable(&initial, snapshot(&reg, SPECS)).unwrap();
        assert!(!failed.unavailable.contains("HKU"));
        reg.failed_subkeys.clear();
        user_run(&mut reg, "known", "new");
        assert_eq!(diff(&failed, &snapshot(&reg, SPECS)).len(), 1);
    }

    #[test]
    fn persisted_baseline_reports_offline_create_and_delete() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "removed", "old");
        let baseline = decode_baseline(&encode_baseline(&snapshot(&reg, SPECS)).unwrap()).unwrap();
        reg.remove(RegRoot::Users, &format!(r"{SID}\{RUN}"), "removed");
        user_run(&mut reg, "added", "new");
        let changes = diff(&baseline, &snapshot(&reg, SPECS));
        assert_eq!(changes.len(), 2);
        assert!(changes
            .iter()
            .any(|change| matches!(change.action(), EventAction::Create)));
        assert!(changes
            .iter()
            .any(|change| matches!(change.action(), EventAction::Delete)));
    }

    #[test]
    fn encoded_baseline_size_is_bounded_after_json_escaping() {
        let mut reg = FakeReg::default();
        reg.values.insert(
            (
                RegRoot::LocalMachine,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            ),
            (0..1100)
                .map(|i| (format!("{i}{}", "\"".repeat(8192)), "x".into()))
                .collect(),
        );
        let captured = snapshot(&reg, SPECS);
        assert!(!captured.incomplete);
        assert!(encode_baseline(&captured).is_err());
    }

    #[test]
    fn profile_churn_does_not_stop_machine_registry_diffs() {
        let mut previous = Snapshot::default();
        for profile in 1000..=1000 + MAX_USERS {
            let sid = format!("S-1-5-21-1-2-3-{profile}");
            let mut reg = FakeReg::default();
            reg.set(RegRoot::Users, &format!(r"{sid}\{RUN}"), "user", "known");
            reg.set(
                RegRoot::LocalMachine,
                SPECS[0].path,
                "machine",
                &profile.to_string(),
            );
            let next = retain_unavailable(&previous, snapshot(&reg, SPECS)).unwrap();
            assert!(next.users.len() <= MAX_USERS);
            assert!(next.users.contains(&sid));
            assert_eq!(
                diff(&previous, &next)
                    .iter()
                    .filter(|change| change.key.user_sid.is_none())
                    .count(),
                1
            );
            previous = decode_baseline(&encode_baseline(&next).unwrap()).unwrap();
        }
        // Capacity eviction is loss of offline continuity, not a false deletion.
        let mut reloaded = FakeReg::default();
        reloaded.set(
            RegRoot::Users,
            &format!(r"S-1-5-21-1-2-3-1000\{RUN}"),
            "user",
            "offline",
        );
        let next = retain_unavailable(&previous, snapshot(&reloaded, SPECS)).unwrap();
        assert!(diff(&previous, &next)
            .iter()
            .all(|change| change.key.user_sid.is_none()));
        reloaded.set(
            RegRoot::Users,
            &format!(r"S-1-5-21-1-2-3-1000\{RUN}"),
            "user",
            "later",
        );
        assert!(diff(&next, &snapshot(&reloaded, SPECS))
            .iter()
            .any(|change| change.key.user_sid.is_some()));
    }

    #[test]
    fn excess_loaded_users_preserve_active_baselines_and_machine_diffs() {
        let mut reg = FakeReg::default();
        let sid = "S-1-5-21-1-2-3-9999";
        reg.set(
            RegRoot::Users,
            &format!(r"{sid}\{RUN}"),
            "persist",
            "before",
        );
        reg.set(RegRoot::LocalMachine, SPECS[0].path, "machine", "before");
        let previous = snapshot(&reg, SPECS);
        for profile in 100..100 + MAX_USERS {
            let sid = format!("S-1-5-21-1-2-3-{profile}");
            reg.set(RegRoot::Users, &format!(r"{sid}\{RUN}"), "user", "existing");
        }
        reg.set(RegRoot::Users, &format!(r"{sid}\{RUN}"), "persist", "after");
        reg.set(RegRoot::LocalMachine, SPECS[0].path, "machine", "after");
        // Enumeration order/different numeric SID order must not drop the previously tracked SID.
        let captured = snapshot_with_preferred_users(&reg, SPECS, &previous.users);
        assert_eq!(captured.omitted_users, 1);
        assert!(!captured.incomplete);
        assert!(captured.users.contains(sid));
        let next = retain_unavailable(&previous, captured).unwrap();
        let changes = diff(&previous, &next);
        assert_eq!(changes.len(), 2);
        assert!(changes
            .iter()
            .all(|change| change.old.as_deref() == Some("before")));
        assert_eq!(next.evicted_users, 0);
    }

    #[test]
    fn active_failed_reads_survive_inactive_capacity_eviction() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "before");
        for profile in 2000..2000 + MAX_USERS - 1 {
            reg.set(RegRoot::Users, &format!("S-1-5-21-1-2-3-{profile}"), "", "");
        }
        let previous = snapshot(&reg, SPECS);
        let mut reg = FakeReg::default();
        user_run(&mut reg, "persist", "after");
        reg.failed_values
            .insert((RegRoot::Users, format!(r"{SID}\{RUN}")));
        reg.set(RegRoot::Users, "S-1-5-21-1-2-3-9999", "", "");
        reg.set(RegRoot::LocalMachine, SPECS[0].path, "machine", "new");
        let next = retain_unavailable(
            &previous,
            snapshot_with_preferred_users(&reg, SPECS, &previous.users),
        )
        .unwrap();
        assert_eq!(next.users.len(), MAX_USERS);
        assert_eq!(next.evicted_users, 1);
        assert!(next.entries.values().any(|value| value == "before"));
        assert_eq!(diff(&previous, &next).len(), 1);
        reg.failed_values.clear();
        assert!(diff(
            &next,
            &snapshot_with_preferred_users(&reg, SPECS, &next.users)
        )
        .iter()
        .any(|change| change.old.as_deref() == Some("before")
            && change.new.as_deref() == Some("after")));
    }

    #[test]
    fn failed_user_root_enumeration_preserves_baselines_and_machine_checks() {
        let mut previous = Snapshot::default();
        for profile in 1000..1000 + MAX_USERS {
            previous.users.insert(format!("S-1-5-21-1-2-3-{profile}"));
        }
        let mut reg = FakeReg::default();
        reg.failed_subkeys.insert((RegRoot::Users, "".into()));
        reg.set(RegRoot::LocalMachine, SPECS[0].path, "machine", "new");
        let next = retain_unavailable(
            &previous,
            snapshot_with_preferred_users(&reg, SPECS, &previous.users),
        )
        .unwrap();
        assert_eq!(next.users, previous.users);
        assert_eq!(next.evicted_users, 0);
        assert_eq!(diff(&previous, &next).len(), 1);
    }

    fn budget_entry(sid: Option<&str>, index: usize, value: String) -> (EntryKey, String) {
        (
            EntryKey {
                category: "run_key",
                user_sid: sid.map(str::to_owned),
                key_path: sid.map_or_else(
                    || format!(r"HKLM\{}", SPECS[0].path),
                    |sid| format!(r"HKU\{sid}\{RUN}"),
                ),
                value_name: format!("value{index}"),
            },
            value,
        )
    }

    #[test]
    fn inactive_hives_are_evicted_for_entry_and_encoded_byte_limits() {
        for (old_count, new_count, value) in [
            (MAX_ENTRIES, 1, "x".to_owned()),
            (10_000, 7_000, "x".repeat(MAX_VALUE_CHARS)),
            // JSON escaping can exhaust the file bound before the raw-byte bound.
            (10_000, 5_000, "\n".repeat(512)),
        ] {
            let previous = Snapshot {
                users: [SID.to_owned()].into_iter().collect(),
                entries: (0..old_count)
                    .map(|index| budget_entry(Some(SID), index, value.clone()))
                    .collect(),
                unavailable: [format!(r"HKU\{SID}_Classes")].into_iter().collect(),
                ..Snapshot::default()
            };
            assert!(encode_baseline(&previous).is_ok());
            let current = Snapshot {
                entries: (0..new_count)
                    .map(|index| budget_entry(None, index, value.clone()))
                    .collect(),
                ..Snapshot::default()
            };
            assert!(encode_baseline(&current).is_ok());
            let next = retain_unavailable(&previous, current).unwrap();
            assert_eq!(next.evicted_users, 1);
            assert!(next.users.is_empty());
            assert!(next.unavailable.is_empty());
            assert_eq!(next.entries.len(), new_count);
            assert_eq!(diff(&previous, &next).len(), new_count);
            assert!(encode_baseline(&next).is_ok());
        }
    }

    #[test]
    fn inactive_unknown_markers_are_evicted_without_blocking_machine_checks() {
        let previous = Snapshot {
            users: [SID.to_owned()].into_iter().collect(),
            unavailable: (0..MAX_ENTRIES)
                .map(|index| format!(r"HKU\{SID}_Classes\CLSID\{{{index}}}\InprocServer32"))
                .collect(),
            ..Snapshot::default()
        };
        assert!(encode_baseline(&previous).is_ok());
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, "S-1-5-21-1-2-3-9999", "", "");
        reg.set(RegRoot::LocalMachine, SPECS[0].path, "machine", "new");
        let next = retain_unavailable(&previous, snapshot(&reg, SPECS)).unwrap();
        assert_eq!(next.evicted_users, 1);
        assert!(!next.users.contains(SID));
        assert_eq!(next.unavailable.len(), 1);
        assert!(next
            .unavailable
            .contains(r"HKU\S-1-5-21-1-2-3-9999_Classes"));
        assert_eq!(diff(&previous, &next).len(), 1);
        assert!(encode_baseline(&next).is_ok());
    }

    #[test]
    fn newly_tracked_user_retains_initially_unknown_classes_scope() {
        let mut reg = FakeReg::default();
        user_run(&mut reg, "known", "before");
        let initial = retain_unavailable(&Snapshot::default(), snapshot(&reg, SPECS)).unwrap();
        assert!(initial.unavailable.contains(&format!(r"HKU\{SID}_Classes")));
        let restored = decode_baseline(&encode_baseline(&initial).unwrap()).unwrap();
        let path = format!(r"{SID}_Classes\CLSID\{{new}}\InprocServer32");
        reg.set(RegRoot::Users, &path, "", "existing.dll");
        let readable = snapshot(&reg, SPECS);
        assert!(diff(&restored, &readable).is_empty());
        let known = retain_unavailable(&restored, readable).unwrap();
        reg.set(RegRoot::Users, &path, "", "changed.dll");
        assert_eq!(diff(&known, &snapshot(&reg, SPECS)).len(), 1);
    }

    fn pending_test_event(name: &str) -> crate::schema::AgentEvent {
        use crate::schema::{AgentEvent, EventClass, EventData, Severity};
        AgentEvent::new(
            "test".into(),
            "host".into(),
            EventClass::Registry,
            EventAction::Modify,
            Severity::Info,
            EventData::Registry(RegistryEventData {
                key_path: format!(r"HKLM\{}", SPECS[0].path),
                value_name: name.into(),
                category: "run_key".into(),
                old_value: Some("before".into()),
                new_value: Some("after".into()),
                user_sid: None,
                rename_from: None,
                suppressed: None,
                pid: None,
                process_start_time: None,
                short_lived: None,
            }),
        )
        .with_source("windows_registry_snapshot")
    }

    fn pending_test_poll(events: Vec<crate::schema::AgentEvent>) -> PendingRegistryPoll {
        let mut reg = FakeReg::default();
        let mut gate = StormGate::default();
        for event in &events {
            let crate::schema::EventData::Registry(data) = &event.data else {
                panic!("registry fixture required");
            };
            reg.set(
                RegRoot::LocalMachine,
                SPECS[0].path,
                &data.value_name,
                data.new_value.as_deref().unwrap(),
            );
            assert!(gate.admit("run_key", Instant::now()));
        }
        let next = snapshot(&reg, SPECS);
        let saved = encode_baseline(&next).unwrap();
        PendingRegistryPoll::new(next, saved, gate, events)
    }

    #[tokio::test]
    async fn failed_registry_receipts_retry_stable_ids_without_spool_growth() {
        let mut spool = crate::pipeline::Spool::in_memory(2);
        let unrelated = pending_test_event("unrelated");
        let unrelated_id = unrelated.event_id;
        spool.push(unrelated).unwrap();
        let event = pending_test_event("pending");
        let id = event.event_id;
        let timestamp = event.timestamp;
        let sequence = event.sequence_number();
        let mut pending = pending_test_poll(vec![event]);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        for _ in 0..5 {
            let (result, ()) = tokio::join!(pending.handoff(&tx, true), async {
                let event = rx.recv().await.unwrap();
                assert_eq!(event.event_id, id);
                assert_eq!(event.timestamp, timestamp);
                assert_eq!(event.sequence_number(), sequence);
                spool.push(event).unwrap();
            });
            assert!(result.is_err());
            assert_eq!(pending.next_index, 0);
            assert_eq!(spool.len(), 2);
            assert_eq!(spool.dropped_total(), 0);
            assert!(spool
                .peek_batch(2)
                .iter()
                .any(|entry| entry.event.event_id == unrelated_id));
        }
        assert!(
            pending.into_checkpoint().is_err(),
            "failed receipts cannot advance the registry baseline"
        );
    }

    #[tokio::test]
    async fn offline_registry_poll_completes_without_a_durable_receipt() {
        let event = pending_test_event("offline");
        let id = event.event_id;
        let mut pending = pending_test_poll(vec![event]);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        pending.handoff(&tx, false).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().event_id, id);
        assert!(rx.try_recv().is_err());
        assert!(pending.into_checkpoint().is_ok());
    }

    #[tokio::test]
    async fn registry_retry_skips_confirmed_events_after_partial_durable_success() {
        let dir =
            std::env::temp_dir().join(format!("trapd-registry-receipt-{}", uuid::Uuid::new_v4()));
        let path = dir.join("queue.journal");
        let mut durable = crate::pipeline::Spool::durable_at(path.clone(), 10);
        let mut failed = crate::pipeline::Spool::in_memory(10);
        let first = pending_test_event("first");
        let first_id = first.event_id;
        let second = pending_test_event("second");
        let second_id = second.event_id;
        let mut pending = pending_test_poll(vec![first, second]);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let (result, ()) = tokio::join!(pending.handoff(&tx, true), async {
            let event = rx.recv().await.unwrap();
            assert_eq!(event.event_id, first_id);
            durable.push(event).unwrap();
            let event = rx.recv().await.unwrap();
            assert_eq!(event.event_id, second_id);
            failed.push(event).unwrap();
        });
        assert!(result.is_err());
        assert_eq!(pending.next_index, 1);
        let (result, ()) = tokio::join!(pending.handoff(&tx, true), async {
            let event = rx.recv().await.unwrap();
            assert_eq!(
                event.event_id, second_id,
                "confirmed first change must not be resent"
            );
            durable.push(event).unwrap();
        });
        result.unwrap();
        assert_eq!(pending.next_index, 2);
        assert!(rx.try_recv().is_err());
        let (next, saved, gate) = pending.into_checkpoint().unwrap();
        assert_eq!(next.entries.len(), 2);
        assert_eq!(decode_baseline(&saved).unwrap().entries, next.entries);
        assert_eq!(gate.buckets["run_key"].used, 2);
        assert_eq!(durable.len(), 2);
        drop(durable);
        let recovered = crate::pipeline::Spool::durable_at(path, 10);
        assert_eq!(
            recovered
                .peek_batch(2)
                .iter()
                .map(|entry| entry.event.event_id)
                .collect::<Vec<_>>(),
            vec![first_id, second_id]
        );
        drop(recovered);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn previously_empty_user_hive_reports_offline_creation_after_unload_and_restart() {
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, SID, "", "");
        let known_empty = snapshot(&reg, SPECS);
        assert!(known_empty.entries.is_empty());
        let unloaded =
            retain_unavailable(&known_empty, snapshot(&FakeReg::default(), SPECS)).unwrap();
        let restored = decode_baseline(&encode_baseline(&unloaded).unwrap()).unwrap();
        user_run(&mut reg, "offline", "new");
        let changes = diff(&restored, &snapshot(&reg, SPECS));
        assert_eq!(changes.len(), 1);
        assert!(matches!(changes[0].action(), EventAction::Create));
    }

    #[test]
    fn unread_classes_hive_keeps_unknown_marker_across_logoff_and_restart() {
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, SID, "", "");
        let initial = snapshot(&reg, SPECS);
        let marker = format!(r"HKU\{SID}_Classes");
        assert!(initial.unavailable.contains(&marker));
        let unloaded = retain_unavailable(&initial, snapshot(&FakeReg::default(), SPECS)).unwrap();
        let restored = decode_baseline(&encode_baseline(&unloaded).unwrap()).unwrap();
        assert!(restored.unavailable.contains(&marker));
        reg.set(
            RegRoot::Users,
            &format!(r"{SID}_Classes\CLSID\{{known}}\InprocServer32"),
            "",
            "existing.dll",
        );
        assert!(diff(&restored, &snapshot(&reg, SPECS)).is_empty());
    }

    #[test]
    fn unreadable_child_scopes_are_bounded_while_scanning() {
        for suffix in ["x".repeat(240), String::new()] {
            let mut reg = FakeReg {
                all_values_unreadable: true,
                ..FakeReg::default()
            };
            for index in 0..7 {
                let sid = format!("S-1-5-21-1-2-3-{}", 1000 + index);
                reg.set(RegRoot::Users, &sid, "", "");
                reg.set(RegRoot::Users, &format!("{sid}_Classes"), "", "");
                reg.keys.insert(
                    (RegRoot::Users, format!(r"{sid}_Classes\CLSID")),
                    (0..8192).map(|index| format!("{index}{suffix}")).collect(),
                );
            }
            let captured = snapshot(&reg, SPECS);
            assert!(captured.incomplete);
            assert!(captured.unavailable.len() <= MAX_ENTRIES);
            assert!(
                captured.unavailable.iter().map(String::len).sum::<usize>() <= MAX_BASELINE_BYTES
            );
            if suffix.is_empty() {
                assert_eq!(captured.unavailable.len(), MAX_ENTRIES);
            }
        }
    }

    #[test]
    fn unavailable_index_matches_case_insensitively_on_path_boundaries() {
        let index = prefix_index(&BTreeSet::from([r"HKLM\Software\Run".into()]));
        assert!(unavailable(&index, r"hklm\SOFTWARE\run"));
        assert!(unavailable(&index, r"hklm\SOFTWARE\run\child"));
        assert!(!unavailable(&index, r"HKLM\Software\RunOnce"));
    }

    #[test]
    fn hkcu_run_value_added_is_a_create_event() {
        // `reg add HKCU\...\Run /v trapdtest /d "cmd /c echo x"`
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, SID, "", ""); // hive present
        let base = snapshot(&reg, SPECS);
        user_run(&mut reg, "trapdtest", "cmd /c echo x");
        let after = snapshot(&reg, SPECS);

        let mut gate = StormGate::default();
        let ev = plan_events(&base, &after, &mut gate, Instant::now());
        assert_eq!(ev.len(), 1);
        let (action, data) = &ev[0];
        assert!(matches!(action, EventAction::Create));
        assert_eq!(data.category, "run_key");
        assert_eq!(data.value_name, "trapdtest");
        assert_eq!(data.new_value.as_deref(), Some("cmd /c echo x"));
        assert_eq!(data.user_sid.as_deref(), Some(SID));
        assert!(data.key_path.starts_with(&format!("HKU\\{SID}\\Software")));
    }

    #[test]
    fn modify_and_delete_are_reported() {
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, SID, "", "");
        user_run(&mut reg, "a", "one");
        user_run(&mut reg, "b", "two");
        let s0 = snapshot(&reg, SPECS);
        user_run(&mut reg, "a", "changed");
        reg.remove(RegRoot::Users, &format!("{SID}\\{RUN}"), "b");
        let s1 = snapshot(&reg, SPECS);
        let ch = diff(&s0, &s1);
        assert_eq!(ch.len(), 2);
        assert!(ch
            .iter()
            .any(|c| matches!(c.action(), EventAction::Modify) && c.old.as_deref() == Some("one")));
        assert!(ch
            .iter()
            .any(|c| matches!(c.action(), EventAction::Delete) && c.key.value_name == "b"));
    }

    #[test]
    fn unchanged_snapshot_has_no_changes() {
        let mut reg = FakeReg::default();
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "x",
            "y",
        );
        let s = snapshot(&reg, SPECS);
        assert!(diff(&s, &snapshot(&reg, SPECS)).is_empty());
    }

    #[test]
    fn user_logon_does_not_replay_that_users_run_keys() {
        let mut reg = FakeReg::default();
        reg.set(RegRoot::LocalMachine, "x", "", "");
        let before = snapshot(&reg, SPECS); // nobody logged on
        reg.set(RegRoot::Users, SID, "", "");
        user_run(
            &mut reg,
            "OneDrive",
            r"C:\Program Files\OneDrive\OneDrive.exe",
        );
        let after = snapshot(&reg, SPECS);
        assert!(after.users.contains(SID));
        assert!(
            diff(&before, &after).is_empty(),
            "newly loaded hive is baseline"
        );
        // logoff
        assert!(diff(&after, &before).is_empty());
    }

    #[test]
    fn services_ifeo_com_and_defender_are_covered() {
        let mut reg = FakeReg::default();
        reg.set(RegRoot::Users, SID, "", "");
        // COM creation is observable only when the Classes hive was already
        // loaded at baseline; a newly loaded hive may contain old registrations.
        reg.set(RegRoot::Users, &format!("{SID}_Classes"), "", "");
        let base = snapshot(&reg, SPECS);
        reg.set(
            RegRoot::LocalMachine,
            r"SYSTEM\CurrentControlSet\Services\evil",
            "ImagePath",
            r"C:\Users\Public\a.exe",
        );
        reg.set(
            RegRoot::LocalMachine,
            r"SYSTEM\CurrentControlSet\Services\evil",
            "DisplayName", // not watched
            "x",
        );
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            "Debugger",
            "cmd.exe",
        );
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
            r"C:\Temp",
            "0",
        );
        reg.set(
            RegRoot::Users,
            &format!("{SID}_Classes\\CLSID\\{{abc}}\\InprocServer32"),
            "",
            r"C:\Users\u\AppData\x.dll",
        );
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Shell",
            r"explorer.exe, evil.exe",
        );
        reg.set(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            "AppInit_DLLs",
            r"C:\x.dll",
        );
        let ch = diff(&base, &snapshot(&reg, SPECS));
        let cats: BTreeSet<&str> = ch.iter().map(|c| c.key.category).collect();
        for c in [
            "service",
            "ifeo",
            "defender",
            "com_hijack",
            "winlogon",
            "appinit",
        ] {
            assert!(cats.contains(c), "missing {c}: {cats:?}");
        }
        assert!(!ch.iter().any(|c| c.key.value_name == "DisplayName"));
        let com = ch.iter().find(|c| c.key.category == "com_hijack").unwrap();
        assert_eq!(com.key.value_name, "(Default)");
        assert!(com.key.key_path.ends_with("InprocServer32"));
    }

    #[test]
    fn uac_hijack_handlers_are_watched_in_the_per_user_classes_view() {
        let classes = format!("{SID}_Classes");
        let mut reg = FakeReg::default();
        reg.keys
            .entry((RegRoot::Users, String::new()))
            .or_default()
            .extend([SID.to_string(), classes.clone()]);
        let before = snapshot(&reg, SPECS);
        let handlers = [
            r"ms-settings\Shell\Open\command",
            r"mscfile\shell\open\command",
            r"exefile\shell\open\command",
            r"Folder\shell\open\command",
        ];
        for handler in handlers {
            let path = format!("{classes}\\{handler}");
            reg.set(RegRoot::Users, &path, "", r"C:\Users\Public\p.exe");
            reg.set(RegRoot::Users, &path, "DelegateExecute", "");
            // Not part of the bypass: must not cost budget.
            reg.set(RegRoot::Users, &path, "Unrelated", "x");
        }
        let changes = diff(&before, &snapshot(&reg, SPECS));
        assert_eq!(changes.len(), handlers.len() * 2);
        for change in &changes {
            assert_eq!(change.key.category, "uac_hijack");
            assert_eq!(change.key.user_sid.as_deref(), Some(SID));
            assert!(matches!(change.action(), EventAction::Create));
            assert!(matches!(
                change.key.value_name.as_str(),
                "(Default)" | "DelegateExecute"
            ));
        }
        // The fodhelper pair, as the wire carries it.
        let fodhelper = format!(r"HKU\{classes}\ms-settings\Shell\Open\command");
        assert!(changes.iter().any(|c| c.key.key_path == fodhelper
            && c.key.value_name == "(Default)"
            && c.new.as_deref() == Some(r"C:\Users\Public\p.exe")));
        assert_eq!(
            category_for_path(&fodhelper, "DelegateExecute"),
            Some("uac_hijack")
        );
        assert_eq!(category_for_path(&fodhelper, "Unrelated"), None);
        // Native audit records spell the key in any case.
        assert_eq!(
            category_for_path(
                &format!(r"hku\{classes}\MS-SETTINGS\SHELL\OPEN\COMMAND"),
                "delegateexecute"
            ),
            Some("uac_hijack")
        );
        // The machine-wide handler is the legitimate one and is not watched.
        assert_eq!(
            category_for_path(r"HKLM\SOFTWARE\Classes\ms-settings\Shell\Open\command", ""),
            None
        );
        // A baseline holding the new category survives a restart.
        let saved = encode_baseline(&snapshot(&reg, SPECS)).unwrap();
        assert_eq!(
            decode_baseline(&saved).unwrap().entries.len(),
            handlers.len() * 2
        );
    }

    #[test]
    fn uac_hijack_has_its_own_storm_budget() {
        let mut gate = StormGate::default();
        let now = Instant::now();
        for _ in 0..STORM_MAX_PER_WINDOW {
            assert!(gate.admit("com_hijack", now));
        }
        assert!(!gate.admit("com_hijack", now));
        assert!(gate.admit("uac_hijack", now));
    }

    #[test]
    fn storm_gate_caps_per_category_and_summarises() {
        let mut gate = StormGate::default();
        let t0 = Instant::now();
        let admitted = (0..100).filter(|_| gate.admit("service", t0)).count();
        assert_eq!(admitted as u32, STORM_MAX_PER_WINDOW);
        // A different category is unaffected.
        assert!(gate.admit("ifeo", t0));
        assert!(gate.flush(t0).is_empty(), "window still open");
        let later = t0 + STORM_WINDOW;
        assert_eq!(
            gate.flush(later),
            vec![("service", 100 - STORM_MAX_PER_WINDOW)]
        );
        assert!(gate.admit("service", later), "budget restored");
    }

    #[test]
    fn plan_events_limits_a_burst_and_emits_one_summary_later() {
        let reg0 = FakeReg::default();
        let base = snapshot(&reg0, SPECS);
        let mut reg = FakeReg::default();
        for i in 0..200 {
            reg.set(
                RegRoot::LocalMachine,
                &format!(r"SYSTEM\CurrentControlSet\Services\s{i}"),
                "ImagePath",
                "x",
            );
        }
        let new = snapshot(&reg, SPECS);
        let mut gate = StormGate::default();
        let t0 = Instant::now();
        let ev = plan_events(&base, &new, &mut gate, t0);
        assert_eq!(ev.len() as u32, STORM_MAX_PER_WINDOW);
        let ev2 = plan_events(&new, &new, &mut gate, t0 + STORM_WINDOW);
        assert_eq!(ev2.len(), 1);
        assert_eq!(ev2[0].1.category, "storm");
        assert_eq!(ev2[0].1.suppressed, Some(200 - STORM_MAX_PER_WINDOW));
    }

    fn utf16_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn renders_text_numbers_and_binary() {
        assert_eq!(render_value(1, &utf16_bytes(r"C:.exe")), r"C:.exe");
        assert_eq!(render_value(4, &1u32.to_le_bytes()), "1");
        assert_eq!(render_value(3, &[0xde, 0xad]), "dead");
        // REG_MULTI_SZ: each entry ends in a UTF-16 NUL; a second NUL
        // terminates the list. Keep the separator between "a" and "b".
        let multi = [b'a', 0, 0, 0, b'b', 0, 0, 0, 0, 0];
        assert_eq!(render_value(7, &multi), "a|b");
        let single = [b'a', 0, b'b', 0, 0, 0, 0, 0];
        assert_eq!(render_value(7, &single), "ab");
        assert_eq!(render_value(7, &[0, 0, 0, 0]), "");
    }

    #[test]
    fn values_are_truncated_on_char_boundaries() {
        let long = "ä".repeat(MAX_VALUE_CHARS + 50);
        assert_eq!(truncate_value(&long).chars().count(), MAX_VALUE_CHARS);
        assert_eq!(truncate_value("short"), "short");
    }

    /// Regression (F106): a change past the cut point changes the stored value.
    #[test]
    fn truncated_values_still_differ_when_the_tail_differs() {
        let a = format!("{}A", "x".repeat(MAX_VALUE_CHARS + 10));
        let b = format!("{}B", "x".repeat(MAX_VALUE_CHARS + 10));
        let (ta, tb) = (truncate_value(&a), truncate_value(&b));
        assert_ne!(ta, tb);
        assert!(ta.contains("[truncated sha256:"));
        assert!(ta.chars().count() <= MAX_VALUE_CHARS);
        assert_eq!(
            truncate_value(&"y".repeat(MAX_VALUE_CHARS)),
            "y".repeat(MAX_VALUE_CHARS)
        );
    }

    /// Long escaped names that differ only at the end stay distinct.
    #[test]
    fn long_escaped_names_keep_their_tail() {
        let mut a: Vec<u16> = std::iter::once(0xFFFD)
            .chain(std::iter::repeat_n(b'x' as u16, 5000))
            .collect();
        let mut b = a.clone();
        a.push(b'a' as u16);
        b.push(b'b' as u16);
        assert_ne!(escaped_value_name(&a), escaped_value_name(&b));
    }

    /// Regression (F52): distinct native names never share a snapshot key.
    #[test]
    fn value_names_are_escaped_losslessly() {
        let lone_a = [0x0061u16, 0xD800];
        let lone_b = [0x0061u16, 0xDBFF];
        let fffd: Vec<u16> = "a\u{FFFD}".encode_utf16().collect();
        let names = [
            escaped_value_name(&lone_a),
            escaped_value_name(&lone_b),
            escaped_value_name(&fffd),
            escaped_value_name(&"a".encode_utf16().collect::<Vec<_>>()),
        ];
        let unique: BTreeSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
        assert_eq!(names[3], "a");
        assert_eq!(snapshot_value_name(String::new()), "(Default)");
        assert_ne!(snapshot_value_name("(Default)".into()), "(Default)");
        assert_eq!(snapshot_value_name("Run".into()), "Run");
    }

    #[test]
    fn service_account_hives_are_not_watched_as_users() {
        assert!(is_user_sid("S-1-5-21-1-2-3-500"));
        assert!(is_user_sid("S-1-12-1-9-9-9-9"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(!is_user_sid("S-1-5-21-1-2-3-500_Classes"));
        assert!(!is_user_sid(".DEFAULT"));
    }
}
