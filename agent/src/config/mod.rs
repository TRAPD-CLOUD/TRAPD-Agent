use std::path::{Path, PathBuf};
const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use tokio::time::Duration;
use tracing::{debug, info, warn};

use trapd_command::trust::protocol::ConfigOutcome;

use crate::trust::Decided;

use crate::prevention::{
    command_pubkey_path,
    commands::{load_verifying_key, verify_canonical, V2},
};

pub mod logs;
pub use logs::LogSourceConfig;
// Public signed-config API. The Windows binary never constructs sources
// (the collector is Linux-only), so clippy would otherwise flag the
// re-exports as unused.
pub use logs::{MultilineConfig, SourceKind};

fn default_poll_interval() -> u64 {
    60
}
fn default_heartbeat_interval() -> u64 {
    30
}
fn default_config_poll_interval() -> u64 {
    60
}
fn default_fs_watch_paths() -> Vec<String> {
    vec!["/etc".into(), "/bin".into(), "/tmp".into()]
}
fn default_enabled_collectors() -> Vec<String> {
    vec![
        "process".into(),
        "network".into(),
        "system".into(),
        "authlog".into(),
        "filesystem".into(),
        "logs".into(),
    ]
}

fn skip_if_true(v: &bool) -> bool {
    *v
}
fn skip_if_false(v: &bool) -> bool {
    !*v
}
fn skip_if_zero(v: &u64) -> bool {
    *v == 0
}
fn default_fim_interval() -> u64 {
    900
}
fn default_fim_paths() -> Vec<String> {
    vec![
        "/etc".into(),
        "/usr/bin".into(),
        "/usr/sbin".into(),
        "/bin".into(),
        "/sbin".into(),
        "/boot".into(),
    ]
}
fn default_command_poll_interval() -> u64 {
    5
}
fn default_honeytoken_response() -> String {
    "alert".into()
}
/// Decoy files the *Windows* agent plants and watches. Empty by default: the
/// operator decides which paths become honeytokens (the dashboard adds and
/// removes entries). Linux honeytokens are deployed over the signed command
/// channel instead, so Linux ignores this.
/// Kept platform-independent so the canonical signed-config bytes are identical
/// on every OS.
fn default_honeytoken_paths() -> Vec<String> {
    Vec::new()
}
fn default_auto_response_action() -> String {
    "alert".into()
}
fn default_auto_response_min_severity() -> String {
    "critical".into()
}
fn default_auto_response_min_confidence() -> u8 {
    90
}
fn default_memory_scan_interval_secs() -> u64 {
    120
}
fn default_rtr_max_artifact_bytes() -> u64 {
    32_768
}
fn default_siem_format() -> String {
    "cef".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// Seconds between heartbeats (`POST /agents/{id}/heartbeat`). Floored at 5.
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_secs: u64,
    /// Seconds between config pulls (`GET /agents/{id}/config`). Floored at 10.
    #[serde(default = "default_config_poll_interval")]
    pub config_poll_interval_secs: u64,
    #[serde(default = "default_enabled_collectors")]
    pub enabled_collectors: Vec<String>,
    #[serde(default = "default_fs_watch_paths")]
    pub fs_watch_paths: Vec<String>,

    // ── Prevention (active response) ────────────────────────────────────────────────────────────────────
    /// Master switch for the prevention subsystem.  When `false` the engine
    /// never spawns and the agent behaves as pure telemetry.
    #[serde(default = "default_true")]
    pub prevention_enabled: bool,
    /// Interval between calls to `GET /api/v1/agents/{id}/commands`.
    #[serde(default = "default_command_poll_interval")]
    pub command_poll_interval_secs: u64,
    /// Additional IPs that remain reachable when the host is in `isolate`
    /// mode (the management channel is always on the allow-list).
    #[serde(default)]
    pub isolation_allowlist_ips: Vec<String>,

    // ── File Integrity Monitoring (SHA256 FIM) ──────────────────────────────
    /// Master switch for SHA256-based file-integrity monitoring.
    #[serde(default = "default_true")]
    pub fim_enabled: bool,
    /// Roots (files or directories) whose contents are baselined and watched
    /// for cryptographic changes.
    #[serde(default = "default_fim_paths")]
    pub fim_paths: Vec<String>,
    /// Seconds between FIM rescans (floored at 60).
    #[serde(default = "default_fim_interval")]
    pub fim_interval_secs: u64,

    // ── Asset inventory ─────────────────────────────────────────────────────
    /// Master switch for periodic asset-inventory reporting (hardware, OS,
    /// installed software, users).  When `false` no inventory is collected.
    #[serde(default = "default_true")]
    pub inventory_enabled: bool,

    // ── Deception / honeytoken detection (step 2) ───────────────────────────
    /// Master switch for honeytoken-access detection. When `false` the eBPF
    /// match table is not armed and accesses are not raised as detections.
    #[serde(default = "default_true")]
    pub honeytoken_detection_enabled: bool,
    /// Automatic response to a honeytoken access, escalating:
    /// `none` < `alert` < `freeze` < `kill` < `isolate`. Default `alert` (emit a
    /// critical detection only); operators opt in to active response. `freeze`
    /// (alias `jail`) suspends the accessor with SIGSTOP and snapshots it instead
    /// of killing — "freeze, snapshot, then decide" (issue #32, point 5).
    #[serde(default = "default_honeytoken_response")]
    pub honeytoken_response: String,
    /// Extra accessor comms to treat as benign sweepers, on top of the built-in
    /// indexer/AV/backup allowlist (false-positive hardening).
    #[serde(default)]
    pub honeytoken_accessor_allowlist: Vec<String>,
    /// When `true`, a confirmed honeytoken hit also emits a `deception_escalation`
    /// event — the agent's signal for the backend to deploy more bait, redirect
    /// the session into a honeypot, or tarpit it (issue #32, point 5). Default
    /// `false`; escalation is an opt-in, backend-coordinated action.
    #[serde(default)]
    pub honeytoken_deception_escalation: bool,
    /// Decoy file paths the Windows agent plants and monitors (filesystem
    /// honeytokens). Empty entries are ignored; Linux agents ignore the field
    /// entirely (their tokens arrive over the signed command channel).
    #[serde(default = "default_honeytoken_paths")]
    pub honeytoken_paths: Vec<String>,

    // ── Superseded automatic response ───────────────────────────────────────
    // No effect: replaced by `local_prevention` (TRAPD ADR B-0028 §3). Kept in
    // place because the bytes of a v1 config are signed with these fields.
    #[serde(default)]
    pub auto_response_enabled: bool,
    #[serde(default = "default_auto_response_action")]
    pub auto_response_action: String,
    #[serde(default = "default_auto_response_min_severity")]
    pub auto_response_min_severity: String,
    #[serde(default = "default_auto_response_min_confidence")]
    pub auto_response_min_confidence: u8,
    #[serde(default)]
    pub auto_response_allowlist: Vec<String>,

    // ── Process-memory scanning ─────────────────────────────────────────────
    /// Master switch for the periodic `/proc/<pid>/maps` + `environ` scan that
    /// flags anonymous-executable / memfd / deleted-image execution and runtime
    /// `LD_PRELOAD` injection. Reads only `maps`/`environ` (cheap), default on.
    #[serde(default = "default_true")]
    pub memory_scan_enabled: bool,
    /// Seconds between memory sweeps (floored at 30).
    #[serde(default = "default_memory_scan_interval_secs")]
    pub memory_scan_interval_secs: u64,

    // ── Real-Time Response (RTR) ────────────────────────────────────────────
    /// Master opt-in for RTR commands (signed remediation script execution and
    /// artifact collection: file read, directory listing, process-memory dump).
    /// Off by default; every RTR command is still Ed25519-signed by the backend
    /// like any other response command. Operators opt in to live response.
    #[serde(default)]
    pub rtr_enabled: bool,
    /// Maximum bytes returned per RTR artifact (file/memory dump). Larger
    /// payloads are truncated; the result records the original length. Keeps a
    /// single audit event within the backend's per-event size cap.
    #[serde(default = "default_rtr_max_artifact_bytes")]
    pub rtr_max_artifact_bytes: u64,

    // ── Sigma detection rules ───────────────────────────────────────────────
    /// Master switch for the local Sigma detection engine. Default on; the
    /// engine is a no-op until rules are provided (disk `<config>/sigma/` or
    /// the inline `sigma_rules` below).
    #[serde(default = "default_true")]
    pub sigma_enabled: bool,
    /// Inline Sigma rule documents (YAML), delivered over the signed config
    /// channel. Merged with the on-disk `<config>/sigma/` baseline and
    /// recompiled whenever a new config is applied — the backend can ship
    /// detections without an agent restart. Bad rules are skipped, not fatal.
    #[serde(default)]
    pub sigma_rules: Vec<String>,

    // ── Behavioural anomaly baseline ────────────────────────────────────────
    /// Master switch for the statistical anomaly baseline (per-process/user
    /// rolling profiles + z-score scoring). Default on; learns silently and
    /// only scores once a baseline has formed.
    #[serde(default = "default_true")]
    pub anomaly_detection_enabled: bool,

    // ── Vulnerability & compliance ──────────────────────────────────────────
    /// Correlate the installed-package inventory against the local CVE feed
    /// (`<config>/cve_feed.json`) and emit an SBOM (CycloneDX) in the inventory
    /// snapshot. Default on.
    #[serde(default = "default_true")]
    pub vuln_scan_enabled: bool,
    /// Run the built-in CIS-style host-hardening checks in the inventory
    /// snapshot. Default on.
    #[serde(default = "default_true")]
    pub cis_benchmark_enabled: bool,

    // ── SIEM forwarding ─────────────────────────────────────────────────────
    /// Master switch for forwarding every event to external SIEM
    /// infrastructure (in parallel with native backend ingest). Default off.
    #[serde(default)]
    pub siem_enabled: bool,
    /// Wire format: `cef` (ArcSight), `leef` (QRadar) or `json`. Default `cef`.
    #[serde(default = "default_siem_format")]
    pub siem_format: String,
    /// Syslog destination: `unix:///dev/log`, `/dev/log` or `udp://host:514`.
    /// Empty disables the syslog sink.
    #[serde(default)]
    pub siem_syslog_address: String,
    /// Splunk HEC collector URL (e.g. `https://splunk:8088/services/collector`).
    /// Empty disables the HEC sink.
    #[serde(default)]
    pub siem_hec_url: String,
    /// Splunk HEC authentication token. Empty disables the HEC sink.
    #[serde(default)]
    pub siem_hec_token: String,

    // ── Vulnerability feed ──────────────────────────────────────────────────
    /// CVE feed entries delivered over the signed config channel, merged with
    /// the on-disk `<config>/cve_feed.json` for the inventory CVE correlation.
    /// Lets the backend (e.g. the `cve-sync` service) drive the feed without
    /// writing to the host filesystem.
    #[serde(default)]
    pub cve_feed: Vec<crate::inventory::compliance::CveEntry>,

    // ── Generic log collector ───────────────────────────────────────────────
    /// Master switch for the file/journal/syslog collector. Default on; with
    /// an empty `logs` list the collector auto-discovers the built-in Linux
    /// security catalogue (sshd, sudo, auditd, nginx, apache, postgres,
    /// mysql, docker) and only arms sources whose paths actually exist.
    #[serde(default = "default_true", skip_serializing_if = "skip_if_true")]
    pub logs_enabled: bool,
    /// When `logs` is non-empty, also arm the built-in catalogue. Default
    /// `false`: an explicit list is exclusive. Empty `logs` always discovers
    /// builtins (subject to `logs_enabled`).
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub logs_include_builtins: bool,
    /// Explicit log sources. Empty means "use the built-in catalogue".
    /// See [`LogSourceConfig`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<LogSourceConfig>,

    // ── Detection tuning ────────────────────────────────────────────────────
    /// Operator-defined suppressions applied by the detection gate before a
    /// finding is emitted: drop it, keep it as a non-alerting signal, or lower
    /// it one severity step. Managed from the console ("suppress similar").
    /// Last field and omitted when empty, so the canonical (signed) form of a
    /// config without suppressions is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detection_suppressions: Vec<crate::detection::legacy_config::SuppressionRule>,

    // ── Fields below are trailing and omitted at their default, so a config
    // that does not set them signs to the same bytes as before. Keep the
    // order: the backend's canonical serialiser emits them in this order. ──
    /// Per-project rule mode overrides (`shadow` / `signal` / `alert`), set
    /// when a rule is promoted after its shadow period, or silenced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_modes: Vec<RuleModeOverride>,
    /// Windows: real-time ETW sensor (process, network, DNS). Default on;
    /// off falls back to polling.
    #[serde(default = "default_true", skip_serializing_if = "skip_if_true")]
    pub etw_enabled: bool,
    /// Windows: the agent may enable the advanced audit policy subcategories
    /// it relies on (process creation with command line, file system for
    /// decoys). Off by default — audit policy is often owned by GPO; the agent
    /// then only reports the state.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub windows_audit_policy_managed: bool,
    /// Windows: learn tool usage and file habits locally to place decoys that
    /// fit each user. Off by default (employee monitoring needs a legal basis
    /// and, in Germany, works-council consent); switching it off deletes the
    /// local profile.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub deception_activity_learning_enabled: bool,
    /// Windows: operator-approved adaptive decoys. The agent resolves each to
    /// a concrete path locally and reports it after planting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adaptive_decoys: Vec<AdaptiveDecoy>,
    /// Windows: forward PowerShell script blocks (event 4104) to the backend
    /// so it can run script detections. Off by default: script text can hold
    /// credentials, so it only leaves the host when the operator opts in
    /// (bounded in size by the log limits).
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub script_block_capture_enabled: bool,
    /// Windows: tell the signed-in user when a response action changes the
    /// device. Off by default: the notice also reaches an attacker at the keyboard.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub user_response_notifications_enabled: bool,
    /// Windows: tell the signed-in user when the agent detects tampering with
    /// itself. Off by default, for the same reason as the response notices.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub tamper_user_notification: bool,
    /// Linux: report opens of real credential files (`/etc/shadow`, SSH host
    /// keys, sudoers, root's SSH private keys) as `filesystem`/`open` events.
    /// Inode-filtered in the kernel and rate-limited per `(exe, path)`, so it is
    /// on by default; omitted from the signed canonical form while `true`.
    #[serde(default = "default_true", skip_serializing_if = "skip_if_true")]
    pub sensitive_file_read_enabled: bool,
    /// Report the serial number of USB / removable devices in device events.
    /// Off by default: a serial identifies a physical device and, through it,
    /// a person. When off the serial is never read (Linux sysfs) or reported
    /// (Windows), and the instance-id segment that may carry it is replaced
    /// by a per-agent salted hash in `device_id`.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub device_serial_capture_enabled: bool,
    /// SHA-256 SPKI pins (standard base64 of 32 bytes, at most
    /// [`MAX_SIGNED_PINS`]) of the backend TLS chain. Delivered in the signed
    /// config so a local administrator cannot silently remove them; see
    /// `selfprotect::network_guard::signed_pins`. Omitted while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_spki_pins: Vec<String>,
    /// Pins of a tenant-approved TLS-inspection CA, accepted like a backend
    /// pin. Only valid together with `backend_spki_pins`. Omitted while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_inspection_ca_pins: Vec<String>,
    /// Explicit, signed switch-off of pinning: the only way to clear
    /// previously received pins. Excludes both pin lists. Omitted while false.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub tls_pinning_disabled: bool,
    /// Seconds between the agent's own end-to-end self-tests of each deployed
    /// honeytoken. `0` (the default, and omitted from the signed bytes) means the
    /// built-in weekly interval; the backend sends a value only when the project
    /// chose another one. Out-of-range values are clamped on use.
    #[serde(default, skip_serializing_if = "skip_if_zero")]
    pub honeytoken_selftest_interval_secs: u64,
    /// Let the agent move the access time of its own honeytokens now and then so they do not
    /// stand out as files nobody ever opened (`deception::living`). Off by default and omitted
    /// from the signed bytes while off. Declared after `honeytoken_selftest_interval_secs`.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub honeytoken_living_enabled: bool,
    /// Accept only the hybrid post-quantum key exchange (X25519MLKEM768, TLS
    /// 1.3) on the backend channel. Off by default and omitted from the signed
    /// bytes while off: switch it on once every path to the backend (proxies,
    /// TLS inspection) offers it, or the agent cannot connect. Declared after
    /// `honeytoken_living_enabled`.
    #[serde(default, skip_serializing_if = "skip_if_false")]
    pub require_pq_kex: bool,
    /// Detection validation ("Proven Coverage"): `None` (the default, omitted
    /// from the signed bytes) means off. Declared after `require_pq_kex`; the
    /// console only sends it to agents that know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationConfig>,
    /// Windows: name the process that wrote a watched registry value and
    /// report values that exist for less than a snapshot interval, from a
    /// filtered Microsoft-Windows-Kernel-Registry session. Needs
    /// `etw_enabled`. On by default and omitted from the signed bytes while
    /// on; `false` falls back to snapshot and diff without a writer. Declared
    /// after `validation`; the console only sends it to agents that know it.
    #[serde(default = "default_true", skip_serializing_if = "skip_if_true")]
    pub registry_writer_etw_enabled: bool,
    /// Mode and permitted actions per detector class (TRAPD ADR B-0028 §4). A
    /// class without an entry only reports. Empty by default and omitted from
    /// the signed bytes while empty. Declared after
    /// `registry_writer_etw_enabled`; the console only sends it to agents that
    /// know it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_prevention: Vec<LocalPreventionSetting>,
}

/// One class of [`AgentConfig::local_prevention`]. Plain strings: a value this
/// agent does not know must not make it refuse the whole config. Unknown modes
/// only report, unknown classes and actions are ignored. Field order is the
/// signed byte order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPreventionSetting {
    pub class: String,
    pub mode: String,
    #[serde(default)]
    pub actions: Vec<String>,
    /// An approved, expiring pilot. The setting ends with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pilot: Option<LocalPreventionPilot>,
    /// Programs the class must not act on. They stop actions, never a finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<LocalPreventionException>,
}

/// Exactly one of `path` and `sha256`. An entry that breaks this, or has no
/// end, stops every action of the class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPreventionException {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPreventionPilot {
    pub id: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Settings of the built-in detection validation. Field order is the signed
/// byte order the console's `canonicalConfig` reproduces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationConfig {
    /// Seconds between scheduled runs; `0` runs only on request. Values below
    /// one hour are raised to one hour on use.
    pub interval_secs: u64,
    /// Start of the daily run window, minute of the day in UTC (0..1439).
    pub window_start_min: u16,
    /// Length of the window in minutes (30..1440).
    pub window_len_min: u16,
    /// Highest risk class that may run (0 or 1).
    pub max_risk: u8,
    #[serde(default)]
    pub disabled_scenarios: Vec<String>,
    /// Forward marked events to the agent's own SIEM sinks.
    #[serde(default)]
    pub siem_forward: bool,
}

impl ValidationConfig {
    /// The values the agent acts on: out-of-range input is clamped, never
    /// rejected (the whole signed config must not fail because of it).
    pub fn effective(&self) -> Self {
        Self {
            interval_secs: match self.interval_secs {
                0 => 0,
                n => n.max(3600),
            },
            window_start_min: self.window_start_min.min(1439),
            window_len_min: self.window_len_min.clamp(30, 1440),
            max_risk: self.max_risk.min(1),
            disabled_scenarios: self
                .disabled_scenarios
                .iter()
                .take(64)
                .filter(|id| trapd_validation::catalog::is_valid_id(id))
                .cloned()
                .collect(),
            siem_forward: self.siem_forward,
        }
    }
}

/// Upper bound per pin list in the signed config.
pub const MAX_SIGNED_PINS: usize = 8;

impl AgentConfig {
    /// Strict check of the TLS pin fields. A signed config that fails it is
    /// rejected as a whole (the agent keeps its last-known-good config).
    pub fn validate_tls_pins(&self) -> std::result::Result<(), String> {
        use crate::http::tls_pin::parse_canonical_pin;
        for (name, list) in [
            ("backend_spki_pins", &self.backend_spki_pins),
            ("tls_inspection_ca_pins", &self.tls_inspection_ca_pins),
        ] {
            if list.len() > MAX_SIGNED_PINS {
                return Err(format!("{name}: more than {MAX_SIGNED_PINS} pins"));
            }
            for p in list {
                parse_canonical_pin(p).map_err(|e| format!("{name}: {e}"))?;
            }
        }
        if !self.tls_inspection_ca_pins.is_empty() && self.backend_spki_pins.is_empty() {
            return Err("tls_inspection_ca_pins require backend_spki_pins".into());
        }
        if self.tls_pinning_disabled
            && (!self.backend_spki_pins.is_empty() || !self.tls_inspection_ca_pins.is_empty())
        {
            return Err("tls_pinning_disabled excludes pins".into());
        }
        Ok(())
    }
}

pub use trapd_detection::RuleModeOverride;

/// Built-in self-test interval, and the bounds the agent enforces on a configured one
/// (a typo must neither spam the host nor silently switch the test off).
pub const DEFAULT_SELFTEST_INTERVAL_SECS: u64 = 7 * 86_400;
const MIN_SELFTEST_INTERVAL_SECS: u64 = 3_600;
const MAX_SELFTEST_INTERVAL_SECS: u64 = 90 * 86_400;

impl AgentConfig {
    /// The self-test interval in effect.
    pub fn honeytoken_selftest_interval(&self) -> std::time::Duration {
        let secs = match self.honeytoken_selftest_interval_secs {
            0 => DEFAULT_SELFTEST_INTERVAL_SECS,
            n => n.clamp(MIN_SELFTEST_INTERVAL_SECS, MAX_SELFTEST_INTERVAL_SECS),
        };
        std::time::Duration::from_secs(secs)
    }
}

/// An approved adaptive decoy: which candidate (`id` from the recon profile),
/// of which kind, for which user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveDecoy {
    pub id: String,
    pub kind: String,
    pub user: String,
}

fn default_true() -> bool {
    true
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: default_poll_interval(),
            heartbeat_interval_secs: default_heartbeat_interval(),
            config_poll_interval_secs: default_config_poll_interval(),
            enabled_collectors: default_enabled_collectors(),
            fs_watch_paths: default_fs_watch_paths(),
            prevention_enabled: default_true(),
            command_poll_interval_secs: default_command_poll_interval(),
            isolation_allowlist_ips: Vec::new(),
            fim_enabled: default_true(),
            fim_paths: default_fim_paths(),
            fim_interval_secs: default_fim_interval(),
            inventory_enabled: default_true(),
            honeytoken_detection_enabled: default_true(),
            honeytoken_response: default_honeytoken_response(),
            honeytoken_accessor_allowlist: Vec::new(),
            honeytoken_deception_escalation: false,
            honeytoken_paths: default_honeytoken_paths(),
            auto_response_enabled: false,
            auto_response_action: default_auto_response_action(),
            auto_response_min_severity: default_auto_response_min_severity(),
            auto_response_min_confidence: default_auto_response_min_confidence(),
            auto_response_allowlist: Vec::new(),
            detection_suppressions: Vec::new(),
            memory_scan_enabled: default_true(),
            memory_scan_interval_secs: default_memory_scan_interval_secs(),
            rtr_enabled: false,
            rtr_max_artifact_bytes: default_rtr_max_artifact_bytes(),
            sigma_enabled: default_true(),
            sigma_rules: Vec::new(),
            anomaly_detection_enabled: default_true(),
            vuln_scan_enabled: default_true(),
            cis_benchmark_enabled: default_true(),
            siem_enabled: false,
            siem_format: default_siem_format(),
            siem_syslog_address: String::new(),
            siem_hec_url: String::new(),
            siem_hec_token: String::new(),
            cve_feed: Vec::new(),
            logs_enabled: default_true(),
            logs_include_builtins: false,
            logs: Vec::new(),
            rule_modes: Vec::new(),
            etw_enabled: true,
            windows_audit_policy_managed: false,
            deception_activity_learning_enabled: false,
            adaptive_decoys: Vec::new(),
            script_block_capture_enabled: false,
            user_response_notifications_enabled: false,
            tamper_user_notification: false,
            sensitive_file_read_enabled: true,
            device_serial_capture_enabled: false,
            backend_spki_pins: Vec::new(),
            tls_inspection_ca_pins: Vec::new(),
            tls_pinning_disabled: false,
            honeytoken_selftest_interval_secs: 0,
            honeytoken_living_enabled: false,
            require_pq_kex: false,
            validation: None,
            registry_writer_etw_enabled: true,
            local_prevention: Vec::new(),
        }
    }
}

// ── Signed config delivery ──────────────────────────────────────────────────
//
// The backend wraps `AgentConfig` in a `ConfigEnvelope` and signs it with the
// *same* operator-held Ed25519 key the agent already pins for response commands
// (`<config>/command_signing.pub`). The agent re-serialises the deserialised
// envelope to canonical JSON, verifies the signature against that pinned key,
// and rejects anything unsigned or badly-signed — keeping its last-known-good
// config rather than trusting a control plane it cannot authenticate. The
// envelope's `issued_at` MUST increase strictly monotonically per agent, so a
// stale or replayed envelope (a rollback to an older, more-permissive config)
// is refused. This is the config-channel analogue of the command nonce store
// and is documented in AGENTS.md → Backend Implementation Notes → "Signed
// config delivery". It is deliberately distinct from release-artifact signing
// (#30): that anchors trust in the shipped binary, this in the runtime config.

/// Signed body returned by `GET /api/v1/agents/{agent_id}/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedConfig {
    pub envelope: ConfigEnvelope,
    /// Base64-encoded 64-byte Ed25519 signature over `canonical_json(envelope)`.
    pub signature: String,
}

/// Everything the backend signs. All fields are part of the signed body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigEnvelope {
    /// Issue time; MUST be strictly greater than the previously accepted value.
    pub issued_at: DateTime<Utc>,
    /// Agent this config is addressed to; MUST match the local agent id.
    pub agent_id: String,
    /// The delivered configuration.
    pub config: AgentConfig,
    /// Control epoch the backend asks for (plan phase 5.3); only honoured on
    /// a hybrid-verified v2 config, see [`crate::sigv2::request_control_epoch`].
    /// Absent unless the operator enabled it. Older agents ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_control_epoch: Option<u64>,
}

/// A config response in either wire format: v1 [`SignedConfig`] or an
/// envelope-v2 object for context `trapd/config/v1` whose payload is a
/// [`ConfigEnvelope`]. v2 is tried first; the shapes are disjoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireConfig {
    V2(trapd_sig::SignedEnvelope),
    // Boxed: `AgentConfig` is much larger than a v2 envelope.
    V1(Box<SignedConfig>),
}

/// An authenticated config response.
pub struct OpenedConfig {
    pub envelope: ConfigEnvelope,
    /// Algorithms that verified; empty for v1.
    pub algorithms: Vec<trapd_sig::SigAlg>,
    /// `config` exactly as signed; a policy statement hashes this, not what
    /// this build makes of it.
    pub raw_config: serde_json::Value,
    /// The policy statement (`policy`), which only a v2 payload can carry.
    pub policy: Option<serde_json::Value>,
}

/// Signature check of a config response in either wire format. Touches no
/// state; the recipient is for the caller to compare.
pub fn open_wire(
    key: &VerifyingKey,
    v2: Option<&trapd_sig::Verifier>,
    wire: &WireConfig,
    now: DateTime<Utc>,
) -> std::result::Result<OpenedConfig, String> {
    let env = match wire {
        WireConfig::V1(signed) => {
            if v2.is_some_and(|v| !v.policy().accept_legacy_v1) {
                return Err("legacy v1 config refused by signature policy".into());
            }
            verify_canonical(key, &signed.envelope, &signed.signature)?;
            return Ok(OpenedConfig {
                raw_config: serde_json::to_value(&signed.envelope.config)
                    .map_err(|e| e.to_string())?,
                envelope: signed.envelope.clone(),
                algorithms: Vec::new(),
                policy: None,
            });
        }
        WireConfig::V2(env) => env,
    };
    let v2 = v2.ok_or("v2 config but no v2 verifier is configured")?;
    let refuse = |e: trapd_sig::Error| format!("v2 config rejected: {e}");
    let context = trapd_sig::Context::Config;
    let verified = match v2.verify(env, context, now.timestamp()) {
        // A policy statement is ordered by its revision, not by its issue
        // time, so a local clock that is behind must not refuse it.
        Err(trapd_sig::Error::NotYetValid) => trapd_sig::claimed_issued_at(env)
            .and_then(|at| v2.verify(env, context, at).ok())
            .filter(|v| v.payload.get("policy").is_some())
            .ok_or_else(|| refuse(trapd_sig::Error::NotYetValid))?,
        other => other.map_err(refuse)?,
    };
    let envelope: ConfigEnvelope = verified
        .payload_as()
        .map_err(|e| format!("v2 config payload: {e}"))?;
    // Group-addressed configs (one signature per policy version)
    // need a payload without `agent_id`; until that format exists
    // the signed scope must name exactly the envelope's agent.
    if verified.scope.target != trapd_sig::Target::Agent(envelope.agent_id.clone()) {
        return Err("v2 config scope and envelope name different agents".into());
    }
    Ok(OpenedConfig {
        raw_config: verified.payload.get("config").cloned().unwrap_or_default(),
        policy: verified.payload.get("policy").cloned(),
        algorithms: verified.algorithms,
        envelope,
    })
}

/// Verifies `SignedConfig` envelopes against the pinned command-signing key and
/// enforces a strictly increasing `issued_at` high-water mark.
pub struct ConfigVerifier {
    key: VerifyingKey,
    agent_id: String,
    /// `None` where the trust record orders configs.
    watermark: Option<IssuedAtStore>,
    /// Envelope-v2 verifier; `None` refuses v2 configs. Its policy decides
    /// whether v1 is still accepted.
    v2: V2,
}

impl ConfigVerifier {
    /// Load the Ed25519 verifying key (raw 32 bytes) and the persisted
    /// `issued_at` high-water mark. An unreadable or malformed key or existing
    /// watermark fails closed; the caller keeps its last-known-good config.
    pub fn new(pubkey_path: &Path, agent_id: String, watermark_path: &Path) -> Result<Self> {
        // Reuse the response-command key loader so both channels trust the exact
        // same raw 32-byte key provisioned at `<config>/command_signing.pub`.
        let key = load_verifying_key(pubkey_path)?;
        let watermark = Some(IssuedAtStore::load(watermark_path)?);
        info!(path = %pubkey_path.display(), "Signed-config verifier loaded");
        Ok(Self {
            key,
            agent_id,
            watermark,
            v2: V2::None,
        })
    }

    /// For a host whose trust record orders configs ([`crate::trust`]): the old
    /// watermark file is not read and [`Self::verify_wire`] accepts nothing.
    pub fn without_watermark(pubkey_path: &Path, agent_id: String) -> Result<Self> {
        Ok(Self {
            key: load_verifying_key(pubkey_path)?,
            agent_id,
            watermark: None,
            v2: V2::None,
        })
    }

    /// Also accept envelope-v2 configs, verified by `v2`.
    #[cfg(test)]
    pub fn with_v2(mut self, v2: std::sync::Arc<trapd_sig::Verifier>) -> Self {
        self.v2 = V2::Fixed(v2);
        self
    }

    /// Also accept envelope-v2 configs, verified by what `v2` returns when one
    /// arrives.
    pub fn with_live_v2(mut self, v2: fn() -> Option<std::sync::Arc<trapd_sig::Verifier>>) -> Self {
        self.v2 = V2::Live(v2);
        self
    }

    /// Signature check only (v1 or v2). No state is touched.
    fn authenticate(&self, wire: &WireConfig) -> std::result::Result<OpenedConfig, String> {
        open_wire(&self.key, self.v2.current().as_deref(), wire, Utc::now())
    }

    /// The config of a response the trust record has just committed, or
    /// recognised as the committed one. A control epoch the operator asks for
    /// is part of the signed message, not of the config, and counts either way.
    fn committed(&self, wire: &WireConfig) -> std::result::Result<ConfigEnvelope, String> {
        let now = crate::trust::now().effective;
        let opened = open_wire(&self.key, self.v2.current().as_deref(), wire, now)?;
        request_epoch(&opened, wire);
        Ok(opened.envelope)
    }

    /// Verify a config in either wire format and advance the watermark.
    pub fn verify_wire(&mut self, wire: &WireConfig) -> std::result::Result<AgentConfig, String> {
        let opened = self.authenticate(wire)?;
        let config = self.accept(&opened.envelope)?;
        request_epoch(&opened, wire);
        Ok(config)
    }

    /// Verify a signed config end-to-end. Returns the inner `AgentConfig` only
    /// when the signature, recipient and monotonic `issued_at` all check out;
    /// the `Err` string explains the rejection for the caller's log.
    #[cfg(test)]
    pub fn verify(&mut self, signed: &SignedConfig) -> std::result::Result<AgentConfig, String> {
        // Signature check (canonical-JSON, re-serialised) is shared verbatim with
        // the response-command channel via `verify_canonical`, so an unsigned or
        // tampered config is rejected identically to an unsigned/tampered command.
        self.verify_wire(&WireConfig::V1(Box::new(signed.clone())))
    }

    /// Checks after authentication: pins, recipient, freshness, watermark.
    fn accept(&mut self, envelope: &ConfigEnvelope) -> std::result::Result<AgentConfig, String> {
        let Some(watermark) = self.watermark.as_mut() else {
            return Err("config replay state is held elsewhere".into());
        };
        envelope.config.validate_tls_pins()?;

        if envelope.agent_id != self.agent_id {
            return Err(format!(
                "config addressed to {}, not us ({})",
                envelope.agent_id, self.agent_id
            ));
        }

        let issued_at = envelope.issued_at;
        // Guard against an absurd future timestamp (clock-skew tolerance: 5 min),
        // mirroring the response-command freshness check.
        if issued_at > Utc::now() + chrono::Duration::minutes(5) {
            return Err(format!("config issued in the future ({issued_at})"));
        }

        // Monotonic issued_at: reject stale / replayed (rollback) envelopes.
        if let Some(last) = watermark.last() {
            if issued_at <= last {
                return Err(format!(
                    "stale config: issued_at {issued_at} not newer than last accepted {last}"
                ));
            }
        }
        watermark
            .advance(issued_at, &envelope.config)
            .map_err(|e| format!("cannot persist config replay protection: {e:#}"))?;

        debug!(%issued_at, "signed config verified");
        Ok(envelope.config.clone())
    }

    /// True when `signed` is the envelope that is already applied: authentic,
    /// addressed to us, carrying exactly the last accepted `issued_at` and the
    /// same config as `current`. The server re-serves it on every poll; that is
    /// not a rollback, so it must not be reported as a rejection. A different
    /// config under the same `issued_at` still is one.
    #[cfg(test)]
    pub fn is_applied_replay(&self, signed: &SignedConfig, current: &AgentConfig) -> bool {
        self.is_applied_replay_wire(&WireConfig::V1(Box::new(signed.clone())), current)
    }

    /// [`Self::is_applied_replay`] for either wire format.
    pub fn is_applied_replay_wire(&self, wire: &WireConfig, current: &AgentConfig) -> bool {
        let Ok(OpenedConfig { envelope, .. }) = self.authenticate(wire) else {
            return false;
        };
        envelope.agent_id == self.agent_id
            && self.watermark.as_ref().and_then(IssuedAtStore::last) == Some(envelope.issued_at)
            && matches!(
                (
                    serde_json::to_value(&envelope.config),
                    serde_json::to_value(current)
                ),
                (Ok(a), Ok(b)) if a == b
            )
    }
}

fn request_epoch(opened: &OpenedConfig, wire: &WireConfig) {
    if let Some(epoch) = opened.envelope.sig_control_epoch {
        #[cfg(test)]
        trust_record_tests::EPOCH_REQUESTS.with(|r| r.borrow_mut().push(epoch));
        let signed = match wire {
            WireConfig::V2(env) => Some(env),
            WireConfig::V1(_) => None,
        };
        crate::sigv2::request_control_epoch(epoch, &opened.algorithms, signed);
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct IssuedAtRecord {
    issued_at: DateTime<Utc>,
    // Optional only for migration from the original timestamp-only record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config: Option<AgentConfig>,
}

/// Persisted high-water mark of the most recent `issued_at` accepted, so a
/// restart cannot be tricked into re-accepting a stale config (rollback).
struct IssuedAtStore {
    path: PathBuf,
    last: Option<DateTime<Utc>>,
}

impl IssuedAtStore {
    fn load(path: &Path) -> Result<Self> {
        let last = match crate::paths::bounded_regular_bytes(path, MAX_CONFIG_BYTES as u64) {
            Ok(bytes) => Some(
                serde_json::from_slice::<IssuedAtRecord>(&bytes)
                    .context("invalid config issued_at high-water mark")?
                    .issued_at,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).context("cannot read config issued_at high-water mark"),
        };
        Ok(Self {
            path: path.to_path_buf(),
            last,
        })
    }

    fn last(&self) -> Option<DateTime<Utc>> {
        self.last
    }

    fn advance(&mut self, issued_at: DateTime<Utc>, config: &AgentConfig) -> Result<()> {
        anyhow::ensure!(
            self.path.parent().is_some_and(Path::is_dir),
            "config replay state directory is unavailable"
        );
        // Borrowing twin of `IssuedAtRecord` (same field order and names, so
        // the bytes are identical) — avoids deep-cloning the config per accept.
        #[derive(Serialize)]
        struct IssuedAtRecordRef<'a> {
            issued_at: DateTime<Utc>,
            config: &'a AgentConfig,
        }
        let bytes = serde_json::to_vec(&IssuedAtRecordRef { issued_at, config })?;
        anyhow::ensure!(
            bytes.len() <= MAX_CONFIG_BYTES,
            "normalized config exceeds the stored size limit"
        );
        crate::paths::write_atomic(&self.path, &bytes, 0o600)?;
        self.last = Some(issued_at);
        note_applied_revision(issued_at);
        Ok(())
    }
}

fn applied_revision_slot() -> &'static std::sync::RwLock<Option<String>> {
    static SLOT: std::sync::OnceLock<std::sync::RwLock<Option<String>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(Default::default)
}

fn note_applied_revision(issued_at: DateTime<Utc>) {
    note_revision_label(Some(issued_at_label(issued_at)));
}

fn note_revision_label(label: Option<String>) {
    if let Ok(mut slot) = applied_revision_slot().write() {
        *slot = label;
    }
}

/// Revision of the signed config in force, as findings report it
/// (`policy_version`, B-0026 D4): `<control epoch>.<revision>` of a policy
/// statement, or the `issued_at` of a config without one. Set when the
/// persisted config is loaded at startup and when a new one is accepted, in
/// both cases before the config is applied. `None` before any signed config.
pub fn applied_revision() -> Option<String> {
    applied_revision_slot().read().ok()?.clone()
}

pub fn issued_at_label(issued_at: DateTime<Utc>) -> String {
    issued_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

/// State file holding the accepted-config `issued_at` high-water mark.
fn config_watermark_path() -> PathBuf {
    crate::paths::state_dir().join("config_issued_at.json")
}

/// State file holding the last verified config, so the agent keeps its
/// real configuration across restarts.
fn persisted_config_path() -> PathBuf {
    crate::paths::state_dir().join("agent_config.json")
}

/// Load the last accepted config and its replay state. The atomic watermark
/// snapshot is authoritative; the separate cache is only a legacy fallback.
/// Existing corrupt/unreadable state is an error, never permission to reset
/// security policy to defaults. Only a fresh installation starts with defaults.
///
/// Once the protected trust record exists it is the only source; the files in
/// the agent-writable state directory then decide nothing.
pub fn load_persisted() -> Result<AgentConfig> {
    if let Some(state) = committed_state()? {
        return config_from_state(state, &persisted_config_path());
    }
    load_persisted_from(&config_watermark_path(), &persisted_config_path())
}

/// Replay state from the trust record; `None` while there is no record.
fn committed_state() -> Result<Option<Option<ReplayState>>> {
    let crate::trust::StoredConfig::Committed {
        config,
        watermark_only,
        other_identity,
        revision,
    } = crate::trust::stored_config()?
    else {
        return Ok(None);
    };
    let config: Option<AgentConfig> = config
        .map(serde_json::from_value)
        .transpose()
        .context("committed config cannot be read by this agent version")?;
    note_revision_label(revision);
    let foreign_cache = config.is_none() && !watermark_only && other_identity;
    Ok(Some(
        (config.is_some() || watermark_only || foreign_cache).then_some(ReplayState {
            config,
            foreign_cache,
        }),
    ))
}

/// What the replay state says about the config to start with.
struct ReplayState {
    /// Absent only in the original timestamp-only record and with
    /// `foreign_cache`.
    config: Option<AgentConfig>,
    /// Enrolled again and nothing committed yet: `agent_config.json` belongs to
    /// the former identity. It neither counts nor keeps the agent from starting.
    foreign_cache: bool,
}

fn load_persisted_from(watermark_path: &Path, cache_path: &Path) -> Result<AgentConfig> {
    config_from_state(read_replay_state(watermark_path)?, cache_path)
}

/// The replay-state record at `path`; `None` on a fresh installation.
fn read_replay_state(path: &Path) -> Result<Option<ReplayState>> {
    match crate::paths::bounded_regular_bytes(path, MAX_CONFIG_BYTES as u64) {
        Ok(bytes) => {
            let record: IssuedAtRecord =
                serde_json::from_slice(&bytes).context("invalid config replay state at startup")?;
            note_applied_revision(record.issued_at);
            Ok(Some(ReplayState {
                config: record.config,
                foreign_cache: false,
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("cannot read config replay state at startup"),
    }
}

/// [`load_persisted_from`] once the replay state has been read.
fn config_from_state(state: Option<ReplayState>, cache_path: &Path) -> Result<AgentConfig> {
    let has_watermark = match state {
        Some(ReplayState {
            config: Some(cfg), ..
        }) => {
            info!("Loaded last-known-good config from atomic replay state");
            return Ok(cfg);
        }
        Some(ReplayState {
            foreign_cache: true,
            ..
        }) => {
            info!("No config committed for this identity yet; starting with defaults");
            return Ok(AgentConfig::default());
        }
        Some(_) => true,
        None => false,
    };
    match crate::paths::bounded_regular_bytes(cache_path, MAX_CONFIG_BYTES as u64) {
        Ok(bytes) => {
            anyhow::ensure!(
                has_watermark,
                "existing configuration has no replay watermark; refusing policy reset"
            );
            serde_json::from_slice(&bytes).context("invalid last-known-good config")
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !has_watermark => {
            Ok(AgentConfig::default())
        }
        Err(e) => Err(e).context("cannot load last-known-good config; refusing policy reset"),
    }
}

/// How the `agent_config.json` cache disagreed with the authoritative
/// watermark snapshot at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheDivergence {
    /// Unreadable, oversized, not a regular file or not a valid config.
    Corrupt,
    /// A valid config, but not the one last accepted under signature.
    Mismatch,
}

impl CacheDivergence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Mismatch => "mismatch",
        }
    }
}

/// [`load_persisted`] for the agent's own startup: additionally checks the
/// `agent_config.json` cache against the authoritative watermark snapshot and
/// rewrites it from that snapshot when it is missing, corrupt or different.
/// A corrupt or different cache is something only a local writer to the
/// (root-only) state directory causes, so it is returned as a low-severity
/// self-protection finding for the caller to ship.
pub fn load_persisted_and_repair_cache(
) -> Result<(AgentConfig, Option<trapd_schema::DetectionData>)> {
    let state = match committed_state()? {
        Some(state) => state,
        None => read_replay_state(&config_watermark_path())?,
    };
    let (cfg, divergence) = repair_cache(state, &persisted_config_path())?;
    Ok((cfg, divergence.map(|d| cache_divergence_finding(d.0, d.1))))
}

#[cfg(test)]
fn load_and_repair_cache_from(
    watermark_path: &Path,
    cache_path: &Path,
) -> Result<(AgentConfig, Option<(CacheDivergence, bool)>)> {
    repair_cache(read_replay_state(watermark_path)?, cache_path)
}

/// Returns the config plus, when the cache diverged, why and whether the
/// rewrite succeeded. Without a snapshot this is exactly [`config_from_state`].
fn repair_cache(
    state: Option<ReplayState>,
    cache_path: &Path,
) -> Result<(AgentConfig, Option<(CacheDivergence, bool)>)> {
    let cfg = match state {
        Some(ReplayState {
            config: Some(cfg), ..
        }) => cfg,
        state => return Ok((config_from_state(state, cache_path)?, None)),
    };
    info!("Loaded last-known-good config from atomic replay state");

    // (divergence, file must be rewritten)
    let (divergence, rewrite) =
        match crate::paths::bounded_regular_bytes(cache_path, MAX_CONFIG_BYTES as u64) {
            Ok(bytes) => match serde_json::from_slice::<AgentConfig>(&bytes) {
                // Compare normalized forms: fields added by an upgrade (serde
                // defaults) must not count as a difference.
                Ok(cached) => {
                    let differs =
                        serde_json::to_value(&cached).ok() != serde_json::to_value(&cfg).ok();
                    (differs.then_some(CacheDivergence::Mismatch), differs)
                }
                Err(_) => (Some(CacheDivergence::Corrupt), true),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                info!("Config cache missing; rewriting it from the replay state");
                (None, true)
            }
            Err(_) => (Some(CacheDivergence::Corrupt), true),
        };
    if !rewrite {
        return Ok((cfg, None));
    }
    let repaired = match serde_json::to_vec(&cfg)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::paths::write_atomic(cache_path, &b, 0o600))
    {
        Ok(()) => true,
        Err(e) => {
            warn!(error = %e, "cannot rewrite config cache from the replay state");
            false
        }
    };
    if let Some(d) = divergence {
        warn!(
            divergence = d.as_str(),
            repaired,
            path = %cache_path.display(),
            "Config cache does not match the last signed config; ignored it and rewrote it from the replay state"
        );
    }
    Ok((cfg, divergence.map(|d| (d, repaired))))
}

fn cache_divergence_finding(d: CacheDivergence, repaired: bool) -> trapd_schema::DetectionData {
    trapd_schema::DetectionData {
        rule_id: "selfprotect.config_state_tampered".into(),
        title: "Agent config cache was modified outside the agent".into(),
        category: "defense_evasion".into(),
        mitre_tactic: Some("TA0005 Defense Evasion".into()),
        mitre_technique: Some("T1562".into()),
        confidence: 50,
        subject: "trapd-agent".into(),
        detail: format!(
            "agent_config.json was {} at startup; the agent used its last signed config instead{}",
            match d {
                CacheDivergence::Corrupt => "unreadable or invalid",
                CacheDivergence::Mismatch => "different from the last signed config",
            },
            if repaired {
                " and rewrote the file"
            } else {
                "; rewriting the file failed"
            }
        ),
        evidence: serde_json::json!({
            "file": "agent_config.json",
            "divergence": d.as_str(),
            "repaired": repaired,
        }),
        ..Default::default()
    }
}

/// Persist the accepted config to disk (`0600`, atomic). Best-effort: a failure
/// cannot lose the accepted policy: the watermark already contains its snapshot.
fn persist_config(path: &Path, cfg: &AgentConfig) {
    match serde_json::to_vec(cfg) {
        Ok(bytes) => {
            if let Err(e) = crate::paths::write_atomic(path, &bytes, 0o600) {
                warn!(error = %e, "cannot persist last-known-good config");
            }
            // The adopted (signed) policy changed: journal its digest.
            use sha2::{Digest as _, Sha256};
            crate::selfprotect::journal::record(
                "config_changed",
                serde_json::json!({
                    "config_sha256": hex::encode(Sha256::digest(&bytes)),
                    "bytes": bytes.len(),
                }),
            );
        }
        Err(e) => warn!(error = %e, "cannot serialise config for persistence"),
    }
}

/// Callback invoked with the freshly-adopted config after every successful
/// apply. Used to recompile config-delivered artifacts (e.g. Sigma rules) the
/// moment a signed config is verified, without coupling the puller to them.
type ApplyHook = Arc<dyn Fn(&AgentConfig) + Send + Sync>;

pub struct ConfigPuller {
    config: Arc<RwLock<AgentConfig>>,
    client: crate::http::BackendClient,
    config_url: String,
    tokens: std::sync::Arc<crate::identity::SessionTokens>,
    etag: Option<String>,
    verifier: Option<ConfigVerifier>,
    /// Last-known-good copy (`agent_config.json`).
    cache: PathBuf,
    on_apply: Option<ApplyHook>,
}

impl ConfigPuller {
    pub fn new(
        config: Arc<RwLock<AgentConfig>>,
        backend_url: &str,
        agent_id: &str,
        tokens: std::sync::Arc<crate::identity::SessionTokens>,
    ) -> Result<Self> {
        let base = crate::http::normalize_base_url(backend_url);
        // Config updates must be signed with the pinned command-signing key. If
        // the key is absent/malformed we keep last-known-good rather than trust
        // an unauthenticatable channel — matching the response-command path.
        let verifier = match if crate::trust::legacy_files_in_use() {
            ConfigVerifier::new(
                &command_pubkey_path(),
                agent_id.to_string(),
                &config_watermark_path(),
            )
        } else {
            ConfigVerifier::without_watermark(&command_pubkey_path(), agent_id.to_string())
        } {
            Ok(v) => Some(v.with_live_v2(crate::sigv2::get)),
            Err(e) => {
                warn!(
                    error = %e,
                    "signed-config verifier unavailable — backend config updates will be \
                     ignored (keeping last-known-good)"
                );
                None
            }
        };
        Ok(Self {
            config,
            // Fail-closed TLS-pinned control client (#47, H-B): refuses to build
            // without a provisioned `<config>/ca.crt`.
            client: crate::http::control_client()?,
            config_url: format!("{base}/api/v1/agents/{agent_id}/config"),
            tokens,
            etag: None,
            verifier,
            cache: persisted_config_path(),
            on_apply: None,
        })
    }

    /// Register a hook run with the new config after every successful apply.
    pub fn with_apply_hook(mut self, hook: ApplyHook) -> Self {
        self.on_apply = Some(hook);
        self
    }

    pub async fn run(mut self) {
        // First pull immediately on startup, then on the configured cadence.
        // The interval is re-read each round so a backend-delivered change to
        // `config_poll_interval_secs` takes effect without a restart. Floored
        // at 10s so a bad config cannot hammer the backend.
        loop {
            self.pull().await;
            let secs = self
                .config
                .read()
                .map(|c| c.config_poll_interval_secs)
                .unwrap_or_else(|_| default_config_poll_interval())
                .max(10);
            tokio::time::sleep(Duration::from_secs(secs)).await;
        }
    }

    async fn pull(&mut self) {
        let bearer = self.tokens.current().await;
        let mut req = self.client.get(&self.config_url).bearer_auth(&bearer);

        if let Some(etag) = &self.etag {
            req = req.header("If-None-Match", etag.as_str());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                warn!("Config pull failed: {e}");
                return;
            }
        };

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.tokens.report_unauthorized(&bearer).await;
        }

        match resp.status().as_u16() {
            304 => {
                debug!("Config unchanged (304 Not Modified)");
            }
            200 => {
                // Capture (but don't yet cache) the ETag: it is only adopted
                // once the body verifies, so a transiently bad/unsigned config
                // can't latch us into 304s and block a later good update.
                let new_etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = match crate::http::bounded_body(resp, MAX_CONFIG_BYTES).await {
                    Ok(b) => b,
                    Err(e) => {
                        warn!("Failed to read config response body: {e}");
                        return;
                    }
                };
                if self.apply_body(&body) {
                    self.etag = new_etag;
                }
            }
            s => warn!("Config pull returned unexpected status {s}"),
        }
    }

    /// Verify and apply a config response body. Returns `true` only when a new
    /// config was actually adopted, so the caller knows whether to cache the
    /// ETag.
    fn apply_body(&mut self, body: &[u8]) -> bool {
        let Some(verifier) = self.verifier.as_mut() else {
            warn!(
                "received config update but no signing key is provisioned — ignoring \
                 (keeping last-known-good)"
            );
            return false;
        };
        let signed: WireConfig = match serde_json::from_slice(body) {
            Ok(s) => s,
            Err(e) => {
                warn!("Failed to parse signed config response: {e}");
                return false;
            }
        };
        let wire = match serde_json::to_value(&signed) {
            Ok(w) => w,
            Err(e) => {
                warn!("Failed to pass on the signed config: {e}");
                return false;
            }
        };
        let adopt = match crate::trust::admit_config(wire, || verifier.verify_wire(&signed)) {
            Err(e) => {
                warn!(error = %e, "Backend config not committed — keeping last-known-good");
                return false;
            }
            Ok(Decided::Legacy(Ok(new_cfg))) => new_cfg,
            Ok(Decided::Legacy(Err(why))) => {
                let unchanged = self
                    .config
                    .read()
                    .is_ok_and(|cur| verifier.is_applied_replay_wire(&signed, &cur));
                if unchanged {
                    debug!("backend re-served the config that is already applied");
                    return true;
                }
                warn!("Rejected backend config: {why} — keeping last-known-good");
                return false;
            }
            Ok(Decided::Record(ConfigOutcome::Refused { reason })) => {
                warn!(%reason, "Rejected backend config — keeping last-known-good");
                return false;
            }
            Ok(Decided::Record(outcome)) => {
                let committed = match verifier.committed(&signed) {
                    Ok(envelope) => envelope,
                    Err(why) => {
                        warn!("Committed config cannot be opened: {why}");
                        return false;
                    }
                };
                note_revision_label(Some(
                    crate::trust::accepted_revision()
                        .unwrap_or_else(|| issued_at_label(committed.issued_at)),
                ));
                // Normally nothing changes on a repeat. If the answer to the
                // commit was lost, the committed config is not running yet
                // and has to be applied now.
                if outcome == (ConfigOutcome::AlreadyApplied {})
                    && self.is_running(&committed.config)
                {
                    debug!("backend re-served the config that is already applied");
                    return true;
                }
                committed.config
            }
        };
        self.adopt(adopt)
    }

    fn is_running(&self, cfg: &AgentConfig) -> bool {
        self.config.read().is_ok_and(|cur| {
            matches!(
                (serde_json::to_value(&*cur), serde_json::to_value(cfg)),
                (Ok(a), Ok(b)) if a == b
            )
        })
    }

    /// Put a verified config into force.
    fn adopt(&self, new_cfg: AgentConfig) -> bool {
        match self.config.write() {
            Ok(mut cfg) => {
                *cfg = new_cfg.clone();
                drop(cfg);
                persist_config(&self.cache, &new_cfg);
                if let Some(hook) = &self.on_apply {
                    hook(&new_cfg);
                }
                info!("Agent config updated from backend (signature and order verified)");
                true
            }
            Err(e) => {
                warn!("Config RwLock poisoned: {e}");
                false
            }
        }
    }
}

#[cfg(test)]
mod trust_record_tests {
    //! The puller and the loaders on a host with a trust record.
    use super::*;
    use crate::trust::test_support::{config_wire, verifier, write_pubkey, TestHost, AGENT};

    thread_local! {
        pub static EPOCH_REQUESTS: std::cell::RefCell<Vec<u64>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    fn puller(host: &TestHost) -> ConfigPuller {
        let key = write_pubkey(&host.root);
        let watermark = host.state().join("config_issued_at.json");
        let verifier = if crate::trust::legacy_files_in_use() {
            ConfigVerifier::new(&key, AGENT.into(), &watermark)
        } else {
            ConfigVerifier::without_watermark(&key, AGENT.into())
        };
        ConfigPuller {
            config: Arc::default(),
            client: crate::http::BackendClient::for_tests(),
            config_url: String::new(),
            tokens: crate::identity::SessionTokens::fixed("t"),
            etag: None,
            verifier: Some(verifier.unwrap().with_v2(Arc::new(self::verifier()))),
            cache: host.state().join("agent_config.json"),
            on_apply: None,
        }
    }

    fn running(p: &ConfigPuller) -> u64 {
        p.config.read().unwrap().config_poll_interval_secs
    }

    fn apply(p: &mut ConfigPuller, wire: serde_json::Value) -> bool {
        p.apply_body(&serde_json::to_vec(&wire).unwrap())
    }

    fn stored_interval() -> Option<u64> {
        let state = committed_state().unwrap().expect("a record");
        state
            .and_then(|s| s.config)
            .map(|c| c.config_poll_interval_secs)
    }

    #[test]
    fn a_config_is_applied_only_after_its_commit() {
        let host = TestHost::new();
        host.up();
        let mut p = puller(&host);
        assert!(apply(&mut p, config_wire(61, Some(7), None)));
        assert_eq!((running(&p), stored_interval()), (61, Some(61)));
        assert_eq!(applied_revision().as_deref(), Some("1.7"));
        // Lower revision, and one without a statement.
        assert!(!apply(&mut p, config_wire(62, Some(6), None)));
        assert!(!apply(&mut p, config_wire(63, None, None)));
        assert_eq!((running(&p), stored_interval()), (61, Some(61)));
        // Helper gone: nothing is applied any more.
        host.down();
        assert!(!apply(&mut p, config_wire(64, Some(8), None)));
        assert_eq!(running(&p), 61);
    }

    #[test]
    fn a_lost_answer_is_made_up_for_by_the_next_poll() {
        let host = TestHost::new();
        host.up();
        let mut p = puller(&host);
        let wire = config_wire(61, Some(7), None);
        host.loses_answers();
        assert!(!apply(&mut p, wire.clone()));
        assert_eq!(stored_interval(), Some(61), "committed");
        assert_ne!(running(&p), 61, "but not confirmed, so not applied");
        host.up();
        assert!(apply(&mut p, wire));
        assert_eq!(running(&p), 61);
    }

    #[test]
    fn an_already_applied_config_still_delivers_its_epoch_request() {
        let host = TestHost::new();
        host.up();
        let mut p = puller(&host);
        assert!(apply(&mut p, config_wire(61, Some(7), None)));
        EPOCH_REQUESTS.with(|r| r.borrow_mut().clear());
        assert!(apply(&mut p, config_wire(61, Some(7), Some(2))));
        EPOCH_REQUESTS.with(|r| assert_eq!(*r.borrow(), vec![2]));
        assert_eq!(running(&p), 61);
        // A refused config asks for nothing.
        assert!(!apply(&mut p, config_wire(61, Some(6), Some(2))));
        EPOCH_REQUESTS.with(|r| assert_eq!(r.borrow().len(), 1));
    }

    #[test]
    fn without_a_record_or_helper_the_old_files_decide_as_before() {
        let host = TestHost::new();
        host.down();
        assert!(committed_state().unwrap().is_none());
        let mut p = puller(&host);
        let wire = config_wire(61, None, None);
        assert!(apply(&mut p, wire.clone()));
        assert_eq!(running(&p), 61);
        assert!(host.state().join("config_issued_at.json").exists());
        assert!(apply(&mut p, wire), "repeat of the applied config");
        assert_eq!(std::fs::read_dir(host.trust()).unwrap().count(), 0);
    }

    /// The former identity's record and `agent_config.json` stay on the host.
    #[test]
    fn an_agent_enrolled_again_starts_although_the_old_cache_is_there() {
        let host = TestHost::new();
        host.up();
        let cache = host.state().join("agent_config.json");
        let mut p = puller(&host);
        assert!(apply(&mut p, config_wire(61, Some(7), None)));
        assert!(cache.exists());
        let own = trapd_command::trust::store::record_path(&host.trust(), AGENT);
        let start = || {
            let (cfg, divergence) = repair_cache(committed_state().unwrap().unwrap(), &cache)?;
            assert!(divergence.is_none(), "no false tamper finding");
            anyhow::Ok(cfg.config_poll_interval_secs)
        };
        assert_eq!(start().unwrap(), 61);
        // What the host looks like to a new identity, before and after the
        // helper created its record.
        let former = trapd_command::trust::store::record_path(&host.trust(), "former");
        std::fs::rename(&own, former).unwrap();
        let default = AgentConfig::default().config_poll_interval_secs;
        assert_ne!(default, 61);
        assert_eq!(start().unwrap(), default);
        host.up();
        crate::trust::init();
        assert!(own.exists());
        assert_eq!(start().unwrap(), default);
        assert!(apply(&mut p, config_wire(62, Some(1), None)));
        assert_eq!(start().unwrap(), 62);
    }

    /// Without a former identity a cache nobody vouches for is still refused.
    #[test]
    fn a_cache_without_any_replay_state_is_no_config() {
        let host = TestHost::new();
        host.up();
        crate::trust::init();
        let cache = host.state().join("agent_config.json");
        std::fs::write(&cache, b"{}").unwrap();
        assert!(repair_cache(committed_state().unwrap().unwrap(), &cache).is_err());
    }

    #[test]
    fn old_files_mean_nothing_once_the_record_exists() {
        let host = TestHost::new();
        host.down();
        let mut p = puller(&host);
        assert!(apply(&mut p, config_wire(61, None, None)));
        // First contact with the helper takes the old state over.
        host.up();
        crate::trust::init();
        assert_eq!(stored_interval(), Some(61));
        // Forged, damaged or deleted afterwards: no effect, not even an error.
        let old = host.state().join("config_issued_at.json");
        for content in [
            &b"{ damaged"[..],
            b"{\"issued_at\":\"1970-01-01T00:00:00Z\"}",
        ] {
            std::fs::write(&old, content).unwrap();
            assert_eq!(stored_interval(), Some(61));
            let _starts_without_the_old_file = puller(&host);
        }
        std::fs::remove_file(&old).unwrap();
        assert_eq!(stored_interval(), Some(61));
        // A damaged record is an error, never "no config".
        let record = std::fs::read_dir(host.trust())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "json"))
            .unwrap();
        std::fs::write(record, b"{").unwrap();
        assert!(committed_state().is_err());
    }
}

#[cfg(test)]
mod signed_config_tests {
    //! Exercises the agent-side `SignedConfig` contract: an Ed25519-signed
    //! `ConfigEnvelope` is accepted only when the signature verifies against the
    //! pinned key, is addressed to this agent, and carries a strictly increasing
    //! `issued_at`. The signing here mirrors what the backend must do
    //! (`serde_json::to_vec(envelope)` → Ed25519 sign), proving both ends agree
    //! on the canonical byte sequence.
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};

    /// Unique per call. A clock-based name collides between parallel tests on
    /// Windows, where the system clock ticks far more coarsely than on Linux.
    fn tmp(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!("trapd_cfg_{}_{suffix}", uuid::Uuid::new_v4()))
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn the_applied_revision_is_the_rfc3339_issued_at_within_the_backend_bound() {
        let at = DateTime::parse_from_rfc3339("2026-12-20T10:00:00.123456789Z")
            .unwrap()
            .with_timezone(&Utc);
        let label = issued_at_label(at);
        assert_eq!(label, "2026-12-20T10:00:00.123456789Z");
        assert!(label.len() <= 64);
        assert_eq!(
            issued_at_label(
                DateTime::parse_from_rfc3339("2026-12-20T10:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            ),
            "2026-12-20T10:00:00Z"
        );
    }

    /// The slot is process-global and other tests advance stores too, so this
    /// only asserts that accepting or loading a config leaves a revision set.
    #[test]
    fn accepting_and_loading_a_config_records_its_revision() {
        let w = tmp("rev_wm");
        let mut store = IssuedAtStore::load(&w).unwrap();
        store.advance(Utc::now(), &AgentConfig::default()).unwrap();
        assert!(applied_revision().is_some());
        assert!(read_replay_state(&w).unwrap().is_some());
        assert!(applied_revision().is_some());
        let _ = std::fs::remove_file(&w);
    }

    /// Vectors shared with the console, which writes these bytes itself, and
    /// signed by `trapd-signer`; see `crates/trapd-command/tests/signed_messages.rs`.
    #[test]
    fn the_config_vectors_of_the_backend_verify_in_both_formats() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../crates/trapd-command/tests/signed-messages/vectors.json"
        ))
        .unwrap();
        let now = DateTime::from_timestamp(v["now"].as_i64().unwrap(), 0).unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(v["keys"]["current"]["ed25519"].as_str().unwrap())
            .unwrap();
        let key = VerifyingKey::from_bytes(&raw.clone().try_into().unwrap()).unwrap();
        let mut trust = trapd_sig::TrustStore::new();
        trust.insert(
            trapd_sig::TrustedKey::new(
                vec![(trapd_sig::SigAlg::Ed25519, raw)],
                [trapd_sig::Context::Config],
                None,
            )
            .unwrap(),
        );
        let v2 = trapd_sig::Verifier::new(
            trust,
            trapd_sig::VerifierPolicy::production_default(),
            trapd_sig::Identity {
                agent_id: v["agent_id"].as_str().unwrap().into(),
                project_id: v["project_id"].as_str().map(Into::into),
                ..Default::default()
            },
        );
        let configs = v["configs"].as_array().unwrap();
        assert_eq!(configs.len(), 2);
        for c in configs {
            let v1 = serde_json::json!({"envelope": c["envelope"], "signature": c["v1_signature"]});
            for wire in [&v1, &c["v2"]] {
                let wire: WireConfig = serde_json::from_value(wire.clone()).unwrap();
                let opened = open_wire(&key, Some(&v2), &wire, now)
                    .unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
                assert_eq!(
                    serde_json::to_string(&opened.envelope).unwrap(),
                    c["canonical"].as_str().unwrap(),
                    "{}",
                    c["name"]
                );
            }
        }
    }

    fn make_signed(key: &SigningKey, agent_id: &str, issued_at: DateTime<Utc>) -> SignedConfig {
        let envelope = ConfigEnvelope {
            issued_at,
            agent_id: agent_id.into(),
            config: AgentConfig::default(),
            sig_control_epoch: None,
        };
        let canonical = serde_json::to_vec(&envelope).unwrap();
        let signature =
            base64::engine::general_purpose::STANDARD.encode(key.sign(&canonical).to_bytes());
        SignedConfig {
            envelope,
            signature,
        }
    }

    fn verifier(key: &SigningKey, agent_id: &str) -> (ConfigVerifier, PathBuf, PathBuf) {
        let pub_path = tmp("pub");
        let wm_path = tmp("issued.json");
        std::fs::write(&pub_path, key.verifying_key().to_bytes()).unwrap();
        let v = ConfigVerifier::new(&pub_path, agent_id.into(), &wm_path).unwrap();
        (v, pub_path, wm_path)
    }

    fn cleanup(p: PathBuf, w: PathBuf) {
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(w);
    }

    #[test]
    fn registry_writer_sensor_defaults_on_and_keeps_canonical_form() {
        let cfg = AgentConfig::default();
        assert!(cfg.registry_writer_etw_enabled);
        // Omitted at its default so existing signatures stay valid.
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("registry_writer_etw_enabled"));
        let off: AgentConfig =
            serde_json::from_str(r#"{"registry_writer_etw_enabled":false}"#).unwrap();
        assert!(!off.registry_writer_etw_enabled);
        // The switch-off is the last field of the signed bytes.
        let signed = serde_json::to_string(&AgentConfig {
            validation: Some(ValidationConfig {
                interval_secs: 0,
                window_start_min: 0,
                window_len_min: 60,
                max_risk: 0,
                disabled_scenarios: Vec::new(),
                siem_forward: false,
            }),
            ..off
        })
        .unwrap();
        assert!(
            signed.ends_with("\"registry_writer_etw_enabled\":false}"),
            "{signed}"
        );
        assert!(
            signed.find("\"validation\"").unwrap()
                < signed.find("\"registry_writer_etw_enabled\"").unwrap()
        );
    }

    #[test]
    fn sensitive_file_read_defaults_on_and_keeps_canonical_form() {
        let cfg = AgentConfig::default();
        assert!(cfg.sensitive_file_read_enabled);
        // Omitted at its default so existing signatures stay valid.
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("sensitive_file_read_enabled"));
        let off: AgentConfig =
            serde_json::from_str(r#"{"sensitive_file_read_enabled":false}"#).unwrap();
        assert!(!off.sensitive_file_read_enabled);
        assert!(serde_json::to_string(&off)
            .unwrap()
            .contains("\"sensitive_file_read_enabled\":false"));
    }

    #[test]
    fn no_honeytoken_paths_by_default() {
        assert!(AgentConfig::default().honeytoken_paths.is_empty());
        let parsed: AgentConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.honeytoken_paths.is_empty());
    }

    #[test]
    fn accepts_valid_signed_config() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&key, "agent-1", Utc::now());
        assert!(v.verify(&signed).is_ok(), "valid signed config rejected");
        cleanup(p, w);
    }

    #[test]
    fn identical_replay_is_recognised_as_already_applied() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&key, "agent-1", Utc::now());
        let applied = v.verify(&signed).unwrap();
        assert!(
            v.verify(&signed).is_err(),
            "replay must stay rejected by verify"
        );
        assert!(v.is_applied_replay(&signed, &applied));
        cleanup(p, w);
    }

    #[test]
    fn same_issued_at_with_different_config_is_not_a_harmless_replay() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let now = Utc::now();
        let applied = v.verify(&make_signed(&key, "agent-1", now)).unwrap();
        let mut other = ConfigEnvelope {
            issued_at: now,
            agent_id: "agent-1".into(),
            config: AgentConfig::default(),
            sig_control_epoch: None,
        };
        other.config.poll_interval_secs = 1;
        let signature = {
            let bytes = serde_json::to_vec(&other).unwrap();
            base64::engine::general_purpose::STANDARD.encode(key.sign(&bytes).to_bytes())
        };
        let signed = SignedConfig {
            envelope: other,
            signature,
        };
        assert!(!v.is_applied_replay(&signed, &applied));
        cleanup(p, w);
    }

    #[test]
    fn replay_with_a_bad_signature_is_not_treated_as_applied() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&key, "agent-1", Utc::now());
        let applied = v.verify(&signed).unwrap();
        let forged = make_signed(
            &SigningKey::from_bytes(&[9u8; 32]),
            "agent-1",
            signed.envelope.issued_at,
        );
        assert!(!v.is_applied_replay(&forged, &applied));
        cleanup(p, w);
    }

    #[test]
    fn rejects_tampered_config() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let mut signed = make_signed(&key, "agent-1", Utc::now());
        // Flip a field after signing — the signature must no longer verify.
        signed.envelope.config.prevention_enabled = false;
        signed.envelope.config.poll_interval_secs = 999_999;
        assert!(v.verify(&signed).is_err(), "tampered config accepted");
        cleanup(p, w);
    }

    #[test]
    fn rejects_wrong_signing_key() {
        let key = signing_key();
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&attacker, "agent-1", Utc::now());
        assert!(
            v.verify(&signed).is_err(),
            "config signed by wrong key accepted"
        );
        cleanup(p, w);
    }

    #[test]
    fn rejects_wrong_recipient() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&key, "another-agent", Utc::now());
        assert!(
            v.verify(&signed).is_err(),
            "config for another agent accepted"
        );
        cleanup(p, w);
    }

    #[test]
    fn rejects_future_issued_at() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        // Beyond the 5-minute clock-skew tolerance → rejected.
        let signed = make_signed(&key, "agent-1", Utc::now() + chrono::Duration::minutes(10));
        assert!(
            v.verify(&signed).is_err(),
            "config issued far in the future accepted"
        );
        cleanup(p, w);
    }

    #[test]
    fn enforces_monotonic_issued_at() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let t1 = Utc::now();
        assert!(v.verify(&make_signed(&key, "agent-1", t1)).is_ok());
        // Older issue time -> rollback, rejected.
        assert!(v
            .verify(&make_signed(
                &key,
                "agent-1",
                t1 - chrono::Duration::seconds(60)
            ))
            .is_err());
        // Same issue time -> replay, rejected.
        assert!(v.verify(&make_signed(&key, "agent-1", t1)).is_err());
        // Strictly newer -> accepted.
        assert!(v
            .verify(&make_signed(
                &key,
                "agent-1",
                t1 + chrono::Duration::seconds(1)
            ))
            .is_ok());
        cleanup(p, w);
    }

    // ── Cross-language vector ────────────────────────────────────────────────
    // Proves the TypeScript signer in the backend
    // (`services/web/lib/api/config/sign.ts`) produces a `SignedConfig` this
    // verifier accepts — i.e. both ends agree on the canonical byte sequence for
    // the *full* default `AgentConfig`. Generated by signing the canonical
    // envelope with the fixed Ed25519 seed (bytes 0x01..=0x20), the same seed the
    // command cross-lang vectors use (hence the identical PUB_HEX). A mismatch
    // here means the backend's `canonicalConfig` field order/contents drifted
    // from the Rust `AgentConfig` re-serialisation — the exact bug to catch.
    const XLANG_PUB_HEX: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    const XLANG_ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":["C:\\Users\\Public\\passwords.txt","C:\\Users\\Public\\credentials.xlsx","C:\\ProgramData\\backup_keys.txt"],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[]}}"#;
    const XLANG_SIG: &str =
        "vNQjV2iY9neNY/0Pf5HY8MetMPA8R2ZELyURSAqkdmv6izcCAAl1wXUNAOQfGUsztNdCpc2AXmasCde5R9Q4AQ==";

    #[test]
    fn accepts_ts_signed_default_config() {
        let pub_path = tmp("xlang_pub");
        let wm_path = tmp("xlang_issued.json");
        std::fs::write(&pub_path, hex::decode(XLANG_PUB_HEX).unwrap()).unwrap();
        let mut v = ConfigVerifier::new(&pub_path, "agent-test".into(), &wm_path).unwrap();
        let signed: SignedConfig = serde_json::from_str(&format!(
            r#"{{"envelope":{XLANG_ENV},"signature":"{XLANG_SIG}"}}"#
        ))
        .unwrap();
        match v.verify(&signed) {
            Ok(cfg) => {
                // Spot-check a few fields, incl. ones not stored in the DB and
                // only present via Rust defaults (rtr_*, memory_scan_*).
                assert_eq!(cfg.poll_interval_secs, 60);
                assert_eq!(cfg.honeytoken_response, "alert");
                assert_eq!(cfg.rtr_max_artifact_bytes, 32_768);
                assert_eq!(cfg.memory_scan_interval_secs, 120);
            }
            Err(why) => panic!("TS-signed default config rejected: {why}"),
        }
        cleanup(pub_path, wm_path);
    }

    // Same seed, with operator suppressions appended (the trailing
    // `skip_serializing_if` field). Generated by the backend test
    // `scripts/test-detection-suppressions.ts` (SUPPRESSION_VECTOR_ENVELOPE).
    const XLANG_SUPPRESSION_ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"detection_suppressions":[{"id":"6f1c1d3e-0000-4000-8000-000000000001","rule":"persistence.*","exe":"C:\\Program Files\\Intune\\*","parent_exe":"C:\\Windows\\System32\\svchost.exe","action":"signal_only","expires_at":"2027-01-01T00:00:00Z"},{"id":"6f1c1d3e-0000-4000-8000-000000000002","rule":"deception.*","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","action":"downgrade"}]}}"#;
    const XLANG_SUPPRESSION_SIG: &str =
        "89D3wG5DkEvyf5UGP3g/YDiVBAg5AA1T5l8tiHVjAO7ZYcTucg/H9U394P33ot7qjBQnXU2uq5pfquhzxMgEBg==";

    #[test]
    fn accepts_ts_signed_config_with_suppressions() {
        let pub_path = tmp("xlang_sup_pub");
        let wm_path = tmp("xlang_sup_issued.json");
        std::fs::write(&pub_path, hex::decode(XLANG_PUB_HEX).unwrap()).unwrap();
        let mut v = ConfigVerifier::new(&pub_path, "agent-test".into(), &wm_path).unwrap();
        let signed: SignedConfig = serde_json::from_str(&format!(
            r#"{{"envelope":{XLANG_SUPPRESSION_ENV},"signature":"{XLANG_SUPPRESSION_SIG}"}}"#
        ))
        .unwrap();
        match v.verify(&signed) {
            Ok(cfg) => {
                assert_eq!(cfg.detection_suppressions.len(), 2);
                let first = &cfg.detection_suppressions[0];
                assert_eq!(first.rule, "persistence.*");
                assert_eq!(first.exe.as_deref(), Some(r"C:\Program Files\Intune\*"));
                assert!(first.expires_at.is_some());
                assert!(cfg.detection_suppressions[1].expires_at.is_none());
            }
            Err(why) => panic!("TS-signed config with suppressions rejected: {why}"),
        }
        cleanup(pub_path, wm_path);
    }

    // Same seed, with the trailing Windows/adaptive fields set, proving the
    // backend emits them in the agent's declaration order. Generated by the
    // backend signer (lib/api/config/sign.ts).
    const XLANG_ADAPTIVE_ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"rule_modes":[{"rule":"execution.powershell_encoded","mode":"alert"}],"etw_enabled":false,"deception_activity_learning_enabled":true,"adaptive_decoys":[{"id":"wd_0123456789abcdef0011","kind":"winscp_ini","user":"CORP\\anna"},{"id":"wd_0123456789abcdef0022","kind":"env_file","user":"CORP\\dev"}]}}"#;
    const XLANG_ADAPTIVE_SIG: &str =
        "+jfF4emi5xZU5zDZGW+dJwGs1jGv1DijfG5YHevpctIhUNie+DUqgpjT/smU1i6xnVZT37asM1V5P1Q+L8bhBw==";

    #[test]
    fn accepts_ts_signed_config_with_adaptive_fields() {
        let pub_path = tmp("xlang_adaptive_pub");
        let wm_path = tmp("xlang_adaptive_issued.json");
        std::fs::write(&pub_path, hex::decode(XLANG_PUB_HEX).unwrap()).unwrap();
        let mut v = ConfigVerifier::new(&pub_path, "agent-test".into(), &wm_path).unwrap();
        let signed: SignedConfig = serde_json::from_str(&format!(
            r#"{{"envelope":{XLANG_ADAPTIVE_ENV},"signature":"{XLANG_ADAPTIVE_SIG}"}}"#
        ))
        .unwrap();
        match v.verify(&signed) {
            Ok(cfg) => {
                assert!(!cfg.etw_enabled);
                assert!(cfg.deception_activity_learning_enabled);
                assert_eq!(cfg.rule_modes.len(), 1);
                assert_eq!(cfg.adaptive_decoys.len(), 2);
                assert_eq!(cfg.adaptive_decoys[0].kind, "winscp_ini");
            }
            Err(why) => panic!("TS-signed config with adaptive fields rejected: {why}"),
        }
        cleanup(pub_path, wm_path);
    }

    #[test]
    fn accepts_ts_signed_config_with_user_notifications_enabled() {
        // Generated by the backend signer (lib/api/config/sign.ts).
        const ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"user_response_notifications_enabled":true}}"#;
        const SIG: &str = "PxUrBI/Iciz+jZnMcAInroV7aZFd22T8GZHbRnWk4qYWh33Wl8uzrAFDArnp4nDvRYFpKhOJLt4EEuZtouz+DQ==";
        let pub_path = tmp("xlang_notify_pub");
        let wm_path = tmp("xlang_notify_issued.json");
        std::fs::write(&pub_path, hex::decode(XLANG_PUB_HEX).unwrap()).unwrap();
        let mut v = ConfigVerifier::new(&pub_path, "agent-test".into(), &wm_path).unwrap();
        let signed: SignedConfig =
            serde_json::from_str(&format!(r#"{{"envelope":{ENV},"signature":"{SIG}"}}"#)).unwrap();
        match v.verify(&signed) {
            Ok(cfg) => assert!(cfg.user_response_notifications_enabled),
            Err(why) => panic!("TS-signed config rejected: {why}"),
        }
        cleanup(pub_path, wm_path);
    }

    #[test]
    fn user_notifications_default_to_off_and_stay_out_of_the_signed_bytes() {
        let config = AgentConfig::default();
        assert!(!config.user_response_notifications_enabled);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("user_response_notifications_enabled"));
    }

    #[test]
    fn tamper_notification_defaults_off_and_stays_out_of_the_signed_bytes() {
        let config = AgentConfig::default();
        assert!(!config.tamper_user_notification);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("tamper_user_notification"));
    }

    #[test]
    fn validation_is_last_omitted_when_off_and_clamped_on_use() {
        let json = serde_json::to_string(&AgentConfig::default()).unwrap();
        assert!(!json.contains("validation"));
        let on = AgentConfig {
            require_pq_kex: true,
            validation: Some(ValidationConfig {
                interval_secs: 60,
                window_start_min: 5000,
                window_len_min: 5,
                max_risk: 9,
                disabled_scenarios: vec!["lnx.exec.revshell_dev_tcp".into(), "BAD ID".into()],
                siem_forward: false,
            }),
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&on).unwrap();
        assert!(
            json.ends_with(r#""require_pq_kex":true,"validation":{"interval_secs":60,"window_start_min":5000,"window_len_min":5,"max_risk":9,"disabled_scenarios":["lnx.exec.revshell_dev_tcp","BAD ID"],"siem_forward":false}}"#),
            "{json}"
        );
        let back: AgentConfig = serde_json::from_str(&json).unwrap();
        let eff = back.validation.unwrap().effective();
        assert_eq!(eff.interval_secs, 3600);
        assert_eq!(eff.window_start_min, 1439);
        assert_eq!(eff.window_len_min, 30);
        assert_eq!(eff.max_risk, 1);
        assert_eq!(
            eff.disabled_scenarios,
            vec!["lnx.exec.revshell_dev_tcp".to_string()]
        );
    }

    #[test]
    fn require_pq_kex_defaults_off_and_stays_out_of_the_signed_bytes() {
        let config = AgentConfig::default();
        assert!(!config.require_pq_kex);
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains("require_pq_kex"));
        let on = AgentConfig {
            require_pq_kex: true,
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&on).unwrap();
        // Last field: the TS signer appends it after honeytoken_living_enabled.
        assert!(json.ends_with(r#""require_pq_kex":true}"#), "{json}");
        let back: AgentConfig = serde_json::from_str(&json).unwrap();
        assert!(back.require_pq_kex);
    }

    #[test]
    fn device_serial_capture_defaults_off_and_stays_out_of_the_signed_bytes() {
        let config = AgentConfig::default();
        assert!(!config.device_serial_capture_enabled);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("device_serial_capture_enabled"));
        let on = AgentConfig {
            device_serial_capture_enabled: true,
            ..AgentConfig::default()
        };
        assert!(serde_json::to_string(&on)
            .unwrap()
            .contains("\"device_serial_capture_enabled\":true"));
    }

    #[test]
    fn selftest_interval_defaults_to_a_week_is_clamped_and_stays_out_of_the_signed_bytes() {
        let config = AgentConfig::default();
        assert_eq!(config.honeytoken_selftest_interval().as_secs(), 7 * 86_400);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("honeytoken_selftest_interval_secs"));
        let at = |secs| AgentConfig {
            honeytoken_selftest_interval_secs: secs,
            ..AgentConfig::default()
        };
        assert_eq!(at(86_400).honeytoken_selftest_interval().as_secs(), 86_400);
        assert_eq!(at(5).honeytoken_selftest_interval().as_secs(), 3_600);
        assert_eq!(
            at(u64::MAX).honeytoken_selftest_interval().as_secs(),
            90 * 86_400
        );
        let json = serde_json::to_string(&at(86_400)).unwrap();
        let device = AgentConfig {
            device_serial_capture_enabled: true,
            honeytoken_selftest_interval_secs: 86_400,
            ..AgentConfig::default()
        };
        let json2 = serde_json::to_string(&device).unwrap();
        assert!(json.contains("\"honeytoken_selftest_interval_secs\":86400"));
        assert!(
            json2.find("\"device_serial_capture_enabled\"").unwrap()
                < json2.find("\"honeytoken_selftest_interval_secs\"").unwrap(),
            "the interval is the last field, after device_serial_capture_enabled"
        );
    }

    #[test]
    fn living_decoys_default_off_and_follow_the_selftest_interval_in_the_signed_bytes() {
        let config = AgentConfig::default();
        assert!(!config.honeytoken_living_enabled);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("honeytoken_living_enabled"));
        let on = AgentConfig {
            honeytoken_selftest_interval_secs: 86_400,
            honeytoken_living_enabled: true,
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&on).unwrap();
        assert!(
            json.find("\"honeytoken_selftest_interval_secs\"").unwrap()
                < json.find("\"honeytoken_living_enabled\":true").unwrap(),
            "{json}"
        );
    }

    /// The backend signs the config in its own key order (TRAPD
    /// `frontend/lib/api/config/sign.ts`) and the agent verifies its
    /// re-serialised struct, so the opt-in fields must keep this order.
    #[test]
    fn opt_in_fields_serialise_in_the_backend_signing_order() {
        let config = AgentConfig {
            script_block_capture_enabled: true,
            user_response_notifications_enabled: true,
            tamper_user_notification: true,
            sensitive_file_read_enabled: false,
            device_serial_capture_enabled: true,
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let order: Vec<usize> = [
            "\"script_block_capture_enabled\":true",
            "\"user_response_notifications_enabled\":true",
            "\"tamper_user_notification\":true",
            "\"sensitive_file_read_enabled\":false",
            "\"device_serial_capture_enabled\":true",
        ]
        .iter()
        .map(|k| json.find(k).unwrap_or_else(|| panic!("{k} missing")))
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{json}");
    }

    // Generated by the backend signer (lib/api/config/sign.ts) with the fixed
    // seed of the other vectors: signed pins, inspection CA pins, explicit disable.
    const XLANG_PINS_ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"backend_spki_pins":["80DnfYEFSfic/R4K/U8B7OAJ9dZwj/hvQu4YmIIF0/c=","tIQn31OoLmnaS0vIiY6tNIGq8Da+KtFNbK1NGmLN5D8="],"tls_inspection_ca_pins":["RgIEHp8ygo95bEkxO3IrSBWdm8cGy1/QoyyqFCtJ6wo="]}}"#;
    const XLANG_PINS_SIG: &str =
        "8rQKrMpmI0BSuYNbv27m+cIFhxA+YH841IbJGeCGAnm3y8aaSSKUx06QsvvutJWcvOItAOzFoK6FshvzTi60Bg==";
    const XLANG_PINS_OFF_ENV: &str = r#"{"issued_at":"2020-01-01T00:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"tls_pinning_disabled":true}}"#;
    const XLANG_PINS_OFF_SIG: &str =
        "cQV6/Y7CJPdmoFE/qReqlzPwsEHf9L/qX9fSnzXQ0lUJjb9U2Kr7NvTYNDwyeIgtzbIvUs7n1DFH5aCgChUaDw==";

    /// Signed by the TRAPD console (`frontend/scripts/test-config-tls-pins.mts`,
    /// "XLANG vector: config with require_pq_kex") with the same test seed.
    const XLANG_PQ_KEX_ENV: &str = r#"{"issued_at":"2026-12-04T10:00:00Z","agent_id":"agent-test","config":{"poll_interval_secs":60,"heartbeat_interval_secs":30,"config_poll_interval_secs":60,"enabled_collectors":["process","network","system","authlog","filesystem"],"fs_watch_paths":["/etc","/bin","/tmp"],"prevention_enabled":true,"command_poll_interval_secs":10,"isolation_allowlist_ips":[],"fim_enabled":true,"fim_paths":["/etc","/usr/bin","/usr/sbin","/bin","/sbin","/boot"],"fim_interval_secs":900,"inventory_enabled":true,"honeytoken_detection_enabled":true,"honeytoken_response":"alert","honeytoken_accessor_allowlist":[],"honeytoken_deception_escalation":false,"honeytoken_paths":[],"auto_response_enabled":false,"auto_response_action":"alert","auto_response_min_severity":"critical","auto_response_min_confidence":90,"auto_response_allowlist":[],"memory_scan_enabled":true,"memory_scan_interval_secs":120,"rtr_enabled":false,"rtr_max_artifact_bytes":32768,"sigma_enabled":true,"sigma_rules":[],"anomaly_detection_enabled":true,"vuln_scan_enabled":true,"cis_benchmark_enabled":true,"siem_enabled":false,"siem_format":"cef","siem_syslog_address":"","siem_hec_url":"","siem_hec_token":"","cve_feed":[],"require_pq_kex":true}}"#;
    const XLANG_PQ_KEX_SIG: &str =
        "y8Q9hkiOF7hGoU06EyiUWYfSc1inyVoAoC4Mr9OttQWwnwE5koU1meFKzgrUzbvPxMRnsaoamvbC4/K9fhPpDg==";

    fn xlang_verify(env: &str, sig: &str, tag: &str) -> std::result::Result<AgentConfig, String> {
        let pub_path = tmp(&format!("xlang_{tag}_pub"));
        let wm_path = tmp(&format!("xlang_{tag}_issued.json"));
        std::fs::write(&pub_path, hex::decode(XLANG_PUB_HEX).unwrap()).unwrap();
        let mut v = ConfigVerifier::new(&pub_path, "agent-test".into(), &wm_path).unwrap();
        let signed: SignedConfig =
            serde_json::from_str(&format!(r#"{{"envelope":{env},"signature":"{sig}"}}"#)).unwrap();
        let r = v.verify(&signed);
        cleanup(pub_path, wm_path);
        r
    }

    #[test]
    fn accepts_ts_signed_config_with_tls_pins() {
        let cfg =
            xlang_verify(XLANG_PINS_ENV, XLANG_PINS_SIG, "pins").expect("TS-signed pins rejected");
        assert_eq!(cfg.backend_spki_pins.len(), 2);
        assert_eq!(cfg.tls_inspection_ca_pins.len(), 1);
        assert!(!cfg.tls_pinning_disabled);
        let off = xlang_verify(XLANG_PINS_OFF_ENV, XLANG_PINS_OFF_SIG, "pinsoff")
            .expect("TS-signed disable rejected");
        assert!(off.tls_pinning_disabled && off.backend_spki_pins.is_empty());
    }

    #[test]
    fn accepts_ts_signed_config_with_require_pq_kex() {
        let cfg = xlang_verify(XLANG_PQ_KEX_ENV, XLANG_PQ_KEX_SIG, "pqkex")
            .expect("TS-signed require_pq_kex rejected");
        assert!(cfg.require_pq_kex);
    }

    #[test]
    fn local_prevention_serialises_last_and_stays_out_while_empty() {
        let json = serde_json::to_string(&AgentConfig::default()).unwrap();
        assert!(!json.contains("local_prevention"));
        let setting = r#"{"class":"ransomware","mode":"prevent","actions":["kill_process"],"pilot":{"id":"p1","expires_at":1767225600},"exceptions":[{"id":"e1","path":"/opt/backup/run","expires_at":1767225600}]}"#;
        let config = AgentConfig {
            registry_writer_etw_enabled: false,
            local_prevention: vec![serde_json::from_str(setting).unwrap()],
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(
            json.ends_with(&format!(
                r#""registry_writer_etw_enabled":false,"local_prevention":[{setting}]}}"#
            )),
            "{json}"
        );
    }

    #[test]
    fn tls_pin_fields_default_empty_and_stay_out_of_the_signed_bytes() {
        let json = serde_json::to_string(&AgentConfig::default()).unwrap();
        for f in [
            "backend_spki_pins",
            "tls_inspection_ca_pins",
            "tls_pinning_disabled",
        ] {
            assert!(!json.contains(f), "{f}");
        }
    }

    #[test]
    fn tls_pin_fields_serialise_last_in_the_backend_signing_order() {
        let config = AgentConfig {
            device_serial_capture_enabled: true,
            backend_spki_pins: vec!["80DnfYEFSfic/R4K/U8B7OAJ9dZwj/hvQu4YmIIF0/c=".into()],
            tls_inspection_ca_pins: vec!["tIQn31OoLmnaS0vIiY6tNIGq8Da+KtFNbK1NGmLN5D8=".into()],
            ..AgentConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let at = |k: &str| json.find(k).unwrap_or_else(|| panic!("{k} missing"));
        assert!(at("\"device_serial_capture_enabled\"") < at("\"backend_spki_pins\""));
        assert!(at("\"backend_spki_pins\"") < at("\"tls_inspection_ca_pins\""));
        let off = serde_json::to_string(&AgentConfig {
            tls_pinning_disabled: true,
            ..AgentConfig::default()
        })
        .unwrap();
        assert!(off.ends_with(",\"tls_pinning_disabled\":true}"), "{off}");
    }

    const PIN_A: &str = "80DnfYEFSfic/R4K/U8B7OAJ9dZwj/hvQu4YmIIF0/c=";

    #[test]
    fn validate_tls_pins_is_strict() {
        assert!(AgentConfig::default().validate_tls_pins().is_ok());
        let eight = AgentConfig {
            backend_spki_pins: vec![PIN_A.into(); 8],
            ..AgentConfig::default()
        };
        assert!(eight.validate_tls_pins().is_ok());
        let off = AgentConfig {
            tls_pinning_disabled: true,
            ..AgentConfig::default()
        };
        assert!(off.validate_tls_pins().is_ok());
        let pin = || PIN_A.to_string();
        let bad = [
            AgentConfig {
                backend_spki_pins: vec!["nope".into()],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec![format!("sha256/{PIN_A}")],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec![format!(" {PIN_A}")],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec!["AAAAAAAAAAAAAAAAAAAAAA==".into()],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec![PIN_A.replace("c=", "d=")],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec![pin(); 9],
                ..AgentConfig::default()
            },
            AgentConfig {
                tls_inspection_ca_pins: vec![pin()],
                ..AgentConfig::default()
            },
            AgentConfig {
                backend_spki_pins: vec![pin()],
                tls_pinning_disabled: true,
                ..AgentConfig::default()
            },
        ];
        for (i, c) in bad.iter().enumerate() {
            assert!(c.validate_tls_pins().is_err(), "case {i} accepted");
        }
    }

    #[test]
    fn verifier_rejects_a_signed_config_with_invalid_pins_and_keeps_the_watermark() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let mut bad = make_signed(&key, "agent-1", Utc::now());
        bad.envelope.config.backend_spki_pins = vec!["nope".into()];
        bad.signature = base64::engine::general_purpose::STANDARD.encode(
            key.sign(&serde_json::to_vec(&bad.envelope).unwrap())
                .to_bytes(),
        );
        assert!(v.verify(&bad).unwrap_err().contains("backend_spki_pins"));
        let good = make_signed(&key, "agent-1", Utc::now());
        assert!(
            v.verify(&good).is_ok(),
            "a rejected config must not advance the watermark"
        );
        cleanup(p, w);
    }

    #[test]
    fn replay_state_rejects_corrupt_or_unreadable_watermark() {
        let key = signing_key();
        let (_, p, w) = verifier(&key, "agent-1");
        std::fs::write(&w, b"not json").unwrap();
        assert!(ConfigVerifier::new(&p, "agent-1".into(), &w).is_err());
        std::fs::remove_file(&w).unwrap();
        std::fs::create_dir(&w).unwrap();
        assert!(ConfigVerifier::new(&p, "agent-1".into(), &w).is_err());
        std::fs::remove_dir(&w).unwrap();
        cleanup(p, w);
    }

    #[test]
    fn replay_state_rejects_failed_watermark_save_and_allows_retry_after_repair() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let signed = make_signed(&key, "agent-1", Utc::now());
        std::fs::create_dir(&w).unwrap();
        assert!(v.verify(&signed).is_err(), "unsaved watermark accepted");
        std::fs::remove_dir(&w).unwrap();
        assert!(v.verify(&signed).is_ok(), "failed save advanced watermark");
        let mut restarted = ConfigVerifier::new(&p, "agent-1".into(), &w).unwrap();
        assert!(
            restarted.verify(&signed).is_err(),
            "replay accepted after restart"
        );
        cleanup(p, w);
    }

    #[test]
    fn replay_state_watermark_keeps_accepted_config_for_restart() {
        let key = signing_key();
        let (mut v, p, w) = verifier(&key, "agent-1");
        let mut signed = make_signed(&key, "agent-1", Utc::now());
        signed.envelope.config.poll_interval_secs = 321;
        signed.signature = base64::engine::general_purpose::STANDARD.encode(
            key.sign(&serde_json::to_vec(&signed.envelope).unwrap())
                .to_bytes(),
        );
        assert!(v.verify(&signed).is_ok());
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&w).unwrap()).unwrap();
        assert_eq!(
            record["config"]["poll_interval_secs"], 321,
            "accepted configuration must commit atomically with its watermark"
        );
        let cache = tmp("legacy-cache.json");
        // Snapshot wins both when the old cache is absent and when it is stale.
        assert_eq!(
            load_persisted_from(&w, &cache).unwrap().poll_interval_secs,
            321
        );
        std::fs::write(&cache, b"{}").unwrap();
        assert_eq!(
            load_persisted_from(&w, &cache).unwrap().poll_interval_secs,
            321
        );
        std::fs::remove_file(cache).unwrap();
        cleanup(p, w);
    }

    #[test]
    fn replay_state_startup_migrates_legacy_cache_but_rejects_missing_or_corrupt_state() {
        let w = tmp("watermark.json");
        let cache = tmp("cache.json");
        assert!(load_persisted_from(&w, &cache).is_ok());
        std::fs::write(&w, br#"{"issued_at":"2020-01-01T00:00:00Z"}"#).unwrap();
        assert!(load_persisted_from(&w, &cache).is_err());
        std::fs::write(&cache, br#"{"poll_interval_secs":123}"#).unwrap();
        assert_eq!(
            load_persisted_from(&w, &cache).unwrap().poll_interval_secs,
            123
        );
        std::fs::write(&w, b"broken").unwrap();
        assert!(load_persisted_from(&w, &cache).is_err());
        std::fs::remove_file(&w).unwrap();
        std::fs::write(&cache, b"broken").unwrap();
        assert!(load_persisted_from(&w, &cache).is_err());
        cleanup(cache, w);
    }

    fn snapshot_with_poll(w: &Path, poll: u64) -> AgentConfig {
        let cfg = AgentConfig {
            poll_interval_secs: poll,
            ..Default::default()
        };
        let mut store = IssuedAtStore::load(w).unwrap();
        store.advance(Utc::now(), &cfg).unwrap();
        cfg
    }

    fn cached(cache: &Path) -> AgentConfig {
        serde_json::from_slice(&std::fs::read(cache).unwrap()).unwrap()
    }

    #[test]
    fn corrupt_config_cache_is_reported_and_rewritten_from_the_snapshot() {
        let w = tmp("repair-corrupt-w.json");
        let cache = tmp("repair-corrupt-cache.json");
        snapshot_with_poll(&w, 321);
        std::fs::write(&cache, b"{garbage").unwrap();
        let (cfg, div) = load_and_repair_cache_from(&w, &cache).unwrap();
        assert_eq!(cfg.poll_interval_secs, 321);
        assert_eq!(div, Some((CacheDivergence::Corrupt, true)));
        assert_eq!(cached(&cache).poll_interval_secs, 321, "file is repaired");
        // The next start finds nothing to report.
        assert_eq!(load_and_repair_cache_from(&w, &cache).unwrap().1, None);
        cleanup(cache, w);
    }

    #[test]
    fn different_config_cache_is_reported_and_rewritten() {
        let w = tmp("repair-mismatch-w.json");
        let cache = tmp("repair-mismatch-cache.json");
        snapshot_with_poll(&w, 321);
        std::fs::write(&cache, br#"{"poll_interval_secs":5}"#).unwrap();
        let (cfg, div) = load_and_repair_cache_from(&w, &cache).unwrap();
        assert_eq!(cfg.poll_interval_secs, 321, "the cache never wins");
        assert_eq!(div, Some((CacheDivergence::Mismatch, true)));
        assert_eq!(cached(&cache).poll_interval_secs, 321);
        let finding = cache_divergence_finding(CacheDivergence::Mismatch, true);
        assert_eq!(finding.rule_id, "selfprotect.config_state_tampered");
        assert_eq!(finding.evidence["divergence"], "mismatch");
        cleanup(cache, w);
    }

    #[test]
    fn matching_or_missing_config_cache_is_not_a_finding() {
        let w = tmp("repair-ok-w.json");
        let cache = tmp("repair-ok-cache.json");
        let cfg = snapshot_with_poll(&w, 321);
        // Missing: silently recreated.
        assert_eq!(load_and_repair_cache_from(&w, &cache).unwrap().1, None);
        assert_eq!(cached(&cache).poll_interval_secs, 321);
        // Equal content in another serialization (e.g. older field set) is fine.
        std::fs::write(&cache, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(load_and_repair_cache_from(&w, &cache).unwrap().1, None);
        cleanup(cache, w);
    }

    #[test]
    fn cache_repair_without_snapshot_keeps_legacy_rules() {
        let w = tmp("repair-legacy-w.json");
        let cache = tmp("repair-legacy-cache.json");
        // Fresh install: defaults, nothing written, nothing reported.
        let (_, div) = load_and_repair_cache_from(&w, &cache).unwrap();
        assert_eq!(div, None);
        assert!(!cache.exists());
        // Corrupt cache without a snapshot still refuses a policy reset.
        std::fs::write(&w, br#"{"issued_at":"2020-01-01T00:00:00Z"}"#).unwrap();
        std::fs::write(&cache, b"{garbage").unwrap();
        assert!(load_and_repair_cache_from(&w, &cache).is_err());
        cleanup(cache, w);
    }

    #[test]
    fn replay_state_startup_rejects_cache_without_watermark() {
        let w = tmp("missing-watermark.json");
        let cache = tmp("orphan-cache.json");
        std::fs::write(&cache, b"{}").unwrap();
        assert!(
            load_persisted_from(&w, &cache).is_err(),
            "existing policy without its replay watermark must not reset protection"
        );
        cleanup(cache, w);
    }

    #[test]
    fn replay_state_does_not_create_missing_watermark_parent() {
        let parent = tmp("absent-state");
        let mut store = IssuedAtStore::load(&parent.join("watermark.json")).unwrap();
        assert!(store.advance(Utc::now(), &AgentConfig::default()).is_err());
        assert!(!parent.exists());
    }

    #[test]
    fn watermark_persists_across_reload() {
        let key = signing_key();
        let pub_path = tmp("pub");
        let wm_path = tmp("issued.json");
        std::fs::write(&pub_path, key.verifying_key().to_bytes()).unwrap();
        let t1 = Utc::now();
        {
            let mut v = ConfigVerifier::new(&pub_path, "agent-1".into(), &wm_path).unwrap();
            assert!(v.verify(&make_signed(&key, "agent-1", t1)).is_ok());
        }
        // A fresh verifier must load the persisted high-water mark and still
        // refuse a replay of the same issue time.
        let mut v2 = ConfigVerifier::new(&pub_path, "agent-1".into(), &wm_path).unwrap();
        assert!(
            v2.verify(&make_signed(&key, "agent-1", t1)).is_err(),
            "watermark not persisted"
        );
        assert!(v2
            .verify(&make_signed(
                &key,
                "agent-1",
                t1 + chrono::Duration::seconds(1)
            ))
            .is_ok());
        cleanup(pub_path, wm_path);
    }
}

#[cfg(test)]
mod signed_config_v2_tests {
    //! Envelope-v2 configs next to v1: shared watermark, scope binding, and
    //! the policy switch that refuses legacy v1.
    use super::*;
    use std::sync::Arc;
    use trapd_sig::{
        CompositeSigner, Context, Ed25519Signer, Identity, Scope, SigAlg, TrustStore,
        VerifierPolicy,
    };

    const AGENT: &str = "agent-v2";
    const PROJECT: &str = "proj-1";

    fn tmp(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!("trapd_cfg2_{}_{suffix}", uuid::Uuid::new_v4()))
    }

    fn signer() -> CompositeSigner {
        CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[21; 32]))]).unwrap()
    }

    fn verifier(s: &CompositeSigner, policy: VerifierPolicy) -> (ConfigVerifier, [PathBuf; 2]) {
        let key = s.trusted_key([Context::Config], None).unwrap();
        let pub_path = tmp("pub");
        let wm = tmp("wm");
        std::fs::write(&pub_path, key.public_key(SigAlg::Ed25519).unwrap()).unwrap();
        let mut trust = TrustStore::new();
        trust.insert(key);
        let identity = Identity {
            agent_id: AGENT.into(),
            project_id: Some(PROJECT.into()),
            ..Identity::default()
        };
        let v = ConfigVerifier::new(&pub_path, AGENT.into(), &wm)
            .unwrap()
            .with_v2(Arc::new(trapd_sig::Verifier::new(trust, policy, identity)));
        (v, [pub_path, wm])
    }

    fn v2_config(s: &CompositeSigner, scope_agent: &str, issued_at: DateTime<Utc>) -> WireConfig {
        let envelope = ConfigEnvelope {
            issued_at,
            agent_id: AGENT.into(),
            config: AgentConfig::default(),
            sig_control_epoch: None,
        };
        let env = s
            .sign(
                Context::Config,
                Scope::agent(PROJECT, scope_agent),
                Utc::now().timestamp(),
                None,
                &envelope,
            )
            .unwrap();
        serde_json::from_value(serde_json::to_value(env).unwrap()).unwrap()
    }

    #[test]
    fn v2_config_is_accepted_and_shares_the_watermark() {
        let s = signer();
        let (mut v, files) = verifier(&s, VerifierPolicy::production_default());
        let t = Utc::now();
        let wire = v2_config(&s, AGENT, t);
        assert!(matches!(wire, WireConfig::V2(_)));
        v.verify_wire(&wire).unwrap();
        // Re-served identical config is recognised, a replay is refused.
        assert!(v.is_applied_replay_wire(&wire, &AgentConfig::default()));
        assert!(v.verify_wire(&wire).unwrap_err().contains("stale"));
        assert!(v
            .verify_wire(&v2_config(&s, AGENT, t - chrono::Duration::seconds(1)))
            .is_err());
        for f in files {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn v2_config_for_another_agent_is_refused() {
        let s = signer();
        let (mut v, files) = verifier(&s, VerifierPolicy::production_default());
        assert!(v
            .verify_wire(&v2_config(&s, "agent-other", Utc::now()))
            .is_err());
        for f in files {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn policy_without_legacy_v1_refuses_v1_configs() {
        let s = signer();
        let mut policy = VerifierPolicy::production_default();
        policy.accept_legacy_v1 = false;
        let (mut v, files) = verifier(&s, policy);
        let envelope = ConfigEnvelope {
            issued_at: Utc::now(),
            agent_id: AGENT.into(),
            config: AgentConfig::default(),
            sig_control_epoch: None,
        };
        let sig = {
            use base64::Engine as _;
            use ed25519_dalek::Signer as _;
            let k = ed25519_dalek::SigningKey::from_bytes(&[21; 32]);
            base64::engine::general_purpose::STANDARD
                .encode(k.sign(&serde_json::to_vec(&envelope).unwrap()).to_bytes())
        };
        let v1 = WireConfig::V1(Box::new(SignedConfig {
            envelope,
            signature: sig,
        }));
        assert!(v.verify_wire(&v1).unwrap_err().contains("legacy v1"));
        for f in files {
            let _ = std::fs::remove_file(f);
        }
    }
}
