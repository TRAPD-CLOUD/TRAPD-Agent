//! Classification of findings the agent still raises itself.
//!
//! Rule *matching* lives in the backend. Some findings, however, can only be
//! produced on the host (honeytoken access, rootkit cross-view, memory scan,
//! agent self-protection), and the local auto-response acts on them without a
//! backend round trip. That response must see the same alert/signal decision
//! and severity the backend will compute, so it is applied here, before the
//! finding is forwarded or acted on.
//!
//! The table is deliberately limited to rules the agent still emits
//! (`sensor-rules.json`, a subset of the retired catalog). Anything not listed
//! is treated as a signal and capped at `High`: an unknown finding never
//! triggers a response on its own.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use trapd_schema::{
    AgentEvent, DetectionData, DetectionDisposition, DetectionMode, EventData, Severity,
};

use crate::honeytoken_policy;
use crate::legacy_config::{SuppressionAction, SuppressionRule};

/// Findings of these families may be lowered by a suppression, never dropped.
const UNDROPPABLE_PREFIXES: &[&str] = &["deception."];

#[derive(Deserialize)]
struct Entry {
    id: String,
    base: Severity,
    max: Severity,
    mode: DetectionMode,
    base_from_event: bool,
    tactic: String,
    technique: String,
}

fn table() -> &'static [Entry] {
    static TABLE: OnceLock<Vec<Entry>> = OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_str(include_str!("../sensor-rules.json"))
            .expect("sensor-rules.json is valid")
    })
}

fn overrides() -> &'static RwLock<HashMap<String, DetectionMode>> {
    static OVERRIDES: OnceLock<RwLock<HashMap<String, DetectionMode>>> = OnceLock::new();
    OVERRIDES.get_or_init(Default::default)
}

/// Replace the operator's per-rule mode overrides (signed config `rule_modes`).
/// They take precedence over the table, exactly as they did when the engine
/// classified these findings.
pub fn set_rule_modes(modes: &[crate::RuleModeOverride]) {
    if let Ok(mut map) = overrides().write() {
        *map = modes.iter().map(|m| (m.rule.clone(), m.mode)).collect();
    }
}

fn override_for(rule_id: &str) -> Option<DetectionMode> {
    overrides().read().ok()?.get(rule_id).copied()
}

/// The signed suppressions together with the revision of the config that
/// carried them, swapped as one so a finding never names the wrong revision.
#[derive(Default)]
struct Suppressions {
    rules: Vec<SuppressionRule>,
    policy_version: Option<String>,
}

fn suppressions() -> &'static RwLock<Suppressions> {
    static SUPPRESSIONS: OnceLock<RwLock<Suppressions>> = OnceLock::new();
    SUPPRESSIONS.get_or_init(Default::default)
}

/// Upper bound for the policy version stamped on a finding (the backend keeps
/// at most 64 characters).
const MAX_POLICY_VERSION_CHARS: usize = 64;

/// Replace the operator's signed suppressions (`detection_suppressions`) and
/// the revision of the config they came from (`None` without a signed
/// config). They must apply to host findings before local auto-response,
/// because the backend cannot undo an action the agent already took.
pub fn set_suppressions(rules: &[SuppressionRule], policy_version: Option<&str>) {
    if let Ok(mut current) = suppressions().write() {
        *current = Suppressions {
            rules: rules.to_vec(),
            policy_version: policy_version
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| v.chars().take(MAX_POLICY_VERSION_CHARS).collect()),
        };
    }
}

/// Time for the expiry of suppressions: a trusted lower bound and whether time
/// is uncertain. Set once at start; without it the event's own time counts.
type SuppressionClock = fn() -> (DateTime<Utc>, bool);
static CLOCK: OnceLock<SuppressionClock> = OnceLock::new();

pub fn set_clock(clock: SuppressionClock) {
    let _ = CLOCK.set(clock);
}

/// What to do with a classified event.
#[derive(Debug, PartialEq, Eq)]
pub enum Disposition {
    /// An alert suppression (`drop`) matched. The finding is shipped as a
    /// context signal marked `disposition: suppressed` with the policy
    /// version (B-0026 D4), but never handed to local prevention: that keeps
    /// the auto-response effect the policy had before it was shipped.
    Suppressed,
    /// Persist, ship and let prevention see it.
    Forward,
    /// Persist and ship, but prevention must not see it: a time-limited
    /// suppression still covered the finding when it was made and only counts
    /// as expired because time is uncertain or moved on since. Losing an
    /// exception may raise an alert; prevention acts again only on evidence
    /// from after the expiry (B-0041 D6).
    AlertOnly,
    /// The rule runs in shadow mode: count it, never emit or act on it.
    Shadow(String),
}

/// Exact id first, then the longest matching `prefix.` entry.
fn lookup(rule_id: &str) -> Option<&'static Entry> {
    let t = table();
    t.iter().find(|e| e.id == rule_id).or_else(|| {
        t.iter()
            .filter(|e| e.id.ends_with('.') && rule_id.starts_with(&e.id))
            .max_by_key(|e| e.id.len())
    })
}

fn rank(s: Severity) -> i8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Below this confidence a finding is a signal, never an alert.
const ALERT_MIN_CONFIDENCE: u8 = 50;

fn classify_detection(emitted: Severity, d: &mut DetectionData) -> Severity {
    let entry = lookup(&d.rule_id);
    let (base, max, table_mode) = match entry {
        Some(e) => {
            if d.mitre_tactic.is_none() && !e.tactic.is_empty() {
                d.mitre_tactic = Some(e.tactic.clone());
            }
            if d.mitre_technique.is_none() && !e.technique.is_empty() {
                d.mitre_technique = Some(e.technique.clone());
            }
            let base = d
                .base_severity
                .unwrap_or(if e.base_from_event { emitted } else { e.base });
            (base.min(e.max), e.max, e.mode)
        }
        None => {
            let base = d.base_severity.unwrap_or(emitted).min(Severity::High);
            (base, Severity::High, DetectionMode::Signal)
        }
    };
    let configured = override_for(&d.rule_id).unwrap_or(table_mode);
    let mut reasons = vec![format!("base:{base:?}").to_lowercase()];
    let mut mode = if configured == DetectionMode::Shadow {
        DetectionMode::Alert
    } else {
        configured
    };
    // A finding may demote itself to a signal; it can never promote a signal.
    if mode == DetectionMode::Alert && d.mode == Some(DetectionMode::Signal) {
        mode = DetectionMode::Signal;
    }
    if mode == DetectionMode::Alert && d.confidence < ALERT_MIN_CONFIDENCE {
        mode = DetectionMode::Signal;
        reasons.push("signal:low_confidence".into());
    }
    if entry.is_none() {
        reasons.push("signal:uncatalogued".into());
    }
    let mut sev = rank(base).min(rank(max));
    if mode == DetectionMode::Alert {
        sev = sev.max(rank(Severity::Low));
    } else {
        sev = sev.min(rank(Severity::Low));
    }
    let severity = match sev {
        i8::MIN..=0 => Severity::Info,
        1 => Severity::Low,
        2 => Severity::Medium,
        3 => Severity::High,
        _ => Severity::Critical,
    };
    d.mode = Some(if configured == DetectionMode::Shadow {
        DetectionMode::Shadow
    } else {
        mode
    });
    d.base_severity = Some(base);
    d.severity_reasons = reasons;
    severity
}

fn step_down(s: Severity) -> Severity {
    match s {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

/// Apply the first matching signed suppression. [`Disposition::Suppressed`]
/// when an alert suppression (`drop`) matched; the finding is then a marked
/// context signal.
/// `mark` is `false` for validation-marked findings, which reach the backend's
/// validation lane unchanged so it can evaluate the suppression itself.
fn apply_suppression(
    severity: &mut Severity,
    at: DateTime<Utc>,
    d: &mut DetectionData,
    mark: bool,
    clock: Option<(DateTime<Utc>, bool)>,
) -> Disposition {
    let Ok(current) = suppressions().read() else {
        return Disposition::Forward;
    };
    // The event's own timestamp comes from the wall clock and cannot keep an
    // exception alive that trusted time says is over, or cannot confirm.
    let over =
        |expires: DateTime<Utc>| clock.is_some_and(|(now, uncertain)| uncertain || expires <= now);
    let mut lost_exception = false;
    let mut matching = None;
    for r in &current.rules {
        if suppression_matches(r, d, at) {
            if r.expires_at.is_some_and(over) {
                lost_exception = true;
                continue;
            }
            matching = Some(r);
            break;
        }
    }
    let Some(rule) = matching else {
        return if lost_exception {
            Disposition::AlertOnly
        } else {
            Disposition::Forward
        };
    };
    let action = if rule.action == SuppressionAction::Drop
        && UNDROPPABLE_PREFIXES
            .iter()
            .any(|p| d.rule_id.starts_with(p))
    {
        SuppressionAction::Downgrade
    } else {
        rule.action
    };
    let suppressed = action == SuppressionAction::Drop;
    if suppressed && !mark {
        return Disposition::Suppressed;
    }
    match action {
        // Alert suppression: never an alert, kept as context and evidence.
        SuppressionAction::Drop => {
            d.mode = Some(DetectionMode::Signal);
            *severity = (*severity).min(Severity::Low);
            d.severity_reasons.push("signal:suppressed".into());
            d.disposition = Some(DetectionDisposition::Suppressed);
            d.policy_version = current.policy_version.clone();
        }
        SuppressionAction::SignalOnly => {
            d.mode = Some(DetectionMode::Signal);
            *severity = (*severity).min(Severity::Low);
            d.severity_reasons.push("signal:suppression".into());
        }
        SuppressionAction::Downgrade => {
            let floor = if d.mode == Some(DetectionMode::Signal) {
                Severity::Info
            } else {
                Severity::Low
            };
            *severity = step_down(*severity).max(floor);
            d.severity_reasons.push("-suppression_downgrade".into());
        }
    }
    if let Some(obj) = d.evidence.as_object_mut() {
        obj.insert("suppression_id".into(), rule.id.clone().into());
    } else if d.evidence.is_null() {
        d.evidence = serde_json::json!({ "suppression_id": rule.id });
    }
    if suppressed {
        Disposition::Suppressed
    } else if lost_exception {
        Disposition::AlertOnly
    } else {
        Disposition::Forward
    }
}

fn suppression_matches(r: &SuppressionRule, d: &DetectionData, at: DateTime<Utc>) -> bool {
    if r.expires_at.is_some_and(|t| t <= at) || !glob_match(&r.rule, &d.rule_id) {
        return false;
    }
    let default_corr = Default::default();
    let corr = d.correlation.as_ref().unwrap_or(&default_corr);
    let evidence = |k: &str| d.evidence.get(k).and_then(|v| v.as_str()).map(String::from);
    let plain = |pattern: &Option<String>, value: Option<String>| match pattern {
        None => true,
        Some(p) => value.is_some_and(|v| glob_match(p, &v)),
    };
    let identity = |pattern: &Option<String>, value: Option<String>| match pattern {
        None => true,
        Some(p) => value.is_some_and(|v| glob_match_identity(p, &v)),
    };
    identity(&r.exe, corr.exe.clone().or_else(|| Some(d.subject.clone())))
        && plain(&r.cmdline, evidence("cmdline"))
        && identity(&r.user, corr.user.clone())
        // The agent no longer builds a process tree, so a parent-image
        // suppression cannot be evaluated here and does not match.
        && r.parent_exe.is_none()
        && identity(&r.path, corr.file_path.clone().or_else(|| evidence("path")))
        && match &r.sha256 {
            None => true,
            Some(h) => corr
                .exe_sha256
                .as_deref()
                .is_some_and(|x| digest_hex(x).eq_ignore_ascii_case(digest_hex(h))),
        }
        && match &r.remote {
            None => true,
            Some(p) => remote_match(p, corr.remote_ip.as_deref(), corr.domain.as_deref()),
        }
}

/// Windows spellings are compared the way Windows does: separators equal,
/// case ignored (a `\` in a glob would otherwise be an escape).
fn glob_match_identity(pattern: &str, value: &str) -> bool {
    let windows = value.contains('\\') || value.as_bytes().get(1) == Some(&b':');
    if windows {
        glob_match(
            &pattern.replace('\\', "/").to_ascii_lowercase(),
            &value.replace('\\', "/").to_ascii_lowercase(),
        )
    } else {
        glob_match(pattern, value)
    }
}

fn digest_hex(d: &str) -> &str {
    let d = d.trim();
    d.strip_prefix("sha256:")
        .or_else(|| d.strip_prefix("SHA256:"))
        .unwrap_or(d)
}

fn glob_match(pattern: &str, value: &str) -> bool {
    match compiled_glob(pattern) {
        Some(g) => g.is_match(value),
        None => pattern == value,
    }
}

/// Compiled suppression globs by pattern. Compiling is a regex build (tens of
/// microseconds) and ran up to four times per rule for every detection; the
/// patterns come from the signed config, so the set is small. Bounded anyway:
/// cleared when full.
fn compiled_glob(pattern: &str) -> Option<std::sync::Arc<globset::GlobMatcher>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    const MAX_CACHED: usize = 4096;
    static CACHE: OnceLock<Mutex<HashMap<String, Option<std::sync::Arc<globset::GlobMatcher>>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(hit) = cache.lock().ok().and_then(|c| c.get(pattern).cloned()) {
        return hit;
    }
    let built = globset::GlobBuilder::new(pattern)
        .literal_separator(false)
        .build()
        .ok()
        .map(|g| std::sync::Arc::new(g.compile_matcher()));
    if let Ok(mut c) = cache.lock() {
        if c.len() >= MAX_CACHED {
            c.clear();
        }
        c.insert(pattern.to_owned(), built.clone());
    }
    built
}

fn remote_match(pattern: &str, ip: Option<&str>, domain: Option<&str>) -> bool {
    if let Some((net, bits)) = pattern.split_once('/') {
        let (Ok(net), Ok(bits), Some(Ok(ip))) = (
            net.parse::<std::net::IpAddr>(),
            bits.parse::<u8>(),
            ip.map(|i| i.parse::<std::net::IpAddr>()),
        ) else {
            return false;
        };
        return match (net, ip) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(i)) if bits <= 32 => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                u32::from(n) & mask == u32::from(i) & mask
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(i)) if bits <= 128 => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        };
    }
    ip == Some(pattern)
        || domain.is_some_and(|d| d == pattern || d.ends_with(&format!(".{pattern}")))
}

/// Stamp a collector-raised finding with its mode and severity. Events of any
/// other kind are left untouched. A finding whose rule runs in shadow mode is
/// reported as [`Disposition::Shadow`] and must not be forwarded.
pub fn classify(event: &mut AgentEvent) -> Disposition {
    match &mut event.data {
        EventData::HoneytokenAccess(data) => {
            let outcome = honeytoken_policy::assess(data, event.severity);
            event.severity = outcome.severity;
            data.mode = Some(outcome.mode);
            if matches!(
                data.access_kind.as_str(),
                "modify" | "unlink" | "rename" | "hardlink" | "exec"
            ) {
                data.confidence = data.confidence.max(90);
            }
            data.assessment_reasons = outcome.reasons;
        }
        EventData::Detection(d) => {
            // Only the policy below may mark a finding; a collector cannot.
            d.disposition = None;
            d.policy_version = None;
            let emitted = event.severity;
            event.severity = classify_detection(emitted, d);
            if d.mode == Some(DetectionMode::Shadow) {
                return Disposition::Shadow(d.rule_id.clone());
            }
            let mark = event.validation.is_none();
            let clock = CLOCK.get().map(|clock| clock());
            return apply_suppression(&mut event.severity, event.timestamp, d, mark, clock);
        }
        _ => {}
    }
    Disposition::Forward
}

#[cfg(test)]
#[path = "sensor_policy_rule_scan.rs"]
mod rule_scan;

#[cfg(test)]
mod tests {
    use super::*;
    use trapd_schema::{EventAction, EventClass};

    fn finding(rule: &str, confidence: u8, severity: Severity) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Detection,
            EventAction::Detected,
            severity,
            EventData::Detection(Box::new(DetectionData {
                rule_id: rule.into(),
                confidence,
                ..Default::default()
            })),
        )
    }

    fn mode(e: &AgentEvent) -> Option<DetectionMode> {
        match &e.data {
            EventData::Detection(d) => d.mode,
            _ => None,
        }
    }

    #[test]
    fn low_confidence_memory_observation_is_a_signal_not_an_alert() {
        let mut e = finding("memory.anon_exec", 30, Severity::High);
        classify(&mut e);
        assert_eq!(mode(&e), Some(DetectionMode::Signal));
        assert!(e.severity <= Severity::Low, "a signal never exceeds low");
    }

    #[test]
    fn confident_memory_finding_stays_an_alert_capped_by_the_rule() {
        let mut e = finding("memory.anon_exec", 80, Severity::Critical);
        classify(&mut e);
        assert_eq!(mode(&e), Some(DetectionMode::Alert));
        assert!(e.severity >= Severity::High);
    }

    #[test]
    fn ld_preload_runtime_alerts() {
        let mut e = finding("injection.ld_preload_runtime", 80, Severity::High);
        assert_eq!(classify(&mut e), Disposition::Forward);
        assert_eq!(mode(&e), Some(DetectionMode::Alert));
        assert_eq!(e.severity, Severity::High);
    }

    /// Owner decision (dec7): the experimental LD_AUDIT rule runs in shadow
    /// mode. Matches are counted (heartbeat `shadow_hits`), never emitted,
    /// alerted or acted on. Switch to `alert` after a 2-week false-positive
    /// review; see docs/attack-coverage.md.
    #[test]
    fn ld_audit_runtime_is_shadow_only() {
        let entry = lookup("injection.ld_audit_runtime").expect("catalogued");
        assert_eq!(entry.mode, DetectionMode::Shadow);
        for confidence in [50, 80, 100] {
            let mut e = finding("injection.ld_audit_runtime", confidence, Severity::Critical);
            assert_eq!(
                classify(&mut e),
                Disposition::Shadow("injection.ld_audit_runtime".into())
            );
            assert_eq!(mode(&e), Some(DetectionMode::Shadow));
        }
        // A finding cannot promote itself out of shadow.
        let mut e = finding("injection.ld_audit_runtime", 100, Severity::Critical);
        if let EventData::Detection(d) = &mut e.data {
            d.mode = Some(DetectionMode::Alert);
        }
        assert!(matches!(classify(&mut e), Disposition::Shadow(_)));
    }

    #[test]
    fn rootkit_prefix_alerts_and_unknown_rules_never_do() {
        let mut r = finding("rootkit.hidden_process", 90, Severity::High);
        classify(&mut r);
        assert_eq!(mode(&r), Some(DetectionMode::Alert));
        assert!(r.severity >= Severity::Medium);

        let mut u = finding("made.up_rule", 99, Severity::Critical);
        classify(&mut u);
        assert_eq!(mode(&u), Some(DetectionMode::Signal));
        assert!(u.severity <= Severity::Low);
    }

    #[test]
    fn a_finding_can_demote_itself_but_not_promote_a_signal() {
        let mut e = finding("memory.deleted_exec", 95, Severity::High);
        classify(&mut e);
        assert_eq!(
            mode(&e),
            Some(DetectionMode::Signal),
            "catalog signal stays"
        );

        let mut e = finding("memory.anon_exec", 95, Severity::High);
        if let EventData::Detection(d) = &mut e.data {
            d.mode = Some(DetectionMode::Signal);
        }
        classify(&mut e);
        assert_eq!(mode(&e), Some(DetectionMode::Signal), "self-demotion holds");
    }

    #[test]
    fn signed_rule_modes_override_the_table_and_shadow_is_not_forwarded() {
        // The override map is process-global: keep every assertion on it in
        // one test so parallel tests never see each other's overrides.
        set_rule_modes(&[
            crate::RuleModeOverride {
                rule: "memory.memfd_exec".into(),
                mode: DetectionMode::Signal,
            },
            crate::RuleModeOverride {
                rule: "memory.injected_pe".into(),
                mode: DetectionMode::Shadow,
            },
        ]);
        let mut e = finding("memory.memfd_exec", 90, Severity::Critical);
        assert_eq!(classify(&mut e), Disposition::Forward);
        assert_eq!(mode(&e), Some(DetectionMode::Signal));
        assert!(e.severity <= Severity::Low, "operator-demoted: never acts");

        let mut e = finding("memory.injected_pe", 90, Severity::High);
        assert_eq!(
            classify(&mut e),
            Disposition::Shadow("memory.injected_pe".into())
        );
        set_rule_modes(&[]);
        let mut e = finding("memory.memfd_exec", 90, Severity::Critical);
        classify(&mut e);
        assert_eq!(mode(&e), Some(DetectionMode::Alert), "cleared overrides");
    }

    fn suppression(action: SuppressionAction, rule: &str) -> SuppressionRule {
        SuppressionRule {
            id: "s1".into(),
            rule: rule.into(),
            exe: None,
            cmdline: None,
            user: None,
            parent_exe: None,
            path: None,
            sha256: None,
            remote: None,
            action,
            expires_at: None,
        }
    }

    /// Suppressions are process-global like the rule modes: this test owns
    /// them and uses rule ids no other test classifies.
    #[test]
    fn signed_suppressions_apply_before_local_response() {
        set_suppressions(
            &[
                suppression(SuppressionAction::Drop, "yara_mem.*"),
                suppression(
                    SuppressionAction::SignalOnly,
                    "selfprotect.etw_session_stopped",
                ),
                suppression(SuppressionAction::Drop, "deception.*"),
            ],
            Some("2026-12-20T10:00:00Z"),
        );
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        assert_eq!(classify(&mut e), Disposition::Suppressed);
        // Alert suppression keeps the finding as a marked context signal.
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.disposition, Some(DetectionDisposition::Suppressed));
        assert_eq!(d.policy_version.as_deref(), Some("2026-12-20T10:00:00Z"));
        assert_eq!(d.mode, Some(DetectionMode::Signal));
        assert!(
            e.severity <= Severity::Low,
            "a suppressed finding never alerts"
        );
        assert_eq!(d.evidence["suppression_id"], "s1");
        let wire = serde_json::to_value(&e).unwrap();
        assert_eq!(wire["data"]["disposition"], "suppressed");
        assert_eq!(wire["data"]["policy_version"], "2026-12-20T10:00:00Z");

        // A validation run sees its findings unmarked (its own lane decides).
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        e.validation = Some(trapd_schema::ValidationMark {
            run_id: uuid::Uuid::nil(),
            scenario: "sim.memory".into(),
            step: 0,
        });
        assert_eq!(classify(&mut e), Disposition::Suppressed);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.disposition, None);
        assert_eq!(d.policy_version, None);

        // Other actions and non-matching findings are never marked, and a
        // collector cannot pre-set the mark.
        let mut e = finding("selfprotect.etw_session_stopped", 90, Severity::High);
        if let EventData::Detection(d) = &mut e.data {
            d.disposition = Some(DetectionDisposition::Suppressed);
            d.policy_version = Some("forged".into());
        }
        assert_eq!(classify(&mut e), Disposition::Forward);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.disposition, None);
        assert_eq!(d.policy_version, None);

        let mut e = finding("selfprotect.etw_session_stopped", 90, Severity::High);
        assert_eq!(classify(&mut e), Disposition::Forward);
        assert_eq!(mode(&e), Some(DetectionMode::Signal));
        assert!(
            e.severity <= Severity::Low,
            "suppressed to a signal: no response"
        );

        // deception findings can be lowered, never dropped
        let mut e = finding("deception.honeytoken_tamper", 90, Severity::Critical);
        assert_eq!(classify(&mut e), Disposition::Forward);
        assert!(e.severity < Severity::Critical);

        // deception findings are downgraded, never marked suppressed
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.disposition, None);

        // Without a signed config there is no version; overlong ones are cut.
        set_suppressions(&[suppression(SuppressionAction::Drop, "yara_mem.*")], None);
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        assert_eq!(classify(&mut e), Disposition::Suppressed);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.disposition, Some(DetectionDisposition::Suppressed));
        assert_eq!(d.policy_version, None);
        assert!(!serde_json::to_value(&e).unwrap()["data"]
            .as_object()
            .unwrap()
            .contains_key("policy_version"));
        let long = "v".repeat(500);
        set_suppressions(
            &[suppression(SuppressionAction::Drop, "yara_mem.*")],
            Some(&long),
        );
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        classify(&mut e);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.policy_version.as_deref().map(str::len), Some(64));
        set_suppressions(
            &[suppression(SuppressionAction::Drop, "yara_mem.*")],
            Some("  "),
        );
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        classify(&mut e);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert_eq!(d.policy_version, None, "blank is no version");

        // Expiry against trusted time (B-0041 D6).
        let now = Utc::now();
        let hour = chrono::Duration::hours(1);
        let judge = |expires_at, clock| {
            let mut rule = suppression(SuppressionAction::Drop, "yara_mem.*");
            rule.expires_at = expires_at;
            set_suppressions(&[rule], None);
            let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
            let EventData::Detection(d) = &mut e.data else {
                unreachable!()
            };
            apply_suppression(&mut e.severity, now, d, true, clock)
        };
        let valid = Some(now + hour);
        assert_eq!(judge(valid, None), Disposition::Suppressed);
        assert_eq!(judge(valid, Some((now, false))), Disposition::Suppressed);
        // A lost exception alerts but never lets prevention act ...
        assert_eq!(judge(valid, Some((now, true))), Disposition::AlertOnly);
        let late = Some((now + hour, false));
        assert_eq!(judge(valid, late), Disposition::AlertOnly);
        // ... evidence from after the expiry does.
        assert_eq!(judge(Some(now), late), Disposition::Forward);
        // Without an end date there is nothing to expire.
        assert_eq!(judge(None, Some((now, true))), Disposition::Suppressed);

        set_suppressions(&[], None);
        let mut e = finding("yara_mem.injected_marker", 90, Severity::Critical);
        assert_eq!(classify(&mut e), Disposition::Forward, "cleared");
    }

    #[test]
    fn mitre_fields_are_filled_from_the_table_when_missing() {
        let mut e = finding("selfprotect.etw_session_stopped", 80, Severity::High);
        classify(&mut e);
        let EventData::Detection(d) = &e.data else {
            unreachable!()
        };
        assert!(d.mitre_technique.is_some());
    }

    #[test]
    fn a_requested_service_stop_is_a_high_alert_mapped_to_t1562_001() {
        let entry = table()
            .iter()
            .find(|e| e.id == "selfprotect.service_stop_requested")
            .expect("catalogued");
        assert_eq!(entry.base, Severity::High);
        assert_eq!(entry.mode, DetectionMode::Alert);
        assert_eq!(entry.technique, "T1562.001");
    }

    /// The backend honours the mode stamped here: `signal` on a tamper rule its
    /// catalog declares as an alert silences that rule.
    #[test]
    fn service_and_memory_tampering_alerts() {
        for (rule, confidence, expected) in [
            ("selfprotect.process_injection", 90, Severity::High),
            ("selfprotect.service_acl_changed", 90, Severity::High),
            ("selfprotect.service_registry_changed", 90, Severity::High),
            ("selfprotect.service_start_type_changed", 85, Severity::High),
            (
                "selfprotect.service_terminated_while_down",
                75,
                Severity::High,
            ),
            // An operator clearing the spool by hand looks the same.
            ("selfprotect.spool_tampered", 80, Severity::Medium),
        ] {
            let mut e = finding(rule, confidence, Severity::High);
            assert_eq!(classify(&mut e), Disposition::Forward);
            assert_eq!(mode(&e), Some(DetectionMode::Alert), "{rule}");
            assert_eq!(e.severity, expected, "{rule}");
        }
    }

    /// Ordinary administration raises these, so they stay context:
    /// - `service_stopped_while_down`: every orderly stop leaves the record,
    ///   an authorized maintenance stop and an MSI repair included. A stop
    ///   nobody authorized already alerts as `service_stop_requested`.
    /// - `driver_installed_while_down`: the read-back starts at the previous
    ///   agent start, so it lists every driver Windows Update or a new device
    ///   installed since, also while the agent ran.
    /// - `service_installed_while_down`: the same for services.
    /// - `service_stop_authorized`: a claim only the backend can verify.
    #[test]
    fn findings_of_ordinary_administration_stay_signals() {
        for (rule, emitted, base) in [
            (
                "selfprotect.service_stopped_while_down",
                Severity::High,
                Severity::Medium,
            ),
            (
                "selfprotect.driver_installed_while_down",
                Severity::High,
                Severity::High,
            ),
            (
                "selfprotect.service_installed_while_down",
                Severity::Low,
                Severity::Low,
            ),
            (
                "selfprotect.service_stop_authorized",
                Severity::Info,
                Severity::Info,
            ),
        ] {
            let mut e = finding(rule, 100, emitted);
            assert_eq!(classify(&mut e), Disposition::Forward);
            assert_eq!(mode(&e), Some(DetectionMode::Signal), "{rule}");
            assert!(e.severity <= Severity::Low, "{rule}");
            let EventData::Detection(d) = &e.data else {
                unreachable!()
            };
            assert_eq!(d.base_severity, Some(base), "{rule}");
            assert!(
                !d.severity_reasons.contains(&"signal:uncatalogued".into()),
                "{rule}"
            );
        }
    }

    #[test]
    fn process_integrity_findings_keep_their_severity_up_to_the_catalogued_cap() {
        for (rule, sev, expect_mode) in [
            (
                "selfprotect.code_patched",
                Severity::High,
                DetectionMode::Alert,
            ),
            (
                "selfprotect.module_injected",
                Severity::Medium,
                DetectionMode::Alert,
            ),
            (
                "selfprotect.remote_thread",
                Severity::High,
                DetectionMode::Alert,
            ),
            (
                "selfprotect.debugger_attached",
                Severity::High,
                DetectionMode::Alert,
            ),
            (
                "selfprotect.handle_access",
                Severity::Medium,
                DetectionMode::Signal,
            ),
        ] {
            let mut e = finding(rule, 70, sev);
            let EventData::Detection(d) = &mut e.data else {
                unreachable!()
            };
            d.base_severity = Some(sev);
            assert_eq!(classify(&mut e), Disposition::Forward);
            assert_eq!(mode(&e), Some(expect_mode), "{rule}");
            if expect_mode == DetectionMode::Alert {
                assert_eq!(e.severity, sev, "{rule}");
            } else {
                assert!(e.severity <= Severity::Low, "{rule}: report-only");
            }
        }
    }

    #[test]
    fn table_parses_and_every_entry_is_consistent() {
        for e in table() {
            assert!(rank(e.base) <= rank(e.max), "{} base above max", e.id);
        }
    }
}
