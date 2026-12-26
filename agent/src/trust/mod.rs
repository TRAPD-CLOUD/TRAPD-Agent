//! The agent's side of the protected policy trust record (B-0041, #415, #417).
//!
//! The record and every decision on it belong to
//! [`trapd_command::trust::service::TrustService`]. Where that runs:
//!
//! * **Linux**: in the root helper `trapd-trust.service`, started on demand
//!   through `trapd-trust.socket` ([`helper`]). The agent unit cannot write
//!   `/var/lib/trapd-trust`; it sends what it received and waits for the answer.
//! * **Windows**: in the agent service itself ([`windows`]), because a second
//!   SYSTEM process would protect nothing from the first. Other processes, i.e.
//!   the MSI uninstall action, ask it over a named pipe. **Switched off** by
//!   [`WINDOWS_TRUST_VERIFIED_ON_VM`]: Windows does not advertise statements
//!   and keeps its previous replay files.
//!
//! **Which rules apply** is decided from the committed record, never from what
//! a message lacks:
//!
//! | record | helper | behaviour |
//! |---|---|---|
//! | none on this host | not installed | as before: replay files in the state dir; statements are not advertised and have no effect |
//! | none | answers | the record is created and the old replay files are copied into it, once |
//! | exists | answers | the record decides |
//! | exists | silent | nothing is accepted and nothing is executed |

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use tokio::sync::Notify;
use tracing::{debug, info, warn};
use trapd_command::trust::control_keys::ControlKeysReport;
use trapd_command::trust::protocol::{
    Answer, CommandOutcome, ConfigOutcome, ControlDelegationOutcome, OpenCommand, Request,
    Response, Status, TrustReport,
};
use trapd_command::trust::record::TrustRecord;
use trapd_command::trust::time::{TimeView, JUMP_THRESHOLD_MS};
use trapd_command::trust::{store, time::Clock};

#[cfg(target_os = "linux")]
pub mod helper;
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
mod host;
#[cfg(target_os = "linux")]
mod installation_root;
#[cfg(any(windows, test))]
mod owner;
#[cfg(target_os = "linux")]
pub mod recovery;
#[cfg(windows)]
pub mod windows;

/// Release gate of the Windows trust record (#416). It stays `false` until the
/// acceptance of `deploy/README-windows.md` ("Policy trust record") passed on a
/// Windows VM. Until then Windows creates no record, opens no pipe and never
/// reports `policy_statement`. A constant on purpose: neither environment,
/// configuration nor backend can change it.
const WINDOWS_TRUST_VERIFIED_ON_VM: bool = false;

/// Whether this build may use a trust record on the given platform.
const fn released(windows: bool) -> bool {
    !windows || WINDOWS_TRUST_VERIFIED_ON_VM
}

#[cfg(test)]
use test_support::trust_dir;

#[cfg(not(test))]
fn trust_dir() -> std::path::PathBuf {
    crate::update::trust_state::trust_state_dir()
}

fn state_dir() -> std::path::PathBuf {
    #[cfg(test)]
    return trust_dir().with_file_name("state");
    #[cfg(not(test))]
    crate::paths::state_dir().to_path_buf()
}

/// Who decided a request.
pub enum Decided<A, L> {
    Record(A),
    /// There is no record and no helper: the caller's previous mechanism ran.
    Legacy(L),
}

/// Last known status and the wall-minus-monotonic offset when it was taken.
struct Known {
    status: Status,
    offset_ms: i64,
}

#[cfg(not(test))]
static KNOWN: RwLock<Option<Known>> = RwLock::new(None);
// Per thread in tests, so that one test's strict mode does not leak into others.
#[cfg(test)]
thread_local! {
    static KNOWN: RwLock<Option<Known>> = const { RwLock::new(None) };
}

fn with_known<R>(read: impl FnOnce(&Known) -> R) -> Option<R> {
    let get = |known: &RwLock<Option<Known>>| {
        let known = known.read().unwrap_or_else(|p| p.into_inner());
        known.as_ref().map(read)
    };
    #[cfg(not(test))]
    return get(&KNOWN);
    #[cfg(test)]
    KNOWN.with(get)
}

/// Serialises "is there a record?" with the legacy operation that depends on
/// the answer. Otherwise a nonce written to the old store while the helper
/// migrates it would be lost.
static GATE: Mutex<()> = Mutex::new(());
const WANT_TIME_INTERVAL_MS: u64 = 4_000;
static WANT_TIME: Notify = Notify::const_new();
/// Left in the state directory by a process that is not the agent.
const TIME_REQUEST_FILE: &str = "time_wanted";
const TIME_REQUEST_POLL: Duration = Duration::from_secs(5);

/// Result of trying to reach the service.
enum Reached {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    Answer(Box<Response>),
    /// Provably not there (no socket, or nobody listens). Any later failure is
    /// an error instead: the request may have been processed.
    Absent,
}

fn wall_offset_ms() -> i64 {
    host::HostClock.wall().timestamp_millis()
        - i64::try_from(host::HostClock.boot_ms()).unwrap_or(i64::MAX)
}

fn remember(status: Status) {
    let set = |known: &RwLock<Option<Known>>| {
        *known.write().unwrap_or_else(|p| p.into_inner()) = Some(Known {
            status,
            offset_ms: wall_offset_ms(),
        });
    };
    #[cfg(not(test))]
    set(&KNOWN);
    #[cfg(test)]
    KNOWN.with(set);
}

/// Let the trust record decide `request`, or run `legacy` when this host has
/// none. An error means nothing was decided: do not apply, do not execute.
///
/// Blocks for the duration of a commit (a few fsyncs).
pub fn decide<L>(request: Request, legacy: impl FnOnce() -> L) -> Result<Decided<Answer, L>> {
    crate::prevention::engine::blocking(|| {
        let _gate = GATE.lock().unwrap_or_else(|p| p.into_inner());
        match reach(&request)? {
            Reached::Answer(response) => {
                if let Some(status) = response.status {
                    remember(status);
                }
                match response.answer {
                    Answer::Failed(e) => bail!("trust state: {e}"),
                    answer => Ok(Decided::Record(answer)),
                }
            }
            Reached::Absent => {
                if record_exists()? {
                    bail!("trust state: the trust helper is not reachable");
                }
                Ok(Decided::Legacy(legacy()))
            }
        }
    })
}

/// Whether any identity on this host has a record. Unreadable counts as an
/// error, not as "no".
fn record_exists() -> Result<bool> {
    Ok(store::identities(&trust_dir())? > 0)
}

/// Whether the previous replay files still count.
pub fn legacy_files_in_use() -> bool {
    matches!(record_exists(), Ok(false))
}

fn reach(request: &Request) -> Result<Reached> {
    #[cfg(test)]
    if let Some(answer) = test_support::answer(request) {
        return answer;
    }
    #[cfg(target_os = "linux")]
    return helper::ask(&helper::socket_path(), request);
    #[cfg(windows)]
    return windows::reach(request);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = request;
        Ok(Reached::Absent)
    }
}

/// Load the status before anything depends on it, events included: they are
/// stamped with the membership epoch. No-op before enrollment. Without an answer the stored
/// record still tells whether the strict rules apply.
pub fn init() {
    #[cfg(not(test))]
    if crate::enrollment::load_persisted_blocking().is_none() {
        return;
    }
    match decide(Request::Status {}, || ()) {
        Ok(Decided::Record(_)) => {
            debug!("policy trust record ready");
            return;
        }
        Ok(Decided::Legacy(())) => return,
        Err(e) => warn!(error = %e, "policy trust record unavailable; signed changes are refused"),
    }
    if let Ok(Some(record)) = stored_record() {
        remember(status_without_helper(&record));
    }
}

fn status_without_helper(record: &TrustRecord) -> Status {
    let bound = record.time_anchor.as_ref().map(|a| a.server_time);
    let wall = Utc::now().timestamp();
    Status {
        report: record.statement().map(|s| TrustReport {
            control_epoch: s.control_epoch,
            revision: s.revision,
            content_sha256: s.content_sha256.clone(),
            membership_epoch: s.membership_epoch,
            trust_generation: s.trust_generation,
            counter: record.counter,
            conflict: record.conflict.clone(),
        }),
        time: TimeView {
            effective: bound.map_or(wall, |b| b.max(wall)),
            lower_bound: bound,
            fresh_signed: None,
        },
        boot_ms: host::HostClock.boot_ms(),
        // Not decided here; `beat` reports what this process verifies with.
        control_keys: None,
    }
}

/// The record of this enrolled agent, read-only.
fn stored_record() -> Result<Option<TrustRecord>> {
    #[cfg(test)]
    let agent_id = Some(test_support::AGENT.to_owned());
    #[cfg(not(test))]
    let agent_id = crate::enrollment::load_persisted_strict_blocking()?.map(|c| c.agent_id.clone());
    let Some(agent_id) = agent_id else {
        return Ok(None);
    };
    store::read(&trust_dir(), &agent_id)
}

/// What the agent starts with once a record exists on this host.
pub enum StoredConfig {
    /// No record yet: the previous files count.
    Legacy,
    /// The committed config and its revision label.
    Committed {
        config: Option<serde_json::Value>,
        /// Ordering state without a config: only the oldest migrated files.
        watermark_only: bool,
        /// The host knew another identity before, so files outside the record
        /// may be left over from that one.
        other_identity: bool,
        revision: Option<String>,
    },
}

pub fn stored_config() -> Result<StoredConfig> {
    if !record_exists()? {
        return Ok(StoredConfig::Legacy);
    }
    let record = stored_record()?;
    let record = record.as_ref();
    let own = usize::from(record.is_some());
    Ok(StoredConfig::Committed {
        other_identity: store::identities(&trust_dir())? > own,
        config: record.and_then(|r| r.config().cloned()),
        watermark_only: record
            .is_some_and(|r| r.legacy.as_ref().is_some_and(|l| l.config.is_none())),
        revision: record.and_then(|r| match (r.statement(), &r.legacy) {
            (Some(s), _) => Some(revision_label(s.control_epoch, s.revision)),
            (None, Some(l)) => Some(crate::config::issued_at_label(l.issued_at)),
            (None, None) => None,
        }),
    })
}

/// Revision of a stated policy as findings report it (`policy_version`).
pub fn revision_label(control_epoch: u64, revision: u64) -> String {
    format!("{control_epoch}.{revision}")
}

/// Label of the accepted statement, if any.
pub fn accepted_revision() -> Option<String> {
    report().map(|r| revision_label(r.control_epoch, r.revision))
}

// ── Requests ────────────────────────────────────────────────────────────────

pub fn admit_config<L>(
    wire: serde_json::Value,
    legacy: impl FnOnce() -> L,
) -> Result<Decided<ConfigOutcome, L>> {
    Ok(match decide(Request::Config { wire }, legacy)? {
        Decided::Legacy(l) => Decided::Legacy(l),
        Decided::Record(Answer::Config(outcome)) => Decided::Record(outcome),
        Decided::Record(_) => bail!("trust state: unexpected answer"),
    })
}

pub fn consume_command<L>(
    wire: &crate::prevention::commands::WireCommand,
    last_try: bool,
    legacy: impl FnOnce() -> L,
) -> Result<Decided<CommandOutcome, L>> {
    let request = Request::Command {
        wire: Box::new(wire.clone()),
        last_try,
    };
    Ok(match decide(request, legacy)? {
        Decided::Legacy(l) => Decided::Legacy(l),
        Decided::Record(Answer::Command(outcome)) => Decided::Record(outcome),
        Decided::Record(_) => bail!("trust state: unexpected answer"),
    })
}

/// Commands the previous run was allowed to execute but never finished.
pub fn open_commands() -> Result<Vec<OpenCommand>> {
    match decide(Request::OpenCommands {}, || ())? {
        Decided::Record(Answer::OpenCommands(open)) => Ok(open),
        Decided::Record(_) => bail!("trust state: unexpected answer"),
        Decided::Legacy(()) => Ok(Vec::new()),
    }
}

/// Close a consumed command. Best effort: a lost call only means the command
/// is reported as interrupted after a restart; it can never run again.
pub fn finish_command(command_id: uuid::Uuid, interrupted: bool) {
    let request = Request::Finish {
        command_id,
        interrupted,
    };
    if let Err(e) = decide(request, || ()) {
        warn!(error = %e, %command_id, "could not close the command in the trust state");
    }
}

/// Everything the heartbeat reports, refreshed from the record.
#[derive(Default)]
pub struct Beat {
    /// This install can honour policy statements.
    pub capable: bool,
    pub report: Option<TrustReport>,
    pub time_nonce: Option<String>,
    pub control_keys: Option<ControlKeysReport>,
}

pub fn beat() -> Beat {
    let mut beat = match decide(Request::NewTimeNonce {}, || ()) {
        Ok(Decided::Record(Answer::TimeNonce(time_nonce))) => Beat {
            // Statements exist only in envelope v2.
            capable: released(cfg!(windows)) && crate::sigv2::get().is_some(),
            report: report(),
            time_nonce,
            control_keys: with_known(|k| k.status.control_keys.clone()).flatten(),
        },
        Ok(_) => Beat::default(),
        Err(e) => {
            warn!(error = %e, "policy trust record unavailable");
            Beat {
                report: report(),
                ..Beat::default()
            }
        }
    };
    if let Some(now) = &beat.control_keys {
        crate::sigv2::refresh(now);
    }
    // Without a helper there is no delegation, but which key is pinned still
    // tells the backend whether it may retire it.
    beat.control_keys = beat.control_keys.or_else(crate::sigv2::control_keys);
    beat
}

/// `control_delegation` of a heartbeat response body: control keys delegated by
/// the installation root. The trust service decides; the next heartbeat reports
/// the result, which is the acknowledgement.
pub fn accept_control_delegation(body: &[u8]) {
    #[derive(serde::Deserialize)]
    struct Part {
        control_delegation: Option<serde_json::Value>,
    }
    let Some(envelope) = serde_json::from_slice::<Part>(body)
        .ok()
        .and_then(|p| p.control_delegation)
    else {
        return;
    };
    match decide(Request::ControlDelegation { envelope }, || ()) {
        Ok(Decided::Record(Answer::ControlDelegation(outcome))) => match outcome {
            ControlDelegationOutcome::Accepted {} => {
                info!("control key delegation accepted");
                if let Some(now) = with_known(|k| k.status.control_keys.clone()).flatten() {
                    crate::sigv2::refresh(&now);
                }
            }
            ControlDelegationOutcome::AlreadyInForce {} => {}
            ControlDelegationOutcome::Refused { reason } => {
                warn!(%reason, "control key delegation refused");
            }
        },
        Ok(Decided::Record(_)) => warn!("trust state: unexpected answer"),
        Ok(Decided::Legacy(())) => debug!("control key delegation ignored: no trust record"),
        Err(e) => warn!(error = %e, "control key delegation not accepted"),
    }
}

/// The pinned root of this installation, read-only. An unusable pin counts as
/// none here: a stored delegation is then unusable too and fails closed.
pub(crate) fn installation_root() -> Option<trapd_sig::RootSet> {
    #[cfg(target_os = "linux")]
    return installation_root::stored(&trust_dir()).unwrap_or_else(|e| {
        warn!(error = %e, "installation root unusable");
        None
    });
    // The pin exists only on Linux so far; see `installation_root`.
    #[cfg(not(target_os = "linux"))]
    None
}

/// `signed_time` of a heartbeat response body.
pub fn accept_signed_time(body: &[u8]) {
    #[derive(serde::Deserialize)]
    struct Part {
        signed_time: Option<serde_json::Value>,
    }
    let Some(envelope) = serde_json::from_slice::<Part>(body)
        .ok()
        .and_then(|p| p.signed_time)
    else {
        return;
    };
    if let Err(e) = decide(Request::SignedTime { envelope }, || ()) {
        warn!(error = %e, "signed time not accepted");
    }
}

/// Ask for a heartbeat now, because a command waits for a newer signed time.
/// At most every few seconds, however often it is called.
pub fn want_time() {
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    let now = host::HostClock.boot_ms();
    let last = LAST_MS.load(Ordering::Relaxed);
    if last == 0 || now.saturating_sub(last) >= WANT_TIME_INTERVAL_MS {
        LAST_MS.store(now.max(1), Ordering::Relaxed);
        WANT_TIME.notify_one();
    }
}

/// Returns when a command here, or a maintenance command in another process,
/// waits for a newer signed time.
pub async fn time_wanted() {
    loop {
        tokio::select! {
            _ = WANT_TIME.notified() => return,
            _ = tokio::time::sleep(TIME_REQUEST_POLL) => {}
        }
        if take_time_request() {
            return;
        }
    }
}

/// Removing the request takes it, so one request is one heartbeat.
fn take_time_request() -> bool {
    std::fs::remove_file(state_dir().join(TIME_REQUEST_FILE)).is_ok()
}

/// Asks the running agent for a heartbeat from another root process. An empty
/// file, because the agent's own state directory is the one place both can
/// write. It carries no trust: the answer is a signed time in the record.
fn request_time_from_agent() {
    let _ = std::fs::OpenOptions::new()
        .write(true)
        // Never follows or opens what is already there.
        .create_new(true)
        .open(state_dir().join(TIME_REQUEST_FILE));
}

// ── Time and mode for the rest of the agent ─────────────────────────────────

fn report() -> Option<TrustReport> {
    with_known(|k| k.status.report.clone())?
}

/// Membership epoch of the accepted statement: what events captured now carry.
pub fn membership_epoch() -> Option<u64> {
    with_known(|k| k.status.report.as_ref().map(|r| r.membership_epoch)).flatten()
}

/// Time for expiry decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// `max(wall clock, trusted lower bound)`.
    pub effective: DateTime<Utc>,
    /// A policy statement was accepted but no signed time is fresh: whatever
    /// time-limited permission exists counts as expired.
    pub uncertain: bool,
}

pub fn now() -> Now {
    let wall = Utc::now();
    with_known(|known| judge(known, wall, host::HostClock.boot_ms())).unwrap_or(Now {
        effective: wall,
        uncertain: false,
    })
}

fn judge(known: &Known, wall: DateTime<Utc>, boot_ms: u64) -> Now {
    let status = &known.status;
    // Whole seconds, rounded down, minus one: never ahead of the helper.
    let elapsed = i64::try_from(boot_ms.saturating_sub(status.boot_ms) / 1000).unwrap_or(0);
    let bound = status
        .time
        .lower_bound
        .map(|b| b.saturating_add((elapsed - 1).max(0)));
    let effective = bound
        .and_then(|b| DateTime::from_timestamp(b, 0))
        .map_or(wall, |b| b.max(wall));
    let offset = wall.timestamp_millis() - i64::try_from(boot_ms).unwrap_or(i64::MAX);
    let jumped = offset.saturating_sub(known.offset_ms).saturating_abs() > JUMP_THRESHOLD_MS;
    Now {
        effective,
        uncertain: status.report.is_some() && (status.time.fresh_signed.is_none() || jumped),
    }
}

/// Longest wait for a signed time newer than a just issued token.
const TOKEN_TIME_WAIT: Duration = Duration::from_secs(90);
/// The same inside the Windows service: the check runs in its control handler,
/// which the SCM gives 30 s. The heartbeat is in this process and starts at once.
const TOKEN_TIME_WAIT_IN_SERVICE: Duration = Duration::from_secs(20);

fn token_time_wait(in_service: bool) -> Duration {
    if in_service {
        TOKEN_TIME_WAIT_IN_SERVICE
    } else {
        TOKEN_TIME_WAIT
    }
}

/// Actuality of a maintenance token (B-0041 D6): once a policy statement was
/// accepted, it needs a signed time newer than its issue time, and one that
/// stops or removes the agent lives at most 15 minutes. Waits for the next
/// heartbeat, because the token is normally used right after it was issued.
pub fn check_maintenance_token(iat: i64, exp: i64, ends_protection: bool) -> Result<()> {
    #[cfg(windows)]
    let in_service = windows::is_owner();
    #[cfg(not(windows))]
    let in_service = false;
    check_token_until(iat, exp, ends_protection, token_time_wait(in_service))
}

fn check_token_until(iat: i64, exp: i64, ends_protection: bool, wait: Duration) -> Result<()> {
    const MAX_DESTRUCTIVE_SECS: i64 = 15 * 60;
    let deadline = std::time::Instant::now() + wait;
    loop {
        match decide(Request::Status {}, || ()) {
            Ok(Decided::Record(_)) => {}
            Ok(Decided::Legacy(())) => return Ok(()),
            // The strict rules may apply and cannot be checked.
            Err(e) => return Err(e.context("rejected_time_uncertain")),
        }
        if report().is_none() {
            return Ok(());
        }
        if ends_protection && exp - iat > MAX_DESTRUCTIVE_SECS {
            bail!("maintenance token lives longer than 15 minutes");
        }
        let time = with_known(|k| k.status.time).context("rejected_time_uncertain")?;
        if time.proves_newer_than(iat) {
            if time.effective >= exp {
                bail!("maintenance token has expired");
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!("rejected_time_uncertain");
        }
        // Only the agent process has a heartbeat. On Linux this is another
        // process, which has to ask for one: the regular interval can be longer
        // than this wait. On Windows the question over the pipe starts one.
        want_time();
        if cfg!(unix) {
            request_time_from_agent();
        }
        std::thread::sleep(Duration::from_millis(500).min(wait));
    }
}

#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod tests;
