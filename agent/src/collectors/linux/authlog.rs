use anyhow::Result;
use async_trait::async_trait;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::mpsc::Sender;
use tokio::time::{interval, sleep, Duration};
use tracing::{info, warn};

use crate::collectors::Collector;
use crate::schema::{
    AgentEvent, EventAction, EventClass, EventData, Severity, UserLogonData, UserSessionData,
};

/// Candidate auth-log paths across distros: Debian/Ubuntu use `auth.log`,
/// RHEL/Fedora/SUSE use `secure`. The first readable one wins.
const AUTH_LOG_CANDIDATES: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

#[derive(Default)]
pub struct AuthLogCollector {
    /// Last journal record read. A restarted collector goes on after it. (A
    /// tailed file is read from its end again, as at the start of the agent.)
    journal_cursor: Option<String>,
}

impl AuthLogCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Collector for AuthLogCollector {
    fn name(&self) -> &'static str {
        "AuthLogCollector"
    }

    async fn run(
        &mut self,
        tx: Sender<AgentEvent>,
        agent_id: String,
        hostname: String,
    ) -> Result<()> {
        // Pick a source: a readable auth log first, else the systemd journal
        // (journal-only distros). If neither is available — or before the agent
        // has been granted read access (CAP_DAC_READ_SEARCH) — keep retrying
        // instead of giving up for the whole process lifetime.
        let mut coverage =
            crate::telemetry::coverage::SourceCoverage::new("AuthLogCollector/input".into());
        loop {
            let file = open_auth_log().await;
            let journalctl = find_journalctl();
            match select_source(file.is_some(), journalctl) {
                AuthSource::File => {
                    coverage.set_failed(false);
                    let (path, file) = file.expect("select_source returned File");
                    return tail_file(path, file, tx, agent_id, hostname).await;
                }
                AuthSource::Journal(bin) => {
                    return run_journal(
                        bin,
                        &mut self.journal_cursor,
                        tx,
                        agent_id,
                        hostname,
                        coverage,
                    )
                    .await;
                }
                AuthSource::Unavailable => {
                    coverage.set_failed(true);
                    warn!(
                        "AuthLogCollector: no readable auth log in {AUTH_LOG_CANDIDATES:?} and no journalctl; retrying in 30s"
                    );
                    sleep(Duration::from_secs(30)).await;
                    if tx.is_closed() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Where auth events come from.
#[derive(Debug, PartialEq, Eq)]
enum AuthSource {
    File,
    Journal(&'static str),
    Unavailable,
}

/// The journal wins whenever `journalctl` exists: its records carry a
/// kernel-attested `_UID`, so an unprivileged `logger -t sshd` cannot forge a
/// logon. The syslog file is unauthenticated (any local user can write
/// `authpriv` records) and is only the fallback for hosts without journald.
fn select_source(file_readable: bool, journalctl: Option<&'static str>) -> AuthSource {
    match (journalctl, file_readable) {
        (Some(bin), _) => AuthSource::Journal(bin),
        (None, true) => AuthSource::File,
        (None, false) => AuthSource::Unavailable,
    }
}

async fn tail_file(
    path: String,
    file: File,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
) -> Result<()> {
    info!("AuthLogCollector: tailing {path}");

    let mut reader = BufReader::new(file);
    // Start at the end — ignore historical entries.
    let mut offset = reader.seek(std::io::SeekFrom::End(0)).await?;
    let mut ticker = interval(Duration::from_secs(2));
    use std::os::unix::fs::MetadataExt;
    let mut identity = reader.get_ref().metadata().await?;
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut line = Vec::new();
    let mut discarding = false;

    loop {
        ticker.tick().await;

        if tx.is_closed() {
            return Ok(());
        }
        if let Ok(meta) = tokio::fs::metadata(&path).await {
            let replaced = (meta.dev(), meta.ino()) != (identity.dev(), identity.ino());
            if (replaced && reader.get_ref().metadata().await?.len() <= offset)
                || (!replaced && meta.len() < offset)
            {
                if let Ok(file) = File::open(&path).await {
                    identity = file.metadata().await?;
                    reader = BufReader::new(file);
                    if !line.is_empty() {
                        crate::telemetry::metrics::metrics()
                            .event_dropped(crate::telemetry::DropReason::InternalError);
                    }
                    line.clear();
                    discarding = false;
                    offset = 0;
                }
            }
        }
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            let newline = chunk.iter().position(|b| *b == b'\n');
            let n = newline.map_or(chunk.len(), |i| i + 1);
            if !discarding {
                if n > JOURNAL_MAX_LINE.saturating_sub(line.len()) {
                    discarding = true;
                    line.clear();
                    crate::telemetry::metrics::metrics()
                        .event_dropped(crate::telemetry::DropReason::EventTooLarge);
                } else {
                    line.extend_from_slice(&chunk[..n]);
                }
            }
            reader.consume(n);
            offset = offset.saturating_add(n as u64);
            if newline.is_some() {
                if !discarding {
                    let text = String::from_utf8_lossy(&line);
                    if let Some(event) =
                        parse_auth_line(text.trim_end(), agent_id.clone(), hostname.clone())
                    {
                        if tx.send(event).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                line.clear();
                discarding = false;
            }
        }
    }
}

// ── systemd-journald source ──────────────────────────────────────────────────

/// Absolute `journalctl` locations. Never resolved through `PATH`: the agent
/// runs privileged, so a `PATH` entry must not decide which binary it executes.
const JOURNALCTL_CANDIDATES: &[&str] = &["/usr/bin/journalctl", "/bin/journalctl"];

/// Syslog identifiers whose messages the file parser understands: sshd (and the
/// OpenSSH >= 9.8 `sshd-session` split), sudo/su/login, logind and the display
/// managers' PAM session lines.
const JOURNAL_IDENTIFIERS: &[&str] = &[
    "sshd",
    "sshd-session",
    "sudo",
    "su",
    "login",
    "systemd-logind",
    "gdm-password",
    "sddm-helper",
];

/// Longest journal JSON line accepted. Longer records are skipped, so a hostile
/// message cannot grow the agent's memory.
const JOURNAL_MAX_LINE: usize = 64 * 1024;
/// Restart backoff bounds for a journalctl child that exits.
const JOURNAL_BACKOFF_MIN: Duration = Duration::from_secs(1);
const JOURNAL_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// journald's native socket; it exists only while journald is running.
const JOURNALD_SOCKET: &str = "/run/systemd/journal/socket";

/// The journal is a usable source only when `journalctl` exists *and*
/// journald is running. A host with the binary but without journald (e.g. a
/// container or a non-systemd init) must keep the readable auth log instead
/// of losing authentication telemetry to an empty journal.
fn find_journalctl() -> Option<&'static str> {
    let bin = JOURNALCTL_CANDIDATES
        .iter()
        .copied()
        .find(|p| std::path::Path::new(p).is_file());
    usable_journal(bin, std::path::Path::new(JOURNALD_SOCKET).exists())
}

fn usable_journal(bin: Option<&'static str>, journald_running: bool) -> Option<&'static str> {
    bin.filter(|_| journald_running)
}

/// Journal cursors look like `s=…;i=…;b=…;m=…;t=…;x=…`. They come from the
/// journal, but are re-validated before being handed back to a child process.
fn is_valid_cursor(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 256
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b';' | b'-' | b'_'))
}

/// Fixed argv (no shell, no user-controlled values). Without a cursor, start at
/// the tail (`-n 0`) so history is never replayed; with one, resume after it.
/// `_UID=0` restricts to records written by privileged processes, so an
/// unprivileged user cannot forge `sshd` lines via `logger -t sshd`.
fn journalctl_args(cursor: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = ["--no-pager", "--follow", "--output=json"]
        .map(String::from)
        .to_vec();
    match cursor.filter(|c| is_valid_cursor(c)) {
        Some(c) => args.push(format!("--after-cursor={c}")),
        None => args.extend(["--lines=0".to_string()]),
    }
    args.push("_UID=0".into());
    args.extend(
        JOURNAL_IDENTIFIERS
            .iter()
            .map(|id| format!("SYSLOG_IDENTIFIER={id}")),
    );
    args
}

/// One journal JSON record reduced to what the auth parser needs.
#[derive(Debug, PartialEq, Eq)]
struct JournalRecord {
    identifier: String,
    /// `_PID`: set by journald from the writer's credentials, not by the writer.
    pid: Option<i32>,
    /// When the writer sent the record, on the monotonic clock of this boot.
    sent_ns: Option<u64>,
    message: String,
    cursor: Option<String>,
}

/// Parse one `journalctl -o json` line. Rejects records that are not from a
/// privileged writer or an expected identifier (defence in depth: the same
/// filter is also passed to journalctl) and non-text `MESSAGE`s (journald
/// encodes binary messages as byte arrays).
fn parse_journal_record(line: &str) -> Option<JournalRecord> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("_UID").and_then(|u| u.as_str()) != Some("0") {
        return None;
    }
    let ident = v.get("SYSLOG_IDENTIFIER").and_then(|i| i.as_str())?;
    if !JOURNAL_IDENTIFIERS.contains(&ident) {
        return None;
    }
    let message = v.get("MESSAGE")?.as_str()?.to_string();
    let cursor = v
        .get("__CURSOR")
        .and_then(|c| c.as_str())
        .filter(|c| is_valid_cursor(c))
        .map(String::from);
    let pid = v
        .get("_PID")
        .and_then(|p| p.as_str())
        .and_then(|p| p.parse::<i32>().ok())
        .filter(|p| *p > 0);
    Some(JournalRecord {
        identifier: ident.to_string(),
        pid,
        sent_ns: sent_monotonic_ns(&v, crate::telemetry::identity::boot_id()),
        message,
        cursor,
    })
}

/// When the writer sent a journal record, on `CLOCK_MONOTONIC` of the boot
/// `boot_id`. `None` for a record of another boot or without the timestamps.
///
/// journald stamps the arrival on both clocks. The kernel stamped the sending
/// (`_SOURCE_REALTIME_TIMESTAMP`) on the wall clock only, so the time the record
/// spent on the way is taken off the arrival. The writer cannot set any of these
/// fields.
fn sent_monotonic_ns(record: &serde_json::Value, boot_id: &str) -> Option<u64> {
    let text = |name| record.get(name).and_then(serde_json::Value::as_str);
    let micros = |name| text(name)?.parse::<u64>().ok();
    // journald writes the boot id without dashes.
    if !text("_BOOT_ID")?
        .bytes()
        .eq(boot_id.bytes().filter(|b| *b != b'-'))
    {
        return None;
    }
    let on_the_way =
        micros("__REALTIME_TIMESTAMP")?.checked_sub(micros("_SOURCE_REALTIME_TIMESTAMP")?)?;
    micros("__MONOTONIC_TIMESTAMP")?
        .checked_sub(on_the_way)?
        .checked_mul(1_000)
}

/// Start time of the process `pid` that wrote a record at `sent_ns`.
///
/// `journalctl` hands a record on about a quarter of a second late. A logon that
/// runs one command, or is refused, is over by then and `/proc` has nothing, so
/// the last process the kernel reported under this PID is asked next. It is the
/// writer if it started before the record, because a later holder of the PID
/// would have been reported after it.
fn journal_writer_start(pid: i32, sent_ns: Option<u64>) -> Option<u64> {
    let ticks_per_second = trapd_platform::procstart::start_time_units_per_second()?;
    writer_start(
        crate::telemetry::identity::process_start_time(pid),
        sent_ns,
        ticks_per_second,
    )
    .or_else(|| {
        let known = crate::telemetry::generation::last_start(pid);
        ended_writer_start(known, sent_ns, ticks_per_second)
    })
}

/// [`writer_start`] for a process that is gone. It must also have started within
/// [`ENDED_WRITER_AGE_SECS`]: should the kernel's report of a later holder be
/// lost, all PIDs would have to go round in that time for a wrong answer.
fn ended_writer_start(
    start: Option<u64>,
    sent_ns: Option<u64>,
    ticks_per_second: u64,
) -> Option<u64> {
    let start = writer_start(start, sent_ns, ticks_per_second)?;
    let age = (sent_ns? / 1_000_000_000).checked_sub(start / ticks_per_second)?;
    (age <= ENDED_WRITER_AGE_SECS).then_some(start)
}

/// sshd ends a connection that has not logged on after 120 s (`LoginGraceTime`).
const ENDED_WRITER_AGE_SECS: u64 = 150;

/// Start time of the process that wrote a record at `sent_ns`, given the start
/// time `start` a process under its PID has.
///
/// A PID has one holder at a time. If the present one had started by the time
/// the record was sent, it is the writer; a later start is a reused PID. The
/// whole start tick has to lie before the record. Start times also count the
/// time a host was suspended, the record's clock does not: after a suspend the
/// writer can stay unknown, never become the wrong one.
fn writer_start(start: Option<u64>, sent_ns: Option<u64>, ticks_per_second: u64) -> Option<u64> {
    let tick_ns = 1_000_000_000u64.checked_div(ticks_per_second)?;
    let start = start.filter(|start| *start > 0)?;
    (start.checked_add(1)?.checked_mul(tick_ns)? <= sent_ns?).then_some(start)
}

/// Result of reading one bounded line.
#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Line,
    /// Exceeded the cap; the remainder up to the newline was discarded.
    TooLong,
    Eof,
}

/// Read up to a newline into `buf`, holding at most `max` bytes in memory.
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<BoundedLine> {
    buf.clear();
    let mut too_long = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if buf.is_empty() && !too_long {
                BoundedLine::Eof
            } else if too_long {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line
            });
        }
        let (take, found_nl) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);
        if found_nl {
            return Ok(if too_long {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line
            });
        }
    }
}

/// Follow the journal via a `journalctl` child, restarting with exponential
/// backoff and resuming after the last seen cursor so a restart neither replays
/// history nor (when a cursor is known) drops events.
async fn run_journal(
    journalctl: &'static str,
    cursor: &mut Option<String>,
    tx: Sender<AgentEvent>,
    agent_id: String,
    hostname: String,
    mut coverage: crate::telemetry::coverage::SourceCoverage,
) -> Result<()> {
    info!("AuthLogCollector: no auth log file; following systemd journal via {journalctl}");
    let mut backoff = JOURNAL_BACKOFF_MIN;
    loop {
        let started = std::time::Instant::now();
        match follow_journal_once(journalctl, cursor, &tx, &agent_id, &hostname, &mut coverage)
            .await
        {
            Ok(true) => return Ok(()), // event channel closed
            Ok(false) => warn!("AuthLogCollector: journalctl exited; restarting in {backoff:?}"),
            Err(e) => warn!("AuthLogCollector: journalctl failed ({e}); restarting in {backoff:?}"),
        }
        if started.elapsed() > JOURNAL_BACKOFF_MAX {
            backoff = JOURNAL_BACKOFF_MIN; // it ran healthily for a while
        }
        coverage.set_failed(true);
        sleep(backoff).await;
        backoff = (backoff * 2).min(JOURNAL_BACKOFF_MAX);
        if tx.is_closed() {
            return Ok(());
        }
    }
}

/// Run one journalctl child to completion. `Ok(true)` = the event channel is
/// closed and the collector should stop.
async fn follow_journal_once(
    journalctl: &str,
    cursor: &mut Option<String>,
    tx: &Sender<AgentEvent>,
    agent_id: &str,
    hostname: &str,
    coverage: &mut crate::telemetry::coverage::SourceCoverage,
) -> Result<bool> {
    use tokio::process::Command;
    let mut child = Command::new(journalctl)
        .args(journalctl_args(cursor.as_deref()))
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("journalctl stdout not captured"))?;
    coverage.set_failed(false);
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    loop {
        match read_bounded_line(&mut reader, &mut buf, JOURNAL_MAX_LINE).await? {
            BoundedLine::Eof => {
                let _ = child.wait().await;
                return Ok(false);
            }
            BoundedLine::TooLong => {
                // The whole JSON record (message plus journal metadata) is
                // over the limit; it may have been an auth line, so the loss
                // is counted like every other drop.
                crate::telemetry::metrics::metrics()
                    .event_dropped(crate::telemetry::DropReason::EventTooLarge);
                continue;
            }
            BoundedLine::Line => {}
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        let Some(rec) = parse_journal_record(text.trim_end()) else {
            continue;
        };
        if rec.cursor.is_some() {
            *cursor = rec.cursor.clone();
        }
        if let Some(event) = parse_auth_message(
            &rec.identifier,
            rec.message.trim_end(),
            agent_id.into(),
            hostname.into(),
        ) {
            let event = with_reporter(event, &rec.identifier, rec.pid, |pid| {
                journal_writer_start(pid, rec.sent_ns)
            });
            if tx.send(event).await.is_err() {
                return Ok(true);
            }
        }
    }
}

/// Open the first readable auth-log candidate, returning its path and handle.
async fn open_auth_log() -> Option<(String, File)> {
    for path in AUTH_LOG_CANDIDATES {
        if let Ok(f) = File::open(path).await {
            return Some(((*path).to_string(), f));
        }
    }
    None
}

/// Split one syslog file line (`<timestamp> <host> <tag>: <message>`, RFC 3164
/// or ISO timestamps) into `(program, message)`. Only `<program>[<pid>]` tags
/// are accepted: sshd and PAM always log with a pid. The header ends at the
/// first `": "`, which neither timestamp format nor a hostname contains, so
/// message text can never shift the tag.
fn split_syslog_line(line: &str) -> Option<(&str, &str)> {
    let (header, message) = line.split_once(": ")?;
    let tag = header.rsplit(' ').next()?;
    let (program, pid) = tag.strip_suffix(']')?.split_once('[')?;
    if program.is_empty() || pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((program, message))
}

/// File-mode entry point. File records are unauthenticated (any local user can
/// write `authpriv` records with `logger`), which is why the journal is the
/// preferred source; here we at least require a well-formed tag.
fn parse_auth_line(line: &str, agent_id: String, hostname: String) -> Option<AgentEvent> {
    let (program, message) = split_syslog_line(line)?;
    let event = parse_auth_message(program, message, agent_id, hostname)?;
    // The PID is text of the writer here, so no process is named by it.
    Some(with_reporter(event, program, syslog_tag_pid(line), |_| {
        None
    }))
}

/// The pid in the `<program>[<pid>]` tag of a syslog file line.
fn syslog_tag_pid(line: &str) -> Option<i32> {
    let (header, _) = line.split_once(": ")?;
    let tag = header.rsplit(' ').next()?;
    let (_, pid) = tag.strip_suffix(']')?.split_once('[')?;
    pid.parse::<i32>().ok().filter(|pid| *pid > 0)
}

/// Put the reporting sshd's pid on a logon. The session's shell descends from
/// that process, which is what ties a session to the address it came from.
/// `start_time` is asked for the start time of that very process.
fn with_reporter(
    mut event: AgentEvent,
    program: &str,
    pid: Option<i32>,
    start_time: impl FnOnce(i32) -> Option<u64>,
) -> AgentEvent {
    if is_sshd(program) {
        if let EventData::UserLogon(logon) = &mut event.data {
            logon.pid = pid;
            logon.process_start_time = pid.and_then(start_time);
        }
    }
    event
}

fn is_sshd(program: &str) -> bool {
    matches!(program, "sshd" | "sshd-session")
}

/// Dispatch by the writing program. The sshd logon parsers only ever see sshd
/// records, anchored at the start of the message; every other program (sudo,
/// su, login, ...) only reaches the PAM session parser, so text a user can put
/// into a sudo/login record never becomes an SSH logon.
fn parse_auth_message(
    program: &str,
    message: &str,
    agent_id: String,
    hostname: String,
) -> Option<AgentEvent> {
    let event = |action, severity, data| {
        AgentEvent::new(
            agent_id.clone(),
            hostname.clone(),
            EventClass::User,
            action,
            severity,
            data,
        )
    };

    if is_sshd(program) {
        for method in ["password", "publickey"] {
            if let Some(ev) = parse_accepted(message, method) {
                return Some(event(
                    EventAction::Logon,
                    Severity::Info,
                    EventData::UserLogon(ev),
                ));
            }
        }
        if let Some(ev) = parse_failed(message) {
            return Some(event(
                EventAction::LogonFailed,
                Severity::Medium,
                EventData::UserLogon(ev),
            ));
        }
    }

    if let Some(ev) = parse_session(message, true) {
        return Some(event(
            EventAction::SessionOpen,
            Severity::Info,
            EventData::UserSession(ev),
        ));
    }
    if let Some(ev) = parse_session(message, false) {
        return Some(event(
            EventAction::SessionClose,
            Severity::Info,
            EventData::UserSession(ev),
        ));
    }
    None
}

/// Parse the `<user> from <ip> port <port>[ ...]` tail of an sshd message from
/// the right: the user name is client-controlled and may contain spaces or a
/// fake ` from <ip> port <n>`, but sshd always appends the real address last.
/// Returns `(user, ip, port)`; the address must parse as an IP.
fn split_user_from(rest: &str) -> Option<(&str, String, Option<u16>)> {
    let mut search_end = rest.len();
    while let Some(pos) = rest[..search_end].rfind(" from ") {
        let user = &rest[..pos];
        let mut tail = rest[pos + " from ".len()..].split(' ');
        let addr = tail.next().unwrap_or_default();
        if addr.parse::<std::net::IpAddr>().is_ok() {
            let port = match (tail.next(), tail.next()) {
                (Some("port"), Some(p)) => p.parse::<u16>().ok(),
                _ => None,
            };
            return Some((user, addr.to_string(), port));
        }
        search_end = pos;
    }
    None
}

/// `Accepted <method> for <user> from <ip> port <port> ssh2[: <key>]`, anchored
/// at the start of an sshd message. The user is a real account here, so a name
/// containing whitespace is rejected.
fn parse_accepted(message: &str, method: &str) -> Option<UserLogonData> {
    let marker = format!("Accepted {method} for ");
    let rest = message.strip_prefix(marker.as_str())?;
    let (username, src_addr, src_port) = split_user_from(rest)?;
    if username.is_empty() || username.contains(char::is_whitespace) {
        return None;
    }
    Some(UserLogonData {
        username: username.to_string(),
        src_addr: Some(src_addr),
        src_port,
        auth_method: Some(method.to_string()),
        success: true,
        ..Default::default()
    })
}

/// Detect a failed SSH authentication (anchored at the start of an sshd
/// message):
///   - "Failed password for [invalid user ]<user> from <ip> [port <p>] ..."
///   - "Failed publickey for [invalid user ]<user> from <ip> [port <p>] ..."
///   - "Invalid user <user> from <ip> [port <p>]"   (logged before any password
///     prompt — covers pubkey-only / BatchMode probes that never hit a password)
fn parse_failed(message: &str) -> Option<UserLogonData> {
    for method in ["password", "publickey"] {
        let marker = format!("Failed {method} for ");
        if let Some(rest) = message.strip_prefix(marker.as_str()) {
            return parse_failed_for(rest, Some(method));
        }
    }
    // The auth method is unknown at this point (sshd rejects the user before
    // authentication), so leave it unset.
    let rest = message.strip_prefix("Invalid user ")?;
    parse_failed_for(rest, None)
}

/// Parse the shared "[invalid user ]<user> from <ip> [port <port>] ..." tail of
/// an sshd auth-failure line into a (failed) `UserLogonData`.
fn parse_failed_for(rest: &str, auth_method: Option<&str>) -> Option<UserLogonData> {
    let (user_part, src_addr, src_port) = split_user_from(rest)?;
    let username = user_part
        .strip_prefix("invalid user ")
        .unwrap_or(user_part)
        .trim()
        .to_string();
    if username.is_empty() {
        return None;
    }
    Some(UserLogonData {
        username,
        src_addr: Some(src_addr),
        src_port,
        auth_method: auth_method.map(|m| m.to_string()),
        success: false,
        ..Default::default()
    })
}

/// `pam_unix(<service>:session): session opened|closed for user <user>...`,
/// anchored at the start of the message, so a client-chosen login name inside
/// another sshd message (e.g. `Connection closed by invalid user ...`) never
/// matches.
fn parse_session(message: &str, opened: bool) -> Option<UserSessionData> {
    let rest = message.strip_prefix("pam_unix(")?;
    let (service, rest) = rest.split_once(":session): ")?;
    if service.is_empty() || service.contains(char::is_whitespace) {
        return None;
    }
    let marker = if opened {
        "session opened for user "
    } else {
        "session closed for user "
    };
    let username = rest.strip_prefix(marker)?.split_whitespace().next()?;
    Some(UserSessionData {
        username: username.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "Jun  5 12:00:00 victim sshd[4242]: ";

    fn msg(line: &str) -> &str {
        split_syslog_line(line).expect("syslog line").1
    }

    #[test]
    fn failed_password_known_user() {
        let l = format!("{HOST}Failed password for root from 203.0.113.5 port 51000 ssh2");
        let ev = parse_failed(msg(&l)).expect("should parse");
        assert_eq!(ev.username, "root");
        assert_eq!(ev.src_addr.as_deref(), Some("203.0.113.5"));
        assert_eq!(ev.src_port, Some(51000));
        assert_eq!(ev.auth_method.as_deref(), Some("password"));
        assert!(!ev.success);
    }

    #[test]
    fn failed_password_invalid_user_strips_prefix() {
        let l =
            format!("{HOST}Failed password for invalid user admin from 198.51.100.7 port 22 ssh2");
        let ev = parse_failed(msg(&l)).expect("should parse");
        assert_eq!(ev.username, "admin");
        assert_eq!(ev.src_addr.as_deref(), Some("198.51.100.7"));
    }

    #[test]
    fn failed_publickey_is_detected() {
        let l = format!("{HOST}Failed publickey for deploy from 203.0.113.9 port 40000 ssh2");
        let ev = parse_failed(msg(&l)).expect("should parse");
        assert_eq!(ev.username, "deploy");
        assert_eq!(ev.auth_method.as_deref(), Some("publickey"));
        assert!(!ev.success);
    }

    #[test]
    fn invalid_user_probe_is_detected() {
        // What `ssh -o BatchMode=yes baduser@host` produces (no password attempt).
        let l = format!("{HOST}Invalid user baduser from ::1 port 41954");
        let ev = parse_failed(msg(&l)).expect("should parse");
        assert_eq!(ev.username, "baduser");
        assert_eq!(ev.src_addr.as_deref(), Some("::1"));
        assert_eq!(ev.src_port, Some(41954));
        assert_eq!(ev.auth_method, None);
        assert!(!ev.success);
    }

    #[test]
    fn accepted_and_session_lines_are_not_failures() {
        let accepted = format!("{HOST}Accepted password for bob from 10.0.0.2 port 2222 ssh2");
        let session = format!("{HOST}pam_unix(sshd:session): session opened for user root(uid=0)");
        assert!(parse_failed(msg(&accepted)).is_none());
        assert!(parse_failed(msg(&session)).is_none());
    }

    #[test]
    fn parse_auth_line_maps_invalid_user_to_logon_failed() {
        let l = format!("{HOST}Invalid user oracle from 203.0.113.5 port 51000");
        let ev = parse_auth_line(&l, "agent_test".into(), "victim".into()).expect("event");
        assert!(matches!(ev.action, EventAction::LogonFailed));
        assert!(matches!(ev.class, EventClass::User));
    }

    #[test]
    fn source_selection_prefers_journal_then_file() {
        assert_eq!(
            select_source(true, Some("/usr/bin/journalctl")),
            AuthSource::Journal("/usr/bin/journalctl")
        );
        assert_eq!(select_source(true, None), AuthSource::File);
        assert_eq!(
            select_source(false, Some("/usr/bin/journalctl")),
            AuthSource::Journal("/usr/bin/journalctl")
        );
        assert_eq!(select_source(false, None), AuthSource::Unavailable);
    }

    #[test]
    fn journal_without_running_journald_falls_back_to_the_file() {
        let bin = Some("/usr/bin/journalctl");
        assert_eq!(usable_journal(bin, true), bin);
        assert_eq!(usable_journal(bin, false), None);
        assert_eq!(
            select_source(true, usable_journal(bin, false)),
            AuthSource::File
        );
    }

    #[test]
    fn journal_record_message_goes_through_the_file_parser() {
        let line = r#"{"__CURSOR":"s=abc;i=1;b=2;m=3;t=4;x=5","_UID":"0","SYSLOG_IDENTIFIER":"sshd-session","MESSAGE":"Accepted publickey for alice from 203.0.113.5 port 5000 ssh2: ED25519 SHA256:x"}"#;
        let rec = parse_journal_record(line).expect("record");
        assert_eq!(rec.cursor.as_deref(), Some("s=abc;i=1;b=2;m=3;t=4;x=5"));
        assert_eq!(rec.identifier, "sshd-session");
        let ev = parse_auth_message(&rec.identifier, &rec.message, "a".into(), "h".into())
            .expect("event");
        assert!(matches!(ev.action, EventAction::Logon));
        let EventData::UserLogon(d) = ev.data else {
            panic!("logon expected")
        };
        assert_eq!(d.username, "alice");
        assert_eq!(d.auth_method.as_deref(), Some("publickey"));
        assert!(d.success);

        // Identical to the file path for the same message text.
        let file_ev =
            parse_auth_line(&format!("{HOST}{}", rec.message), "a".into(), "h".into()).unwrap();
        assert!(matches!(file_ev.class, EventClass::User));
    }

    #[test]
    fn journal_records_from_unprivileged_or_foreign_writers_are_rejected() {
        let forged = r#"{"_UID":"1000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted password for root from 1.2.3.4 port 1 ssh2"}"#;
        assert!(parse_journal_record(forged).is_none());
        let other = r#"{"_UID":"0","SYSLOG_IDENTIFIER":"cron","MESSAGE":"x"}"#;
        assert!(parse_journal_record(other).is_none());
        let no_uid = r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x"}"#;
        assert!(parse_journal_record(no_uid).is_none());
        // Binary messages are byte arrays, not strings.
        let binary = r#"{"_UID":"0","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[65,66]}"#;
        assert!(parse_journal_record(binary).is_none());
        assert!(parse_journal_record("not json").is_none());
    }

    #[test]
    fn invalid_cursor_is_dropped_from_the_record() {
        let line =
            r#"{"__CURSOR":"s=1; rm -rf /","_UID":"0","SYSLOG_IDENTIFIER":"su","MESSAGE":"x"}"#;
        assert_eq!(parse_journal_record(line).unwrap().cursor, None);
    }

    #[test]
    fn journalctl_argv_is_fixed_and_starts_at_the_tail() {
        let a = journalctl_args(None);
        assert!(a.contains(&"--lines=0".to_string()));
        assert!(a.contains(&"--output=json".to_string()));
        assert!(a.contains(&"_UID=0".to_string()));
        assert!(a.contains(&"SYSLOG_IDENTIFIER=sshd".to_string()));
        assert!(!a.iter().any(|x| x.starts_with("--after-cursor")));
    }

    #[test]
    fn journalctl_argv_resumes_after_a_valid_cursor_only() {
        let a = journalctl_args(Some("s=abc;i=1"));
        assert!(a.contains(&"--after-cursor=s=abc;i=1".to_string()));
        assert!(!a.contains(&"--lines=0".to_string()));
        // A malformed cursor can never reach argv: fall back to the tail.
        let b = journalctl_args(Some("x --unit=evil"));
        assert!(b.contains(&"--lines=0".to_string()));
        assert!(!b.iter().any(|x| x.contains("evil")));
    }

    #[tokio::test]
    async fn bounded_reader_skips_oversized_lines_without_buffering_them() {
        let mut data = Vec::new();
        data.extend_from_slice(b"ok1\n");
        data.extend(std::iter::repeat_n(b'A', 5000));
        data.extend_from_slice(b"\nok2\n");
        let mut r = tokio::io::BufReader::with_capacity(16, &data[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut r, &mut buf, 100).await.unwrap(),
            BoundedLine::Line
        );
        assert_eq!(buf, b"ok1\n");
        assert_eq!(
            read_bounded_line(&mut r, &mut buf, 100).await.unwrap(),
            BoundedLine::TooLong
        );
        assert!(buf.is_empty());
        assert_eq!(
            read_bounded_line(&mut r, &mut buf, 100).await.unwrap(),
            BoundedLine::Line
        );
        assert_eq!(buf, b"ok2\n");
        assert_eq!(
            read_bounded_line(&mut r, &mut buf, 100).await.unwrap(),
            BoundedLine::Eof
        );
    }

    #[test]
    fn a_logon_names_the_sshd_that_reported_it() {
        // Journal: the pid journald took from the writer's credentials.
        let line = r#"{"_UID":"0","_PID":"4711","SYSLOG_IDENTIFIER":"sshd-session","MESSAGE":"Accepted publickey for alice from 203.0.113.5 port 5000 ssh2"}"#;
        let rec = parse_journal_record(line).expect("record");
        assert_eq!(rec.pid, Some(4711));
        let ev = parse_auth_message(&rec.identifier, &rec.message, "a".into(), "h".into())
            .expect("event");
        assert_eq!(
            logon(with_reporter(ev, &rec.identifier, rec.pid, |_| None)).pid,
            Some(4711)
        );
        let odd = r#"{"_UID":"0","_PID":"-3","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x"}"#;
        assert_eq!(parse_journal_record(odd).expect("record").pid, None);
        // File mode: the pid of the tag.
        let file = "2026-06-05T12:00:00+00:00 victim sshd[42]: Accepted publickey for bob from 10.0.0.2 port 2222 ssh2";
        assert_eq!(
            logon(parse_auth_line(file, "a".into(), "h".into()).expect("event")).pid,
            Some(42)
        );
    }

    /// A record as journald writes it, sent 5 ms before it arrived 90 s after
    /// boot.
    fn stamped(pid: u32, boot: &str) -> String {
        format!(
            r#"{{"_UID":"0","_PID":"{pid}","_BOOT_ID":"{boot}","_SOURCE_REALTIME_TIMESTAMP":"1798390621704000","__REALTIME_TIMESTAMP":"1798390621709000","__MONOTONIC_TIMESTAMP":"90000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for alice from 203.0.113.5 port 5000 ssh2"}}"#
        )
    }

    #[test]
    fn a_record_is_dated_to_its_sending_on_the_clock_of_its_boot() {
        const BOOT: &str = "d4704d41-f03a-4365-bae9-827a29c3938e";
        let v = |line: &str| serde_json::from_str::<serde_json::Value>(line).unwrap();
        let good = v(&stamped(7, "d4704d41f03a4365bae9827a29c3938e"));
        assert_eq!(sent_monotonic_ns(&good, BOOT), Some(89_995_000_000));

        // A journal read on after a reboot: the clock started over.
        let other = v(&stamped(7, "00004d41f03a4365bae9827a29c3938e"));
        assert_eq!(sent_monotonic_ns(&other, BOOT), None);
        for field in [
            "_BOOT_ID",
            "_SOURCE_REALTIME_TIMESTAMP",
            "__REALTIME_TIMESTAMP",
            "__MONOTONIC_TIMESTAMP",
        ] {
            let mut missing = good.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert_eq!(sent_monotonic_ns(&missing, BOOT), None, "{field}");
        }
        // The wall clock was set back on the way: no duration to take off.
        let mut stepped = good.clone();
        stepped["__REALTIME_TIMESTAMP"] = "1798390621703999".into();
        assert_eq!(sent_monotonic_ns(&stepped, BOOT), None);
    }

    #[test]
    fn only_a_process_older_than_the_record_wrote_it() {
        let sent = Some(89_995_000_000);
        assert_eq!(writer_start(Some(8_000), sent, 100), Some(8_000));
        // Tick 8 998 ends at 89.99 s, tick 8 999 at 90 s: after the record.
        assert_eq!(writer_start(Some(8_998), sent, 100), Some(8_998));
        assert_eq!(writer_start(Some(8_999), sent, 100), None);
        assert_eq!(writer_start(Some(9_500), sent, 100), None, "PID reused");
        assert_eq!(writer_start(None, sent, 100), None, "process gone");
        assert_eq!(writer_start(Some(0), sent, 100), None);
        assert_eq!(writer_start(Some(8_000), None, 100), None);
        assert_eq!(writer_start(Some(8_000), sent, 0), None);
        assert_eq!(writer_start(Some(u64::MAX), sent, 100), None);
    }

    #[test]
    fn an_ended_process_wrote_the_record_only_if_it_started_shortly_before() {
        let sent = Some(1_000_000_000_000);
        assert_eq!(ended_writer_start(Some(99_990), sent, 100), Some(99_990));
        assert_eq!(ended_writer_start(Some(85_000), sent, 100), Some(85_000));
        assert_eq!(ended_writer_start(Some(84_899), sent, 100), None, "too old");
        assert_eq!(ended_writer_start(Some(100_000), sent, 100), None, "later");
        assert_eq!(ended_writer_start(None, sent, 100), None);
        assert_eq!(ended_writer_start(Some(99_990), None, 100), None);
        assert_eq!(ended_writer_start(Some(99_990), sent, 0), None);
    }

    #[test]
    fn a_logon_that_is_over_keeps_the_start_the_kernel_reported() {
        // No process can have this PID (above the kernel's PID_MAX_LIMIT).
        let pid = 0x40_0001;
        let hz = trapd_platform::procstart::start_time_units_per_second().unwrap();
        let start = 5_000 * hz;
        let sent = Some(5_001_000_000_000);
        assert_eq!(journal_writer_start(pid, sent), None);
        crate::telemetry::generation::from_kernel(pid, start, 5_000_000_000_001);
        assert_eq!(journal_writer_start(pid, sent), Some(start));
        assert_eq!(journal_writer_start(pid, Some(4_999_000_000_000)), None);
        assert_eq!(journal_writer_start(pid, None), None);
    }

    #[test]
    fn a_logon_from_the_journal_names_the_generation_of_its_sshd() {
        // This process stands in for the sshd; the record arrives "now".
        let pid = std::process::id();
        let start = crate::telemetry::identity::process_start_time(pid as i32);
        assert!(start.is_some());
        let hz = trapd_platform::procstart::start_time_units_per_second().unwrap();
        let boot = crate::telemetry::identity::boot_id().replace('-', "");
        let rec = parse_journal_record(&stamped(pid, &boot)).expect("record");
        assert_eq!(rec.sent_ns, Some(89_995_000_000));
        let event = |start_time: Option<u64>| {
            let ev = parse_auth_message(&rec.identifier, &rec.message, "a".into(), "h".into());
            logon(with_reporter(
                ev.expect("event"),
                &rec.identifier,
                rec.pid,
                |_| start_time,
            ))
        };
        let after = start.map(|s| (s + 2) * (1_000_000_000 / hz));
        assert_eq!(
            event(writer_start(start, after, hz)).process_start_time,
            start
        );
        let before = start.map(|s| s * (1_000_000_000 / hz));
        let unknown = event(writer_start(start, before, hz));
        assert_eq!(
            (unknown.pid, unknown.process_start_time),
            (Some(pid as i32), None)
        );
        let json = serde_json::to_value(&unknown).unwrap();
        assert!(json.get("process_start_time").is_none());
    }

    #[test]
    fn a_pid_from_log_text_names_no_generation() {
        let line = format!(
            "2026-06-05T12:00:00+00:00 victim sshd[{}]: Accepted publickey for bob from 10.0.0.2 port 2222 ssh2",
            std::process::id()
        );
        let d = logon(parse_auth_line(&line, "a".into(), "h".into()).expect("event"));
        assert!(d.pid.is_some());
        assert_eq!(d.process_start_time, None);
    }

    fn logon(ev: AgentEvent) -> UserLogonData {
        match ev.data {
            EventData::UserLogon(d) => d,
            _ => panic!("logon expected"),
        }
    }

    #[test]
    fn f16_f47_only_sshd_pid_tags_are_trusted_in_file_mode() {
        // `logger -p auth.info 'x Accepted password for root from 1.2.3.4 port 1 ssh2'`
        let forged =
            "Jun  5 12:00:00 victim alice: x Accepted password for root from 1.2.3.4 port 1 ssh2";
        assert!(parse_auth_line(forged, "a".into(), "h".into()).is_none());
        // Tag without a pid.
        let no_pid =
            "Jun  5 12:00:00 victim sshd: Accepted password for root from 1.2.3.4 port 1 ssh2";
        assert!(parse_auth_line(no_pid, "a".into(), "h".into()).is_none());
        // ISO timestamps (rsyslog high-precision format) still work.
        let iso = "2026-06-05T12:00:00.123456+00:00 victim sshd[42]: Accepted publickey for bob from 10.0.0.2 port 2222 ssh2";
        let d = logon(parse_auth_line(iso, "a".into(), "h".into()).expect("event"));
        assert_eq!(d.username, "bob");
        assert_eq!(d.src_addr.as_deref(), Some("10.0.0.2"));
    }

    #[test]
    fn f16_marker_must_start_the_sshd_message() {
        // A remote client's login name echoed into an sshd line.
        let l = format!("{HOST}Invalid user Accepted password for root from 1.2.3.4 port 22 from 203.0.113.9 port 4000");
        let d = logon(parse_auth_line(&l, "a".into(), "h".into()).expect("event"));
        assert!(!d.success, "must stay a failure");
        assert_eq!(d.src_addr.as_deref(), Some("203.0.113.9"));
        assert_eq!(d.src_port, Some(4000));
    }

    #[test]
    fn f81_failed_logon_address_is_parsed_from_the_right() {
        let l = format!(
            "{HOST}Failed password for invalid user x from 10.0.0.5 port 22 from 198.51.100.7 port 5555 ssh2"
        );
        let d = parse_failed(split_syslog_line(&l).unwrap().1).expect("parse");
        assert_eq!(d.username, "x from 10.0.0.5 port 22");
        assert_eq!(d.src_addr.as_deref(), Some("198.51.100.7"));
        assert_eq!(d.src_port, Some(5555));
        // A non-IP address is rejected.
        assert!(parse_failed("Invalid user a from evil.example port 1").is_none());
    }

    #[test]
    fn f35_session_lines_need_the_pam_prefix() {
        for l in [
            format!("{HOST}Connection closed by invalid user x session opened for user root 1.2.3.4 port 1 [preauth]"),
            format!("{HOST}Disconnected from invalid user session closed for user root 1.2.3.4 port 1 [preauth]"),
        ] {
            assert!(parse_auth_line(&l, "a".into(), "h".into()).is_none(), "{l}");
        }
        let ok =
            format!("{HOST}pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)");
        let ev = parse_auth_line(&ok, "a".into(), "h".into()).expect("event");
        assert!(matches!(ev.action, EventAction::SessionOpen));
        let closed = "pam_unix(sudo:session): session closed for user root";
        let ev = parse_auth_message("sudo", closed, "a".into(), "h".into()).expect("event");
        assert!(matches!(ev.action, EventAction::SessionClose));
    }

    #[test]
    fn f91_non_sshd_journal_records_never_reach_logon_parsers() {
        let sudo = "alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/x Accepted password for root from 1.2.3.4 port 1 ssh2";
        assert!(parse_auth_message("sudo", sudo, "a".into(), "h".into()).is_none());
        let bare = "Accepted password for root from 1.2.3.4 port 1 ssh2";
        assert!(parse_auth_message("login", bare, "a".into(), "h".into()).is_none());
        assert!(parse_auth_message("sshd", bare, "a".into(), "h".into()).is_some());
    }

    #[test]
    fn accepted_rejects_user_with_whitespace() {
        assert!(parse_accepted(
            "Accepted password for a b from 1.2.3.4 port 1 ssh2",
            "password"
        )
        .is_none());
    }
}
