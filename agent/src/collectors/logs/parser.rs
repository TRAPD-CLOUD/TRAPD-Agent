//! Parsers: turn a framed logical record into a structured [`ParsedLog`].
//!
//! Parsers never fail closed — a line that does not match the expected shape
//! falls through to `raw` so we still ship the original message. The
//! normalizer then stamps source metadata on top.

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use serde_json::{Map, Value};

use crate::schema::Severity;

/// Structured result of one parser invocation.
#[derive(Debug, Clone, Default)]
pub struct ParsedLog {
    pub timestamp: Option<DateTime<Utc>>,
    pub facility: Option<String>,
    pub severity: Option<String>,
    pub host: Option<String>,
    pub proc: Option<String>,
    pub pid: Option<i32>,
    pub uid: Option<u32>,
    pub username: Option<String>,
    pub message: String,
    pub fields: Map<String, Value>,
    pub category: String,
    pub mitre_tactic: Option<String>,
    pub mitre_technique: Option<String>,
    pub severity_hint: Option<Severity>,
}

impl ParsedLog {
    fn raw(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            category: "application".into(),
            ..Default::default()
        }
    }

    fn put(&mut self, k: &str, v: impl Into<Value>) {
        self.fields.insert(k.to_string(), v.into());
    }

    fn put_u64(&mut self, k: &str, v: u64) {
        self.fields.insert(k.to_string(), Value::from(v));
    }
}

/// Dispatch by parser name. Unknown names are treated as `auto`.
pub fn parse(parser: &str, raw: &str) -> ParsedLog {
    let line = raw.trim_end();
    if line.is_empty() {
        return ParsedLog::raw(String::new());
    }
    // Config values are almost always already lowercase: only allocate a
    // lowered copy when needed instead of once per line.
    let name = parser.trim();
    let lowered;
    let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        lowered = name.to_ascii_lowercase();
        lowered.as_str()
    } else {
        name
    };
    match name {
        "raw" | "none" => ParsedLog::raw(line),
        "json" => parse_json(line),
        "syslog" => parse_syslog(line),
        "iis" | "iis_w3c" | "w3c" => parse_iis(line),
        "nginx_access" => parse_nginx_access(line),
        "nginx_error" => parse_nginx_error(line),
        "apache_access" => parse_nginx_access(line), // combined/clf is shared
        "apache_error" => parse_apache_error(line),
        "postgresql" | "postgres" => parse_postgresql(line),
        "mysql" | "mariadb" => parse_mysql(line),
        "docker" | "docker_json" => parse_docker(line),
        "sshd" | "ssh" => parse_sshd(line),
        "sudo" => parse_sudo(line),
        "auditd" | "audit" => parse_auditd(line),
        "kv" => parse_kv(line),
        "cef" => parse_cef(line),
        _ => parse_auto(line),
    }
}

pub fn parse_auto(line: &str) -> ParsedLog {
    let t = line.trim_start();
    if t.starts_with('{') && matches!(serde_json::from_str::<Value>(line), Ok(Value::Object(_))) {
        return parse_json(line);
    }
    if t.starts_with("CEF:") {
        return parse_cef(line);
    }
    if t.starts_with("type=") && t.contains("msg=audit(") {
        return parse_auditd(line);
    }
    if let Some(p) = try_parse_syslog(t) {
        return p;
    }
    if looks_like_combined_access(t) {
        return parse_nginx_access(line);
    }
    ParsedLog::raw(line)
}

/// `parse_syslog(t)` if `t` looks like syslog (starts with `<` or an RFC 3164
/// stamp), else `None`. The RFC 3164 prefix is parsed once and reused instead
/// of being parsed again inside `parse_syslog`.
fn try_parse_syslog(t: &str) -> Option<ParsedLog> {
    if t.starts_with('<') {
        return Some(parse_syslog(t));
    }
    // No PRI: `parse_syslog` would see `t.trim_start()`, fail RFC 5424 (a
    // month name is not `1 `) and run `parse_rfc3164` on it.
    let prefix = rfc3164_prefix(t)?;
    Some(
        rfc3164_from_prefix(prefix, None, None)
            .unwrap_or_else(|| syslog_fallback(t.trim_start(), None, None)),
    )
}

fn looks_like_combined_access(t: &str) -> bool {
    // `1.2.3.4 - - [10/Oct/2024:13:55:36 +0000] "`
    t.contains(" - ") && t.contains(" [") && t.contains("] \"")
}

// ── JSON ────────────────────────────────────────────────────────────────────

fn parse_json(line: &str) -> ParsedLog {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) else {
        return ParsedLog::raw(line);
    };
    let mut p = ParsedLog {
        category: "application".into(),
        message: first_string(&map, &["message", "msg", "log", "text", "MESSAGE"])
            .unwrap_or_else(|| line.to_string()),
        ..Default::default()
    };
    p.timestamp = first_string(&map, &["timestamp", "time", "ts", "@timestamp", "@t"])
        .and_then(|s| parse_ts(&s));
    p.proc = first_string(
        &map,
        &[
            "syslog.identifier",
            "ident",
            "comm",
            "_COMM",
            "SYSLOG_IDENTIFIER",
        ],
    );
    p.host = first_string(&map, &["hostname", "host", "_HOSTNAME"]);
    p.username = first_string(&map, &["user", "username", "USER"]);
    if let Some(v) = first_i64(&map, &["pid", "_PID", "pid"]) {
        p.pid = i32::try_from(v).ok();
    }
    let stream = first_string(&map, &["stream"]);
    // Every field above was read from `map`; move it instead of cloning.
    p.fields = map;
    if let Some(v) = stream {
        p.put("stream", v);
        p.category = "container".into();
    }
    p
}

fn first_string(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(Value::String(s)) = map.get(*k) {
            if !s.is_empty() {
                return Some(s.clone());
            }
        }
    }
    None
}

fn first_i64(map: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for k in keys {
        match map.get(*k) {
            Some(Value::Number(n)) => return n.as_i64(),
            Some(Value::String(s)) => return s.parse().ok(),
            _ => {}
        }
    }
    None
}

// ── syslog RFC 3164 / 5424 ─────────────────────────────────────────────────

pub fn parse_syslog(line: &str) -> ParsedLog {
    let (pri, rest) = strip_pri(line);
    let (facility, severity) = pri.map(decode_pri).unwrap_or((None, None));

    if let Some(p) = parse_rfc5424(rest, facility.clone(), severity.clone()) {
        return p;
    }
    if let Some(p) = parse_rfc3164(rest, facility.clone(), severity.clone()) {
        return p;
    }
    syslog_fallback(rest, facility, severity)
}

fn syslog_fallback(rest: &str, facility: Option<String>, severity: Option<String>) -> ParsedLog {
    let mut p = ParsedLog::raw(rest);
    p.facility = facility;
    p.severity = severity;
    p.category = "syslog".into();
    p
}

fn strip_pri(line: &str) -> (Option<u8>, &str) {
    let t = line.trim_start();
    if !t.starts_with('<') {
        return (None, t);
    }
    let Some(end) = t.find('>') else {
        return (None, t);
    };
    let pri = t[1..end].parse::<u8>().ok();
    (pri, t[end + 1..].trim_start())
}

fn decode_pri(pri: u8) -> (Option<String>, Option<String>) {
    let facility = pri >> 3;
    let sev = pri & 0x07;
    (
        Some(facility_name(facility).into()),
        Some(severity_name(sev).into()),
    )
}

fn facility_name(f: u8) -> &'static str {
    match f {
        0 => "kern",
        1 => "user",
        2 => "mail",
        3 => "daemon",
        4 => "auth",
        5 => "syslog",
        6 => "lpr",
        7 => "news",
        8 => "uucp",
        9 => "cron",
        10 => "authpriv",
        16 => "local0",
        17 => "local1",
        _ => "other",
    }
}

fn severity_name(s: u8) -> &'static str {
    match s {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        _ => "debug",
    }
}

fn parse_rfc5424(
    rest: &str,
    facility: Option<String>,
    severity: Option<String>,
) -> Option<ParsedLog> {
    // `<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`
    let rest = rest.strip_prefix("1 ")?;
    let mut parts = rest.splitn(6, ' ');
    let ts = parts.next()?;
    let host = parts.next()?;
    let app = parts.next()?;
    let procid = parts.next()?;
    let msgid = parts.next()?;
    let remainder = parts.next().unwrap_or("");
    // structured-data is `-` or `[...]` possibly followed by msg.
    let (sd, msg) = split_sd(remainder);
    let mut p = ParsedLog {
        timestamp: parse_ts(ts),
        facility,
        severity: severity.clone(),
        host: dash_opt(host),
        proc: dash_opt(app),
        pid: dash_opt(procid).and_then(|s| s.parse().ok()),
        message: msg.trim().to_string(),
        category: "syslog".into(),
        ..Default::default()
    };
    if let Some(sd) = sd {
        p.put("structured_data", sd);
    }
    if let Some(id) = dash_opt(msgid) {
        p.put("msgid", id);
    }
    if p.message.is_empty() {
        p.message = rest.to_string();
    }
    Some(p)
}

fn split_sd(remainder: &str) -> (Option<String>, &str) {
    let r = remainder.trim_start();
    if let Some(stripped) = r.strip_prefix('-') {
        return (None, stripped.trim_start());
    }
    if !r.starts_with('[') {
        return (None, r);
    }
    // Walk until the last `] ` that closes SD.
    if let Some(pos) = r.rfind("] ") {
        return (Some(r[..=pos].to_string()), &r[pos + 2..]);
    }
    if r.ends_with(']') {
        return (Some(r.to_string()), "");
    }
    (None, r)
}

fn dash_opt(s: &str) -> Option<String> {
    if s.is_empty() || s == "-" {
        None
    } else {
        Some(s.to_string())
    }
}

fn parse_rfc3164(
    rest: &str,
    facility: Option<String>,
    severity: Option<String>,
) -> Option<ParsedLog> {
    rfc3164_from_prefix(rfc3164_prefix(rest)?, facility, severity)
}

fn rfc3164_from_prefix(
    (ts, after): (DateTime<Utc>, &str),
    facility: Option<String>,
    severity: Option<String>,
) -> Option<ParsedLog> {
    let (host, tag_and_msg) = after.split_once(' ')?;
    // `sshd[123]: message` or `sshd: message`
    let (tag, pid, msg) = split_tag(tag_and_msg);
    let mut p = ParsedLog {
        timestamp: Some(ts),
        facility,
        severity,
        host: dash_opt(host),
        proc: tag,
        pid,
        message: msg.trim().to_string(),
        category: "syslog".into(),
        ..Default::default()
    };
    // Layer product parsers on the inner message.
    if let Some(proc) = p.proc.clone() {
        if proc.eq_ignore_ascii_case("sshd") || proc.eq_ignore_ascii_case("ssh") {
            let inner = parse_sshd_inner(&p.message);
            overlay(&mut p, inner);
        } else if proc.eq_ignore_ascii_case("sudo") {
            let inner = parse_sudo_inner(&p.message);
            overlay(&mut p, inner);
        }
    }
    Some(p)
}

fn rfc3164_prefix(s: &str) -> Option<(DateTime<Utc>, &str)> {
    // Always 15 characters: `Oct 10 13:55:36` or `Oct  5 13:55:36`.
    let s = s.trim_start();
    if s.len() < 16 {
        return None;
    }
    let stamp = s.get(..15)?;
    if stamp.as_bytes().get(3) != Some(&b' ') {
        return None;
    }
    month_num(&stamp[..3])?;
    let ts = parse_rfc3164_ts(stamp)?;
    Some((ts, s[15..].trim_start()))
}

fn month_num(m: &str) -> Option<u32> {
    Some(match m {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn parse_rfc3164_ts(stamp: &str) -> Option<DateTime<Utc>> {
    let now = Utc::now();
    let mut ts = match rfc3164_ts_fast(stamp, now.year()) {
        Some(ts) => ts,
        None => rfc3164_ts_chrono(stamp, now.year())?,
    };
    // Dec/Jan wrap: if the stamp is more than a day in the future, it's last year.
    if ts > now + chrono::Duration::days(1) {
        ts = Utc
            .with_ymd_and_hms(
                now.year() - 1,
                ts.month(),
                ts.day(),
                ts.hour(),
                ts.minute(),
                ts.second(),
            )
            .single()?;
    }
    Some(ts)
}

/// Allocation-free parse of the canonical `Mmm dd HH:MM:SS` / `Mmm  d HH:MM:SS`
/// shape. Returns `None` for anything else (or an invalid date), in which case
/// the caller falls back to [`rfc3164_ts_chrono`], so results are unchanged.
fn rfc3164_ts_fast(stamp: &str, year: i32) -> Option<DateTime<Utc>> {
    let b = stamp.as_bytes();
    if b.len() != 15 || b[3] != b' ' || b[6] != b' ' || b[9] != b':' || b[12] != b':' {
        return None;
    }
    let digit = |i: usize| b[i].is_ascii_digit().then(|| u32::from(b[i] - b'0'));
    let two = |i: usize| Some(digit(i)? * 10 + digit(i + 1)?);
    let month = month_num(stamp.get(..3)?)?;
    let day = match b[4] {
        b' ' => digit(5)?,
        _ => two(4)?,
    };
    Utc.with_ymd_and_hms(year, month, day, two(7)?, two(10)?, two(13)?)
        .single()
}

fn rfc3164_ts_chrono(stamp: &str, year: i32) -> Option<DateTime<Utc>> {
    let with_year = format!("{year} {stamp}");
    DateTime::parse_from_str(&format!("{with_year} +0000"), "%Y %b %e %H:%M:%S %z")
        .or_else(|_| {
            DateTime::parse_from_str(&format!("{with_year} +0000"), "%Y %b %d %H:%M:%S %z")
        })
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn split_tag(s: &str) -> (Option<String>, Option<i32>, &str) {
    let s = s.trim();
    let (head, msg) = match s.split_once(": ") {
        Some(x) => x,
        None => match s.split_once(':') {
            Some(x) => x,
            None => return (None, None, s),
        },
    };
    if let Some(bracket) = head.find('[') {
        let tag = head[..bracket].to_string();
        let pid = head[bracket + 1..].trim_end_matches(']').parse().ok();
        return (Some(tag), pid, msg);
    }
    (Some(head.to_string()), None, msg)
}

/// True when `parse_rfc3164` already overlaid the product parser for one of
/// `procs` (it does so exactly when the tag matches; both inner parsers set the
/// category to `authentication`, which plain syslog parsing never does).
fn already_layered(p: &ParsedLog, procs: &[&str]) -> bool {
    p.category == "authentication"
        && p.proc
            .as_deref()
            .is_some_and(|t| procs.iter().any(|n| t.eq_ignore_ascii_case(n)))
}

fn overlay(dst: &mut ParsedLog, src: ParsedLog) {
    if src.category != "application" {
        dst.category = src.category;
    }
    if dst.username.is_none() {
        dst.username = src.username;
    }
    if dst.severity_hint.is_none() {
        dst.severity_hint = src.severity_hint;
    }
    if dst.mitre_tactic.is_none() {
        dst.mitre_tactic = src.mitre_tactic;
        dst.mitre_technique = src.mitre_technique;
    }
    for (k, v) in src.fields {
        dst.fields.entry(k).or_insert(v);
    }
}

// ── nginx / apache combined access ────────────────────────────────────────

/// IIS / http.sys W3C extended-format record, already keyed by column name by
/// the W3C framer. Mirrors the nginx/apache access parser so the same
/// downstream rules (Sigma `webserver` logsource, 401/403 scoring) apply.
fn parse_iis(line: &str) -> ParsedLog {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) else {
        return ParsedLog::raw(line);
    };
    let get = |key: &str| -> Option<String> {
        map.get(key)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    // W3C encodes spaces inside a value as `+`.
    let decode = |v: String| v.replace('+', " ");

    let mut p = ParsedLog {
        username: get("cs-username"),
        message: line.to_string(),
        category: "web".into(),
        ..Default::default()
    };
    // W3C logs are in UTC unless the site is configured for local time, which
    // the format cannot express; UTC is the IIS default.
    if let (Some(date), Some(time)) = (get("date"), get("time")) {
        p.timestamp =
            chrono::NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|t| Utc.from_utc_datetime(&t));
    }
    if let Some(v) = get("c-ip") {
        p.put("remote_addr", v);
    }
    if let Some(v) = get("cs-method") {
        p.put("method", v);
    }
    let stem = get("cs-uri-stem");
    if let Some(stem) = &stem {
        let uri = match get("cs-uri-query") {
            Some(q) => format!("{stem}?{q}"),
            None => stem.clone(),
        };
        p.put("uri", uri);
    } else if let Some(uri) = get("cs-uri") {
        // http.sys (HTTPERR) logs carry one combined field.
        p.put("uri", uri);
    }
    if let Some(v) = get("cs-version") {
        p.put("protocol", v);
    }
    if let Some(v) = get("sc-bytes") {
        p.put("bytes", v);
    }
    if let Some(v) = get("cs(Referer)") {
        p.put("referer", decode(v));
    }
    if let Some(v) = get("cs(User-Agent)") {
        p.put("user_agent", decode(v));
    }
    if let Some(v) = get("s-sitename") {
        p.put("site", v);
    }
    if let Some(v) = get("s-ip") {
        p.put("server_ip", v);
    }
    if let Some(v) = get("s-port").and_then(|v| v.parse::<u64>().ok()) {
        p.put_u64("server_port", v);
    }
    if let Some(v) = get("time-taken").and_then(|v| v.parse::<u64>().ok()) {
        p.put_u64("duration_ms", v);
    }
    if let Some(v) = get("sc-win32-status").and_then(|v| v.parse::<u64>().ok()) {
        p.put_u64("win32_status", v);
    }
    if let Some(v) = get("s-reason") {
        // http.sys explains why it rejected a request.
        p.put("reason", v);
    }
    let status = get("sc-status")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 0 {
        p.put_u64("status", u64::from(status));
    }
    p.severity_hint = match status {
        500..=599 => Some(Severity::High),
        401 | 403 => Some(Severity::Medium),
        400..=499 => Some(Severity::Low),
        _ => Some(Severity::Info),
    };
    if status == 401 || status == 403 {
        p.mitre_tactic = Some("TA0006 Credential Access".into());
        p.mitre_technique = Some("T1110".into());
    }
    p
}

fn parse_nginx_access(line: &str) -> ParsedLog {
    parse_combined_access(line).unwrap_or_else(|| ParsedLog::raw(line))
}

fn parse_combined_access(line: &str) -> Option<ParsedLog> {
    let (remote, rest) = split_once_space(line)?;
    let rest = rest.strip_prefix("- ")?;
    let (user, rest) = split_once_space(rest)?;
    let rest = rest.strip_prefix('[')?;
    let (time, rest) = rest.split_once("] ")?;
    let rest = rest.strip_prefix('"')?;
    let (request, rest) = rest.split_once("\" ")?;
    let mut it = rest.splitn(3, ' ');
    let status = it.next()?;
    let bytes = it.next()?;
    let tail = it.next().unwrap_or("");
    let (referer, ua, extra) = parse_two_quoted(tail);

    let mut req = request.splitn(3, ' ');
    let method = req.next().unwrap_or("");
    let uri = req.next().unwrap_or("");
    let proto = req.next().unwrap_or("");

    let status_n: u16 = status.parse().unwrap_or(0);
    let mut p = ParsedLog {
        timestamp: parse_nginx_time(time),
        username: dash_opt(user),
        message: line.to_string(),
        category: "web".into(),
        ..Default::default()
    };
    p.put("remote_addr", remote);
    p.put("method", method);
    p.put("uri", uri);
    p.put("protocol", proto);
    p.put_u64("status", u64::from(status_n));
    p.put("bytes", bytes);
    if let Some(r) = referer {
        p.put("referer", r);
    }
    if let Some(u) = ua {
        p.put("user_agent", u);
    }
    if !extra.is_empty() {
        p.put("extra", extra);
    }
    p.severity_hint = match status_n {
        500..=599 => Some(Severity::High),
        401 | 403 => Some(Severity::Medium),
        400..=499 => Some(Severity::Low),
        _ => Some(Severity::Info),
    };
    if status_n == 401 || status_n == 403 {
        p.mitre_tactic = Some("TA0006 Credential Access".into());
        p.mitre_technique = Some("T1110".into());
    }
    Some(p)
}

fn split_once_space(s: &str) -> Option<(&str, &str)> {
    s.split_once(' ')
}

fn parse_two_quoted(s: &str) -> (Option<&str>, Option<&str>, &str) {
    let s = s.trim();
    let Some(s) = s.strip_prefix('"') else {
        return (None, None, s);
    };
    let Some((a, rest)) = s.split_once('"') else {
        return (Some(s), None, "");
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('"') else {
        return (Some(a), None, rest);
    };
    match rest.split_once('"') {
        Some((b, extra)) => (Some(a), Some(b), extra.trim()),
        None => (Some(a), Some(rest), ""),
    }
}

fn parse_nginx_time(s: &str) -> Option<DateTime<Utc>> {
    nginx_time_fast(s).or_else(|| nginx_time_chrono(s))
}

/// Allocation-free parse of the canonical `dd/Mon/yyyy:HH:MM:SS +zzzz` shape.
/// Returns `None` for anything else (or an out-of-range value), in which case
/// the caller falls back to [`nginx_time_chrono`], so results are unchanged.
fn nginx_time_fast(s: &str) -> Option<DateTime<Utc>> {
    let b = s.as_bytes();
    if b.len() != 26
        || b[2] != b'/'
        || b[6] != b'/'
        || b[11] != b':'
        || b[14] != b':'
        || b[17] != b':'
        || b[20] != b' '
    {
        return None;
    }
    let digit = |i: usize| b[i].is_ascii_digit().then(|| u32::from(b[i] - b'0'));
    let two = |i: usize| Some(digit(i)? * 10 + digit(i + 1)?);
    let month = month_num(s.get(3..6)?)?;
    let year = two(7)? * 100 + two(9)?;
    let (h, m, sec) = (two(12)?, two(15)?, two(18)?);
    let (oh, om) = (two(22)?, two(24)?);
    // Leave leap seconds and odd offsets to chrono.
    if sec > 59 || om > 59 {
        return None;
    }
    let off = i32::try_from(oh * 3600 + om * 60).ok()?;
    let off = match b[21] {
        b'+' => off,
        b'-' => -off,
        _ => return None,
    };
    let naive = chrono::NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, month, two(0)?)?
        .and_hms_opt(h, m, sec)?;
    let local = chrono::FixedOffset::east_opt(off)?
        .from_local_datetime(&naive)
        .single()?;
    Some(local.with_timezone(&Utc))
}

fn nginx_time_chrono(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn parse_nginx_error(line: &str) -> ParsedLog {
    // `2024/01/15 13:55:36 [error] 1234#0: *1 message`
    let mut p = ParsedLog::raw(line);
    p.category = "web".into();
    let mut it = line.splitn(4, ' ');
    let d = it.next().unwrap_or("");
    let t = it.next().unwrap_or("");
    let level = it.next().unwrap_or("");
    let rest = it.next().unwrap_or("");
    p.timestamp = parse_ts(&format!("{d} {t}"));
    if let Some(l) = level.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        p.severity = Some(l.to_string());
        p.severity_hint = Some(map_word_severity(l));
    }
    if let Some((pid, msg)) = rest.split_once(": ") {
        p.pid = pid.split('#').next().and_then(|s| s.parse().ok());
        p.message = msg.to_string();
    }
    p
}

fn parse_apache_error(line: &str) -> ParsedLog {
    // `[Wed May 18 22:16:30.123456 2022] [core:error] [pid 1234] [client 1.2.3.4:1234] msg`
    let mut p = ParsedLog::raw(line);
    p.category = "web".into();
    if let Some(rest) = line.strip_prefix('[') {
        if let Some((ts, rest)) = rest.split_once("] ") {
            p.timestamp = parse_apache_error_ts(ts);
            let rest = rest.trim();
            if let Some(rest) = rest.strip_prefix('[') {
                if let Some((modlev, rest)) = rest.split_once("] ") {
                    if let Some((_, lev)) = modlev.split_once(':') {
                        p.severity = Some(lev.to_string());
                        p.severity_hint = Some(map_word_severity(lev));
                    }
                    p.message = rest.to_string();
                    if let Some(c) = extract_after(rest, "[client ") {
                        let addr = c.split(']').next().unwrap_or(c);
                        let (ip, port) = split_host_port(addr);
                        p.put("remote_addr", ip);
                        if let Some(port) = port {
                            p.put_u64("remote_port", u64::from(port));
                        }
                    }
                }
            }
        }
    }
    p
}

fn parse_apache_error_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(&format!("{s} +0000"), "%a %b %d %H:%M:%S%.f %Y %z")
        .or_else(|_| DateTime::parse_from_str(&format!("{s} +0000"), "%a %b %d %H:%M:%S %Y %z"))
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn extract_after<'a>(s: &'a str, marker: &str) -> Option<&'a str> {
    s.split(marker).nth(1)
}

fn split_host_port(s: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), Some(port));
        }
    }
    (s.to_string(), None)
}

// ── postgresql ───────────────────────────────────────────────────────────────

fn parse_postgresql(line: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: line.to_string(),
        category: "database".into(),
        ..Default::default()
    };
    // `2024-01-15 12:00:00.123 UTC [1234] user@db LOG:  message`
    if let Some(stamp) = line.get(..23) {
        p.timestamp = parse_ts(stamp);
    }
    if let Some(rest) = line.split("] ").nth(1) {
        // optional `user@db LEVEL:  msg`
        let (head, msg) = rest
            .split_once(":  ")
            .or_else(|| rest.split_once(": "))
            .unwrap_or(("", rest));
        let mut bits = head.split_whitespace();
        let maybe_user = bits.next().unwrap_or("");
        let level = bits.next().unwrap_or(maybe_user);
        if maybe_user.contains('@') {
            let (u, db) = maybe_user.split_once('@').unwrap();
            p.username = Some(u.to_string());
            p.put("database", db);
            p.severity = Some(level.to_lowercase());
        } else {
            p.severity = Some(maybe_user.to_lowercase());
        }
        p.message = msg.to_string();
        if let Some(pid_s) = line.split('[').nth(1).and_then(|s| s.split(']').next()) {
            p.pid = pid_s.parse().ok();
        }
    }
    if p.severity.as_deref() == Some("fatal") || p.severity.as_deref() == Some("panic") {
        p.severity_hint = Some(Severity::High);
    }
    p
}

fn parse_mysql(line: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: line.to_string(),
        category: "database".into(),
        ..Default::default()
    };
    // `2024-01-15T12:00:00.123456Z 0 [Note] [MY-010000] [Server] msg`
    if let Some(t) = line.split_whitespace().next() {
        p.timestamp = parse_ts(t);
    }
    if let Some(rest) = line.find('[').map(|i| &line[i..]) {
        if let Some((level, rest)) = rest.split_once(']') {
            let level = level.trim_start_matches('[').to_lowercase();
            p.severity = Some(level.clone());
            p.severity_hint = Some(map_word_severity(&level));
            p.message = rest.trim().to_string();
        }
    }
    if contains_ignore_ascii_case(line, "access denied") {
        p.severity_hint = Some(Severity::Medium);
        p.mitre_tactic = Some("TA0006 Credential Access".into());
        p.mitre_technique = Some("T1110".into());
        p.category = "authentication".into();
    }
    p
}

/// `hay.to_ascii_lowercase().contains(needle)` for a lowercase `needle`,
/// without allocating.
fn contains_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    hay.as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn parse_docker(line: &str) -> ParsedLog {
    let mut p = parse_json(line);
    p.category = "container".into();
    if let Some(Value::String(log)) = p.fields.get("log") {
        p.message = log.trim_end_matches('\n').to_string();
    }
    p
}

// ── sshd / sudo / auditd ────────────────────────────────────────────────────

fn parse_sshd(line: &str) -> ParsedLog {
    // Allow a syslog-wrapped line.
    if let Some(mut p) = try_parse_syslog(line) {
        // An RFC 3164 `sshd[..]:` line was already layered by `parse_rfc3164`;
        // `overlay` is idempotent, so re-parsing the message would be wasted work.
        if !already_layered(&p, &["sshd", "ssh"]) {
            let inner = parse_sshd_inner(&p.message);
            overlay(&mut p, inner);
        }
        return p;
    }
    parse_sshd_inner(line)
}

fn parse_sshd_inner(msg: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: msg.to_string(),
        category: "authentication".into(),
        proc: Some("sshd".into()),
        mitre_tactic: Some("TA0008 Lateral Movement".into()),
        mitre_technique: Some("T1021.004".into()),
        ..Default::default()
    };
    if let Some(ev) = parse_accepted(msg) {
        p.username = Some(ev.0);
        p.put("src_addr", ev.1.clone());
        if let Some(port) = ev.2 {
            p.put_u64("src_port", u64::from(port));
        }
        p.put("auth_method", ev.3);
        p.put("success", true);
        p.severity_hint = Some(Severity::Info);
        return p;
    }
    if let Some(ev) = parse_failed_ssh(msg) {
        p.username = Some(ev.0);
        p.put("src_addr", ev.1.clone());
        if let Some(port) = ev.2 {
            p.put_u64("src_port", u64::from(port));
        }
        if let Some(m) = ev.3 {
            p.put("auth_method", m);
        }
        p.put("success", false);
        p.severity_hint = Some(Severity::Medium);
        p.mitre_tactic = Some("TA0006 Credential Access".into());
        p.mitre_technique = Some("T1110".into());
        return p;
    }
    p
}

/// (user, addr, port, method)
fn parse_accepted(msg: &str) -> Option<(String, String, Option<u16>, String)> {
    for (method, marker) in [
        ("password", "Accepted password for "),
        ("publickey", "Accepted publickey for "),
    ] {
        let Some(rest) = segment_after(msg, marker) else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        if let (Some(user), _, Some(addr), _, Some(port)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            return Some((
                user.to_string(),
                addr.to_string(),
                port.parse().ok(),
                method.to_string(),
            ));
        }
    }
    None
}

fn parse_failed_ssh(msg: &str) -> Option<(String, String, Option<u16>, Option<String>)> {
    for (method, marker) in [
        ("password", "Failed password for "),
        ("publickey", "Failed publickey for "),
    ] {
        if let Some(rest) = segment_after(msg, marker) {
            return parse_failed_tail(rest, Some(method));
        }
    }
    if let Some(rest) = segment_after(msg, "Invalid user ") {
        return parse_failed_tail(rest, None);
    }
    None
}

/// Equivalent to `msg.split(marker).nth(1)` without the iterator machinery:
/// the text between the first and second occurrence of `marker`.
fn segment_after<'a>(msg: &'a str, marker: &str) -> Option<&'a str> {
    let (_, rest) = msg.split_once(marker)?;
    Some(rest.split_once(marker).map_or(rest, |(r, _)| r))
}

fn parse_failed_tail(
    rest: &str,
    method: Option<&str>,
) -> Option<(String, String, Option<u16>, Option<String>)> {
    let (user_part, addr_rest) = rest.split_once(" from ")?;
    let username = user_part
        .strip_prefix("invalid user ")
        .unwrap_or(user_part)
        .trim()
        .to_string();
    if username.is_empty() {
        return None;
    }
    let mut parts = addr_rest.split_whitespace();
    let addr = parts.next()?.to_string();
    let port = parts.nth(1).and_then(|s| s.parse().ok());
    Some((username, addr, port, method.map(|m| m.to_string())))
}

fn parse_sudo(line: &str) -> ParsedLog {
    if let Some(mut p) = try_parse_syslog(line) {
        if !already_layered(&p, &["sudo"]) {
            let inner = parse_sudo_inner(&p.message);
            overlay(&mut p, inner);
        }
        return p;
    }
    parse_sudo_inner(line)
}

fn parse_sudo_inner(msg: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: msg.to_string(),
        category: "authentication".into(),
        proc: Some("sudo".into()),
        mitre_tactic: Some("TA0004 Privilege Escalation".into()),
        mitre_technique: Some("T1548.003".into()),
        ..Default::default()
    };
    // `alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash`
    let msg = msg.trim().trim_start_matches("sudo: ").trim();
    if let Some((user, rest)) = msg.split_once(" : ") {
        p.username = Some(user.trim().to_string());
        for kv in rest.split(';') {
            if let Some((k, v)) = kv.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                p.put(&k, v);
                if k == "user" {
                    p.put("target_user", v);
                }
                if k == "command" {
                    p.put("command", v);
                }
            }
        }
        p.severity_hint = Some(Severity::Low);
    } else if msg.contains("authentication failure") || msg.contains("incorrect password") {
        p.severity_hint = Some(Severity::Medium);
        p.put("success", false);
    }
    p
}

fn parse_auditd(line: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: line.to_string(),
        category: "audit".into(),
        proc: Some("auditd".into()),
        ..Default::default()
    };
    let mut types = Vec::new();
    for rec in line.split('\n') {
        if let Some(t) = kv_value(rec, "type") {
            types.push(t);
        }
        merge_kv(&mut p.fields, rec);
        if let Some(id) = super::framing::audit_event_id(rec) {
            p.put("audit_id", id);
        }
        if let Some(ts) = audit_ts(rec) {
            p.timestamp = Some(ts);
        }
    }
    if !types.is_empty() {
        p.put(
            "types",
            Value::Array(types.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(Value::String(exe)) = p.fields.get("exe") {
        p.put("image", exe.clone());
    }
    if let Some(Value::String(comm)) = p.fields.get("comm") {
        p.proc = Some(comm.trim_matches('"').to_string());
    }
    if let Some(Value::String(uid)) = p.fields.get("uid") {
        p.uid = uid.parse().ok();
    }
    if let Some(Value::String(pid)) = p.fields.get("pid") {
        p.pid = pid.parse().ok();
    }
    if let Some(Value::String(auid)) = p.fields.get("auid") {
        p.put("loginuid", auid.clone());
    }
    let joined = types.join(",");
    if joined.contains("USER_AUTH") || joined.contains("USER_LOGIN") {
        p.category = "authentication".into();
        p.mitre_tactic = Some("TA0008 Lateral Movement".into());
        p.mitre_technique = Some("T1021.004".into());
        if line.contains("res=failed") || line.contains("res=no") {
            p.severity_hint = Some(Severity::Medium);
        }
    }
    if joined.contains("AVC") || joined.contains("SELINUX") {
        p.severity_hint = Some(Severity::High);
        p.mitre_tactic = Some("TA0005 Defense Evasion".into());
    }
    if joined.contains("EXECVE") || joined.contains("SYSCALL") {
        p.mitre_tactic = Some("TA0002 Execution".into());
        p.mitre_technique = Some("T1059".into());
    }
    p
}

fn audit_ts(rec: &str) -> Option<DateTime<Utc>> {
    let id = super::framing::audit_event_id(rec)?;
    let epoch: f64 = id.split(':').next()?.parse().ok()?;
    DateTime::from_timestamp(epoch as i64, ((epoch.fract()) * 1e9) as u32)
}

fn kv_value(line: &str, key: &str) -> Option<String> {
    let pat = format!("{key}=");
    let rest = line.split(&pat).nth(1)?;
    if let Some(quoted) = rest.strip_prefix('"') {
        return quoted.split('"').next().map(|s| s.to_string());
    }
    rest.split_whitespace()
        .next()
        .map(|s| s.trim_end_matches(':').to_string())
}

fn merge_kv(into: &mut Map<String, Value>, rec: &str) {
    let mut s = rec;
    while let Some(eq) = s.find('=') {
        let key_start = s[..eq]
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let key = s[key_start..eq].trim();
        let rest = &s[eq + 1..];
        let (val, next) = if let Some(quoted) = rest.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => (quoted[..end].to_string(), &quoted[end + 1..]),
                None => (quoted.to_string(), ""),
            }
        } else {
            match rest.find(|c: char| c.is_whitespace()) {
                Some(end) => (rest[..end].trim_end_matches(':').to_string(), &rest[end..]),
                None => (rest.trim_end_matches(':').to_string(), ""),
            }
        };
        if !key.is_empty() && key != "msg" {
            into.entry(key.to_string()).or_insert(Value::String(val));
        }
        s = next;
        if next.is_empty() {
            break;
        }
    }
}

fn parse_kv(line: &str) -> ParsedLog {
    let mut p = ParsedLog::raw(line);
    merge_kv(&mut p.fields, line);
    p
}

fn parse_cef(line: &str) -> ParsedLog {
    let mut p = ParsedLog {
        message: line.to_string(),
        category: "syslog".into(),
        ..Default::default()
    };
    let rest = line.trim().strip_prefix("CEF:").unwrap_or(line);
    let parts: Vec<&str> = rest.splitn(8, '|').collect();
    if parts.len() >= 7 {
        p.put("cef_version", parts[0]);
        p.put("device_vendor", parts[1]);
        p.put("device_product", parts[2]);
        p.put("device_version", parts[3]);
        p.put("signature_id", parts[4]);
        p.put("name", parts[5]);
        p.put("severity", parts[6]);
        p.message = parts[5].to_string();
        if let Some(ext) = parts.get(7) {
            for token in ext.split(' ') {
                if let Some((k, v)) = token.split_once('=') {
                    p.put(k, v);
                }
            }
        }
    }
    p
}

fn map_word_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "emerg" | "emergency" | "panic" | "fatal" | "crit" | "critical" | "alert" => {
            Severity::Critical
        }
        "err" | "error" => Severity::High,
        "warning" | "warn" | "notice" => Severity::Medium,
        "debug" | "trace" => Severity::Info,
        _ => Severity::Info,
    }
}

fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    naive_ts_fast(s).or_else(|| parse_ts_chrono(s))
}

/// Allocation-free parse of `YYYY-MM-DD HH:MM:SS[.f{1,9}]` (no offset, read as
/// UTC; e.g. the PostgreSQL log prefix). In [`parse_ts_chrono`] this shape is
/// only ever matched by the naive `%Y-%m-%d %H:%M:%S%.f` format, after ~15
/// failed attempts. `None` means "fall back", so results are unchanged.
fn naive_ts_fast(s: &str) -> Option<DateTime<Utc>> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b' '
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let digit = |i: usize| b[i].is_ascii_digit().then(|| u32::from(b[i] - b'0'));
    let two = |i: usize| Some(digit(i)? * 10 + digit(i + 1)?);
    let nanos = match &b[19..] {
        [] => 0,
        [b'.', frac @ ..] if (1..=9).contains(&frac.len()) => {
            let mut n = 0u32;
            for &c in frac {
                if !c.is_ascii_digit() {
                    return None;
                }
                n = n * 10 + u32::from(c - b'0');
            }
            n * 10u32.pow(9 - frac.len() as u32)
        }
        _ => return None,
    };
    let sec = two(17)?;
    if sec > 59 {
        return None; // leap second: leave to chrono
    }
    let year = i32::try_from(two(0)? * 100 + two(2)?).ok()?;
    let naive = chrono::NaiveDate::from_ymd_opt(year, two(5)?, two(8)?)?.and_hms_nano_opt(
        two(11)?,
        two(14)?,
        sec,
        nanos,
    )?;
    Some(naive.and_utc())
}

fn parse_ts_chrono(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    const FMTS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%dT%H:%M:%S%.fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y/%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ];
    for f in FMTS {
        if let Ok(t) = DateTime::parse_from_str(s, f) {
            return Some(t.with_timezone(&Utc));
        }
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, f) {
            return Some(t.and_utc());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_error_formats_preserve_severity_and_source_fields() {
        let nginx = parse(
            "nginx_error",
            "2024/01/15 13:55:36 [error] 1234#0: upstream unavailable",
        );
        assert_eq!(nginx.pid, Some(1234));
        assert_eq!(nginx.severity.as_deref(), Some("error"));
        assert_eq!(nginx.message, "upstream unavailable");

        let apache = parse("apache_error", "[Wed May 18 22:16:30.123456 2022] [core:error] [pid 1234] [client 192.0.2.3:4321] example");
        assert_eq!(apache.fields["remote_addr"], "192.0.2.3");
        assert_eq!(apache.fields["remote_port"], 4321);
        assert_eq!(apache.severity.as_deref(), Some("error"));
    }

    #[test]
    fn cef_and_key_value_sources_preserve_structured_fields() {
        let cef = parse(
            "cef",
            "CEF:0|Example|Collector|1|42|Session opened|3|src=192.0.2.3",
        );
        assert_eq!(cef.message, "Session opened");
        assert_eq!(cef.fields["signature_id"], "42");
        assert_eq!(cef.fields["src"], "192.0.2.3");

        let kv = parse("kv", "service=web operation=read");
        assert_eq!(kv.fields["service"], "web");
        assert_eq!(kv.fields["operation"], "read");
    }

    #[test]
    fn multibyte_log_delimiters_and_timestamps() {
        let parsed = parse("kv", "start=1\u{2003}field=value");
        assert_eq!(parsed.fields["field"], "value");
        let parsed = parse("postgresql", &format!("{}é", "x".repeat(22)));
        assert!(parsed.timestamp.is_none());
    }

    #[test]
    fn syslog_rfc3164_sshd_failed() {
        let line = "<38>Oct 10 13:55:36 victim sshd[4242]: Failed password for root from 203.0.113.5 port 51000 ssh2";
        let p = parse("syslog", line);
        assert_eq!(p.proc.as_deref(), Some("sshd"));
        assert_eq!(p.username.as_deref(), Some("root"));
        assert_eq!(p.fields["src_addr"], "203.0.113.5");
        assert_eq!(p.fields["success"], false);
        assert_eq!(p.category, "authentication");
        assert_eq!(p.facility.as_deref(), Some("auth"));
    }

    #[test]
    fn syslog_rfc5424() {
        let line = "<165>1 2024-01-15T12:00:00.000Z host app 123 ID47 - hello world";
        let p = parse("syslog", line);
        assert_eq!(p.host.as_deref(), Some("host"));
        assert_eq!(p.proc.as_deref(), Some("app"));
        assert_eq!(p.pid, Some(123));
        assert_eq!(p.message, "hello world");
    }

    #[test]
    fn nginx_combined() {
        let line = r#"203.0.113.9 - alice [10/Oct/2024:13:55:36 +0000] "GET /admin HTTP/1.1" 403 123 "http://x" "curl/8.0""#;
        let p = parse("nginx_access", line);
        assert_eq!(p.fields["method"], "GET");
        assert_eq!(p.fields["uri"], "/admin");
        assert_eq!(p.fields["status"], 403);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.severity_hint, Some(Severity::Medium));
    }

    #[test]
    fn json_log() {
        let line = r#"{"message":"boom","level":"error","user":"bob","ts":"2024-01-15T12:00:00Z"}"#;
        let p = parse("json", line);
        assert_eq!(p.message, "boom");
        assert_eq!(p.username.as_deref(), Some("bob"));
        assert!(p.timestamp.is_some());
    }

    #[test]
    fn sudo_command() {
        let line = "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id";
        let p = parse("sudo", line);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.fields["command"], "/usr/bin/id");
        assert_eq!(p.fields["target_user"], "root");
    }

    #[test]
    fn auditd_syscall_execve() {
        let rec = "type=SYSCALL msg=audit(1712345678.123:9): arch=c000003e syscall=59 success=yes pid=100 uid=0 comm=\"bash\" exe=\"/bin/bash\"\ntype=EXECVE msg=audit(1712345678.123:9): argc=2 a0=\"/bin/bash\" a1=\"-i\"";
        let p = parse("auditd", rec);
        assert_eq!(p.category, "audit");
        assert_eq!(p.pid, Some(100));
        assert_eq!(p.uid, Some(0));
        assert_eq!(p.proc.as_deref(), Some("bash"));
        assert!(p.fields.get("audit_id").is_some());
    }

    #[test]
    fn docker_json_file() {
        let line = r#"{"log":"listening on :80\n","stream":"stdout","time":"2024-01-15T12:00:00.000000000Z"}"#;
        let p = parse("docker", line);
        assert_eq!(p.message, "listening on :80");
        assert_eq!(p.category, "container");
    }

    #[test]
    fn postgres_preserves_localized_messages_without_a_timestamp() {
        let text = "Datenbank bereit für Verbindungen";
        let record = parse("postgresql", text);
        assert_eq!(record.message, text);
        assert!(record.timestamp.is_none());
    }

    #[test]
    fn postgres_prefix() {
        let line = "2024-01-15 12:00:00.123 UTC [4242] postgres@app LOG:  connection authorized";
        let p = parse("postgresql", line);
        assert_eq!(p.username.as_deref(), Some("postgres"));
        assert_eq!(p.fields["database"], "app");
        assert_eq!(p.pid, Some(4242));
        assert!(p.message.contains("connection authorized"));
    }

    #[test]
    fn auto_detects_json_and_syslog() {
        let j = parse("auto", r#"{"msg":"x"}"#);
        assert_eq!(p_msg_or(&j), "x");
        let s = parse("auto", "<13>Oct 10 13:55:36 host app: hello");
        assert_eq!(s.category, "syslog");
        assert_eq!(s.message, "hello");
    }

    fn p_msg_or(p: &ParsedLog) -> &str {
        p.fields
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or(&p.message)
    }

    #[test]
    fn mysql_access_denied_is_auth() {
        let line = "2024-01-15T12:00:00.123456Z 12 [Note] [MY-010000] Access denied for user 'root'@'1.2.3.4'";
        let p = parse("mysql", line);
        assert_eq!(p.category, "authentication");
        assert_eq!(p.severity_hint, Some(Severity::Medium));
    }

    #[test]
    fn iis_records_map_onto_the_web_access_fields() {
        let rec = r#"{"date":"2026-10-08","time":"12:00:01","c-ip":"203.0.113.9","cs-method":"POST","cs-uri-stem":"/admin/login.aspx","cs-uri-query":"next=%2F","sc-status":"401","cs(User-Agent)":"Mozilla/5.0+(Windows+NT+10.0)","time-taken":"42"}"#;
        let p = parse("iis", rec);
        assert_eq!(p.category, "web");
        assert_eq!(p.fields["remote_addr"], "203.0.113.9");
        assert_eq!(p.fields["method"], "POST");
        assert_eq!(p.fields["uri"], "/admin/login.aspx?next=%2F");
        assert_eq!(p.fields["status"], 401);
        assert_eq!(p.fields["user_agent"], "Mozilla/5.0 (Windows NT 10.0)");
        assert_eq!(p.fields["duration_ms"], 42);
        assert_eq!(p.severity_hint, Some(Severity::Medium));
        assert_eq!(p.mitre_technique.as_deref(), Some("T1110"));
        let ts = p.timestamp.expect("timestamp");
        assert_eq!(ts.to_rfc3339(), "2026-10-08T12:00:01+00:00");
    }

    #[test]
    fn iis_server_errors_are_high_and_garbage_stays_raw() {
        let p = parse("w3c", r#"{"sc-status":"500","cs-method":"GET"}"#);
        assert_eq!(p.severity_hint, Some(Severity::High));
        let raw = parse("iis", "not json at all");
        assert_eq!(raw.message, "not json at all");
        assert!(raw.fields.is_empty());
    }
}

#[cfg(test)]
mod perf {
    use super::*;

    // Pre-refactor implementations, kept verbatim to prove equivalence.
    fn legacy_two_quoted(s: &str) -> (Option<String>, Option<String>, String) {
        let s = s.trim();
        if !s.starts_with('"') {
            return (None, None, s.to_string());
        }
        let s = &s[1..];
        let Some((a, rest)) = s.split_once('"') else {
            return (Some(s.to_string()), None, String::new());
        };
        let rest = rest.trim_start();
        if !rest.starts_with('"') {
            return (Some(a.to_string()), None, rest.to_string());
        }
        let rest = &rest[1..];
        match rest.split_once('"') {
            Some((b, extra)) => (
                Some(a.to_string()),
                Some(b.to_string()),
                extra.trim().to_string(),
            ),
            None => (Some(a.to_string()), Some(rest.to_string()), String::new()),
        }
    }

    fn legacy_accepted(msg: &str) -> Option<(String, String, Option<u16>, String)> {
        for method in ["password", "publickey"] {
            let marker = format!("Accepted {method} for ");
            if let Some(rest) = msg.split(&marker).nth(1) {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 5 {
                    return Some((
                        parts[0].to_string(),
                        parts[2].to_string(),
                        parts[4].parse().ok(),
                        method.to_string(),
                    ));
                }
            }
        }
        None
    }

    fn legacy_failed(msg: &str) -> Option<(String, String, Option<u16>, Option<String>)> {
        fn tail(
            rest: &str,
            method: Option<&str>,
        ) -> Option<(String, String, Option<u16>, Option<String>)> {
            let (user_part, addr_rest) = rest.split_once(" from ")?;
            let username = user_part
                .strip_prefix("invalid user ")
                .unwrap_or(user_part)
                .trim()
                .to_string();
            if username.is_empty() {
                return None;
            }
            let parts: Vec<&str> = addr_rest.split_whitespace().collect();
            let addr = parts.first()?.to_string();
            let port = parts.get(2).and_then(|s| s.parse().ok());
            Some((username, addr, port, method.map(|m| m.to_string())))
        }
        for method in ["password", "publickey"] {
            let marker = format!("Failed {method} for ");
            if let Some(rest) = msg.split(&marker).nth(1) {
                return tail(rest, Some(method));
            }
        }
        if let Some(rest) = msg.split("Invalid user ").nth(1) {
            return tail(rest, None);
        }
        None
    }

    #[test]
    fn rfc3164_fast_path_matches_chrono() {
        let mut stamps = vec![
            "Oct 10 13:55:36".to_string(),
            "Oct  5 13:55:36".to_string(),
            "Oct 05 13:55:36".to_string(),
            "Feb 29 00:00:00".to_string(),
            "Feb 30 00:00:00".to_string(),
            "Apr 31 12:00:00".to_string(),
            "Jan 00 12:00:00".to_string(),
            "Dec 31 23:59:59".to_string(),
            "Dec 31 24:00:00".to_string(),
            "Dec 31 23:60:00".to_string(),
            "Dec 31 23:59:60".to_string(),
            "Oct  5 1:55:36 ".to_string(),
            "Oct 1a 13:55:36".to_string(),
            "oct 10 13:55:36".to_string(),
            "Oct 10 13-55-36".to_string(),
        ];
        for m in [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ] {
            for d in 0..=32 {
                stamps.push(format!("{m} {d:>2} 07:08:09"));
            }
        }
        for year in [2023, 2024, 2025] {
            for st in &stamps {
                if let Some(fast) = rfc3164_ts_fast(st, year) {
                    assert_eq!(Some(fast), rfc3164_ts_chrono(st, year), "{st:?} {year}");
                }
                let got = rfc3164_ts_fast(st, year).or_else(|| rfc3164_ts_chrono(st, year));
                assert_eq!(got, rfc3164_ts_chrono(st, year), "{st:?} {year}");
            }
        }
        assert!(rfc3164_ts_fast("Oct  5 13:55:36", 2024).is_some());
        assert!(rfc3164_ts_fast("Oct 10 13:55:36", 2024).is_some());
    }

    #[test]
    fn sshd_and_sudo_skip_duplicate_layering_without_changing_output() {
        let lines = [
            "Oct 10 13:55:36 web01 sshd[1234]: Failed password for invalid user admin from 198.51.100.7 port 52211 ssh2",
            "Oct 10 13:55:36 web01 sshd[1]: Accepted publickey for bob from 1.2.3.4 port 4 ssh2",
            "Oct 10 13:55:36 web01 SSH: Invalid user x from 1.2.3.4",
            "Oct 10 13:55:36 web01 sshd-session[9]: Failed password for root from 1.2.3.4 port 5 ssh2",
            "<38>Oct 10 13:55:36 web01 sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id",
            "<38>1 2024-10-10T13:55:36Z web01 sshd 1 - - Failed password for root from 1.2.3.4 port 5 ssh2",
            "<38>1 2024-10-10T13:55:36Z web01 sudo 1 - - alice : USER=root ; COMMAND=/bin/id",
            "Oct 10 13:55:36 web01 sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh",
            "Oct 10 13:55:36 web01 sshd[1]: Connection closed",
            "Oct 10 13:55:36 web01 cron[1]: Failed password for root from 1.2.3.4 port 5",
            "<13>garbage sshd",
        ];
        for l in lines {
            for name in ["sshd", "sudo"] {
                let got = parse(name, l);
                // Legacy behaviour: always re-run the inner parser and overlay.
                let mut want = parse_syslog(l);
                let inner = if name == "sshd" {
                    parse_sshd_inner(&want.message)
                } else {
                    parse_sudo_inner(&want.message)
                };
                overlay(&mut want, inner);
                assert_eq!(format!("{got:?}"), format!("{want:?}"), "{name} {l:?}");
            }
        }
    }

    #[test]
    fn refactored_helpers_match_legacy() {
        let quoted = [
            "",
            "  ",
            "plain tail",
            "\"ref\"",
            "\"ref",
            "\"ref\" ua-unquoted",
            "\"ref\" \"ua",
            "\"ref\" \"ua\"",
            "\"ref\"   \"ua\"  rt=0.1 up=\"x\" ",
            "\"-\" \"Mozilla/5.0\"",
            "\"é\" \"ü\" ü",
        ];
        for q in quoted {
            let (a, b, c) = parse_two_quoted(q);
            let got = (a.map(str::to_string), b.map(str::to_string), c.to_string());
            assert_eq!(got, legacy_two_quoted(q), "{q:?}");
        }
        let msgs = [
            "",
            "Accepted password for root from 1.2.3.4 port 22 ssh2",
            "Accepted publickey for bob from 1.2.3.4 port 40000 ssh2: RSA SHA256:x",
            "Accepted password for root from 1.2.3.4 port",
            "Accepted password for root from 1.2.3.4 port xx ssh2",
            "Accepted password for a b Accepted password for c from 1.1.1.1 port 1",
            "Accepted password for x Accepted publickey for u from 2.2.2.2 port 3 ssh2",
            "Failed password for invalid user admin from 198.51.100.7 port 52211 ssh2",
            "Failed publickey for root from 10.0.0.1 port 2 ssh2",
            "Failed password for  from 1.1.1.1",
            "Failed password for x from",
            "Failed password for x from 9.9.9.9",
            "Failed password for a Failed password for b from 1.1.1.1 port 2",
            "Invalid user oracle from 203.0.113.5 port 4444",
            "Invalid user  from 203.0.113.5",
            "Invalid user a Invalid user b from 1.1.1.1 port 9",
            "Connection closed by 1.2.3.4 port 22 [preauth]",
            "pam_unix(sshd:auth): authentication failure; ü from ü",
        ];
        for m in msgs {
            assert_eq!(parse_accepted(m), legacy_accepted(m), "{m:?}");
            assert_eq!(parse_failed_ssh(m), legacy_failed(m), "{m:?}");
        }
        for name in ["SSHD", " Nginx_Access ", "sshd", "AUTO", "Raw"] {
            let line = "Failed password for root from 1.1.1.1 port 2 ssh2";
            let a = parse(name, line);
            let b = parse(&name.trim().to_ascii_lowercase(), line);
            assert_eq!(format!("{a:?}"), format!("{b:?}"), "{name:?}");
        }
    }

    // ── verbatim pre-change code (0.8.3 / #382) for equivalence tests ──

    fn legacy_looks_like_syslog(t: &str) -> bool {
        t.starts_with('<') || rfc3164_prefix(t).is_some()
    }

    fn legacy_parse_ts(s: &str) -> Option<DateTime<Utc>> {
        let s = s.trim();
        if let Ok(t) = DateTime::parse_from_rfc3339(s) {
            return Some(t.with_timezone(&Utc));
        }
        const FMTS: &[&str] = &[
            "%Y-%m-%d %H:%M:%S%.f %z",
            "%Y-%m-%d %H:%M:%S %z",
            "%Y-%m-%dT%H:%M:%S%.fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y/%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S",
        ];
        for f in FMTS {
            if let Ok(t) = DateTime::parse_from_str(s, f) {
                return Some(t.with_timezone(&Utc));
            }
            if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, f) {
                return Some(t.and_utc());
            }
        }
        None
    }

    fn legacy_nginx_time(s: &str) -> Option<DateTime<Utc>> {
        DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z")
            .ok()
            .map(|t| t.with_timezone(&Utc))
    }

    fn legacy_json(line: &str) -> ParsedLog {
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) else {
            return ParsedLog::raw(line);
        };
        let mut p = ParsedLog {
            category: "application".into(),
            message: first_string(&map, &["message", "msg", "log", "text", "MESSAGE"])
                .unwrap_or_else(|| line.to_string()),
            fields: map.clone(),
            ..Default::default()
        };
        p.timestamp = first_string(&map, &["timestamp", "time", "ts", "@timestamp", "@t"])
            .and_then(|s| legacy_parse_ts(&s));
        p.proc = first_string(
            &map,
            &[
                "syslog.identifier",
                "ident",
                "comm",
                "_COMM",
                "SYSLOG_IDENTIFIER",
            ],
        );
        p.host = first_string(&map, &["hostname", "host", "_HOSTNAME"]);
        p.username = first_string(&map, &["user", "username", "USER"]);
        if let Some(v) = first_i64(&map, &["pid", "_PID", "pid"]) {
            p.pid = i32::try_from(v).ok();
        }
        if let Some(v) = first_string(&map, &["stream"]) {
            p.put("stream", v);
            p.category = "container".into();
        }
        p
    }

    fn legacy_docker(line: &str) -> ParsedLog {
        let mut p = legacy_json(line);
        p.category = "container".into();
        if let Some(Value::String(log)) = p.fields.get("log") {
            p.message = log.trim_end_matches('\n').to_string();
        }
        p
    }

    fn legacy_postgresql(line: &str) -> ParsedLog {
        let mut p = ParsedLog {
            message: line.to_string(),
            category: "database".into(),
            ..Default::default()
        };
        if let Some(stamp) = line.get(..23) {
            p.timestamp = legacy_parse_ts(stamp);
        }
        if let Some(rest) = line.split("] ").nth(1) {
            let (head, msg) = rest
                .split_once(":  ")
                .unwrap_or(rest.split_once(": ").unwrap_or(("", rest)));
            let mut bits = head.split_whitespace();
            let maybe_user = bits.next().unwrap_or("");
            let level = bits.next().unwrap_or(maybe_user);
            if maybe_user.contains('@') {
                let (u, db) = maybe_user.split_once('@').unwrap();
                p.username = Some(u.to_string());
                p.put("database", db);
                p.severity = Some(level.to_lowercase());
            } else {
                p.severity = Some(maybe_user.to_lowercase());
            }
            p.message = msg.to_string();
            if let Some(pid_s) = line.split('[').nth(1).and_then(|s| s.split(']').next()) {
                p.pid = pid_s.parse().ok();
            }
        }
        if p.severity.as_deref() == Some("fatal") || p.severity.as_deref() == Some("panic") {
            p.severity_hint = Some(Severity::High);
        }
        p
    }

    fn legacy_mysql(line: &str) -> ParsedLog {
        let mut p = ParsedLog {
            message: line.to_string(),
            category: "database".into(),
            ..Default::default()
        };
        if let Some(t) = line.split_whitespace().next() {
            p.timestamp = legacy_parse_ts(t);
        }
        if let Some(rest) = line.find('[').map(|i| &line[i..]) {
            if let Some((level, rest)) = rest.split_once(']') {
                let level = level.trim_start_matches('[').to_lowercase();
                p.severity = Some(level.clone());
                p.severity_hint = Some(map_word_severity(&level));
                p.message = rest.trim().to_string();
            }
        }
        if line.to_ascii_lowercase().contains("access denied") {
            p.severity_hint = Some(Severity::Medium);
            p.mitre_tactic = Some("TA0006 Credential Access".into());
            p.mitre_technique = Some("T1110".into());
            p.category = "authentication".into();
        }
        p
    }

    fn dbg(p: &ParsedLog) -> String {
        format!("{p:?}")
    }

    #[test]
    fn nginx_time_fast_path_matches_chrono() {
        let mut stamps: Vec<String> = [
            "10/Oct/2024:13:55:36 +0000",
            "10/Oct/2024:13:55:36 -0700",
            "10/Oct/2024:13:55:36 +0530",
            "10/Oct/2024:13:55:36 +2359",
            "10/Oct/2024:13:55:36 +2400",
            "10/Oct/2024:13:55:36 +9999",
            "10/Oct/2024:13:55:36 +0060",
            "10/Oct/2024:13:55:36 -0000",
            "10/Oct/2024:13:55:36 0000",
            "10/Oct/2024:13:55:36 +000",
            "10/Oct/2024:13:55:36 Z",
            "10/Oct/2024:13:55:36",
            "1/Oct/2024:13:55:36 +0000",
            "10/oct/2024:13:55:36 +0000",
            "10/OCT/2024:13:55:36 +0000",
            "10/October/2024:13:55:36 +0000",
            "10/Oct/0000:13:55:36 +0000",
            "10/Oct/0099:13:55:36 +0000",
            "10/Oct/9999:23:59:59 -2359",
            "01/Jan/0001:00:00:00 +2359",
            "10/Oct/2024:24:00:00 +0000",
            "10/Oct/2024:23:60:00 +0000",
            "31/Dec/2024:23:59:60 +0000",
            "10/Oct/2024 13:55:36 +0000",
            "10/Oct/2024:13:55:3a +0000",
            "10/Oct/2024:13:55:36 +0000 ",
            " 10/Oct/2024:13:55:36 +0000",
            "1é/Oct/2024:13:55:36 +0000",
            "",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for m in [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ] {
            for y in [1900, 2000, 2023, 2024, 2100] {
                for d in 0..=32 {
                    for tz in ["+0000", "-1200", "+1400", "+0545"] {
                        stamps.push(format!("{d:02}/{m}/{y}:23:59:59 {tz}"));
                    }
                }
            }
        }
        for h in 0..=25 {
            for x in [0, 1, 30, 59, 60, 61, 99] {
                stamps.push(format!("15/Jan/2024:{h:02}:{x:02}:{x:02} +{h:02}{x:02}"));
                stamps.push(format!("15/Jan/2024:{h:02}:{x:02}:{x:02} -{h:02}{x:02}"));
            }
        }
        for st in &stamps {
            if let Some(fast) = nginx_time_fast(st) {
                assert_eq!(Some(fast), legacy_nginx_time(st), "{st:?}");
            }
            assert_eq!(parse_nginx_time(st), legacy_nginx_time(st), "{st:?}");
        }
        assert!(nginx_time_fast("10/Oct/2024:13:55:36 +0000").is_some());
        assert!(nginx_time_fast("10/Oct/2024:13:55:36 -0700").is_some());
    }

    #[test]
    fn parse_ts_fast_path_matches_chrono() {
        let mut stamps: Vec<String> = [
            "2024-01-15 12:00:00.123",
            "2024-01-15 12:00:00",
            "2024-01-15 12:00:00.",
            "2024-01-15 12:00:00.1",
            "2024-01-15 12:00:00.123456789",
            "2024-01-15 12:00:00.1234567891",
            "2024-01-15 12:00:00.12a",
            "2024-01-15 12:00:00 UTC",
            "2024-01-15 12:00:00.123 +0100",
            "2024-01-15T12:00:00.123456Z",
            "2024-01-15T12:00:00Z",
            "2024-01-15T12:00:00.5",
            "2024/01/15 12:00:00",
            "2024-02-29 00:00:00",
            "2023-02-29 00:00:00",
            "2024-13-01 00:00:00",
            "2024-00-01 00:00:00",
            "2024-01-00 00:00:00",
            "2024-01-15 24:00:00",
            "2024-01-15 23:60:00",
            "2024-12-31 23:59:60",
            "2024-12-31 23:59:60.5",
            "0000-01-01 00:00:00",
            "9999-12-31 23:59:59.999999999",
            "2024-1-15 12:00:00",
            "  2024-01-15 12:00:00.123  ",
            "+2024-01-15 12:00:00",
            "2024-01-15 12:00:00é",
            "",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for mo in 0..=13 {
            for d in 0..=32 {
                stamps.push(format!("2024-{mo:02}-{d:02} 01:02:03"));
                stamps.push(format!("2023-{mo:02}-{d:02} 01:02:03.4"));
            }
        }
        for h in [0, 9, 23, 24, 99] {
            for x in [0, 59, 60, 61] {
                for frac in ["", ".0", ".05", ".999", ".000001", ".123456789"] {
                    stamps.push(format!("2024-06-30 {h:02}:{x:02}:{x:02}{frac}"));
                }
            }
        }
        for st in &stamps {
            if let Some(fast) = naive_ts_fast(st.trim()) {
                assert_eq!(Some(fast), legacy_parse_ts(st), "{st:?}");
            }
            assert_eq!(parse_ts(st), legacy_parse_ts(st), "{st:?}");
        }
        assert!(naive_ts_fast("2024-01-15 12:00:00.123").is_some());
    }

    #[test]
    fn other_parsers_match_legacy() {
        let lines = [
            "",
            "plain text",
            r#"{"log":"hello\n","stream":"stderr","time":"2024-01-15T12:00:00.123456789Z"}"#,
            r#"{"msg":"x","ts":"2024-01-15 12:00:00.5","pid":12,"host":"h","user":"u","comm":"c"}"#,
            r#"{"message":"m","timestamp":"2024-01-15 12:00:00","stream":"stdout","log":"l"}"#,
            r#"{"MESSAGE":"m","@t":"bogus","_PID":"7","stream":5}"#,
            r#"["not","object"]"#,
            "{broken",
            "2024-01-15 12:00:00.123 UTC [1234] alice@app FATAL:  password authentication failed",
            "2024-01-15 12:00:00.123 UTC [1234] LOG:  checkpoint starting",
            "2024-01-15 12:00:00.123 UTC [1234] LOG: single colon",
            "2024-01-15 12:00:00 UTC [99] x@y PANIC: boom",
            "2024-01-15 12:00:00.1é3 UTC [1] LOG:  x",
            "2024-01-15T12:00:00.123456Z 0 [Note] [MY-010000] [Server] msg",
            "2024-01-15T12:00:00.123456Z 8 [Warning] Access DENIED for user 'root'@'h'",
            "2024-01-15 12:00:00 8 [ERROR] ACCESS denied é",
            "Fehler: Zugriff verweigert Ä",
        ];
        for l in lines {
            assert_eq!(dbg(&parse_json(l)), dbg(&legacy_json(l)), "json {l:?}");
            assert_eq!(
                dbg(&parse_docker(l)),
                dbg(&legacy_docker(l)),
                "docker {l:?}"
            );
            assert_eq!(
                dbg(&parse_postgresql(l)),
                dbg(&legacy_postgresql(l)),
                "pg {l:?}"
            );
            assert_eq!(dbg(&parse_mysql(l)), dbg(&legacy_mysql(l)), "mysql {l:?}");
        }
    }

    #[test]
    fn single_syslog_prefix_parse_matches_legacy() {
        let lines = [
            "Oct 10 13:55:36 web01 sshd[1234]: Failed password for root from 1.2.3.4 port 5 ssh2",
            "  Oct 10 13:55:36 web01 sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/id",
            "Oct 10 13:55:36 web01",
            "Oct 10 13:55:36 web01 ",
            "Oct 10 13:55:36  host  cron[1]: x",
            "Oct  5 13:55:36 h kernel: oops",
            "Feb 30 13:55:36 h kernel: invalid date",
            "<38>Oct 10 13:55:36 web01 sudo: alice : USER=root ; COMMAND=/bin/id",
            " <38>Oct 10 13:55:36 web01 sshd[1]: Accepted password for a from 1.1.1.1 port 2",
            "<38>1 2024-10-10T13:55:36Z web01 sshd 1 - - Failed password for x from 1.1.1.1",
            "<13>garbage",
            "Failed password for root from 1.2.3.4 port 5 ssh2",
            "alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/id",
            "1.2.3.4 - - [10/Oct/2024:13:55:36 +0000] \"GET / HTTP/1.1\" 200 1",
            "Oct 10 13:55:36é web01 sshd: x",
        ];
        for l in lines {
            // Legacy dispatch: detect with `looks_like_syslog`, then parse again.
            let legacy_sshd = if legacy_looks_like_syslog(l) {
                let mut p = parse_syslog(l);
                let inner = parse_sshd_inner(&p.message);
                overlay(&mut p, inner);
                p
            } else {
                parse_sshd_inner(l)
            };
            let legacy_sudo = if legacy_looks_like_syslog(l) {
                let mut p = parse_syslog(l);
                let inner = parse_sudo_inner(&p.message);
                overlay(&mut p, inner);
                p
            } else {
                parse_sudo_inner(l)
            };
            let t = l.trim_start();
            let legacy_auto = if legacy_looks_like_syslog(t) {
                Some(parse_syslog(l))
            } else {
                None
            };
            assert_eq!(dbg(&parse_sshd(l)), dbg(&legacy_sshd), "sshd {l:?}");
            assert_eq!(dbg(&parse_sudo(l)), dbg(&legacy_sudo), "sudo {l:?}");
            assert_eq!(
                try_parse_syslog(t).map(|p| dbg(&p)),
                legacy_auto.map(|p| dbg(&p)),
                "auto {l:?}"
            );
        }
    }

    /// Timing smoke test: `cargo test -p trapd-agent --release --bin trapd-agent parser_hot_path_timing -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn parser_hot_path_timing() {
        let nginx = r#"203.0.113.9 - alice [10/Oct/2024:13:55:36 +0000] "GET /index.html?q=1 HTTP/1.1" 200 2326 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64)""#;
        let sshd_fail = "Oct 10 13:55:36 web01 sshd[1234]: Failed password for invalid user admin from 198.51.100.7 port 52211 ssh2";
        let sshd_ok = "Oct 10 13:55:36 web01 sshd[1234]: Accepted publickey for bob from 198.51.100.8 port 40000 ssh2: RSA SHA256:abc";
        let n = 100_000;
        let best = |f: &dyn Fn(usize) -> usize| {
            (0..5)
                .map(|_| {
                    let start = std::time::Instant::now();
                    let acc: usize = (0..n).map(f).sum();
                    assert!(acc > 0);
                    start.elapsed()
                })
                .min()
                .unwrap()
        };
        let t_nginx = best(&|_| parse("nginx_access", nginx).fields.len());
        let t_sshd = best(&|i| {
            parse("sshd", if i % 2 == 0 { sshd_fail } else { sshd_ok })
                .fields
                .len()
        });
        let t_ts = best(&|_| usize::from(parse_nginx_time("10/Oct/2024:13:55:36 +0000").is_some()));
        let pg = "2024-01-15 12:00:00.123 UTC [1234] alice@app FATAL:  password authentication failed for user \"alice\"";
        let t_pg = best(&|_| parse("postgresql", pg).message.len());
        let docker = r#"{"log":"GET /healthz 200\n","stream":"stdout","time":"2024-01-15T12:00:00.123456789Z"}"#;
        let t_docker = best(&|_| parse("docker", docker).fields.len());
        eprintln!("best of 5, {n} lines each: nginx_access {t_nginx:?}, sshd {t_sshd:?} (of which nginx timestamp alone {t_ts:?}), postgresql {t_pg:?}, docker {t_docker:?}");
    }
}
