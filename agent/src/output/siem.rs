//! SIEM forwarding: emit each event to existing security infrastructure in a
//! standard wire format, in parallel with the native backend ingest.
//!
//! Three industry formats are produced from the agent's `AgentEvent`:
//!
//!   * **CEF** (ArcSight Common Event Format) — `CEF:0|TRAPD|...`
//!   * **LEEF** (IBM QRadar Log Event Extended Format) — `LEEF:2.0|TRAPD|...`
//!   * **JSON** — the native NDJSON line (for generic collectors)
//!
//! and shipped over either:
//!
//!   * **syslog** (RFC 5424 framing) to a local Unix datagram socket
//!     (`unix:///dev/log`) or a remote `udp://host:port`, or
//!   * **Splunk HEC** (`https://host:8088/services/collector`) via HTTP POST.
//!
//! Forwarding is best-effort and never blocks or fails the telemetry pipeline:
//! a dropped SIEM packet is a forwarding miss, not lost local telemetry (the
//! NDJSON log + backend spool remain the system of record).

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::sync::{mpsc, OnceCell};

use tracing::{debug, warn};

use crate::config::AgentConfig;
use crate::schema::{AgentEvent, Severity};

/// Where a syslog line is delivered.
#[derive(Debug, Clone)]
enum SyslogSink {
    /// Local Unix datagram socket, e.g. `/dev/log`.
    Unix(String),
    /// Remote `host:port` over UDP.
    Udp(String),
}

fn parse_syslog_addr(s: &str) -> Option<SyslogSink> {
    let s = s.trim();
    if let Some(path) = s.strip_prefix("unix://") {
        Some(SyslogSink::Unix(path.to_string()))
    } else if let Some(hp) = s.strip_prefix("udp://") {
        Some(SyslogSink::Udp(hp.to_string()))
    } else if s.starts_with('/') {
        Some(SyslogSink::Unix(s.to_string()))
    } else if s.contains(':') {
        Some(SyslogSink::Udp(s.to_string()))
    } else {
        None
    }
}

/// Best-effort, non-blocking SIEM forwarder. Constructed from the live config;
/// a disabled or unconfigured forwarder is a cheap no-op.
#[derive(Clone)]
pub struct SiemForwarder {
    sink: Arc<SiemSink>,
    queue: Arc<OnceCell<mpsc::Sender<AgentEvent>>>,
    misses: Arc<AtomicU64>,
}

const FORWARD_QUEUE_CAPACITY: usize = 128;

struct SiemSink {
    enabled: bool,
    fmt: SiemFormat,
    version: String,
    syslog: Option<SyslogSink>,
    hec_url: Option<String>,
    hec_token: Option<String>,
    http: Option<reqwest::Client>,
    /// Resolved UDP target and its socket, reused across events. Dropped on a
    /// send error and after [`UDP_REFRESH`] so DNS changes are picked up.
    udp: tokio::sync::Mutex<Option<UdpTarget>>,
}

struct UdpTarget {
    addr: std::net::SocketAddr,
    sock: tokio::net::UdpSocket,
    resolved: std::time::Instant,
}

const UDP_REFRESH: std::time::Duration = std::time::Duration::from_secs(300);

impl SiemForwarder {
    /// Build a forwarder from config. Network sinks are resolved lazily on each
    /// send so a transiently-unreachable collector never blocks startup.
    pub fn from_config(cfg: &AgentConfig, version: &str) -> Self {
        let syslog = if cfg.siem_syslog_address.trim().is_empty() {
            None
        } else {
            parse_syslog_addr(&cfg.siem_syslog_address)
        };
        // A plain (non-pinned) client: SIEM/HEC endpoints are operator-trusted
        // infrastructure, not the agent's authenticated control plane.
        let http = crate::http::plain_client_builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .ok();
        Self {
            queue: Arc::new(OnceCell::new()),
            misses: Arc::new(AtomicU64::new(0)),
            sink: Arc::new(SiemSink {
                enabled: cfg.siem_enabled,
                fmt: SiemFormat::parse(&cfg.siem_format),
                version: version.to_string(),
                syslog,
                hec_url: Some(cfg.siem_hec_url.clone()).filter(|s| !s.is_empty()),
                hec_token: Some(cfg.siem_hec_token.clone()).filter(|s| !s.is_empty()),
                http,
                udp: tokio::sync::Mutex::new(None),
            }),
        }
    }

    pub fn is_active(&self) -> bool {
        self.sink.enabled
            && (self.sink.syslog.is_some()
                || (self.sink.hec_url.is_some() && self.sink.hec_token.is_some()))
    }

    /// Queue best-effort forwarding without awaiting external network IO.
    /// The bounded worker has its own miss count; a forwarding miss does not
    /// discard the primary event already persisted by the telemetry pipeline.
    pub async fn forward(&self, event: &AgentEvent) {
        if !self.is_active() {
            return;
        }
        let sender = self
            .queue
            .get_or_init(|| async {
                let (tx, mut rx) = mpsc::channel::<AgentEvent>(FORWARD_QUEUE_CAPACITY);
                let sink = Arc::clone(&self.sink);
                let misses = Arc::clone(&self.misses);
                tokio::spawn(async move {
                    while let Some(event) = rx.recv().await {
                        sink.deliver(&event, &misses).await;
                    }
                });
                tx
            })
            .await;
        match sender.try_reserve() {
            Ok(slot) => {
                slot.send(event.clone());
            }
            Err(_) => record_miss(&self.misses),
        }
    }
}

fn record_miss(misses: &AtomicU64) {
    crate::telemetry::metrics::metrics().siem_delivery_misses();
    let total = misses.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if total == 1 || total.is_multiple_of(1000) {
        warn!(forwarding_misses = total, "optional SIEM delivery missed");
    }
}

/// Resolve a `host:port` syslog target once and bind a socket in its address
/// family: an IPv4 socket cannot reach `[::1]:514` or a name resolving to IPv6.
async fn resolve_udp(addr: &str) -> anyhow::Result<UdpTarget> {
    let target = tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("syslog target {addr:?} did not resolve"))?;
    let local = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    Ok(UdpTarget {
        addr: target,
        sock: tokio::net::UdpSocket::bind(local).await?,
        resolved: std::time::Instant::now(),
    })
}

impl SiemSink {
    async fn deliver(&self, event: &AgentEvent, misses: &AtomicU64) {
        let line = format_line(event, self.fmt, &self.version);
        if let Some(sink) = &self.syslog {
            let framed = rfc5424(event, &line);
            if !matches!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    self.send_syslog(sink, framed.as_bytes())
                )
                .await,
                Ok(Ok(()))
            ) {
                record_miss(misses);
            }
        }
        if let (Some(url), Some(token)) = (&self.hec_url, &self.hec_token) {
            if let Err(e) = self.send_hec(url, token, event, &line).await {
                record_miss(misses);
                debug!(error = %e, "HEC forward failed");
            }
        }
    }

    async fn send_syslog(&self, sink: &SyslogSink, bytes: &[u8]) -> anyhow::Result<()> {
        match sink {
            #[cfg(unix)]
            SyslogSink::Unix(path) => {
                let sock = tokio::net::UnixDatagram::unbound()?;
                sock.send_to(bytes, path).await?;
            }
            // Unix-domain syslog sockets do not exist on Windows; the sink is
            // refused at configuration time, this arm is unreachable.
            #[cfg(not(unix))]
            SyslogSink::Unix(path) => {
                anyhow::bail!("unix syslog socket {path:?} unsupported on this platform")
            }
            SyslogSink::Udp(addr) => {
                let mut cached = self.udp.lock().await;
                if cached
                    .as_ref()
                    .is_none_or(|t| t.resolved.elapsed() >= UDP_REFRESH)
                {
                    *cached = Some(resolve_udp(addr).await?);
                }
                let target = cached.as_ref().expect("set above");
                if let Err(e) = target.sock.send_to(bytes, target.addr).await {
                    *cached = None;
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    async fn send_hec(
        &self,
        url: &str,
        token: &str,
        event: &AgentEvent,
        line: &str,
    ) -> anyhow::Result<()> {
        let body = serde_json::json!({
            "time": event.timestamp.timestamp_millis() as f64 / 1000.0,
            "host": event.hostname,
            "source": "trapd-agent",
            "sourcetype": "trapd:event",
            "event": match self.fmt {
                SiemFormat::Json => serde_json::to_value(event).unwrap_or_default(),
                _ => serde_json::Value::String(line.to_string()),
            },
        });
        let resp = self
            .http
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("HEC client unavailable"))?
            .post(url)
            .header("Authorization", format!("Splunk {token}"))
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("HEC endpoint rejected event with {}", resp.status());
        }
        Ok(())
    }
}

/// SIEM line format selector (`AgentConfig.siem_format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemFormat {
    Cef,
    Leef,
    Json,
}

impl SiemFormat {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "leef" => SiemFormat::Leef,
            "json" => SiemFormat::Json,
            _ => SiemFormat::Cef,
        }
    }
}

/// Map the agent severity ladder to the CEF 0–10 severity scale.
fn cef_severity(sev: Severity) -> u8 {
    match sev {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 5,
        Severity::High => 8,
        Severity::Critical => 10,
    }
}

/// Lower-case syslog-style severity keyword (used by LEEF and HEC metadata).
fn severity_word(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Append `s` to `out` as an escaped CEF *extension value*: backslash and
/// equals are backslash-escaped, CR/LF become spaces.
fn push_cef_ext(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
}

/// Append `s` to `out` as an escaped CEF *header field*: backslash and pipe.
fn push_cef_hdr(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
fn cef_escape_ext(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_cef_ext(&mut out, s);
    out
}

#[cfg(test)]
fn cef_escape_hdr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_cef_hdr(&mut out, s);
    out
}

/// Render an event as a CEF line (without syslog framing).
///
/// Built in a single pre-sized buffer: no per-field temporary strings.
pub fn to_cef(event: &AgentEvent, version: &str) -> String {
    use std::fmt::Write as _;
    let action = format!("{:?}", event.action);
    let class = format!("{:?}", event.class);
    // Extension: stable, SIEM-parseable key=value pairs plus the full event as
    // a JSON blob for fidelity.
    let json = serde_json::to_string(&event.data).unwrap_or_default();

    let mut out = String::with_capacity(256 + json.len() + json.len() / 8);
    let _ = write!(out, "CEF:0|TRAPD|trapd-agent|{version}|");
    push_cef_hdr(&mut out, &action);
    out.push('|');
    let name_start = out.len();
    push_cef_hdr(&mut out, &class);
    let name_end = out.len();
    let _ = write!(
        out,
        "|{}|rt={} deviceExternalId=",
        cef_severity(event.severity),
        event.timestamp.timestamp_millis()
    );
    push_cef_ext(&mut out, &event.agent_id);
    out.push_str(" dvchost=");
    push_cef_ext(&mut out, &event.hostname);
    // A UUID never contains characters that need escaping.
    let _ = write!(out, " cs1Label=eventId cs1={}", event.event_id);
    out.push_str(" cs2Label=eventClass cs2=");
    // cs2 is the header-escaped class name, escaped again as an extension
    // value (historical behaviour, kept byte-identical).
    let name = out[name_start..name_end].to_owned();
    push_cef_ext(&mut out, &name);
    out.push_str(" cs3Label=payload cs3=");
    push_cef_ext(&mut out, &json);
    out
}

/// Render an event as a LEEF 2.0 line (tab-delimited attributes).
///
/// Built in a single pre-sized buffer: no per-attribute temporary strings.
pub fn to_leef(event: &AgentEvent, version: &str) -> String {
    use std::fmt::Write as _;
    let json = serde_json::to_string(&event.data).unwrap_or_default();
    let mut out = String::with_capacity(256 + json.len());
    // LEEF 2.0 with an explicit tab delimiter declaration (^|x09 = TAB).
    let _ = write!(
        out,
        "LEEF:2.0|TRAPD|trapd-agent|{version}|{:?}|\t|devTime={}\tseverity={}\teventId={}\tcat={:?}\tidentSrc={}\tagent={}\tpayload=",
        event.action,
        event.timestamp.to_rfc3339(),
        severity_word(event.severity),
        event.event_id,
        event.class,
        event.hostname,
        event.agent_id,
    );
    out.extend(
        json.chars()
            .map(|c| if c == '\t' || c == '\n' { ' ' } else { c }),
    );
    out
}

/// Render an event in the selected SIEM line format.
pub fn format_line(event: &AgentEvent, fmt: SiemFormat, version: &str) -> String {
    match fmt {
        SiemFormat::Cef => to_cef(event, version),
        SiemFormat::Leef => to_leef(event, version),
        SiemFormat::Json => serde_json::to_string(event).unwrap_or_default(),
    }
}

/// Map agent severity to an RFC 5424 syslog severity code (0–7) combined with
/// the `local0` facility (16) into a PRI value.
fn syslog_pri(sev: Severity) -> u8 {
    const FACILITY_LOCAL0: u8 = 16;
    let severity = match sev {
        Severity::Critical => 2, // critical
        Severity::High => 3,     // error
        Severity::Medium => 4,   // warning
        Severity::Low => 5,      // notice
        Severity::Info => 6,     // informational
    };
    FACILITY_LOCAL0 * 8 + severity
}

/// Wrap a preformatted message in RFC 5424 syslog framing.
pub fn rfc5424(event: &AgentEvent, msg: &str) -> String {
    let pri = syslog_pri(event.severity);
    let ts = event.timestamp.to_rfc3339();
    let host = if event.hostname.is_empty() {
        "-"
    } else {
        event.hostname.as_str()
    };
    // <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
    format!(
        "<{pri}>1 {ts} {host} trapd-agent {} - - {msg}",
        std::process::id()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{AgentEvent, EventAction, EventClass, EventData, SetuidData, Severity};

    fn ev() -> AgentEvent {
        AgentEvent::new(
            "agent-1".into(),
            "host-a".into(),
            EventClass::Process,
            EventAction::Setuid,
            Severity::High,
            EventData::Setuid(SetuidData {
                pid: 42,
                old_uid: 1000,
                new_uid: 0,
                comm: "sudo".into(),
                process_start_time: None,
            }),
        )
    }

    #[tokio::test]
    async fn slow_hec_does_not_block_event_processing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = AgentConfig {
            siem_enabled: true,
            siem_hec_url: format!(
                "http://{}/services/collector",
                listener.local_addr().unwrap()
            ),
            siem_hec_token: "test-token".into(),
            ..Default::default()
        };
        let forwarder = SiemForwarder::from_config(&cfg, "test");
        let waiting = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            forwarder.forward(&ev()),
        )
        .await;
        waiting.abort();
        assert!(
            result.is_ok(),
            "a slow optional sink must not block the telemetry consumer"
        );
    }

    #[tokio::test]
    async fn udp_syslog_reaches_an_ipv6_target() {
        // Hosts without IPv6 loopback cannot run this check.
        let Ok(receiver) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let cfg = AgentConfig {
            siem_enabled: true,
            siem_syslog_address: format!("udp://{}", receiver.local_addr().unwrap()),
            siem_format: "json".into(),
            ..Default::default()
        };
        let forwarder = SiemForwarder::from_config(&cfg, "test");
        let event = ev();
        forwarder.forward(&event).await;
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&mut buf))
            .await
            .expect("datagram to [::1] never arrived")
            .unwrap();
        assert!(std::str::from_utf8(&buf[..n])
            .unwrap()
            .contains(&event.event_id.to_string()));
    }

    #[tokio::test]
    async fn queued_forwarding_reaches_healthy_syslog_sink() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = AgentConfig {
            siem_enabled: true,
            siem_syslog_address: format!("udp://{}", receiver.local_addr().unwrap()),
            siem_format: "json".into(),
            ..Default::default()
        };
        let forwarder = SiemForwarder::from_config(&cfg, "test");
        let event = ev();
        forwarder.forward(&event).await;
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let line = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(line.contains(&event.event_id.to_string()));
        assert!(line.contains("trapd-agent"));
    }

    #[tokio::test]
    async fn saturated_forwarding_is_bounded_and_counted() {
        let cfg = AgentConfig {
            siem_enabled: true,
            siem_hec_url: "http://127.0.0.1:1".into(),
            siem_hec_token: "test".into(),
            ..Default::default()
        };
        let forwarder = SiemForwarder::from_config(&cfg, "test");
        let (tx, rx) = mpsc::channel(FORWARD_QUEUE_CAPACITY);
        forwarder.queue.set(tx).unwrap();
        for _ in 0..=FORWARD_QUEUE_CAPACITY {
            forwarder.forward(&ev()).await;
        }
        assert_eq!(rx.len(), FORWARD_QUEUE_CAPACITY);
        assert_eq!(forwarder.misses.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cef_has_well_formed_header() {
        let line = to_cef(&ev(), "0.4.4");
        assert!(line.starts_with("CEF:0|TRAPD|trapd-agent|0.4.4|Setuid|Process|8|"));
        assert!(line.contains("deviceExternalId=agent-1"));
        assert!(line.contains("dvchost=host-a"));
    }

    #[test]
    fn cef_escapes_extension_specials() {
        // An '=' inside a value must be escaped so the SIEM parser is not fooled.
        assert_eq!(cef_escape_ext("a=b\\c"), "a\\=b\\\\c");
        // A pipe in a header field must be escaped.
        assert_eq!(cef_escape_hdr("a|b"), "a\\|b");
    }

    /// Pre-0.8.4 formatter, kept verbatim as the byte-identity reference.
    fn legacy_cef(event: &AgentEvent, version: &str) -> String {
        let esc_ext = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('=', "\\=")
                .replace(['\n', '\r'], " ")
        };
        let esc_hdr = |s: &str| s.replace('\\', "\\\\").replace('|', "\\|");
        let sig = esc_hdr(&format!("{:?}", event.action));
        let name = esc_hdr(&format!("{:?}", event.class));
        let sev = cef_severity(event.severity);
        let json = serde_json::to_string(&event.data).unwrap_or_default();
        let ext = format!(
            "rt={} deviceExternalId={} dvchost={} cs1Label=eventId cs1={} cs2Label=eventClass cs2={} cs3Label=payload cs3={}",
            event.timestamp.timestamp_millis(),
            esc_ext(&event.agent_id),
            esc_ext(&event.hostname),
            esc_ext(&event.event_id.to_string()),
            esc_ext(&name),
            esc_ext(&json),
        );
        format!("CEF:0|TRAPD|trapd-agent|{version}|{sig}|{name}|{sev}|{ext}")
    }

    /// Pre-0.8.4 formatter, kept verbatim as the byte-identity reference.
    fn legacy_leef(event: &AgentEvent, version: &str) -> String {
        let sig = format!("{:?}", event.action);
        let json = serde_json::to_string(&event.data).unwrap_or_default();
        let attrs = [
            format!("devTime={}", event.timestamp.to_rfc3339()),
            format!("severity={}", severity_word(event.severity)),
            format!("eventId={}", event.event_id),
            format!("cat={:?}", event.class),
            format!("identSrc={}", event.hostname),
            format!("agent={}", event.agent_id),
            format!("payload={}", json.replace(['\t', '\n'], " ")),
        ]
        .join("\t");
        format!("LEEF:2.0|TRAPD|trapd-agent|{version}|{sig}|\t|{attrs}")
    }

    #[test]
    fn cef_and_leef_bytes_match_legacy_formatter() {
        let plain = ev();
        let mut nasty = AgentEvent::new(
            "ag=\\|ent\r\n1".into(),
            "h|o=s\\t\n\tä".into(),
            EventClass::Process,
            EventAction::Setuid,
            Severity::Critical,
            EventData::Setuid(SetuidData {
                pid: 7,
                old_uid: 1,
                new_uid: 0,
                comm: "a=b|c\\d\te\nf\rg ü".into(),
                process_start_time: None,
            }),
        );
        nasty.severity = Severity::Info;
        for e in [&plain, &nasty] {
            for v in ["0.4.4", "1|=\\x"] {
                assert_eq!(to_cef(e, v), legacy_cef(e, v));
                assert_eq!(to_leef(e, v), legacy_leef(e, v));
            }
        }
    }

    #[test]
    fn leef_has_version_and_tab_delimiter() {
        let line = to_leef(&ev(), "0.4.4");
        assert!(line.starts_with("LEEF:2.0|TRAPD|trapd-agent|0.4.4|Setuid|"));
        assert!(line.contains("severity=high"));
        assert!(line.contains('\t'));
    }

    #[test]
    fn rfc5424_pri_encodes_local0_and_severity() {
        // local0 (16) * 8 + error (3) for High = 131.
        let line = rfc5424(&ev(), "hello");
        assert!(line.starts_with("<131>1 "));
        assert!(line.ends_with(" hello"));
        assert!(line.contains("host-a trapd-agent"));
    }

    #[test]
    fn format_line_selects_format() {
        assert!(format_line(&ev(), SiemFormat::Cef, "v").starts_with("CEF:0|"));
        assert!(format_line(&ev(), SiemFormat::Leef, "v").starts_with("LEEF:2.0|"));
        assert!(format_line(&ev(), SiemFormat::Json, "v").starts_with('{'));
    }
}
