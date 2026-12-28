//! Persisted native Windows records supplement live ETW without querying exited processes.
use crate::schema::*;
use crate::telemetry::boot_session::Boots;

// The channel names live in `telemetry::coverage` (it reports their status), so
// that `telemetry` does not depend on `collectors`.
#[allow(unused_imports)]
pub use crate::telemetry::coverage::{
    EVENTLOG_CHANNELS, POWERSHELL_CHANNEL, SYSMON_CHANNEL, WMI_CHANNEL,
};
/// Where Windows records a process start with its command line (4688, Sysmon 1).
#[cfg_attr(not(windows), allow(dead_code))]
pub const PROCESS_START_CHANNELS: [&str; 2] = ["Security", SYSMON_CHANNEL];
/// The one WMI-Activity event worth keeping; the rest of that channel is
/// high-volume provider chatter and query text.
#[cfg_attr(not(windows), allow(dead_code))]
pub const WMI_SUBSCRIPTION_EVENT: u64 = 5861;

fn number(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}
fn pid(value: &str) -> Option<i32> {
    i32::try_from(number(value)?).ok().filter(|p| *p > 0)
}
fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}
fn registry_path(path: &str) -> Option<String> {
    for (prefix, hive) in [
        (r"\REGISTRY\MACHINE\", "HKLM\\"),
        (r"\REGISTRY\USER\", "HKU\\"),
        ("HKLM\\", "HKLM\\"),
        ("HKU\\", "HKU\\"),
        ("HKCR\\", "HKCR\\"),
    ] {
        if path
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            return Some(format!("{hive}{}", &path[prefix.len()..]));
        }
    }
    None
}
// Names identify registry objects; they are never interpreted as stored data.
fn rename_object(path: &str, is_value: bool) -> Option<RegistryRenameSource> {
    let path = registry_path(path)?;
    if path.contains('\0') || path.split('\\').any(str::is_empty) {
        return None;
    }
    let (key_path, value_name) = if is_value {
        let (key, value) = path.rsplit_once('\\')?;
        if !key.contains('\\') {
            return None;
        }
        (key.to_string(), Some(value.to_string()))
    } else {
        (path, None)
    };
    Some(RegistryRenameSource {
        key_path,
        value_name,
    })
}
fn rename_category(object: &RegistryRenameSource) -> Option<&'static str> {
    match object.value_name.as_deref() {
        Some(name) => crate::collectors::registry_watch::category_for_path(&object.key_path, name),
        None => crate::collectors::registry_watch::category_for_key_path(&object.key_path),
    }
}
fn account(user: &str, domain: &str) -> String {
    if user.is_empty() || user == "-" {
        String::new()
    } else if domain.is_empty() || domain == "-" {
        user.into()
    } else {
        format!("{domain}\\{user}")
    }
}

/// Date an event to its log record. A cursor survives a restart, so the record
/// can be of an earlier boot; `boots` tells. Unknown leaves it in the running one.
pub fn date_to_record(
    event: &mut AgentEvent,
    written: chrono::DateTime<chrono::Utc>,
    boots: Option<&Boots>,
) {
    event.timestamp = written;
    if let (Some(boot_id), Some(origin)) = (
        boots.and_then(|b| b.earlier(written)),
        event.origin.as_mut(),
    ) {
        origin.of_earlier_boot(boot_id);
    }
}

pub fn boots() -> Option<&'static Boots> {
    #[cfg(windows)]
    return crate::telemetry::boot_session::boots();
    #[cfg(not(windows))]
    None
}

/// Only documented provider/channel combinations can produce structured records.
/// No live process query: historic PIDs may already belong to another process.
pub fn normalize(log: &LogEventData, agent: &str, host: &str) -> Option<AgentEvent> {
    let security = log.source_path == "Security"
        && log.proc.as_deref() == Some("Microsoft-Windows-Security-Auditing");
    let sysmon = log.source_path == SYSMON_CHANNEL
        && log.proc.as_deref() == Some("Microsoft-Windows-Sysmon");
    let id = log.fields.get("EventID")?.as_u64()?;
    let get = |key: &str| log.fields.get(key).and_then(|v| v.as_str()).unwrap_or("");
    let make = |class, action, severity, data| {
        let mut event = AgentEvent::new(agent.into(), host.into(), class, action, severity, data)
            .with_source(&format!("windows_eventlog:{}:{id}", log.source_path));
        date_to_record(&mut event, log.log_timestamp?, boots());
        Some(event)
    };
    if (security && id == 4688) || (sysmon && id == 1) {
        let (process_id, parent_id, exe, cmdline, username, parent_image) = if security {
            // Version 2 distinguishes the creator account from the child account.
            let target = get("TargetUserSid");
            let username = if !target.is_empty() && target != "S-1-0-0" && target != "-" {
                account(get("TargetUserName"), get("TargetDomainName"))
            } else {
                account(get("SubjectUserName"), get("SubjectDomainName"))
            };
            (
                get("NewProcessId"),
                get("ProcessId"),
                get("NewProcessName"),
                get("CommandLine"),
                username,
                get("ParentProcessName"),
            )
        } else {
            (
                get("ProcessId"),
                get("ParentProcessId"),
                get("Image"),
                get("CommandLine"),
                get("User").into(),
                get("ParentImage"),
            )
        };
        if exe.is_empty() {
            return None;
        }
        let mut enrichment = crate::telemetry::Enrichment::new();
        for (field, unavailable) in [
            ("cmdline", cmdline.is_empty()),
            ("username", username.is_empty()),
        ] {
            if unavailable {
                enrichment.fail(field, crate::telemetry::EnrichmentError::Unsupported);
            }
        }
        if let Some(markers) = &log.truncated_fields {
            for (field, source) in [
                ("cmdline", "CommandLine"),
                ("exe", "NewProcessName"),
                ("exe", "Image"),
                ("username", "User"),
                ("username", "SubjectUserName"),
                ("username", "SubjectDomainName"),
                ("username", "TargetUserName"),
                ("username", "TargetDomainName"),
            ] {
                enrichment.truncated(field, markers.get(&format!("fields.{source}")).cloned());
            }
        }
        return make(
            EventClass::Process,
            EventAction::Create,
            Severity::Info,
            EventData::ProcessCreate(ProcessCreateData {
                pid: pid(process_id)?,
                ppid: pid(parent_id).unwrap_or(0),
                name: basename(exe).into(),
                exe: exe.into(),
                cmdline: cmdline.into(),
                username,
                parent_exe: Some(parent_image.to_string()).filter(|p| !p.is_empty()),
                enrichment: enrichment.finish(2),
                ..Default::default()
            }),
        );
    }
    let mut rename_from = None;
    let mut rename_scope = None;
    let (path, value, action, old_value, new_value) = if security && id == 4657 {
        let action = match get("OperationType") {
            "%%1904" => EventAction::Create,
            "%%1905" => EventAction::Modify,
            "%%1906" => EventAction::Delete,
            _ => return None,
        };
        let old = (get("OperationType") != "%%1904" && log.fields.contains_key("OldValue"))
            .then(|| get("OldValue").to_string());
        let new = (get("OperationType") != "%%1906" && log.fields.contains_key("NewValue"))
            .then(|| get("NewValue").to_string());
        (
            registry_path(get("ObjectName"))?,
            get("ObjectValueName").to_string(),
            action,
            old,
            new,
        )
    } else if sysmon && id == 14 {
        let is_value = match get("EventType") {
            "RenameKey" => false,
            "RenameValue" => true,
            _ => return None,
        };
        if log.truncated_fields.as_ref().is_some_and(|fields| {
            fields.contains_key("fields.TargetObject") || fields.contains_key("fields.NewName")
        }) {
            return None;
        }
        let source = rename_object(get("TargetObject"), is_value)?;
        let destination = rename_object(get("NewName"), is_value)?;
        // Native rename changes a leaf name within its original key/parent.
        let same_parent = if is_value {
            source.key_path.eq_ignore_ascii_case(&destination.key_path)
        } else {
            source
                .key_path
                .rsplit_once('\\')?
                .0
                .eq_ignore_ascii_case(destination.key_path.rsplit_once('\\')?.0)
        };
        if !same_parent {
            return None;
        }
        rename_scope = rename_category(&destination).or_else(|| rename_category(&source));
        let value = destination.value_name.unwrap_or_else(|| "(Key)".into());
        rename_from = Some(source);
        (destination.key_path, value, EventAction::Modify, None, None)
    } else if sysmon && matches!(id, 12..=13) {
        let target = registry_path(get("TargetObject"))?;
        let kind = get("EventType");
        let (action, is_value) = match (id, kind) {
            (12, "CreateKey") => (EventAction::Create, false),
            (12, "DeleteKey") => (EventAction::Delete, false),
            (12, "CreateValue") => (EventAction::Create, true),
            (12, "DeleteValue") => (EventAction::Delete, true),
            (13, "SetValue") => (EventAction::Modify, true),
            _ => return None,
        };
        let (path, value) = if is_value {
            let (path, value) = target.rsplit_once('\\')?;
            (path.to_string(), value.to_string())
        } else {
            (target, "(Key)".into())
        };
        let new = (id == 13).then(|| get("Details").to_string());
        (path, value, action, None, new)
    } else {
        return None;
    };
    let sid = path
        .strip_prefix("HKU\\")
        .and_then(|p| p.split('\\').next())
        .filter(|p| p.starts_with("S-1-"));
    let category = rename_scope
        .or_else(|| crate::collectors::registry_watch::category_for_path(&path, &value))
        .unwrap_or("native_registry");
    make(
        EventClass::Registry,
        action,
        Severity::Info,
        EventData::Registry(RegistryEventData {
            key_path: path.clone(),
            value_name: if value.is_empty() {
                "(Default)".into()
            } else {
                value
            },
            category: category.into(),
            user_sid: sid.map(str::to_string),
            old_value: old_value.map(|v| crate::collectors::registry_watch::truncate_value(&v)),
            new_value: new_value.map(|v| crate::collectors::registry_watch::truncate_value(&v)),
            rename_from,
            suppressed: None,
            pid: None,
            process_start_time: None,
            short_lived: None,
        }),
    )
}

/// Trim source strings before deriving events. The conservative source budget
/// leaves room for duplicated image/subject text in normalized payloads and for
/// the journal frame. Raw `truncated_fields["fields.<Name>"]` (or `message`)
/// records original and captured UTF-8 byte lengths. IDs/channel/provider stay
/// intact; meaningful named values remain available for historical detection.
fn bound_source(data: &mut LogEventData) -> anyhow::Result<()> {
    use crate::telemetry::limits::{truncate_str, Truncation, MAX_EVENT_BYTES};
    let original_fields_bytes = serde_json::to_vec(&data.fields)?.len();
    let mut markers = data.truncated_fields.take().unwrap_or_default();
    let trim = |value: &mut String,
                limit: usize,
                name: &str,
                markers: &mut std::collections::BTreeMap<String, Truncation>| {
        let (bounded, cut) = truncate_str(value, limit);
        if let Some(cut) = cut {
            *value = bounded;
            let original = markers
                .get(name)
                .map_or(cut.original_length, |m| m.original_length);
            markers.insert(name.into(), Truncation::new(original, value.len()));
            crate::telemetry::metrics::metrics().enrichment_truncation();
        }
    };
    trim(&mut data.message, 64 * 1024, "message", &mut markers);
    for (key, value) in &mut data.fields {
        if let serde_json::Value::String(value) = value {
            trim(value, 16 * 1024, &format!("fields.{key}"), &mut markers);
        }
    }
    for (name, value) in [
        ("username", &mut data.username),
        ("log_host", &mut data.log_host),
    ] {
        if let Some(value) = value {
            trim(value, 1024, name, &mut markers);
        }
    }
    data.truncated_fields = (!markers.is_empty()).then_some(markers);
    // Prefer cutting redundant raw XML over the named fields used by rules.
    while serde_json::to_vec(data)?.len() > MAX_EVENT_BYTES / 3 {
        let mut markers = data.truncated_fields.take().unwrap_or_default();
        if data.message.len() > 1024 {
            let limit = data.message.len() / 2;
            trim(&mut data.message, limit, "message", &mut markers);
        } else if let Some(key) = data
            .fields
            .iter()
            .filter_map(|(key, value)| {
                value
                    .as_str()
                    .filter(|v| v.len() > 128)
                    .map(|v| (key, v.len()))
            })
            .max_by_key(|(_, length)| *length)
            .map(|(key, _)| key.clone())
        {
            if let Some(serde_json::Value::String(value)) = data.fields.get_mut(&key) {
                trim(
                    value,
                    value.len() / 2,
                    &format!("fields.{key}"),
                    &mut markers,
                );
            }
        } else {
            // Pathological extra names/non-string data can exceed the budget
            // even after value cuts. Preserve native identity and actor fields;
            // disclose any discarded extras with an aggregate `fields` marker.
            let key = data
                .fields
                .keys()
                .filter(|key| {
                    !matches!(
                        key.as_str(),
                        "EventID"
                            | "EventRecordID"
                            | "NewProcessId"
                            | "ProcessId"
                            | "ParentProcessId"
                            | "NewProcessName"
                            | "Image"
                            | "CommandLine"
                            | "User"
                            | "SubjectUserName"
                            | "SubjectDomainName"
                            | "SubjectUserSid"
                            | "TargetUserName"
                            | "TargetDomainName"
                            | "TargetUserSid"
                            | "SourceProcessId"
                            | "SourceImage"
                            | "SourceUser"
                            | "SourceProcessGUID"
                            | "TargetProcessId"
                            | "TargetImage"
                            | "TargetProcessGUID"
                            | "GrantedAccess"
                            | "ObjectName"
                            | "ObjectValueName"
                            | "OperationType"
                            | "OldValue"
                            | "NewValue"
                            | "TargetObject"
                            | "NewName"
                            | "EventType"
                            | "Details"
                    )
                })
                .max_by_key(|key| key.len())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("native source metadata exceeds bounded record budget")
                })?;
            data.fields.remove(&key);
            markers.remove(&format!("fields.{key}"));
            markers.insert(
                "fields".into(),
                Truncation::new(
                    original_fields_bytes,
                    serde_json::to_vec(&data.fields)?.len(),
                ),
            );
        }
        data.truncated_fields = (!markers.is_empty()).then_some(markers);
    }
    Ok(())
}

fn preflight(event: &AgentEvent) -> anyhow::Result<()> {
    // Measured with this build's provenance, as the spool will write it.
    let mut record = crate::pipeline::journal::JournalRecord::new(u64::MAX, event.clone());
    record.prov = Some(crate::pipeline::journal::Provenance::current());
    anyhow::ensure!(
        crate::pipeline::journal::encode(&record)?.len()
            <= crate::telemetry::limits::MAX_EVENT_BYTES,
        "native event exceeds journal record limit"
    );
    Ok(())
}

/// One bounded source batch, reused until the native cursor is acknowledged.
struct PendingRecord {
    raw: AgentEvent,
    normalized: Option<AgentEvent>,
}
impl PendingRecord {
    fn new(mut data: LogEventData, agent: &str, host: &str) -> anyhow::Result<Self> {
        bound_source(&mut data)?;
        let normalized = normalize(&data, agent, host);
        if let Some(event) = &normalized {
            preflight(event)?;
        }
        let observed = data.log_timestamp;
        let source = format!("windows_eventlog:{}", data.source_path);
        let mut raw = AgentEvent::new(
            agent.into(),
            host.into(),
            EventClass::Log,
            EventAction::Log,
            Severity::Info,
            EventData::Log(Box::new(data)),
        )
        .with_source(&source);
        if let Some(time) = observed {
            date_to_record(&mut raw, time, boots());
        }
        preflight(&raw)?;
        Ok(Self { raw, normalized })
    }
    async fn emit(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<AgentEvent>,
        durable: bool,
    ) -> anyhow::Result<()> {
        if let Some(event) = &self.normalized {
            // An accepted derived event is not regenerated on raw retries.
            tx.send(event.clone())
                .await
                .map_err(|_| anyhow::anyhow!("pipeline closed"))?;
            self.normalized = None;
        }
        // Raw IDs remain stable through failed receipts. The receipt registry
        // cleans each registration on failure/timeout before the next attempt.
        if durable {
            crate::pipeline::receipt::send_durable(tx, self.raw.clone()).await?;
        } else {
            tx.send(self.raw.clone())
                .await
                .map_err(|_| anyhow::anyhow!("pipeline closed"))?;
        }
        Ok(())
    }
}

/// At most one bounded pending record per fixed native channel. A reset removes
/// the identity so a reused OS record number cannot inherit an earlier log's ID.
#[derive(Default)]
pub struct PendingRecords(std::collections::HashMap<&'static str, (u64, PendingRecord)>);
impl PendingRecords {
    /// Prepare and validate the whole source batch before any derived sends.
    /// True marks the first attempt; later retries reuse identities and skip
    /// auxiliary findings already accepted before the failed raw receipt.
    pub fn prepare(
        &mut self,
        channel: &'static str,
        record: u64,
        data: LogEventData,
        agent: &str,
        host: &str,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            matches!(
                channel,
                "Security" | "System" | "Application" | SYSMON_CHANNEL | WMI_CHANNEL
            ),
            "unknown native channel"
        );
        anyhow::ensure!(data.source_path == channel, "native channel mismatch");
        if self.0.get(channel).is_some_and(|(id, _)| *id == record) {
            return Ok(false);
        }
        self.0
            .insert(channel, (record, PendingRecord::new(data, agent, host)?));
        Ok(true)
    }
    pub fn clear(&mut self, channel: &'static str) {
        self.0.remove(channel);
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn emit(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<AgentEvent>,
        channel: &'static str,
        record: u64,
        data: LogEventData,
        agent: &str,
        host: &str,
        durable: bool,
    ) -> anyhow::Result<()> {
        self.prepare(channel, record, data, agent, host)?;
        self.0
            .get_mut(channel)
            .expect("prepared native record")
            .1
            .emit(tx, durable)
            .await
    }
}

#[cfg(test)]
async fn emit_record(
    tx: &tokio::sync::mpsc::Sender<AgentEvent>,
    data: LogEventData,
    agent: &str,
    host: &str,
    durable: bool,
) -> anyhow::Result<()> {
    PendingRecord::new(data, agent, host)?
        .emit(tx, durable)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_of_an_earlier_boot_joins_no_process_of_this_one() {
        let at = |s: i64| chrono::DateTime::from_timestamp(1_798_424_357 + s, 0).unwrap();
        let dated = |written, boots: Option<&Boots>| {
            let mut event = AgentEvent::new(
                "a".into(),
                "h".into(),
                EventClass::Log,
                EventAction::Log,
                Severity::Info,
                EventData::Log(Box::new(log("Security", "p", 4688, &[]))),
            );
            let own = event.origin.clone().unwrap();
            date_to_record(&mut event, written, boots);
            assert_eq!(event.timestamp, written);
            (own, event.origin.unwrap())
        };
        let boots = Boots {
            started: (at(0), at(0)),
            before: Some(("before".into(), at(-60))),
        };
        // Written in this boot, or nobody knows: unchanged.
        for (written, boots) in [(at(0), Some(&boots)), (at(-1), None)] {
            let (own, origin) = dated(written, boots);
            assert_eq!(origin, own);
        }
        let (_, origin) = dated(at(-1), Some(&boots));
        assert_eq!(origin.boot_id, "before");
        assert_eq!(origin.boot_id_scope, None);
        // Of a boot that nobody can name.
        let (own, origin) = dated(at(-61), Some(&boots));
        assert_ne!(origin.boot_id, own.boot_id);
        assert_eq!(origin.boot_id_scope.as_deref(), Some("agent_process"));
        assert_eq!(
            (origin.run_id, origin.sequence_number),
            (own.run_id, own.sequence_number)
        );
    }

    fn log(channel: &str, provider: &str, id: u32, fields: &[(&str, &str)]) -> LogEventData {
        let mut fields: serde_json::Map<String, serde_json::Value> = fields
            .iter()
            .map(|(k, v)| (k.to_string(), (*v).into()))
            .collect();
        fields.insert("EventID".into(), id.into());
        serde_json::from_value(serde_json::json!({"source":"windows_test", "source_type":"windows_eventlog", "source_path":channel, "parser":"windows_eventlog_xml", "message":"", "category":"system", "proc":provider, "log_timestamp":"2026-10-10T12:34:56Z", "fields":fields})).unwrap()
    }
    #[tokio::test]
    async fn failed_native_receipts_reuse_identity_without_queue_growth_and_reset_is_fresh() {
        let directory =
            std::env::temp_dir().join(format!("trapd-native-retry-{}", uuid::Uuid::new_v4()));
        // A directory at the journal pathname makes real journal opening fail.
        // The spool retains telemetry in memory but cannot complete a receipt.
        std::fs::create_dir_all(&directory).unwrap();
        let spool = std::sync::Arc::new(std::sync::Mutex::new(crate::pipeline::Spool::durable_at(
            directory.clone(),
            3,
        )));
        assert!(!spool.lock().unwrap().is_durable());
        let unrelated = AgentEvent::new(
            "agent".into(),
            "host".into(),
            EventClass::Log,
            EventAction::Log,
            Severity::Info,
            EventData::Log(Box::new(log("Application", "other", 1, &[]))),
        );
        let unrelated_id = unrelated.event_id;
        spool.lock().unwrap().push(unrelated).unwrap();
        let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentEvent>(2);
        let consumer_spool = spool.clone();
        let consumer_events = collected.clone();
        let consumer = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                consumer_events.lock().unwrap().push(event.clone());
                consumer_spool.lock().unwrap().push(event).unwrap();
            }
        });
        let record = || {
            log(
                "Security",
                "Microsoft-Windows-Security-Auditing",
                4688,
                &[
                    ("NewProcessId", "123"),
                    ("ProcessId", "45"),
                    ("NewProcessName", r"C:\test.exe"),
                    ("CommandLine", "test"),
                ],
            )
        };
        let mut pending = PendingRecords::default();
        for _ in 0..3 {
            assert!(pending
                .emit(&tx, "Security", 100, record(), "agent", "host", true)
                .await
                .is_err());
        }
        let events = collected.lock().unwrap().clone();
        let raw_ids: Vec<_> = events
            .iter()
            .filter(|e| matches!(e.data, EventData::Log(_)))
            .map(|e| e.event_id)
            .collect();
        assert_eq!(raw_ids.len(), 3);
        assert!(
            raw_ids.iter().all(|id| *id == raw_ids[0]),
            "failed receipt must reuse the same source event ID"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.data, EventData::ProcessCreate(_)))
                .count(),
            1,
            "derived observation is enqueued once"
        );
        assert_eq!(
            spool.lock().unwrap().len(),
            3,
            "raw retries must not grow the retained queue"
        );
        assert!(
            spool
                .lock()
                .unwrap()
                .peek_batch(3)
                .iter()
                .any(|e| e.event.event_id == unrelated_id),
            "retries must not evict unrelated evidence"
        );
        assert!(pending
            .emit(&tx, "Security", 101, record(), "agent", "host", true)
            .await
            .is_err());
        let different = collected.lock().unwrap().last().unwrap().event_id;
        assert_ne!(
            different, raw_ids[0],
            "next source record has its own identity"
        );
        pending.clear("Security");
        assert!(pending
            .emit(&tx, "Security", 101, record(), "agent", "host", true)
            .await
            .is_err());
        assert_ne!(
            collected.lock().unwrap().last().unwrap().event_id,
            different,
            "log reset must renew reused OS record identity"
        );
        drop(tx);
        consumer.await.unwrap();
        drop(spool);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn oversized_native_source_and_normalized_process_are_durable_with_explicit_truncation() {
        let huge = "🦀\n".repeat(100_000);
        let mut record = log(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4688,
            &[
                ("NewProcessId", "0x123"),
                ("ProcessId", "0x45"),
                ("NewProcessName", &huge),
                ("CommandLine", &huge),
                ("SubjectUserName", "writer"),
                ("SubjectDomainName", "DOMAIN"),
            ],
        );
        record.message = huge.clone();
        record.offset = Some(912);
        record.fields.insert("EventRecordID".into(), 912.into());
        for i in 0..24 {
            record
                .fields
                .insert(format!("Extra{i}"), huge.clone().into());
        }
        let directory =
            std::env::temp_dir().join(format!("trapd-native-large-{}", uuid::Uuid::new_v4()));
        let path = directory.join("queue.journal");
        let mut spool = crate::pipeline::Spool::durable_at(path.clone(), 100);
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let producer =
            tokio::spawn(async move { emit_record(&tx, record, "agent", "host", true).await });
        let mut collected = Vec::new();
        while let Some(event) = rx.recv().await {
            let result = spool.push(event.clone());
            collected.push(event);
            assert!(
                result.is_ok(),
                "oversized native evidence must be bounded before journal admission: {result:?}"
            );
        }
        producer.await.unwrap().unwrap();
        assert_eq!(collected.len(), 2);
        let EventData::ProcessCreate(process) = &collected[0].data else {
            panic!("process expected")
        };
        assert_eq!(process.username, "DOMAIN\\writer");
        assert!(!process.cmdline.is_empty());
        assert!(
            process.enrichment.has_truncation(),
            "normalized fields must disclose source truncation"
        );
        let EventData::Log(raw) = &collected[1].data else {
            panic!("source log expected")
        };
        assert_eq!(raw.offset, Some(912));
        assert_eq!(raw.fields["EventRecordID"], 912);
        assert_eq!(
            raw.proc.as_deref(),
            Some("Microsoft-Windows-Security-Auditing")
        );
        assert_eq!(raw.source_path, "Security");
        assert_eq!(raw.fields["SubjectUserName"], "writer");
        let truncation = raw.truncated_fields.as_ref().unwrap();
        assert!(truncation.contains_key("message"));
        assert!(truncation.contains_key("fields.CommandLine"));
        assert_eq!(truncation["fields.CommandLine"].original_length, huge.len());
        assert_eq!(spool.fsyncs_total(), 1);
        drop(spool);
        let recovered = crate::pipeline::Spool::durable_at(path, 100);
        assert_eq!(recovered.len(), 2);
        drop(recovered);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn durable_source_receipts_survive_repeated_records() {
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            10,
            &[
                ("SourceProcessId", "101"),
                ("SourceImage", r"C:\tools\probe.exe"),
                ("TargetProcessId", "600"),
                ("TargetImage", r"C:\Windows\System32\lsass.exe"),
                ("GrantedAccess", "0x1010"),
            ],
        );
        let directory =
            std::env::temp_dir().join(format!("trapd-native-receipt-{}", uuid::Uuid::new_v4()));
        let path = directory.join("queue.journal");
        let mut spool = crate::pipeline::Spool::durable_at(path.clone(), 100);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let producer = tokio::spawn(async move {
            emit_record(&tx, record.clone(), "agent", "host", true).await?;
            emit_record(&tx, record, "agent", "host", true).await
        });
        let mut raw_ids = Vec::new();
        let processing = async {
            while let Some(event) = rx.recv().await {
                assert!(matches!(event.data, EventData::Log(_)));
                raw_ids.push(event.event_id);
                spool.push(event).unwrap();
            }
        };
        let completed = tokio::time::timeout(std::time::Duration::from_secs(2), processing).await;
        if completed.is_err() {
            producer.abort();
        }
        assert!(
            completed.is_ok(),
            "a repeated record must not hold the source cursor waiting for a receipt"
        );
        producer.await.unwrap().unwrap();
        assert_eq!(
            raw_ids.len(),
            2,
            "both original source records must be kept"
        );
        assert_ne!(raw_ids[0], raw_ids[1]);
        assert_eq!(
            spool.fsyncs_total(),
            2,
            "each source receipt must force durability"
        );
        drop(spool);
        let recovered = crate::pipeline::Spool::durable_at(path, 100);
        let recovered_ids: Vec<_> = recovered
            .peek_batch(100)
            .iter()
            .map(|e| e.event.event_id)
            .collect();
        for id in raw_ids {
            assert!(
                recovered_ids.contains(&id),
                "receipted raw record must survive recovery"
            );
        }
        drop(recovered);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn exited_security_process_keeps_recorded_command_and_target_account() {
        let record = log(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4688,
            &[
                ("NewProcessId", "0x123"),
                ("ProcessId", "0x45"),
                ("NewProcessName", r"C:\Windows\cmd.exe"),
                ("CommandLine", "cmd /c whoami"),
                ("SubjectUserName", "creator"),
                ("SubjectDomainName", "DOMAIN"),
                ("TargetUserName", "child"),
                ("TargetDomainName", "DOMAIN"),
                ("TargetUserSid", "S-1-5-21-1"),
            ],
        );
        let event = normalize(&record, "agent", "host").unwrap();
        assert_eq!(event.timestamp, record.log_timestamp.unwrap());
        let EventData::ProcessCreate(p) = event.data else {
            panic!("process expected")
        };
        assert_eq!((p.pid, p.ppid), (291, 69));
        assert_eq!(p.username, "DOMAIN\\child");
        assert_eq!(p.cmdline, "cmd /c whoami");
        assert!(
            p.process_start_time.is_none(),
            "historical PID must never bind to current live process"
        );
    }
    #[test]
    fn registry_audit_reports_creation_and_deletion_even_without_poll_snapshot() {
        for (op, action) in [
            ("%%1904", EventAction::Create),
            ("%%1906", EventAction::Delete),
        ] {
            let record = log(
                "Security",
                "Microsoft-Windows-Security-Auditing",
                4657,
                &[
                    (
                        "ObjectName",
                        r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
                    ),
                    ("ObjectValueName", "Rapid"),
                    ("OperationType", op),
                    ("NewValue", "cmd.exe"),
                ],
            );
            let event = normalize(&record, "agent", "host").unwrap();
            assert_eq!(
                serde_json::to_value(event.action).unwrap(),
                serde_json::to_value(action).unwrap()
            );
            let EventData::Registry(r) = event.data else {
                panic!("registry expected")
            };
            assert_eq!(
                r.key_path,
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
            );
            assert_eq!(r.value_name, "Rapid");
            assert_eq!(r.new_value.is_none(), op == "%%1906");
        }
    }
    #[test]
    fn process_creation_carries_the_parent_image_for_backend_rules() {
        let security = log(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4688,
            &[
                ("NewProcessId", "12"),
                ("ProcessId", "4"),
                ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
                (
                    "ParentProcessName",
                    r"C:\Program Files\Microsoft Office\WINWORD.EXE",
                ),
                ("CommandLine", "cmd /c calc"),
            ],
        );
        let EventData::ProcessCreate(p) = normalize(&security, "a", "h").unwrap().data else {
            panic!("process expected")
        };
        assert_eq!(
            p.parent_exe.as_deref(),
            Some(r"C:\Program Files\Microsoft Office\WINWORD.EXE")
        );
        let sysmon = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            1,
            &[
                ("ProcessId", "12"),
                ("ParentProcessId", "4"),
                ("Image", r"C:\Windows\System32\cmd.exe"),
                ("ParentImage", r"C:\Windows\explorer.exe"),
                ("CommandLine", "cmd"),
            ],
        );
        let EventData::ProcessCreate(p) = normalize(&sysmon, "a", "h").unwrap().data else {
            panic!("process expected")
        };
        assert_eq!(p.parent_exe.as_deref(), Some(r"C:\Windows\explorer.exe"));
    }
    #[test]
    fn sysmon_process_access_gets_no_local_verdict() {
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            10,
            &[
                ("SourceProcessId", "101"),
                ("SourceImage", r"C:\tools\probe.exe"),
                ("TargetProcessId", "600"),
                ("TargetImage", r"C:\Windows\System32\lsass.exe"),
                ("GrantedAccess", "0x1010"),
            ],
        );
        assert!(
            normalize(&record, "agent", "host").is_none(),
            "the raw record is forwarded; judging it is the backend's job"
        );
    }
    #[test]
    fn registry_audit_distinguishes_empty_data_from_unavailable_data() {
        let record = log(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4657,
            &[
                (
                    "ObjectName",
                    r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
                ),
                ("ObjectValueName", "Empty"),
                ("OperationType", "%%1905"),
                ("OldValue", ""),
                ("NewValue", ""),
            ],
        );
        let event = normalize(&record, "a", "h").unwrap();
        let EventData::Registry(r) = event.data else {
            panic!("registry expected")
        };
        assert_eq!(r.old_value.as_deref(), Some(""));
        assert_eq!(r.new_value.as_deref(), Some(""));
    }

    #[test]
    fn sysmon_key_event_does_not_invent_a_default_value_write() {
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            12,
            &[
                ("EventType", "CreateKey"),
                ("TargetObject", r"HKLM\Software\Transient"),
            ],
        );
        let event = normalize(&record, "a", "h").unwrap();
        let EventData::Registry(r) = event.data else {
            panic!("registry expected")
        };
        assert_eq!(r.key_path, r"HKLM\Software\Transient");
        assert_eq!(r.value_name, "(Key)");
        assert!(r.new_value.is_none());
    }

    #[test]
    fn provider_ids_and_invalid_process_ids_cannot_impersonate_native_records() {
        let mut record = log(
            "Application",
            "Fake",
            4688,
            &[("NewProcessId", "12"), ("NewProcessName", "cmd.exe")],
        );
        assert!(normalize(&record, "a", "h").is_none());
        record.source_path = "Security".into();
        record.proc = Some("Microsoft-Windows-Security-Auditing".into());
        for invalid in ["", "-1", "4294967295", "0"] {
            record.fields.insert("NewProcessId".into(), invalid.into());
            assert!(normalize(&record, "a", "h").is_none());
        }
    }
    #[test]
    fn sysmon_registry_key_rename_classifies_the_new_watched_destination_without_value_data() {
        let old = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Staged";
        let new = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            14,
            &[
                ("EventType", "RenameKey"),
                ("TargetObject", old),
                ("NewName", new),
            ],
        );
        let event = normalize(&record, "a", "h").unwrap();
        let EventData::Registry(r) = event.data else {
            panic!("registry expected")
        };
        assert_eq!(r.key_path, new);
        assert_eq!(r.value_name, "(Key)");
        assert_eq!(r.category, "run_key");
        let source = r.rename_from.as_ref().unwrap();
        assert_eq!(source.key_path, old);
        assert!(source.value_name.is_none());
        assert!(
            r.old_value.is_none() && r.new_value.is_none(),
            "names cannot be represented as value data"
        );
    }

    #[test]
    fn sysmon_registry_value_rename_classifies_the_destination_value_not_the_old_name() {
        let key = r"HKLM\SYSTEM\CurrentControlSet\Services\demo";
        let old = format!("{key}\\Unrelated");
        let new = format!("{key}\\ImagePath");
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            14,
            &[
                ("EventType", "RenameValue"),
                ("TargetObject", &old),
                ("NewName", &new),
            ],
        );
        let event = normalize(&record, "a", "h").unwrap();
        let EventData::Registry(r) = event.data else {
            panic!("registry expected")
        };
        assert_eq!(r.key_path, key);
        assert_eq!(r.value_name, "ImagePath");
        assert_eq!(r.category, "service");
        let source = r.rename_from.as_ref().unwrap();
        assert_eq!(source.key_path, key);
        assert_eq!(source.value_name.as_deref(), Some("Unrelated"));
        assert!(r.old_value.is_none() && r.new_value.is_none());
    }

    #[test]
    fn sysmon_registry_rename_rejects_missing_malformed_or_spoofed_destination() {
        let old = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Staged";
        for new in [
            "",
            "Run",
            "HKLM\\",
            r"HKLM\Software\\Run",
            r"HKLM\Software\..\Run",
            "HKLM\\Software\\Run\0",
        ] {
            let record = log(
                SYSMON_CHANNEL,
                "Microsoft-Windows-Sysmon",
                14,
                &[
                    ("EventType", "RenameKey"),
                    ("TargetObject", old),
                    ("NewName", new),
                ],
            );
            assert!(
                normalize(&record, "a", "h").is_none(),
                "malformed destination {new:?}"
            );
        }
        let mut record = log(
            SYSMON_CHANNEL,
            "Impostor",
            14,
            &[
                ("EventType", "RenameKey"),
                ("TargetObject", old),
                (
                    "NewName",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                ),
            ],
        );
        assert!(normalize(&record, "a", "h").is_none());
        record.proc = Some("Microsoft-Windows-Sysmon".into());
        record.source_path = "Application".into();
        assert!(normalize(&record, "a", "h").is_none());
    }

    #[test]
    fn sysmon_registry_rename_preserves_watched_source_and_truncated_names_are_raw_only() {
        for (kind, old, new, category) in [
            (
                "RenameKey",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Unwatched",
                "run_key",
            ),
            (
                "RenameValue",
                r"HKLM\SYSTEM\CurrentControlSet\Services\demo\ImagePath",
                r"HKLM\SYSTEM\CurrentControlSet\Services\demo\Unwatched",
                "service",
            ),
        ] {
            let mut record = log(
                SYSMON_CHANNEL,
                "Microsoft-Windows-Sysmon",
                14,
                &[("EventType", kind), ("TargetObject", old), ("NewName", new)],
            );
            let EventData::Registry(r) = normalize(&record, "a", "h").unwrap().data else {
                panic!("registry expected")
            };
            assert_eq!(r.category, category);
            for field in ["fields.NewName", "fields.TargetObject"] {
                record.truncated_fields = Some(std::collections::BTreeMap::from([(
                    field.into(),
                    crate::telemetry::limits::Truncation::new(100, 50),
                )]));
                assert!(normalize(&record, "a", "h").is_none());
            }
        }
    }

    #[test]
    fn sysmon_registry_value_set_retains_data_and_exact_value_path() {
        let record = log(
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon",
            13,
            &[
                ("EventType", "SetValue"),
                (
                    "TargetObject",
                    r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Rapid",
                ),
                ("Details", "powershell.exe"),
            ],
        );
        let event = normalize(&record, "a", "h").unwrap();
        let EventData::Registry(r) = event.data else {
            panic!("registry expected")
        };
        assert_eq!(r.value_name, "Rapid");
        assert_eq!(r.user_sid.as_deref(), Some("S-1-5-21-1"));
        assert_eq!(r.new_value.as_deref(), Some("powershell.exe"));
    }
}
