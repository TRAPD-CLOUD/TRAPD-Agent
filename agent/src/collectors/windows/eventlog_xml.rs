//! Parse one rendered Windows event (XML) into a log record.
//!
//! Platform-independent so `fuzz/fuzz_targets/eventlog_xml.rs` can exercise
//! it with arbitrary input and the tests below run on every build host. Kept
//! free of Windows APIs on purpose.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

use crate::schema::{LogEventData, UserLogonData};

/// The source element of a redacted value, rebuilt around the clean text.
fn redacted_element(node: roxmltree::Node<'_, '_>, name: &str, clean: &str) -> String {
    let mut text = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '&' => text.push_str("&amp;"),
            '<' => text.push_str("&lt;"),
            '>' => text.push_str("&gt;"),
            c => text.push(c),
        }
    }
    let tag = node.tag_name().name();
    if node.attribute("Name") == Some(name) {
        // `name` is one of the fixed field names matched by the caller.
        format!("<{tag} Name=\"{name}\">{text}</{tag}>")
    } else {
        format!("<{tag}>{text}</{tag}>")
    }
}

/// The rendered record with every redacted element replaced. The elements are
/// siblings, so their byte ranges never overlap.
fn redact_rendered(
    xml: &str,
    mut redactions: Vec<(std::ops::Range<usize>, String)>,
) -> std::borrow::Cow<'_, str> {
    if redactions.is_empty() {
        return std::borrow::Cow::Borrowed(xml);
    }
    redactions.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut out = xml.to_string();
    for (range, element) in redactions {
        out.replace_range(range, &element);
    }
    std::borrow::Cow::Owned(out)
}

pub(crate) fn parse(
    xml: &str,
    channel: &str,
) -> Result<(u64, LogEventData, Option<UserLogonData>)> {
    let doc = roxmltree::Document::parse(xml)?;
    let system = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("System"))
        .context("event has no System element")?;
    let text = |name: &str| {
        system
            .children()
            .find(|n| n.has_tag_name(name))
            .and_then(|n| n.text())
            .unwrap_or("")
    };
    let record_id = text("EventRecordID").parse::<u64>()?;
    let event_id = text("EventID").parse::<u32>()?;
    let mut fields = serde_json::Map::new();
    let mut truncated_fields = BTreeMap::new();
    fields.insert("EventID".into(), event_id.into());
    fields.insert("EventRecordID".into(), record_id.into());
    let event_data = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("EventData"));
    // Some providers (WMI-Activity 5861) write `<UserData><Operation>
    // <Field>text</Field>...` instead of named `<Data>`; flatten the first
    // operation element's children under the same limits.
    let user_fields: Vec<_> = if event_data.is_none() {
        doc.root_element()
            .children()
            .find(|n| n.has_tag_name("UserData"))
            .and_then(|u| u.children().find(|n| n.is_element()))
            .map(|op| {
                op.children()
                    .filter(|n| n.is_element())
                    .map(|n| (n.tag_name().name(), n))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let named = event_data
        .into_iter()
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("Data"))
        .filter_map(|n| n.attribute("Name").map(|name| (name, n)));
    // Source elements whose value was redacted, with their replacement.
    let mut redactions = Vec::new();
    for (name, node) in named.chain(user_fields) {
        if fields.len() >= 258 || name.len() > 256 || fields.contains_key(name) {
            bail!("invalid or duplicate event data field");
        }
        let mut text = std::borrow::Cow::Borrowed(node.text().unwrap_or(""));
        // Process-creation records (Security 4688, Sysmon 1) carry command
        // lines; a password argument leaves neither in the field nor in the
        // rendered record.
        if matches!(name, "CommandLine" | "ParentCommandLine") {
            if let std::borrow::Cow::Owned(clean) = crate::schema::redact::command_line(&text) {
                redactions.push((node.range(), redacted_element(node, name, &clean)));
                text = std::borrow::Cow::Owned(clean);
            }
        }
        let (value, truncation) = crate::telemetry::limits::truncate_str(&text, 16 * 1024);
        if let Some(truncation) = truncation {
            truncated_fields.insert(format!("fields.{name}"), truncation);
            crate::telemetry::metrics::metrics().enrichment_truncation();
        }
        fields.insert(name.into(), serde_json::Value::String(value));
    }
    // 4624/4625 become structured logon events; the operating system's own
    // service/machine logons (SYSTEM, DWM, machine accounts) are dropped.
    // 4776 (NTLM validation) only gets readable fields on its raw record: it
    // accompanies 4625 on workstations and would double-count failures.
    let auth = if channel == "Security" {
        crate::detection::windows_logon::enrich_fields(event_id, &mut fields);
        crate::detection::windows_logon::normalize(event_id, &fields)
    } else {
        None
    };
    let rendered = redact_rendered(xml, redactions);
    let (message, truncation) = crate::telemetry::limits::truncate_str(&rendered, 64 * 1024);
    if let Some(truncation) = truncation {
        truncated_fields.insert("message".into(), truncation);
    }
    let truncated_fields = (!truncated_fields.is_empty()).then_some(truncated_fields);
    let log_timestamp = system
        .children()
        .find(|n| n.has_tag_name("TimeCreated"))
        .and_then(|n| n.attribute("SystemTime"))
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&chrono::Utc));
    let proc = system
        .children()
        .find(|n| n.has_tag_name("Provider"))
        .and_then(|n| n.attribute("Name"))
        .map(str::to_string);
    let pid = system
        .children()
        .find(|n| n.has_tag_name("Execution"))
        .and_then(|n| n.attribute("ProcessID"))
        .and_then(|p| p.parse().ok());
    let data = LogEventData {
        source: format!("windows_{channel}"),
        source_type: "windows_eventlog".into(),
        source_path: channel.into(),
        parser: "windows_eventlog_xml".into(),
        message,
        category: if channel == "Security" {
            "authentication"
        } else {
            "system"
        }
        .into(),
        log_timestamp,
        facility: None,
        log_severity: Some(
            match text("Level") {
                "1" => "critical",
                "2" => "error",
                "3" => "warning",
                "5" => "debug",
                _ => "info",
            }
            .into(),
        ),
        proc,
        pid,
        uid: None,
        username: auth.as_ref().map(|a| a.username.clone()),
        log_host: Some(text("Computer").into()),
        fields,
        mitre_tactic: None,
        mitre_technique: None,
        offset: Some(record_id),
        inode: None,
        truncated_fields,
    };
    Ok((record_id, data, auth))
}

#[cfg(test)]
mod tests {
    use super::parse;

    /// Field test 2026-12-14: `net user <name> <password> /add` reached the
    /// backend in clear text through the 4688 record.
    #[test]
    fn process_creation_record_never_ships_a_net_user_password() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>\
<EventID>4688</EventID><Version>2</Version><Level>0</Level><EventRecordID>88211</EventRecordID>\
<TimeCreated SystemTime='2026-12-14T09:12:44.1234567Z'/><Channel>Security</Channel>\
<Computer>WIN11-LAB</Computer></System><EventData>\
<Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='SubjectUserName'>lab</Data>\
<Data Name='SubjectDomainName'>WIN11-LAB</Data><Data Name='NewProcessId'>0x1f4c</Data>\
<Data Name='NewProcessName'>C:\\Windows\\System32\\net.exe</Data>\
<Data Name='ProcessId'>0x2a0</Data>\
<Data Name='CommandLine'>net  user trapdsvc P@ss&amp;w0rd&lt;!23 /add</Data>\
<Data Name='TargetUserSid'>S-1-0-0</Data>\
<Data Name='ParentProcessName'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>";
        let (_, data, _) = parse(xml, "Security").unwrap();
        assert_eq!(
            data.fields["CommandLine"],
            "net  user trapdsvc ***redacted*** /add"
        );
        assert!(!data.message.contains("P@ss"), "{}", data.message);
        assert!(!data.message.contains("w0rd"), "{}", data.message);
        // The rendered record stays well-formed and says the same as the field.
        let (_, again, _) = parse(&data.message, "Security").unwrap();
        assert_eq!(again.fields, data.fields);
        assert_eq!(again.message, data.message);
        // The structured process event is built from the same record.
        let event = crate::collectors::windows_native::normalize(&data, "agent", "host").unwrap();
        let crate::schema::EventData::ProcessCreate(process) = &event.data else {
            panic!("4688 must become a process create");
        };
        assert_eq!(process.cmdline, "net  user trapdsvc ***redacted*** /add");
        assert_eq!(process.name, "net.exe");
        assert!(!serde_json::to_string(&event).unwrap().contains("P@ss"));

        // A Sysmon record names the parent's command line as well.
        let xml = "<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>\
<EventRecordID>7</EventRecordID><TimeCreated SystemTime='2026-12-14T09:12:44Z'/></System><EventData>\
<Data Name='ProcessId'>8012</Data><Data Name='Image'>C:\\Windows\\System32\\net1.exe</Data>\
<Data Name='CommandLine'>C:\\Windows\\system32\\net1 user trapdsvc Secret!1 /add</Data>\
<Data Name='ParentCommandLine'>net user trapdsvc Secret!1 /add</Data></EventData></Event>";
        let (_, data, _) = parse(xml, crate::collectors::windows_native::SYSMON_CHANNEL).unwrap();
        assert!(!serde_json::to_string(&data).unwrap().contains("Secret!1"));
        assert_eq!(
            data.fields["ParentCommandLine"],
            "net user trapdsvc ***redacted*** /add"
        );

        // Nothing to redact: the record is forwarded byte for byte.
        let xml = "<Event><System><EventID>4688</EventID><EventRecordID>9</EventRecordID></System>\
<EventData><Data Name='CommandLine'>net user trapdsvc /delete</Data></EventData></Event>";
        let (_, data, _) = parse(xml, "Security").unwrap();
        assert_eq!(data.message, xml);
    }
}
