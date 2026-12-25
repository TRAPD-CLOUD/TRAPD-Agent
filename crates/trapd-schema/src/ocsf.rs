//! OCSF 1.9.0 contract for agent telemetry.
//!
//! Standard fields are authoritative. `unmapped.trapd` preserves source
//! evidence not represented by OCSF and permits lossless legacy processing.
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};

pub const OCSF_VERSION: &str = "1.9.0";
pub const CAPABILITY_HEADER: &str = "x-trapd-event-formats";
pub const CAPABILITY_VALUE: &str = "legacy,ocsf-1.9.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractError(pub &'static str);
impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ContractError {}

pub fn is_ocsf(v: &Value) -> bool {
    v.get("class_uid").is_some()
        || v.get("metadata")
            .is_some_and(|m| m.get("version").is_some())
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ContractError> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError("missing or invalid string"))
}
fn severity(s: &str) -> Result<u64, ContractError> {
    match s {
        "info" => Ok(1),
        "low" => Ok(2),
        "medium" => Ok(3),
        "high" => Ok(4),
        "critical" => Ok(5),
        _ => Err(ContractError("invalid severity")),
    }
}
fn severity_name(n: u64) -> &'static str {
    match n {
        2 => "low",
        3 => "medium",
        4 => "high",
        5 | 6 => "critical",
        _ => "info",
    }
}
/// Read access to a source payload: the payload `Value` itself, or the
/// projection [`encode_event`] captures from the typed payload.
trait Lookup {
    fn field(&self, key: &str) -> Option<&Value>;
}
impl Lookup for Value {
    fn field(&self, key: &str) -> Option<&Value> {
        self.get(key)
    }
}

fn classification(class: &str, action: &str, data: &impl Lookup) -> (u64, u64) {
    match (class, action) {
        ("process", "create" | "exec" | "fork") => (1007, 1),
        ("process", "terminate") => (1007, 2),
        ("process", "ptrace" | "process_access") => (1007, 3),
        ("process", "setuid" | "privilege_change") => (1007, 5),
        ("filesystem", "create") => (1001, 1),
        ("filesystem", "modify" | "integrity_violation") => (1001, 3),
        ("filesystem", "delete" | "unlink") => (1001, 4),
        ("filesystem", "rename") => (1001, 5),
        ("filesystem", "chmod") => (1001, 7),
        ("filesystem", "chown") => (1001, 6),
        ("filesystem", "open") => (1001, 14),
        ("network", "dns_query" | "dns_response")
            if data.field("qname").and_then(Value::as_str).is_some() =>
        {
            (4003, if action == "dns_response" { 2 } else { 1 })
        }
        ("network", "connection") => (
            4001,
            if data.field("state").and_then(Value::as_str) == Some("closed") {
                2
            } else {
                1
            },
        ),
        ("network", "bind") => (4001, 7),
        ("network", "accept") => (4001, 1),
        ("network", "tls_handshake") => (4001, 99),
        ("user", "logon" | "logon_failed" | "session_open") => (3002, 1),
        ("user", "session_close") => (3002, 2),
        ("detection", "detected" | "honeytoken_access") => (2004, 1),
        ("prevention", _)
            if data
                .field("command_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()) =>
        {
            (
                7001,
                match action {
                    "network_isolated" | "ip_blocked" | "file_quarantined" | "process_frozen" => 1,
                    "process_blocked" => 2,
                    "network_deisolated" | "ip_unblocked" | "file_restored" | "process_thawed" => 3,
                    "honeytoken_deployed" | "deception_escalation" => 6,
                    _ => 99,
                },
            )
        }
        ("system", "snapshot") => (5001, 2),
        _ => (0, 99),
    }
}
fn copy(out: &mut Value, dest: &str, src: &Value, keys: &[&str]) {
    if let Some(v) = keys.iter().find_map(|k| {
        src.get(*k)
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
    }) {
        // Collectors may retain non-IP source tokens from text logs. Keep that
        // evidence in the extension, never emit an invalid standard IP.
        if dest != "ip"
            || v.as_str()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
        {
            out[dest] = v.clone();
        }
    }
}
fn file(path: &str) -> Value {
    json!({"path":path,"name":path.rsplit(['/', '\\']).next().filter(|s|!s.is_empty()).unwrap_or(path),"type_id":0})
}
fn process(data: &Value, target: bool) -> Value {
    let mut p = json!({});
    copy(
        &mut p,
        "pid",
        data,
        if target {
            &["target_pid", "child_pid", "pid"]
        } else {
            &["parent_pid", "ppid"]
        },
    );
    copy(
        &mut p,
        "name",
        data,
        if target {
            &["child_comm", "comm", "name", "process"]
        } else {
            &["parent_comm", "parent_name"]
        },
    );
    if target {
        copy(&mut p, "cmd_line", data, &["cmdline", "cmd"]);
        if let Some(path) = data
            .get("exe")
            .or_else(|| data.get("image"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            p["file"] = file(path);
            if let Some(hash) = data
                .get("exe_sha256")
                .and_then(Value::as_str)
                .and_then(normalize_sha256)
            {
                p["file"]["hashes"] = json!([{"algorithm_id":3,"value":hash}]);
            }
        }
    }
    p
}
/// Accept a bare or `sha256:`-prefixed hex digest (the Windows collector emits
/// the prefixed form) and return it lower-cased without the prefix.
fn normalize_sha256(s: &str) -> Option<String> {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}
fn actor(data: &Value, parent: bool) -> Value {
    let mut a = json!({});
    let p = if parent {
        process(data, false)
    } else {
        process(data, true)
    };
    if ["pid", "uid", "cpid"]
        .iter()
        .any(|k| p.get(*k).is_some_and(|v| !v.is_null()))
    {
        a["process"] = p;
    }
    if let Some(name) = data
        .get(if parent {
            "parent_username"
        } else {
            "username"
        })
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        a["user"] = json!({"name":name});
    }
    a
}

/// OCSF actor for a change notification whose writer the kernel reported
/// (`data.actor` with `actor_evidence: kernel`). A writer inferred from a
/// command line is a lead, not an actor: it stays in the extension only.
fn kernel_file_actor(data: &Value) -> Option<Value> {
    if data.get("actor_evidence").and_then(Value::as_str) != Some("kernel") {
        return None;
    }
    let lineage = data.get("actor").filter(|a| a.is_object())?;
    let a = actor(lineage, false);
    a.as_object().is_some_and(|o| !o.is_empty()).then_some(a)
}

/// Map a legacy source event at the delivery boundary, never minting identity.
pub fn to_ocsf(v: &Value) -> Result<Value, ContractError> {
    let data = v.get("data").unwrap_or(&Value::Null);
    let mut out = convert(v, data)?;
    out["unmapped"]["trapd"]["data"] = data.clone();
    Ok(out)
}

/// [`to_ocsf`] for a source event the caller no longer needs: the payload is
/// moved into `unmapped.trapd.data` instead of deep-cloned. Same output and
/// errors as [`to_ocsf`].
pub fn to_ocsf_owned(mut v: Value) -> Result<Value, ContractError> {
    let data = v
        .as_object_mut()
        .and_then(|o| o.remove("data"))
        .unwrap_or(Value::Null);
    let mut out = convert(&v, &data)?;
    out["unmapped"]["trapd"]["data"] = data;
    Ok(out)
}

/// Source fields and classification shared by both output builders.
struct Pre<'a> {
    uid: &'a str,
    agent: &'a str,
    hostname: &'a str,
    timestamp: &'a str,
    time: i64,
    class: &'a str,
    action: &'a str,
    sev: &'a str,
    severity_id: u64,
    cid: u64,
    aid: u64,
}

/// Parse, check and classify the source: every input error of the
/// conversion is raised here, in the original order.
fn prepare<'a>(v: &'a Value, data: &Value) -> Result<Pre<'a>, ContractError> {
    let uid = string(v, "event_id")?;
    uuid::Uuid::parse_str(uid).map_err(|_| ContractError("invalid event_id"))?;
    let agent = string(v, "agent_id")?;
    let hostname = string(v, "hostname")?;
    let timestamp = string(v, "timestamp")?;
    let time = parse_time(timestamp)?;
    let class = string(v, "class")?;
    let action = string(v, "action")?;
    let sev = string(v, "severity")?;
    if !data.is_object() {
        return Err(ContractError("invalid event data"));
    }
    prepare_parts(
        [uid, agent, hostname, timestamp, class, action, sev],
        time,
        data,
    )
}

fn parse_time(timestamp: &str) -> Result<i64, ContractError> {
    Ok(DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_| ContractError("invalid timestamp"))?
        .timestamp_millis())
}

/// [`prepare`] after the header strings are extracted and `data` is known to
/// be an object: the payload checks and the classification.
fn prepare_parts<'a>(
    [uid, agent, hostname, timestamp, class, action, sev]: [&'a str; 7],
    time: i64,
    data: &impl Lookup,
) -> Result<Pre<'a>, ContractError> {
    for key in [
        "pid",
        "ppid",
        "parent_pid",
        "child_pid",
        "target_pid",
        "sender_pid",
        "source_pid",
        "uid",
        "gid",
    ] {
        if let Some(pid) = data.field(key).filter(|v| !v.is_null()) {
            if !pid.as_u64().is_some_and(|n| n <= u32::MAX as u64) {
                return Err(ContractError("invalid source process pid"));
            }
        }
    }
    for key in ["src_port", "dst_port", "port"] {
        if let Some(port) = data.field(key).filter(|v| !v.is_null()) {
            if !port.as_u64().is_some_and(|n| n <= u16::MAX as u64) {
                return Err(ContractError("invalid source endpoint port"));
            }
        }
    }
    for (path, max) in [
        ("/correlation/pid", u32::MAX as u64),
        ("/evidence/pid", u32::MAX as u64),
        ("/correlation/remote_port", u16::MAX as u64),
    ] {
        let (head, tail) = path[1..].split_once('/').unwrap();
        if let Some(n) = data
            .field(head)
            .and_then(|o| o.get(tail))
            .filter(|v| v.is_number())
        {
            if !n.as_u64().is_some_and(|n| n <= max) {
                return Err(ContractError("invalid detection correlation identifier"));
            }
        }
    }
    let (mut cid, mut aid) = classification(class, action, data);
    if cid == 1001
        && !data
            .field("path")
            .or_else(|| data.field("old_path"))
            .and_then(Value::as_str)
            .is_some_and(|p| !p.is_empty())
    {
        // Incomplete collector evidence remains deliverable without inventing a file.
        cid = 0;
        aid = 99;
    }
    Ok(Pre {
        uid,
        agent,
        hostname,
        timestamp,
        time,
        class,
        action,
        sev,
        severity_id: severity(sev)?,
        cid,
        aid,
    })
}

/// The conversion proper. `data` is the source payload (`v` itself may lack
/// it); `unmapped.trapd.data` is left `null` for the caller to fill, which
/// [`validate_standard`] never inspects.
fn convert(v: &Value, data: &Value) -> Result<Value, ContractError> {
    let Pre {
        uid,
        agent,
        hostname,
        timestamp,
        time,
        class,
        action,
        sev,
        severity_id,
        cid,
        aid,
    } = prepare(v, data)?;
    let mut ext = json!({"schema_version":1,"class":class,"action":action,"severity":sev,"data":null,"timestamp":timestamp});
    if let Some(origin) = v.get("origin") {
        ext["origin"] = origin.clone();
    }
    // Detection-validation marker (ADR B-0010): carried losslessly so the
    // backend's validation lane sees it in both wire formats.
    if let Some(mark) = v.get("validation").filter(|m| !m.is_null()) {
        ext["validation"] = mark.clone();
    }
    // Capture epoch (B-0038): the backend derives the project from it.
    if let Some(epoch) = v.get("membership_epoch").filter(|e| !e.is_null()) {
        ext["membership_epoch"] = epoch.clone();
    }
    let mut out = json!({"metadata":{"version":OCSF_VERSION,"uid":uid,"profiles":["host"],"product":{"name":"TRAPD Agent","vendor_name":"TRAPD"}},"time":time,"category_uid":cid/1000,"class_uid":cid,"activity_id":aid,"type_uid":cid*100+aid,"severity_id":severity_id,"device":{"uid":agent,"hostname":hostname,"type_id":0},"unmapped":{"trapd":ext}});
    if aid == 99 {
        out["activity_name"] = json!(action);
        let caption = match cid {
            0 => "Base Event",
            1001 => "File System Activity",
            1007 => "Process Activity",
            2004 => "Detection Finding",
            3002 => "Authentication",
            4001 => "Network Activity",
            4003 => "DNS Activity",
            5001 => "Device Inventory Info",
            7001 => "Remediation Activity",
            _ => unreachable!(),
        };
        out["type_name"] = json!(format!("{caption}: {action}"));
    }
    match cid {
        1007 => {
            out["actor"] = actor(data, matches!(action, "create" | "exec" | "fork"));
            out["process"] = process(data, true);
            if action == "ptrace" {
                out["actor"] = json!({"process": {}});
                copy(&mut out["actor"]["process"], "pid", data, &["pid"]);
                copy(&mut out["actor"]["process"], "name", data, &["comm"]);
                out["process"] = json!({});
                copy(&mut out["process"], "pid", data, &["target_pid"]);
                copy(
                    &mut out["process"],
                    "name",
                    data,
                    &["target_comm", "target_name"],
                );
            }
            if action == "process_access" {
                let party = |pid: &str, exe: &str| {
                    let mut p = json!({});
                    copy(&mut p, "pid", data, &[pid]);
                    if let Some(path) = data
                        .get(exe)
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        p["file"] = file(path);
                    }
                    p
                };
                out["actor"] = json!({"process": party("source_pid", "source_exe")});
                if let Some(name) = data
                    .get("source_user")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    out["actor"]["user"] = json!({"name":name});
                }
                out["process"] = party("target_pid", "target_exe");
            }
            copy(&mut out, "exit_code", data, &["exit_code"]);
        }
        1001 => {
            out["actor"] = actor(data, false);
            if out["actor"].as_object().is_some_and(|a| a.is_empty()) {
                if let Some(a) = kernel_file_actor(data) {
                    out["actor"] = a;
                }
            }
            let path = data
                .get("path")
                .or_else(|| data.get("old_path"))
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .ok_or(ContractError("file activity requires path"))?;
            out["file"] = file(path);
        }
        4001 => {
            let mut src = json!({});
            copy(&mut src, "ip", data, &["src_addr"]);
            copy(&mut src, "port", data, &["src_port"]);
            let mut dst = json!({});
            copy(&mut dst, "ip", data, &["dst_addr", "addr"]);
            copy(&mut dst, "port", data, &["dst_port", "port"]);
            if action == "bind" {
                src = dst;
                dst = json!({});
            }
            if src.as_object().is_some_and(|o| !o.is_empty()) {
                out["src_endpoint"] = src;
            }
            if dst.as_object().is_some_and(|o| !o.is_empty()) {
                out["dst_endpoint"] = dst;
            }
            if let Some(proto) = data.get("protocol").and_then(Value::as_str) {
                out["connection_info"] = json!({"protocol_name":proto,"direction_id":0});
            }
            if let Some(pid) = data.get("pid").filter(|p| !p.is_null()) {
                out["actor"] = json!({"process":{"pid":pid}});
            }
        }
        4003 => {
            out["query"] = json!({"hostname":data["qname"]});
            if let Some(qtype) = data.get("qtype") {
                out["query"]["type"] = qtype.clone();
            }
            if let Some(ips) = data.get("resolved_ips").and_then(Value::as_array) {
                out["answers"] =
                    json!(ips.iter().map(|ip| json!({"rdata":ip})).collect::<Vec<_>>());
            }
            if let Some(ip) = data.get("server_addr").filter(|v| {
                v.as_str()
                    .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
            }) {
                out["dst_endpoint"] = json!({"ip":ip});
            }
            if let Some(ip) = data.get("client_addr").filter(|v| {
                v.as_str()
                    .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
            }) {
                out["src_endpoint"] = json!({"ip":ip});
            }
        }
        3002 => {
            out["user"] = json!({});
            copy(&mut out["user"], "name", data, &["username"]);
            out["dst_endpoint"] = json!({"hostname":hostname,"uid":agent});
            let mut src = json!({});
            copy(&mut src, "ip", data, &["src_addr"]);
            copy(&mut src, "port", data, &["src_port"]);
            if src.as_object().is_some_and(|o| !o.is_empty()) {
                out["src_endpoint"] = src;
            }
            if action == "logon_failed" {
                out["status_id"] = json!(2);
            } else if let Some(success) = data.get("success").and_then(Value::as_bool) {
                out["status_id"] = json!(if success { 1 } else { 2 });
            }
        }
        2004 => {
            out["finding_info"] = json!({"uid":uid});
            copy(
                &mut out["finding_info"],
                "title",
                data,
                &["title", "name", "rule_id"],
            );
            copy(
                &mut out["finding_info"],
                "desc",
                data,
                &["detail", "description", "details"],
            );
        }
        7001 => {
            out["command_uid"] = data["command_id"].clone();
            if let Some(success) = data.get("success").and_then(Value::as_bool) {
                out["status_id"] = json!(if success { 1 } else { 2 });
            }
        }
        _ => {}
    }
    for ep in ["src_endpoint", "dst_endpoint"] {
        if out.get(ep).is_some_and(|e| {
            e.get("ip").is_none() && e.get("hostname").is_none() && e.get("uid").is_none()
        }) {
            out.as_object_mut().unwrap().remove(ep);
        }
    }
    let identified_process = |p: &Value| {
        ["pid", "uid", "cpid"]
            .iter()
            .any(|k| p.get(*k).is_some_and(|v| !v.is_null()))
    };
    let identified_actor = |a: &Value| {
        a.get("process").is_some_and(identified_process)
            || a.get("user").is_some_and(|u| u.get("name").is_some())
    };
    if (cid == 1007 && (!identified_process(&out["process"]) || !identified_actor(&out["actor"])))
        || (cid == 1001 && !identified_actor(&out["actor"]))
        || (cid == 3002 && out["user"].get("name").is_none())
    {
        // Keep sparse collector evidence deliverable without fabricating identity.
        out["class_uid"] = json!(0);
        out["category_uid"] = json!(0);
        out["activity_id"] = json!(99);
        out["type_uid"] = json!(99);
        out["activity_name"] = json!(action);
        out["type_name"] = json!(format!("Base Event: {action}"));
        for field in [
            "process",
            "actor",
            "file",
            "user",
            "exit_code",
            "status_id",
            "dst_endpoint",
            "src_endpoint",
        ] {
            out.as_object_mut().unwrap().remove(field);
        }
    }
    if matches!(cid, 4001 | 4003)
        && out.get("src_endpoint").is_none()
        && out.get("dst_endpoint").is_none()
    {
        out["src_endpoint"] = json!({"hostname":hostname,"uid":agent});
    }
    validate_standard(&out)?;
    Ok(out)
}

/// Every `data` key [`convert`] (with `classification`, `process`, `actor`,
/// `kernel_file_actor`) reads. [`encode_event`] captures only these from the
/// typed payload, so a key read by `convert` but missing here would change
/// its output: keep the two in step (`encode_event` asserts equivalence with
/// the `Value` path in debug builds and the contract tests cover every class).
const READ_KEYS: &[&str] = &[
    "actor",
    "actor_evidence",
    "addr",
    "child_comm",
    "child_pid",
    "client_addr",
    "cmd",
    "cmdline",
    "comm",
    "command_id",
    "correlation",
    "cpid",
    "description",
    "detail",
    "details",
    "dst_addr",
    "dst_port",
    "evidence",
    "exe",
    "exe_sha256",
    "exit_code",
    "gid",
    "image",
    "name",
    "old_path",
    "parent_comm",
    "parent_name",
    "parent_pid",
    "parent_username",
    "path",
    "pid",
    "port",
    "ppid",
    "process",
    "protocol",
    "qname",
    "qtype",
    "remote_port",
    "resolved_ips",
    "rule_id",
    "sender_pid",
    "server_addr",
    "source_exe",
    "source_pid",
    "source_user",
    "src_addr",
    "src_port",
    "state",
    "success",
    "target_comm",
    "target_exe",
    "target_name",
    "target_pid",
    "title",
    "uid",
    "username",
];
/// Keys whose object value `convert` reads into (one level, scalar keys only).
const NESTED_KEYS: &[&str] = &["actor", "correlation", "evidence"];

/// Serializes the OCSF form of `event` straight to JSON bytes.
///
/// Same content and errors as `to_ocsf_owned(serde_json::to_value(event)?)`,
/// but without materialising the payload as a `Value` twice: only the few
/// `data` fields the mapping reads are captured ([`READ_KEYS`]), the mapping
/// and its [`validate_standard`] run unchanged on that projection, and
/// `unmapped.trapd.data` is serialized directly from the borrowed
/// [`EventData`](crate::EventData). Key order inside `unmapped.trapd.data`
/// follows the struct instead of being sorted; parsed JSON is identical.
pub fn encode_event(event: &crate::AgentEvent) -> Result<Vec<u8>, ContractError> {
    let encoded = encode_event_inner(event);
    #[cfg(debug_assertions)]
    {
        let reference = serde_json::to_value(event)
            .map_err(|_| ContractError("unserializable event"))
            .and_then(to_ocsf_owned);
        match (&encoded, reference) {
            (Ok(bytes), Ok(expected)) => debug_assert_eq!(
                serde_json::from_slice::<Value>(bytes).ok().as_ref(),
                Some(&expected),
                "typed OCSF encoding diverged from the Value path"
            ),
            (Err(a), Err(b)) => debug_assert_eq!(a, &b),
            (a, b) => panic!("typed OCSF encoding diverged: {a:?} vs {b:?}"),
        }
    }
    encoded
}

fn encode_event_inner(event: &crate::AgentEvent) -> Result<Vec<u8>, ContractError> {
    let ser = |_| ContractError("unserializable event");
    let fallback = || {
        #[cfg(test)]
        FELL_BACK.set(true);
        // Not an object, or a shape the projection does not handle: the
        // general path decides (and rejects a non-object payload).
        let legacy = serde_json::to_value(event).map_err(ser)?;
        serde_json::to_vec(&to_ocsf_owned(legacy)?).map_err(ser)
    };
    let Ok(data) = event.data.serialize(capture::Capture { nested: true }) else {
        return fallback();
    };
    // The header strings exactly as `serde_json::to_value(event)` spells them,
    // borrowed or formatted on the stack.
    let mut uid = [0u8; uuid::fmt::Hyphenated::LENGTH];
    let uid = &*event.event_id.hyphenated().encode_lower(&mut uid);
    let (mut ts, mut cl, mut act, mut sv) = ([0u8; 64], [0u8; 32], [0u8; 64], [0u8; 16]);
    let (Some(timestamp), Some(class), Some(action), Some(sev)) = (
        json_str(&mut ts, &event.timestamp),
        json_str(&mut cl, &event.class),
        json_str(&mut act, &event.action),
        json_str(&mut sv, &event.severity),
    ) else {
        return fallback();
    };
    // `prepare`'s header checks, in its order (`uid` is a formatted UUID).
    for s in [&event.agent_id, &event.hostname, timestamp] {
        if s.is_empty() {
            return Err(ContractError("missing or invalid string"));
        }
    }
    let time = parse_time(timestamp)?;
    for s in [class, action, sev] {
        if s.is_empty() {
            return Err(ContractError("missing or invalid string"));
        }
    }
    let pre = prepare_parts(
        [
            uid,
            &event.agent_id,
            &event.hostname,
            timestamp,
            class,
            action,
            sev,
        ],
        time,
        &data,
    )?;
    let origin = event.origin.as_ref();
    let validation = event.validation.as_ref();
    let payload = wide::Wide(&event.data);
    if let Some(doc) = typed::build(&data, &pre, &payload, event) {
        let mut out = Vec::with_capacity(1024);
        serde_json::to_writer(&mut out, &doc).map_err(ser)?;
        return Ok(out);
    }
    // Not mirrored by the typed builder: run `convert` on the same inputs.
    #[cfg(test)]
    FELL_BACK.set(true);
    let mut header = serde_json::Map::new();
    for (k, v) in [
        ("event_id", uid),
        ("agent_id", &event.agent_id),
        ("hostname", &event.hostname),
        ("timestamp", timestamp),
        ("class", class),
        ("action", action),
        ("severity", sev),
    ] {
        header.insert(k.into(), Value::String(v.into()));
    }
    if let Some(origin) = origin {
        header.insert("origin".into(), serde_json::to_value(origin).map_err(ser)?);
    }
    if let Some(mark) = validation {
        header.insert(
            "validation".into(),
            serde_json::to_value(mark).map_err(ser)?,
        );
    }
    if let Some(epoch) = event.membership_epoch {
        header.insert("membership_epoch".into(), epoch.into());
    }
    let out = convert(&Value::Object(header), &data.into_value())?;
    serde_json::to_vec(&capture::Splice {
        value: &out,
        path: &["unmapped", "trapd", "data"],
        data: &payload,
    })
    .map_err(ser)
}

#[cfg(test)]
thread_local! {
    /// Set when [`encode_event_inner`] leaves the typed path.
    static FELL_BACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The JSON string `value` serializes to, unquoted, written into `buf`;
/// `None` if it is not a plain string that fits.
fn json_str<'b>(buf: &'b mut [u8], value: &impl Serialize) -> Option<&'b str> {
    let len = buf.len();
    let mut w = &mut buf[..];
    serde_json::to_writer(&mut w, value).ok()?;
    let n = len - w.len();
    let s = std::str::from_utf8(buf.get(..n)?).ok()?;
    let s = s.strip_prefix('"')?.strip_suffix('"')?;
    (!s.contains(['"', '\\'])).then_some(s)
}

/// Borrowed OCSF documents, serialized without building a `Value` tree.
/// [`build`](typed::build) mirrors [`convert`] field for field and returns
/// `None` (the caller then runs `convert`) for every case it does not mirror,
/// so its output is `convert`'s or nothing.
///
/// Validation: `convert` runs [`validate_standard`] on its result. A typed
/// document satisfies every check of `validate_standard` by construction
/// (classification from the same table; class objects always present;
/// identities required before an object is emitted; IPs parsed before being
/// copied; header strings non-empty and source pids and ports range-checked
/// in [`prepare_parts`] and its caller); the checks construction does not
/// settle -- time range, an empty DNS query name and pids taken from an
/// unchecked nested `actor` -- are performed in `build`, which declines on
/// failure so `convert` reports the error. The contract tests and the debug
/// assertion in [`encode_event`] hold it to the `Value` path.
mod typed {
    use super::{Lookup, Pre, OCSF_VERSION};
    use serde::ser::{SerializeSeq, Serializer};
    use serde::Serialize;
    use serde_json::Value;

    /// `copy`: the first of `keys` that is neither null nor `""`.
    fn pick<'a, L: Lookup + ?Sized>(data: &'a L, keys: &[&str]) -> Option<&'a Value> {
        keys.iter().find_map(|k| {
            data.field(k)
                .filter(|v| !v.is_null() && v.as_str() != Some(""))
        })
    }
    fn is_ip(v: &&Value) -> bool {
        v.as_str()
            .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
    }
    /// `copy` into `ip`: the picked value, only if it parses as an IP.
    fn pick_ip<'a, L: Lookup + ?Sized>(data: &'a L, keys: &[&str]) -> Option<&'a Value> {
        pick(data, keys).filter(is_ip)
    }
    fn nonempty_str(v: Option<&Value>) -> Option<&str> {
        v.and_then(Value::as_str).filter(|s| !s.is_empty())
    }
    /// `success` as an OCSF `status_id`.
    fn status<L: Lookup + ?Sized>(data: &L) -> Option<u8> {
        data.field("success")
            .and_then(Value::as_bool)
            .map(|ok| if ok { 1 } else { 2 })
    }

    #[derive(Serialize)]
    pub(super) struct Doc<'a, D> {
        metadata: Metadata<'a>,
        time: i64,
        category_uid: u64,
        class_uid: u64,
        activity_id: u64,
        type_uid: u64,
        severity_id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        activity_name: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        type_name: Option<String>,
        device: Device<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor: Option<Actor<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        process: Option<Process<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<File<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user: Option<AuthUser<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status_id: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        src_endpoint: Option<Endpoint<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_endpoint: Option<Endpoint<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        connection_info: Option<ConnectionInfo<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query: Option<Query<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        answers: Option<Answers<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        finding_info: Option<FindingInfo<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        command_uid: Option<&'a Value>,
        unmapped: Unmapped<'a, D>,
    }
    #[derive(Serialize)]
    struct Metadata<'a> {
        version: &'static str,
        uid: &'a str,
        profiles: [&'static str; 1],
        product: Product,
    }
    #[derive(Serialize)]
    struct Product {
        name: &'static str,
        vendor_name: &'static str,
    }
    #[derive(Serialize)]
    struct Device<'a> {
        uid: &'a str,
        hostname: &'a str,
        type_id: u8,
    }
    #[derive(Serialize, Default)]
    struct Actor<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        process: Option<Process<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user: Option<User<'a>>,
    }
    #[derive(Serialize)]
    struct User<'a> {
        name: &'a str,
    }
    /// The authenticated `user`: `copy` takes any non-empty value.
    #[derive(Serialize)]
    struct AuthUser<'a> {
        name: &'a Value,
    }
    #[derive(Serialize, Default)]
    struct Process<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        pid: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cmd_line: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<File<'a>>,
    }
    #[derive(Serialize)]
    struct File<'a> {
        path: &'a str,
        name: &'a str,
        type_id: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        hashes: Option<[Hash; 1]>,
    }
    #[derive(Serialize)]
    struct Hash {
        algorithm_id: u8,
        value: String,
    }
    #[derive(Serialize)]
    struct Endpoint<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        ip: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uid: Option<&'a str>,
    }
    impl<'a> Endpoint<'a> {
        /// `{ip, port}`; `None` without an IP, which `convert` drops.
        fn ip(ip: Option<&'a Value>, port: Option<&'a Value>) -> Option<Self> {
            ip.map(|ip| Endpoint {
                ip: Some(ip),
                port,
                hostname: None,
                uid: None,
            })
        }
        /// `{hostname, uid}` of the agent's own device.
        fn device(pre: &Pre<'a>) -> Self {
            Endpoint {
                ip: None,
                port: None,
                hostname: Some(pre.hostname),
                uid: Some(pre.agent),
            }
        }
    }
    #[derive(Serialize)]
    struct ConnectionInfo<'a> {
        protocol_name: &'a str,
        direction_id: u8,
    }
    #[derive(Serialize)]
    struct Query<'a> {
        hostname: &'a str,
        #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
        qtype: Option<&'a Value>,
    }
    /// `[{"rdata": ip}, ...]` over the borrowed `resolved_ips`.
    struct Answers<'a>(&'a [Value]);
    impl Serialize for Answers<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            #[derive(Serialize)]
            struct Answer<'a> {
                rdata: &'a Value,
            }
            let mut seq = s.serialize_seq(Some(self.0.len()))?;
            for rdata in self.0 {
                seq.serialize_element(&Answer { rdata })?;
            }
            seq.end()
        }
    }
    #[derive(Serialize)]
    struct FindingInfo<'a> {
        uid: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        desc: Option<&'a Value>,
    }
    #[derive(Serialize)]
    struct Unmapped<'a, D> {
        trapd: Ext<'a, D>,
    }
    #[derive(Serialize)]
    struct Ext<'a, D> {
        schema_version: u8,
        class: &'a str,
        action: &'a str,
        severity: &'a str,
        data: &'a D,
        timestamp: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        origin: Option<&'a crate::EventOrigin>,
        #[serde(skip_serializing_if = "Option::is_none")]
        validation: Option<&'a crate::ValidationMark>,
        #[serde(skip_serializing_if = "Option::is_none")]
        membership_epoch: Option<u64>,
    }

    /// `file`.
    fn file(path: &str) -> File<'_> {
        File {
            path,
            name: path
                .rsplit(['/', '\\'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(path),
            type_id: 0,
            hashes: None,
        }
    }
    /// `process`.
    fn process<L: Lookup + ?Sized>(data: &L, target: bool) -> Process<'_> {
        if !target {
            return Process {
                pid: pick(data, &["parent_pid", "ppid"]),
                name: pick(data, &["parent_comm", "parent_name"]),
                ..Process::default()
            };
        }
        let mut p = Process {
            pid: pick(data, &["target_pid", "child_pid", "pid"]),
            name: pick(data, &["child_comm", "comm", "name", "process"]),
            cmd_line: pick(data, &["cmdline", "cmd"]),
            file: None,
        };
        if let Some(path) = nonempty_str(data.field("exe").or_else(|| data.field("image"))) {
            let mut f = file(path);
            f.hashes = data
                .field("exe_sha256")
                .and_then(Value::as_str)
                .and_then(super::normalize_sha256)
                .map(|value| {
                    [Hash {
                        algorithm_id: 3,
                        value,
                    }]
                });
            p.file = Some(f);
        }
        p
    }
    /// `actor`; `None` where `convert` would emit `{}`.
    fn actor<L: Lookup + ?Sized>(data: &L, parent: bool) -> Option<Actor<'_>> {
        let p = process(data, !parent);
        let a = Actor {
            process: p.pid.is_some().then_some(p),
            user: nonempty_str(data.field(if parent {
                "parent_username"
            } else {
                "username"
            }))
            .map(|name| User { name }),
        };
        (a.process.is_some() || a.user.is_some()).then_some(a)
    }
    /// `pid` passes `validate_standard`'s range check.
    fn pid_ok(p: Option<&Process<'_>>) -> bool {
        p.and_then(|p| p.pid)
            .is_none_or(|pid| pid.as_u64().is_some_and(|n| n <= u32::MAX as u64))
    }

    pub(super) fn build<'a, L: Lookup, D>(
        data: &'a L,
        pre: &Pre<'a>,
        payload: &'a D,
        event: &'a crate::AgentEvent,
    ) -> Option<Doc<'a, D>> {
        let (cid, aid, action) = (pre.cid, pre.aid, pre.action);
        // `validate_standard`'s time range check.
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(pre.time)?;
        let mut doc = Doc {
            metadata: Metadata {
                version: OCSF_VERSION,
                uid: pre.uid,
                profiles: ["host"],
                product: Product {
                    name: "TRAPD Agent",
                    vendor_name: "TRAPD",
                },
            },
            time: pre.time,
            category_uid: cid / 1000,
            class_uid: cid,
            activity_id: aid,
            type_uid: cid * 100 + aid,
            severity_id: pre.severity_id,
            activity_name: None,
            type_name: None,
            device: Device {
                uid: pre.agent,
                hostname: pre.hostname,
                type_id: 0,
            },
            actor: None,
            process: None,
            exit_code: None,
            file: None,
            user: None,
            status_id: None,
            src_endpoint: None,
            dst_endpoint: None,
            connection_info: None,
            query: None,
            answers: None,
            finding_info: None,
            command_uid: None,
            unmapped: Unmapped {
                trapd: Ext {
                    schema_version: 1,
                    class: pre.class,
                    action,
                    severity: pre.sev,
                    data: payload,
                    timestamp: pre.timestamp,
                    origin: event.origin.as_ref(),
                    validation: event.validation.as_ref(),
                    membership_epoch: event.membership_epoch,
                },
            },
        };
        if aid == 99 {
            let caption = match cid {
                0 => "Base Event",
                1001 => "File System Activity",
                1007 => "Process Activity",
                2004 => "Detection Finding",
                3002 => "Authentication",
                4001 => "Network Activity",
                4003 => "DNS Activity",
                5001 => "Device Inventory Info",
                7001 => "Remediation Activity",
                _ => return None,
            };
            doc.activity_name = Some(action);
            doc.type_name = Some(format!("{caption}: {action}"));
        }
        // Whether `convert` demotes the event to a base event for lack of identity.
        let mut demote = false;
        match cid {
            1007 if action == "ptrace" => {
                let tracer = Process {
                    pid: pick(data, &["pid"]),
                    name: pick(data, &["comm"]),
                    ..Process::default()
                };
                let tracee = Process {
                    pid: pick(data, &["target_pid"]),
                    name: pick(data, &["target_comm", "target_name"]),
                    ..Process::default()
                };
                demote = tracer.pid.is_none() || tracee.pid.is_none();
                doc.actor = Some(Actor {
                    process: Some(tracer),
                    user: None,
                });
                doc.process = Some(tracee);
                doc.exit_code = pick(data, &["exit_code"]);
            }
            1007 if action == "process_access" => {
                let party = |pid: &str, exe: &str| Process {
                    pid: pick(data, &[pid]),
                    file: nonempty_str(data.field(exe)).map(file),
                    ..Process::default()
                };
                let source = party("source_pid", "source_exe");
                let target = party("target_pid", "target_exe");
                let user = nonempty_str(data.field("source_user")).map(|name| User { name });
                demote = (source.pid.is_none() && user.is_none()) || target.pid.is_none();
                doc.actor = Some(Actor {
                    process: Some(source),
                    user,
                });
                doc.process = Some(target);
                doc.exit_code = pick(data, &["exit_code"]);
            }
            1007 => {
                let process = process(data, true);
                demote = process.pid.is_none();
                doc.actor = actor(data, matches!(action, "create" | "exec" | "fork"));
                demote |= doc.actor.is_none();
                doc.process = Some(process);
                doc.exit_code = pick(data, &["exit_code"]);
            }
            1001 => {
                doc.actor = actor(data, false).or_else(|| {
                    if data.field("actor_evidence").and_then(Value::as_str) != Some("kernel") {
                        return None;
                    }
                    actor(data.field("actor").filter(|a| a.is_object())?, false)
                });
                demote = doc.actor.is_none();
                doc.file = Some(file(nonempty_str(
                    data.field("path").or_else(|| data.field("old_path")),
                )?));
            }
            4001 => {
                let mut src = (pick_ip(data, &["src_addr"]), pick(data, &["src_port"]));
                let mut dst = (
                    pick_ip(data, &["dst_addr", "addr"]),
                    pick(data, &["dst_port", "port"]),
                );
                if action == "bind" {
                    src = dst;
                    dst = (None, None);
                }
                doc.src_endpoint = Endpoint::ip(src.0, src.1);
                doc.dst_endpoint = Endpoint::ip(dst.0, dst.1);
                doc.connection_info =
                    data.field("protocol")
                        .and_then(Value::as_str)
                        .map(|p| ConnectionInfo {
                            protocol_name: p,
                            direction_id: 0,
                        });
                if let Some(pid) = data.field("pid").filter(|p| !p.is_null()) {
                    doc.actor = Some(Actor {
                        process: Some(Process {
                            pid: Some(pid),
                            ..Process::default()
                        }),
                        user: None,
                    });
                }
            }
            4003 => {
                // `classification` guarantees a string; `validate_standard`
                // rejects an empty one.
                let hostname = nonempty_str(data.field("qname"))?;
                doc.query = Some(Query {
                    hostname,
                    qtype: data.field("qtype"),
                });
                doc.answers = data
                    .field("resolved_ips")
                    .and_then(Value::as_array)
                    .map(|ips| Answers(ips));
                doc.dst_endpoint = Endpoint::ip(data.field("server_addr").filter(is_ip), None);
                doc.src_endpoint = Endpoint::ip(data.field("client_addr").filter(is_ip), None);
            }
            3002 => {
                doc.user = pick(data, &["username"]).map(|name| AuthUser { name });
                demote = doc.user.is_none();
                doc.dst_endpoint = Some(Endpoint::device(pre));
                doc.src_endpoint =
                    Endpoint::ip(pick_ip(data, &["src_addr"]), pick(data, &["src_port"]));
                doc.status_id = if action == "logon_failed" {
                    Some(2)
                } else {
                    status(data)
                };
            }
            2004 => {
                doc.finding_info = Some(FindingInfo {
                    uid: pre.uid,
                    title: pick(data, &["title", "name", "rule_id"]),
                    desc: pick(data, &["detail", "description", "details"]),
                });
            }
            7001 => {
                // `classification` guarantees a non-empty string.
                doc.command_uid = data.field("command_id");
                doc.status_id = status(data);
            }
            0 | 5001 => {}
            _ => return None,
        }
        if demote {
            // Keep sparse collector evidence deliverable without fabricating identity.
            doc.class_uid = 0;
            doc.category_uid = 0;
            doc.activity_id = 99;
            doc.type_uid = 99;
            doc.activity_name = Some(action);
            doc.type_name = Some(format!("Base Event: {action}"));
            doc.process = None;
            doc.actor = None;
            doc.file = None;
            doc.user = None;
            doc.exit_code = None;
            doc.status_id = None;
            doc.dst_endpoint = None;
            doc.src_endpoint = None;
        }
        if matches!(cid, 4001 | 4003) && doc.src_endpoint.is_none() && doc.dst_endpoint.is_none() {
            doc.src_endpoint = Some(Endpoint::device(pre));
        }
        if !pid_ok(doc.process.as_ref())
            || !pid_ok(doc.actor.as_ref().and_then(|a| a.process.as_ref()))
        {
            return None;
        }
        Some(doc)
    }
}

mod capture {
    //! A serializer that projects a struct or map onto [`super::READ_KEYS`].
    use super::{NESTED_KEYS, READ_KEYS};
    use serde::ser::{self, Error as _, Impossible, Serialize, SerializeMap, SerializeStruct};
    use serde_json::{Error, Value};

    fn not_object<T>() -> Result<T, Error> {
        Err(Error::custom("not an object"))
    }

    /// Yields the projection of an object; any other shape is an error.
    pub(super) struct Capture {
        /// Whether [`NESTED_KEYS`] are themselves projected (top level only).
        pub nested: bool,
    }
    /// The captured fields: what `serde_json::to_value` would yield for the
    /// [`READ_KEYS`] of the object, without allocating the keys or a map.
    #[derive(Default)]
    pub(super) struct Captured(Vec<(&'static str, Value)>);
    impl Captured {
        pub(super) fn into_value(self) -> Value {
            Value::Object(self.0.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        }
    }
    impl super::Lookup for Captured {
        fn field(&self, key: &str) -> Option<&Value> {
            self.0.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
        }
    }
    pub(super) struct Fields {
        nested: bool,
        map: Captured,
        key: Option<String>,
    }
    impl Fields {
        fn new(nested: bool) -> Self {
            Fields {
                nested,
                map: Captured(Vec::with_capacity(if nested { 16 } else { 4 })),
                key: None,
            }
        }
        fn field<T: ?Sized + Serialize>(&mut self, key: &str, value: &T) -> Result<(), Error> {
            if let Some(&key) = READ_KEYS.iter().find(|k| **k == key) {
                let v = if self.nested && NESTED_KEYS.contains(&key) {
                    match value.serialize(Capture { nested: false }) {
                        Ok(m) => m.into_value(),
                        Err(_) => serde_json::to_value(value)?,
                    }
                } else {
                    serde_json::to_value(value)?
                };
                // A repeated key replaces the earlier value, as in a `Map`.
                match self.map.0.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, old)) => *old = v,
                    None => self.map.0.push((key, v)),
                }
            }
            Ok(())
        }
    }
    impl SerializeStruct for Fields {
        type Ok = Captured;
        type Error = Error;
        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), Error> {
            self.field(key, value)
        }
        fn end(self) -> Result<Self::Ok, Error> {
            Ok(self.map)
        }
    }
    impl SerializeMap for Fields {
        type Ok = Captured;
        type Error = Error;
        fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Error> {
            // Same key conversion as `serde_json::to_value`.
            match serde_json::to_value(OneKey(key))? {
                Value::Object(m) => self.key = m.into_iter().next().map(|(k, _)| k),
                _ => return not_object(),
            }
            Ok(())
        }
        fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
            let key = self
                .key
                .take()
                .ok_or_else(|| Error::custom("value without key"))?;
            self.field(&key, value)
        }
        fn end(self) -> Result<Self::Ok, Error> {
            Ok(self.map)
        }
    }

    /// `{key: null}`, to reuse `serde_json`'s own map-key conversion.
    struct OneKey<'a, T: ?Sized>(&'a T);
    impl<T: ?Sized + Serialize> Serialize for OneKey<'_, T> {
        fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut m = s.serialize_map(Some(1))?;
            m.serialize_entry(self.0, &())?;
            m.end()
        }
    }

    type No = Impossible<Captured, Error>;
    impl ser::Serializer for Capture {
        type Ok = Captured;
        type Error = Error;
        type SerializeSeq = No;
        type SerializeTuple = No;
        type SerializeTupleStruct = No;
        type SerializeTupleVariant = No;
        type SerializeMap = Fields;
        type SerializeStruct = Fields;
        type SerializeStructVariant = No;
        fn serialize_struct(self, _: &'static str, _: usize) -> Result<Fields, Error> {
            Ok(Fields::new(self.nested))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Fields, Error> {
            Ok(Fields::new(self.nested))
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<Self::Ok, Error> {
            value.serialize(self)
        }
        fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Error> {
            value.serialize(self)
        }
        fn serialize_bool(self, _: bool) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_i8(self, _: i8) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_i16(self, _: i16) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_i32(self, _: i32) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_i64(self, _: i64) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_u8(self, _: u8) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_u16(self, _: u16) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_u32(self, _: u32) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_u64(self, _: u64) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_f32(self, _: f32) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_f64(self, _: f64) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_char(self, _: char) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_str(self, _: &str) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_none(self) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_unit(self) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Error> {
            not_object()
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<No, Error> {
            not_object()
        }
        fn serialize_tuple(self, _: usize) -> Result<No, Error> {
            not_object()
        }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<No, Error> {
            not_object()
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<No, Error> {
            not_object()
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<No, Error> {
            not_object()
        }
    }

    /// `value` with the node at `path` (which must exist) replaced by `data`.
    pub(super) struct Splice<'a, D> {
        pub value: &'a Value,
        pub path: &'a [&'a str],
        pub data: &'a D,
    }
    impl<D: Serialize> Serialize for Splice<'_, D> {
        fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let (Some((head, rest)), Value::Object(map)) = (self.path.split_first(), self.value)
            else {
                return self.data.serialize(s);
            };
            let mut m = s.serialize_map(Some(map.len()))?;
            for (k, v) in map {
                if k == head {
                    m.serialize_entry(
                        k,
                        &Splice {
                            value: v,
                            path: rest,
                            data: self.data,
                        },
                    )?;
                } else {
                    m.serialize_entry(k, v)?;
                }
            }
            m.end()
        }
    }
}

mod wide {
    //! [`Wide`] serializes a value as `serde_json::to_value` would see it:
    //! `f32` is widened to `f64` (`12.3f32` becomes `12.300000190734863`),
    //! so bytes written straight from a struct parse equal to the `Value`
    //! path. Everything else is forwarded unchanged.
    use serde::ser::{self, Serialize, Serializer};

    pub(super) struct Wide<'a, T: ?Sized>(pub &'a T);

    impl<T: ?Sized + Serialize> Serialize for Wide<'_, T> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(W(s))
        }
    }

    struct W<S>(S);

    macro_rules! fwd {
        ($($m:ident($t:ty)),*) => {$(
            fn $m(self, v: $t) -> Result<S::Ok, S::Error> { self.0.$m(v) }
        )*};
    }

    impl<S: Serializer> Serializer for W<S> {
        type Ok = S::Ok;
        type Error = S::Error;
        type SerializeSeq = W<S::SerializeSeq>;
        type SerializeTuple = W<S::SerializeTuple>;
        type SerializeTupleStruct = W<S::SerializeTupleStruct>;
        type SerializeTupleVariant = W<S::SerializeTupleVariant>;
        type SerializeMap = W<S::SerializeMap>;
        type SerializeStruct = W<S::SerializeStruct>;
        type SerializeStructVariant = W<S::SerializeStructVariant>;

        fwd!(
            serialize_bool(bool),
            serialize_i8(i8),
            serialize_i16(i16),
            serialize_i32(i32),
            serialize_i64(i64),
            serialize_i128(i128),
            serialize_u8(u8),
            serialize_u16(u16),
            serialize_u32(u32),
            serialize_u64(u64),
            serialize_u128(u128),
            serialize_f64(f64),
            serialize_char(char),
            serialize_str(&str),
            serialize_bytes(&[u8]),
            serialize_unit_struct(&'static str)
        );
        fn serialize_f32(self, v: f32) -> Result<S::Ok, S::Error> {
            self.0.serialize_f64(f64::from(v))
        }
        fn serialize_none(self) -> Result<S::Ok, S::Error> {
            self.0.serialize_none()
        }
        fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<S::Ok, S::Error> {
            self.0.serialize_some(&Wide(v))
        }
        fn serialize_unit(self) -> Result<S::Ok, S::Error> {
            self.0.serialize_unit()
        }
        fn serialize_unit_variant(
            self,
            n: &'static str,
            i: u32,
            v: &'static str,
        ) -> Result<S::Ok, S::Error> {
            self.0.serialize_unit_variant(n, i, v)
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            n: &'static str,
            v: &T,
        ) -> Result<S::Ok, S::Error> {
            self.0.serialize_newtype_struct(n, &Wide(v))
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            n: &'static str,
            i: u32,
            var: &'static str,
            v: &T,
        ) -> Result<S::Ok, S::Error> {
            self.0.serialize_newtype_variant(n, i, var, &Wide(v))
        }
        fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, S::Error> {
            self.0.serialize_seq(len).map(W)
        }
        fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, S::Error> {
            self.0.serialize_tuple(len).map(W)
        }
        fn serialize_tuple_struct(
            self,
            n: &'static str,
            len: usize,
        ) -> Result<Self::SerializeTupleStruct, S::Error> {
            self.0.serialize_tuple_struct(n, len).map(W)
        }
        fn serialize_tuple_variant(
            self,
            n: &'static str,
            i: u32,
            v: &'static str,
            len: usize,
        ) -> Result<Self::SerializeTupleVariant, S::Error> {
            self.0.serialize_tuple_variant(n, i, v, len).map(W)
        }
        fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, S::Error> {
            self.0.serialize_map(len).map(W)
        }
        fn serialize_struct(
            self,
            n: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStruct, S::Error> {
            self.0.serialize_struct(n, len).map(W)
        }
        fn serialize_struct_variant(
            self,
            n: &'static str,
            i: u32,
            v: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStructVariant, S::Error> {
            self.0.serialize_struct_variant(n, i, v, len).map(W)
        }
        fn is_human_readable(&self) -> bool {
            self.0.is_human_readable()
        }
    }

    macro_rules! compound {
        ($tr:ident, $m:ident $(, $k:ty)?) => {
            impl<S: ser::$tr> ser::$tr for W<S> {
                type Ok = S::Ok;
                type Error = S::Error;
                fn $m<T: ?Sized + Serialize>(&mut self, $(k: $k,)? v: &T) -> Result<(), S::Error> {
                    self.0.$m($(k as $k,)? &Wide(v))
                }
                fn end(self) -> Result<S::Ok, S::Error> {
                    self.0.end()
                }
            }
        };
    }
    compound!(SerializeSeq, serialize_element);
    compound!(SerializeTuple, serialize_element);
    compound!(SerializeTupleStruct, serialize_field);
    compound!(SerializeTupleVariant, serialize_field);
    compound!(SerializeStruct, serialize_field, &'static str);
    compound!(SerializeStructVariant, serialize_field, &'static str);

    impl<S: ser::SerializeMap> ser::SerializeMap for W<S> {
        type Ok = S::Ok;
        type Error = S::Error;
        fn serialize_key<T: ?Sized + Serialize>(&mut self, k: &T) -> Result<(), S::Error> {
            self.0.serialize_key(&Wide(k))
        }
        fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), S::Error> {
            self.0.serialize_value(&Wide(v))
        }
        fn end(self) -> Result<S::Ok, S::Error> {
            self.0.end()
        }
    }
}

/// Validate the supported OCSF classes without integer narrowing or fallback.
fn validate_standard(v: &Value) -> Result<(), ContractError> {
    let m = v.get("metadata").ok_or(ContractError("missing metadata"))?;
    if string(m, "version")? != OCSF_VERSION {
        return Err(ContractError("unsupported OCSF version"));
    }
    if !m.get("product").is_some_and(Value::is_object) {
        return Err(ContractError("invalid product"));
    }
    string(m, "uid")?;
    let time = v
        .get("time")
        .and_then(Value::as_i64)
        .ok_or(ContractError("invalid OCSF time"))?;
    if DateTime::<Utc>::from_timestamp_millis(time).is_none() {
        return Err(ContractError("out of range OCSF time"));
    }
    let cid = v
        .get("class_uid")
        .and_then(Value::as_u64)
        .ok_or(ContractError("invalid class_uid"))?;
    let aid = v
        .get("activity_id")
        .and_then(Value::as_u64)
        .ok_or(ContractError("invalid activity_id"))?;
    let max = match cid {
        0 => 0,
        1007 => 5,
        1001 => 14,
        4001 => 7,
        4003 => 6,
        3002 => 7,
        2004 => 3,
        5001 => 2,
        7001 => 6,
        _ => return Err(ContractError("unsupported OCSF class")),
    };
    if !((aid == 0 || aid == 99 || (aid >= 1 && aid <= max))
        && (cid != 4003 || [0, 1, 2, 6, 99].contains(&aid)))
    {
        return Err(ContractError("invalid class activity"));
    }
    if aid == 99 {
        string(v, "activity_name")?;
    }
    if v.get("category_uid").and_then(Value::as_u64) != Some(cid / 1000)
        || v.get("type_uid").and_then(Value::as_u64) != Some(cid * 100 + aid)
    {
        return Err(ContractError("inconsistent classification"));
    }
    if !matches!(
        v.get("severity_id").and_then(Value::as_u64),
        Some(0..=6 | 99)
    ) {
        return Err(ContractError("invalid severity_id"));
    }
    for key in match cid {
        1007 => &["device", "actor", "process"][..],
        1001 => &["device", "actor", "file"][..],
        3002 => &["user"][..],
        2004 => &["finding_info"][..],
        5001 => &["device"][..],
        _ => &[][..],
    } {
        if !v.get(*key).is_some_and(Value::is_object) {
            return Err(ContractError("missing class object"));
        }
    }
    if let Some(d) = v.get("device") {
        if d.get("type_id").and_then(Value::as_u64).is_none() {
            return Err(ContractError("missing device type_id"));
        }
    }
    if cid == 1001 {
        let f = &v["file"];
        string(f, "name")?;
        if f.get("type_id").and_then(Value::as_u64).is_none() {
            return Err(ContractError("missing file type_id"));
        }
    }
    if cid == 2004 {
        string(&v["finding_info"], "uid")?;
    }
    if cid == 7001 {
        string(v, "command_uid")?;
    }
    if matches!(cid, 4001 | 4003)
        && v.get("src_endpoint").is_none()
        && v.get("dst_endpoint").is_none()
    {
        return Err(ContractError("missing network endpoint"));
    }
    if cid == 3002 && v.get("service").is_none() && v.get("dst_endpoint").is_none() {
        return Err(ContractError("missing authentication target"));
    }
    for path in [
        "/process",
        "/process/parent_process",
        "/actor/process",
        "/actor/process/parent_process",
    ] {
        if let Some(p) = v.pointer(path) {
            if !p.is_object()
                || !["pid", "uid", "cpid"]
                    .iter()
                    .any(|k| p.get(*k).is_some_and(|v| !v.is_null()))
            {
                return Err(ContractError("missing process identity"));
            }
        }
    }
    if let Some(a) = v.get("actor") {
        if !a.is_object()
            || ![
                "process",
                "user",
                "iam_role",
                "session",
                "app",
                "invoked_by",
                "idp",
            ]
            .iter()
            .any(|k| a.get(*k).is_some_and(|v| !v.is_null()))
        {
            return Err(ContractError("missing actor identity"));
        }
    }
    for path in ["/user", "/actor/user", "/process/user"] {
        if let Some(u) = v.pointer(path) {
            if !u.is_object()
                || !["account", "name", "uid"].iter().any(|k| {
                    u.get(*k)
                        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                })
            {
                return Err(ContractError("missing user identity"));
            }
        }
    }
    for ep in ["src_endpoint", "dst_endpoint"] {
        if let Some(e) = v.get(ep) {
            if !e.is_object()
                || ![
                    "ip",
                    "uid",
                    "name",
                    "hostname",
                    "mac",
                    "domain",
                    "interface_uid",
                    "instance_uid",
                ]
                .iter()
                .any(|k| {
                    e.get(*k)
                        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                })
            {
                return Err(ContractError("missing endpoint identity"));
            }
        }
        if let Some(ip) = v.get(ep).and_then(|e| e.get("ip")) {
            if !ip
                .as_str()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
            {
                return Err(ContractError("invalid endpoint IP"));
            }
        }
        if let Some(port) = v.get(ep).and_then(|e| e.get("port")) {
            if !port.as_u64().is_some_and(|n| n <= 65535) {
                return Err(ContractError("invalid endpoint port"));
            }
        }
    }
    if let Some(query) = v.get("query") {
        string(query, "hostname")?;
    }
    for path in [
        "/process/pid",
        "/process/parent_process/pid",
        "/actor/process/pid",
        "/actor/process/parent_process/pid",
    ] {
        if let Some(pid) = v.pointer(path) {
            if !pid.as_u64().is_some_and(|n| n <= u32::MAX as u64) {
                return Err(ContractError("invalid process pid"));
            }
        }
    }
    Ok(())
}

pub fn validate(v: &Value) -> Result<(), ContractError> {
    validate_standard(v)?;
    if let Some(ext) = v.pointer("/unmapped/trapd") {
        if ext.get("schema_version").and_then(Value::as_u64) != Some(1) {
            return Err(ContractError("unsupported TRAPD extension"));
        }
        let legacy = legacy_from_extension(v, ext)?;
        let mapped = to_ocsf(&legacy)?;
        for key in [
            "class_uid",
            "activity_id",
            "severity_id",
            "time",
            "process",
            "actor",
            "file",
            "user",
            "finding_info",
            "command_uid",
            "status_id",
            "src_endpoint",
            "dst_endpoint",
            "connection_info",
            "query",
            "answers",
        ] {
            if v.get(key) != mapped.get(key) {
                return Err(ContractError("OCSF fields contradict source evidence"));
            }
        }
    }
    Ok(())
}
fn legacy_from_extension(v: &Value, ext: &Value) -> Result<Value, ContractError> {
    let device = v
        .get("device")
        .ok_or(ContractError("missing agent device"))?;
    let mut legacy = json!({"event_id":string(&v["metadata"],"uid")?,"agent_id":string(device,"uid")?,"hostname":string(device,"hostname")?,"timestamp":string(ext,"timestamp")?,"class":string(ext,"class")?,"action":string(ext,"action")?,"severity":string(ext,"severity")?,"data":ext.get("data").filter(|d|d.is_object()).ok_or(ContractError("invalid extension data"))?});
    if let Some(origin) = ext.get("origin") {
        legacy["origin"] = origin.clone();
    }
    if let Some(mark) = ext.get("validation").filter(|m| m.is_object()) {
        legacy["validation"] = mark.clone();
    }
    if let Some(epoch) = ext.get("membership_epoch").filter(|e| !e.is_null()) {
        legacy["membership_epoch"] = epoch.clone();
    }
    Ok(legacy)
}

/// Legacy analytics projection. The original OCSF remains the stored payload.
pub fn from_ocsf(v: &Value) -> Result<Value, ContractError> {
    validate(v)?;
    let uid = string(&v["metadata"], "uid")?;
    uuid::Uuid::parse_str(uid)
        .map_err(|_| ContractError("agent contract requires UUID metadata.uid"))?;
    if let Some(ext) = v.pointer("/unmapped/trapd") {
        return legacy_from_extension(v, ext);
    }
    let device = v
        .get("device")
        .ok_or(ContractError("missing agent device"))?;
    let cid = v["class_uid"]
        .as_u64()
        .ok_or(ContractError("invalid class"))?;
    let aid = v["activity_id"]
        .as_u64()
        .ok_or(ContractError("invalid activity"))?;
    let (class, action) = match (cid, aid) {
        (1007, 1) => ("process", "create"),
        (1007, 2) => ("process", "terminate"),
        (1001, 1) => ("filesystem", "create"),
        (1001, 2 | 14) => ("filesystem", "open"),
        (1001, 3) => ("filesystem", "modify"),
        (1001, 4) => ("filesystem", "delete"),
        (4001, 1 | 2 | 6) => ("network", "connection"),
        (4003, 1) => ("network", "dns_query"),
        (4003, 2) => ("network", "dns_response"),
        (3002, 1) => (
            "user",
            if v.get("status_id").and_then(Value::as_u64) == Some(2) {
                "logon_failed"
            } else {
                "logon"
            },
        ),
        (3002, 2) => ("user", "session_close"),
        (2004, 1) => ("detection", "detected"),
        _ => ("ocsf", "other"),
    };
    let mut data = json!({});
    match cid {
        1007 => {
            let p = &v["process"];
            copy(&mut data, "pid", p, &["pid"]);
            copy(&mut data, "name", p, &["name"]);
            copy(&mut data, "cmdline", p, &["cmd_line"]);
            copy(&mut data, "exe", &p["file"], &["path"]);
            copy(&mut data, "ppid", &v["actor"]["process"], &["pid"]);
        }
        1001 => {
            copy(&mut data, "path", &v["file"], &["path", "name"]);
        }
        4001 => {
            copy(&mut data, "src_addr", &v["src_endpoint"], &["ip"]);
            copy(&mut data, "src_port", &v["src_endpoint"], &["port"]);
            copy(&mut data, "dst_addr", &v["dst_endpoint"], &["ip"]);
            copy(&mut data, "dst_port", &v["dst_endpoint"], &["port"]);
            copy(
                &mut data,
                "protocol",
                &v["connection_info"],
                &["protocol_name"],
            );
            data["state"] = json!(if aid == 2 { "closed" } else { "open" });
        }
        4003 => {
            copy(&mut data, "qname", &v["query"], &["hostname"]);
            copy(&mut data, "qtype", &v["query"], &["type"]);
        }
        3002 => {
            copy(&mut data, "username", &v["user"], &["name"]);
        }
        // Generic third-party findings are stored but do not impersonate a
        // catalogued agent rule or drive response automation.
        2004 => {
            copy(
                &mut data,
                "description",
                &v["finding_info"],
                &["desc", "title"],
            );
        }
        _ => {}
    }
    let time = v["time"].as_i64().ok_or(ContractError("invalid time"))?;
    let timestamp = DateTime::<Utc>::from_timestamp_millis(time)
        .ok_or(ContractError("out of range time"))?
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    Ok(
        json!({"event_id":uid,"agent_id":string(device,"uid")?,"hostname":string(device,"hostname")?,"timestamp":timestamp,"class":class,"action":action,"severity":severity_name(v["severity_id"].as_u64().ok_or(ContractError("invalid severity"))?),"data":data}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn event(class: &str, action: &str, data: Value) -> Value {
        json!({"event_id":"a2522ab9-4f09-4c6f-93cb-61f91c716224","agent_id":"agent_test","hostname":"host","timestamp":"2026-10-09T12:00:00.123456Z","class":class,"action":action,"severity":"medium","data":data,"origin":{"boot_id":"boot","sequence_number":42,"monotonic_timestamp_ns":123456789},"membership_epoch":3})
    }
    #[test]
    fn typed_path_covers_every_class() {
        use crate::AgentEvent;
        let id = json!({"pid":10,"uid":0,"gid":0,"username":"root","comm":"gdb"});
        let with = |extra: Value| {
            let mut v = id.clone();
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        let dns = json!({"qname":"example.test","qtype":"A","resolved_ips":["192.0.2.9"],
            "server_addr":"192.0.2.53","client_addr":"x","transaction_id":7,"rcode":"NOERROR"});
        let prevention = |id: &str, ok: bool| json!({"kind":"ip","target":"192.0.2.9","success":ok,"reason":"r","command_id":id});
        let cases = [
            (
                "process",
                "ptrace",
                with(json!({"request":16,"target_pid":11})),
            ),
            (
                "process",
                "process_access",
                json!({"kind":"open_process","source_pid":10,"source_exe":"C:\\Temp\\a.exe",
                "source_user":"LAB\\alice","target_pid":11,"target_exe":"C:\\Windows\\System32\\lsass.exe",
                "granted_access":"0x1010","access_classes":["vm_read"],"repeats":0}),
            ),
            (
                "process",
                "process_access",
                json!({"kind":"remote_thread","source_pid":10,"target_pid":11,
                "access_classes":[],"target_tid":12,"repeats":3}),
            ),
            (
                "user",
                "logon",
                json!({"username":"alice","src_addr":"192.0.2.4","src_port":22,
                "auth_method":"publickey","success":true}),
            ),
            (
                "user",
                "logon_failed",
                json!({"username":"alice","src_addr":"not-an-ip","src_port":null,
                "auth_method":null,"success":false}),
            ),
            ("user", "session_close", json!({"username":""})),
            (
                "network",
                "dns_query",
                with(json!({"dst_addr":"192.0.2.53","dst_port":53})),
            ),
            ("network", "dns_response", dns.clone()),
            ("network", "dns_response", {
                let mut d = dns;
                d["qname"] = json!("");
                d["resolved_ips"] = json!([]);
                d
            }),
            (
                "system",
                "snapshot",
                json!({"os":"linux","kernel":"6","distro":"d","cpu_count":1,
                "cpu_usage_pct":1.0,"memory_total_mb":2,"memory_used_mb":1,"memory_free_mb":1,
                "uptime_secs":4,"load_avg":[0.0,0.0,0.0]}),
            ),
            ("prevention", "ip_blocked", prevention("c-1", true)),
            ("prevention", "policy_updated", prevention("c-2", false)),
            (
                "kernel",
                "module_load",
                with(json!({"name":"evil","taints":0})),
            ),
        ];
        for (class, action, data) in cases {
            let src = event(class, action, data);
            let event: AgentEvent =
                serde_json::from_value(src.clone()).unwrap_or_else(|e| panic!("{src}: {e}"));
            FELL_BACK.set(false);
            let encoded = encode_event(&event);
            let expected = to_ocsf_owned(serde_json::to_value(&event).unwrap());
            match expected {
                Ok(expected) => {
                    assert!(!FELL_BACK.get(), "{class}/{action} left the typed path");
                    let doc = serde_json::from_slice::<Value>(&encoded.unwrap()).unwrap();
                    assert_eq!(doc, expected, "{src}");
                }
                // Only an empty DNS query name: `build` declines, `convert` reports.
                Err(e) => assert_eq!(encoded, Err(e), "{src}"),
            }
        }
        // Header strings are checked as `prepare` checks them.
        for key in ["agent_id", "hostname"] {
            let mut src = event("user", "logon", json!({"username":"a","success":true}));
            src[key] = json!("");
            let event: AgentEvent = serde_json::from_value(src.clone()).unwrap();
            assert_eq!(
                encode_event(&event),
                Err(ContractError("missing or invalid string")),
                "{key}"
            );
            assert_eq!(
                to_ocsf(&src),
                Err(ContractError("missing or invalid string"))
            );
        }
    }

    #[test]
    fn registry_writer_identity_stays_in_the_extension_and_validates() {
        // A backend that pins an older revision of this crate re-maps the
        // event for validation. The writer fields must not reach a standard
        // OCSF attribute, or that comparison would reject the event.
        let src = event(
            "registry",
            "create",
            json!({"key_path":"HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                   "value_name":"x","category":"run_key","user_sid":"S-1-5-21-1",
                   "new_value":"calc.exe","pid":4242,"process_start_time":134000000000000000u64}),
        );
        let mapped = to_ocsf(&src).unwrap();
        assert_eq!(mapped["class_uid"], 0);
        assert!(mapped.get("process").is_none());
        assert!(mapped.get("actor").is_none());
        validate(&mapped).unwrap();
        assert_eq!(from_ocsf(&mapped).unwrap(), src);
    }
    #[test]
    fn opaque_detection_evidence_stays_lossless_and_numbers_do_not_wrap() {
        let src = event(
            "detection",
            "detected",
            json!({"rule_id":"fixture","evidence":{"pid":"unknown"}}),
        );
        assert_eq!(from_ocsf(&to_ocsf(&src).unwrap()).unwrap(), src);
        for data in [
            json!({"rule_id":"fixture","correlation":{"pid":4294967297u64}}),
            json!({"rule_id":"fixture","correlation":{"remote_port":65536}}),
            json!({"pid":42,"ppid":1,"uid":4294967296u64}),
        ] {
            assert!(to_ocsf(&event("detection", "detected", data)).is_err());
        }
    }
    #[test]
    fn sparse_evidence_uses_lossless_base_other() {
        for (class, action, data) in [
            ("process", "exec", json!({"pid":42})),
            ("filesystem", "open", json!({"path":"/tmp/file"})),
            ("filesystem", "open", json!({"pid":42,"path":""})),
            ("user", "logon", json!({"success":false})),
        ] {
            let src = event(class, action, data);
            let mapped = to_ocsf(&src).unwrap();
            assert_eq!(mapped["class_uid"], 0);
            assert_eq!(from_ocsf(&mapped).unwrap(), src);
        }
    }
    #[test]
    fn change_notification_maps_only_a_kernel_evidenced_writer_as_actor() {
        let writer = json!({"pid":4242,"uid":0,"gid":0,"username":"root","comm":"crontab","exe":"/usr/bin/crontab","ancestors":[]});
        let notification = |extra: Value| {
            let mut d = json!({"path":"/var/spool/cron/crontabs/root","operation":"created","source":"realtime","integrity":"not_checked"});
            for (k, v) in extra.as_object().unwrap() {
                d[k] = v.clone();
            }
            event("filesystem", "create", d)
        };

        let src = notification(json!({"actor":writer,"actor_evidence":"kernel"}));
        let dst = to_ocsf(&src).unwrap();
        assert_eq!(dst["class_uid"], 1001);
        assert_eq!(dst["activity_id"], 1);
        assert_eq!(dst["actor"]["process"]["pid"], 4242);
        assert_eq!(dst["actor"]["process"]["name"], "crontab");
        assert_eq!(dst["actor"]["process"]["file"]["path"], "/usr/bin/crontab");
        assert_eq!(dst["actor"]["user"]["name"], "root");
        assert_eq!(dst["file"]["path"], "/var/spool/cron/crontabs/root");
        assert_eq!(from_ocsf(&dst).unwrap(), src);

        // An inferred writer, a writer of unknown provenance and no writer
        // never become an OCSF actor.
        for extra in [
            json!({"actor":writer,"actor_evidence":"command_line"}),
            json!({"actor":writer}),
            json!({}),
            json!({"actor":{"pid":null,"comm":""},"actor_evidence":"kernel"}),
        ] {
            let src = notification(extra);
            let dst = to_ocsf(&src).unwrap();
            assert_eq!(dst["class_uid"], 0, "{src}");
            assert_eq!(from_ocsf(&dst).unwrap(), src);
        }
    }
    #[test]
    fn rejects_invalid_nested_identity_and_addresses() {
        let valid = to_ocsf(&event("process", "exec", json!({"pid":42,"ppid":1}))).unwrap();
        for process in [json!({}), json!({"pid":4294967296u64})] {
            let mut bad = valid.clone();
            bad["actor"]["process"] = process;
            assert!(validate(&bad).is_err());
        }
        let valid = to_ocsf(&event(
            "network",
            "dns_response",
            json!({"qname":"example.org","server_addr":"192.0.2.1"}),
        ))
        .unwrap();
        for endpoint in [
            json!({}),
            json!({"ip":""}),
            json!({"ip":"invalid"}),
            json!({"ip":"192.0.2.1","port":65536}),
        ] {
            let mut bad = valid.clone();
            bad["dst_endpoint"] = endpoint;
            assert!(validate(&bad).is_err());
        }
    }
    #[test]
    fn collected_snapshots_and_unknown_network_direction_are_explicit() {
        let snapshot = to_ocsf(&event("system", "snapshot", json!({"os":"Linux"}))).unwrap();
        assert_eq!(snapshot["activity_id"], 2);
        let connection=to_ocsf(&event("network","connection",json!({"protocol":"tcp","src_addr":"127.0.0.1","dst_addr":"127.0.0.2","src_port":1000,"dst_port":443}))).unwrap();
        assert_eq!(connection["connection_info"]["direction_id"], 0);
    }
    #[test]
    fn process_identity_and_evidence_roundtrip() {
        let src = event(
            "process",
            "exec",
            json!({"pid":123,"ppid":1,"exe":"/bin/sh","cmdline":"sh -c id","uid":1000}),
        );
        let dst = to_ocsf(&src).unwrap();
        assert_eq!(dst["metadata"]["uid"], src["event_id"]);
        assert_eq!(dst["time"], 1791547200123i64);
        assert_eq!(dst["class_uid"], 1007);
        assert_eq!(dst["type_uid"], 100701);
        assert_eq!(dst["process"]["pid"], 123);
        assert_eq!(from_ocsf(&dst).unwrap(), src);
    }
    #[test]
    fn activities_are_class_specific() {
        let file = to_ocsf(&event(
            "filesystem",
            "delete",
            json!({"path":"/tmp/a","pid":42}),
        ))
        .unwrap();
        assert_eq!(file["class_uid"], 1001);
        assert_eq!(file["activity_id"], 4);
        let proc = to_ocsf(&event("process", "terminate", json!({"pid":42}))).unwrap();
        assert_eq!(proc["activity_id"], 2);
    }
    #[test]
    fn rejects_inconsistent_standard_and_extension() {
        let mut dst = to_ocsf(&event("process", "exec", json!({"pid":42}))).unwrap();
        dst["device"]["uid"] = json!("agent_other");
        assert_eq!(from_ocsf(&dst).unwrap()["agent_id"], "agent_other");
        dst["class_uid"] = json!(1001);
        assert!(validate(&dst).is_err());
    }
    #[test]
    fn rejects_bad_numbers_version_and_time() {
        let dst = to_ocsf(&event("process", "exec", json!({"pid":42}))).unwrap();
        for (key, value) in [
            ("class_uid", json!(655361007u64)),
            ("severity_id", json!(256)),
            ("activity_id", json!(256)),
            ("type_uid", json!(100702)),
            ("time", json!("bad")),
        ] {
            let mut bad = dst.clone();
            bad[key] = value;
            assert!(validate(&bad).is_err(), "{key}");
        }
        let mut bad = dst;
        bad["metadata"]["version"] = json!("0.1.0");
        assert!(validate(&bad).is_err());
    }
    #[test]
    fn unknown_trapd_action_uses_base_event_other() {
        let src = event("system", "ebpf_drops", json!({"lost":5}));
        let dst = to_ocsf(&src).unwrap();
        assert_eq!(dst["class_uid"], 0);
        assert_eq!(dst["activity_id"], 99);
        assert_eq!(from_ocsf(&dst).unwrap(), src);
    }
    #[test]
    fn required_objects_and_class_dependent_fields() {
        for (class, action, data, key) in [
            (
                "filesystem",
                "open",
                json!({"path":"/etc/passwd","pid":42}),
                "file",
            ),
            (
                "detection",
                "detected",
                json!({"rule_id":"rule","description":"test"}),
                "finding_info",
            ),
            ("user", "logon", json!({"username":"alice"}), "user"),
        ] {
            let mut dst = to_ocsf(&event(class, action, data)).unwrap();
            assert!(validate(&dst).is_ok());
            dst.as_object_mut().unwrap().remove(key);
            assert!(validate(&dst).is_err(), "{key}");
        }
    }
    #[test]
    fn preserves_extensions_without_inventing_outcomes() {
        let dst = to_ocsf(&event(
            "process",
            "exec",
            json!({"pid":42,"enrichment_errors":{"cmdline":"process_exited"}}),
        ))
        .unwrap();
        assert!(dst.get("status_id").is_none());
        assert_eq!(
            dst["unmapped"]["trapd"]["data"]["enrichment_errors"]["cmdline"],
            "process_exited"
        );
    }
}

#[cfg(test)]
mod sha256_tests {
    use super::normalize_sha256;

    #[test]
    fn prefixed_windows_digest_is_accepted() {
        let hex = "AB".repeat(32);
        assert_eq!(
            normalize_sha256(&format!("sha256:{hex}")),
            Some("ab".repeat(32))
        );
        assert_eq!(normalize_sha256(&hex), Some("ab".repeat(32)));
        assert_eq!(normalize_sha256("sha256:xyz"), None);
        assert_eq!(normalize_sha256(&"a".repeat(63)), None);
    }
}
