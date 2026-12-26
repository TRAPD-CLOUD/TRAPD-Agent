//! How to read the process identities this agent sends.
//!
//! An event names a process by `(origin.boot_id, pid, process_start_time)`.
//! What the start time counts and how far `boot_id` reaches is the same for
//! every event of a run, so it is stated once per beat instead of per event.
//! Every field is always present: a backend must not have to guess a unit from
//! an absent one.

use serde::Serialize;
use trapd_platform::procstart::{self, TimeNamespace};

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ProcessIdentity {
    /// Unit of every `process_start_time` and `parent_start_time`:
    /// `clock_ticks` since boot (Linux) or `filetime_100ns` (Windows creation
    /// FILETIME).
    start_time_unit: &'static str,
    /// Units per second; `null` when the system does not say.
    ticks_per_second: Option<u64>,
    /// `host_boot`, or `agent_process` when `boot_id` changes with every agent
    /// start (see [`trapd_schema::EventOrigin::boot_id_scope`]).
    boot_id_scope: &'static str,
    /// Linux time namespace of the agent: `host`; `offset` when start times
    /// read from `/proc` were converted back to host values; `unknown` when
    /// they could not be and are therefore missing from the events.
    /// `not_applicable` on other systems.
    time_namespace: &'static str,
}

impl ProcessIdentity {
    pub fn current() -> Self {
        Self::describe(
            cfg!(windows),
            procstart::start_time_units_per_second(),
            trapd_schema::runtime::runtime().boot_id_is_host_boot(),
            cfg!(target_os = "linux").then(procstart::time_namespace),
        )
    }

    pub(super) fn describe(
        windows: bool,
        ticks_per_second: Option<u64>,
        host_boot: bool,
        time_namespace: Option<TimeNamespace>,
    ) -> Self {
        Self {
            start_time_unit: if windows {
                "filetime_100ns"
            } else {
                "clock_ticks"
            },
            ticks_per_second,
            boot_id_scope: if host_boot {
                "host_boot"
            } else {
                trapd_schema::BOOT_SCOPE_AGENT_PROCESS
            },
            time_namespace: match time_namespace {
                Some(TimeNamespace::Host) => "host",
                Some(TimeNamespace::Offset(_)) => "offset",
                Some(TimeNamespace::Unknown) => "unknown",
                None => "not_applicable",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn both_systems_state_every_field() {
        let linux = ProcessIdentity::describe(false, Some(100), true, Some(TimeNamespace::Host));
        assert_eq!(
            serde_json::to_value(linux).unwrap(),
            json!({
                "start_time_unit": "clock_ticks",
                "ticks_per_second": 100,
                "boot_id_scope": "host_boot",
                "time_namespace": "host",
            })
        );
        let windows = ProcessIdentity::describe(true, Some(10_000_000), false, None);
        assert_eq!(
            serde_json::to_value(windows).unwrap(),
            json!({
                "start_time_unit": "filetime_100ns",
                "ticks_per_second": 10_000_000,
                "boot_id_scope": "agent_process",
                "time_namespace": "not_applicable",
            })
        );
    }

    #[test]
    fn what_could_not_be_determined_is_said_not_omitted() {
        let v = serde_json::to_value(ProcessIdentity::describe(
            false,
            None,
            false,
            Some(TimeNamespace::Unknown),
        ))
        .unwrap();
        assert_eq!(v["ticks_per_second"], serde_json::Value::Null);
        assert!(v.as_object().unwrap().contains_key("ticks_per_second"));
        assert_eq!(v["time_namespace"], "unknown");
        let shifted = ProcessIdentity::describe(false, None, true, Some(TimeNamespace::Offset(1)));
        assert_eq!(shifted.time_namespace, "offset");
    }

    #[test]
    fn an_offset_that_leaves_start_times_out_is_reported_as_unknown() {
        let own = Some("time:[4026532355]");
        let reported = |boottime: &str, hz| {
            let offsets = format!("monotonic 0 0\nboottime {boottime}\n");
            let ns =
                procstart::resolve_time_namespace(own, own, Some(&offsets), hz, |_| Some(true));
            ProcessIdentity::describe(false, hz, true, Some(ns)).time_namespace
        };
        assert_eq!(reported("5 0", Some(100)), "offset");
        assert_eq!(reported("5 5000000", Some(100)), "unknown");
        assert_eq!(reported("5 0", None), "unknown");
    }

    #[test]
    fn the_scope_agrees_with_what_the_events_carry() {
        let origin = trapd_schema::EventOrigin::new("test");
        let block = ProcessIdentity::current();
        assert_eq!(
            block.boot_id_scope == trapd_schema::BOOT_SCOPE_AGENT_PROCESS,
            origin.boot_id_scope.is_some()
        );
        assert!(block.ticks_per_second.is_some());
    }
}
