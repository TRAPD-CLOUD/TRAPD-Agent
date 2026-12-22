//! Explicit integration point for host clocks and enrichment instrumentation.
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, OnceLock,
};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
pub fn next_sequence() -> u64 {
    SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1
}
pub fn issued_sequences() -> u64 {
    SEQUENCE.load(Ordering::Relaxed)
}
/// Random id of this agent process, minted once. Scopes `next_sequence`: the
/// counter restarts with the process, while `boot_id` can outlive it (on Linux
/// it is the host boot), so `(boot_id, run_id, sequence_number)` names one event.
pub fn run_id() -> &'static str {
    static RUN_ID: OnceLock<String> = OnceLock::new();
    RUN_ID.get_or_init(|| uuid::Uuid::new_v4().to_string())
}
/// Reads the membership epoch of the policy held right now.
type EpochSource = fn() -> Option<u64>;
static EPOCH_SOURCE: OnceLock<EpochSource> = OnceLock::new();
/// Where new events take their `membership_epoch` from. The first call wins;
/// without one, events carry none.
pub fn set_epoch_source(source: EpochSource) {
    let _ = EPOCH_SOURCE.set(source);
}
pub fn membership_epoch() -> Option<u64> {
    EPOCH_SOURCE.get().and_then(|source| source())
}
pub trait Runtime: Send + Sync {
    fn boot_id(&self) -> String;
    /// Whether [`Self::boot_id`] identifies the host's boot. `false` means it
    /// was minted by this process and changes with every start.
    fn boot_id_is_host_boot(&self) -> bool;
    fn monotonic_ns(&self) -> u64;
    fn enrichment_failure(&self) {}
    fn enrichment_truncation(&self) {}
    fn enrichment_partial(&self) {}
    fn state_capacity_dropped(&self, _n: u64) {}
}
struct DefaultRuntime {
    boot_id: String,
    start: std::time::Instant,
}
impl Runtime for DefaultRuntime {
    fn boot_id(&self) -> String {
        self.boot_id.clone()
    }
    fn boot_id_is_host_boot(&self) -> bool {
        false
    }
    fn monotonic_ns(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
}
static RUNTIME: OnceLock<Arc<dyn Runtime>> = OnceLock::new();
/// Install host services before creating events. Installation never resets sequence numbers.
pub fn install(runtime: Arc<dyn Runtime>) -> Result<(), Arc<dyn Runtime>> {
    RUNTIME.set(runtime)
}
pub fn runtime() -> &'static dyn Runtime {
    RUNTIME
        .get_or_init(|| {
            Arc::new(DefaultRuntime {
                boot_id: uuid::Uuid::new_v4().to_string(),
                start: std::time::Instant::now(),
            })
        })
        .as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EventOrigin;
    #[test]
    fn sequences_are_strictly_increasing() {
        let a = next_sequence();
        let b = next_sequence();
        let c = next_sequence();
        assert!(a < b && b < c, "sequence must be strictly increasing");
    }

    #[test]
    fn sequences_are_unique_across_threads() {
        // Gap detection depends on the counter never handing out a duplicate.
        let handles: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..500).map(|_| next_sequence()).collect::<Vec<_>>()))
            .collect();
        let mut all: Vec<u64> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        let total = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), total, "sequence numbers must never repeat");
    }

    #[test]
    fn origin_carries_boot_sequence_and_clock() {
        let o = EventOrigin::new("ebpf_exec");
        assert_eq!(o.boot_id, crate::runtime::runtime().boot_id());
        assert!(o.sequence_number > 0);
        assert!(o.monotonic_timestamp_ns > 0);
        assert_eq!(o.source.as_deref(), Some("ebpf_exec"));
    }

    #[test]
    fn origin_carries_the_process_run_id() {
        let a = EventOrigin::new("ebpf_exec");
        let b = EventOrigin::unsourced();
        assert_eq!(a.run_id.as_deref(), Some(run_id()));
        assert_eq!(a.run_id, b.run_id, "one process, one run id");
        assert!(uuid::Uuid::parse_str(run_id()).is_ok());
    }

    #[test]
    fn origin_without_run_id_still_parses() {
        // Events journaled by an older agent carry no run id.
        let o: EventOrigin = serde_json::from_str(
            r#"{"boot_id":"b","sequence_number":1,"monotonic_timestamp_ns":2}"#,
        )
        .unwrap();
        assert_eq!(o.run_id, None);
        assert!(!serde_json::to_string(&o).unwrap().contains("run_id"));
    }

    #[test]
    fn a_boot_id_of_this_process_only_is_marked_as_such() {
        // The default runtime mints a random id per process.
        let o = EventOrigin::unsourced();
        assert_eq!(
            o.boot_id_scope.as_deref(),
            Some(crate::BOOT_SCOPE_AGENT_PROCESS)
        );
    }

    #[test]
    fn origin_round_trips_through_json() {
        let o = EventOrigin::new("proc_poll");
        let back: EventOrigin = serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
        assert_eq!(o, back);
    }
}
