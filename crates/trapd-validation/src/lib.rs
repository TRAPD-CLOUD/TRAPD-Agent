//! Detection validation ("Proven Coverage"): the compiled-in scenario catalog,
//! the deterministic variant choice and the run report wire format.
//!
//! Shared by the agent (which runs scenarios) and the backend (which seeds its
//! scenario table from the same catalog and parses run reports). No I/O.

pub mod catalog;
pub mod report;
pub mod variant;

pub use catalog::{catalog, scenario, Catalog, Method, Platform, Scenario, Step, Variant};
pub use report::{
    EventFates, ExecStatus, RunFinish, RunMessage, RunStart, ScenarioResult, SensorView,
    StepRecord, Trigger,
};

/// Marker key shared by agent and backend: the field name on `AgentEvent`.
pub const MARK_FIELD: &str = "validation";
