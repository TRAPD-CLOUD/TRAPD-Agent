//! OS response primitives of the TRAPD agent: process control by observed
//! generation, file quarantine, firewall / isolation backends and the pure
//! decision which detector class may act locally.
//!
//! Everything here acts on explicit parameters. The crate never reads the agent
//! configuration, never emits audit events and never decides *whether* an
//! action is authorised; the agent's prevention engine does that and calls in.

pub mod firewall;
pub mod isolation_state;
#[cfg(target_os = "linux")]
mod linuxpin;
pub mod local_prevention;
pub mod network;
pub mod process;
pub mod quarantine;
pub mod response;
pub mod rtr;
#[cfg(windows)]
pub mod winfirewall;
pub mod winguard;
pub mod winmem;
#[cfg(windows)]
pub mod winproc;
#[cfg(windows)]
mod winquarantine;
