//! The protected trust record of one endpoint and the only code that changes
//! it (B-0041 D3-D6, wire contract `policy-trust-wire-contract.md`).
//!
//! * [`record`]: the record itself and its on-disk form,
//! * [`store`]: loading, migration and the atomic commit,
//! * [`control_keys`]: the control keys the installation root delegated,
//! * [`time`]: the trusted lower bound and its freshness,
//! * [`service`]: the decisions; every request is verified again from the
//!   pinned keys and committed before it is confirmed,
//! * [`protocol`]: what the agent asks and what it gets back.
//!
//! Platform neutral. On Linux [`service::TrustService`] runs in the privileged
//! helper and the agent reaches it over a socket; on Windows, where the agent
//! is SYSTEM and nothing below it could protect the file, it runs in process
//! (switched off there until verified, see `agent/src/trust`).

pub mod control_keys;
pub mod protocol;
pub mod record;
pub mod service;
pub mod store;
pub mod time;

#[cfg(test)]
mod tests;
