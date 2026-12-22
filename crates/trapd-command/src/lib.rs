//! Signed response commands and IoC policy of the TRAPD agent: the command
//! envelope and payloads, Ed25519 verification, the nonce/replay store and the
//! IoC policy model with its matching.
//!
//! Pure verification and data model: no async runtime and no OS action code.

pub mod commands;
pub mod ioc_authorization;
pub mod policy;
pub mod trust;
