//! Platform foundation of the TRAPD agent: the filesystem layout and its
//! protection (`paths`), the process start-time stamp (`procstart`) and the
//! Windows ACL helpers (`winacl`).
//!
//! This crate must not depend on any agent module.

pub mod paths;
pub mod procstart;
#[cfg(windows)]
pub mod winacl;
