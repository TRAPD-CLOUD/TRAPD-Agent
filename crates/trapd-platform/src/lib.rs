//! Platform foundation of the TRAPD agent: the filesystem layout and its
//! protection (`paths`) and the Windows ACL helpers (`winacl`).
//!
//! This crate must not depend on any agent module.

pub mod paths;
#[cfg(windows)]
pub mod winacl;
