//! Active prevention / response subsystem — the "EDR" half of TRAPD.
//!
//! Where the collectors and self-protection modules are read-only telemetry,
//! this module *takes action*: kills processes, quarantines files, sets
//! firewall rules and isolates the host from the network.  Every action is
//!
//!   1. authorised — either by a locally-loaded IoC rule (boot config) or by
//!      a signed command from the backend (Ed25519 signature verified against
//!      `/etc/trapd/command_signing.pub`),
//!   2. audited    — emitted as an `EventClass::Prevention` event into the
//!      regular telemetry pipeline so the backend has a tamper-evident record,
//!   3. reversible — every quarantine has a `restore`, every isolation has a
//!      `deisolate`, every IP block has an `ip_unblock`.
//!
//! See `engine.rs` for the orchestration loop.

// `commands` (signed-envelope verification) and `policy` (IoC rule model) are
// platform-neutral: the signed-config channel reuses them on every OS.
pub use trapd_command::{commands, ioc_authorization, policy};

pub mod audit;
pub mod command_puller;
pub mod engine;
pub mod image;
pub mod ioc_blocks;
pub mod lsm_loader;
pub mod process;
pub mod result_outbox;
pub mod result_reporter;
pub mod rtr;
pub mod runtime;
pub mod software;
pub mod usernotify;
mod withheld;

// OS response primitives (process control, quarantine, firewall backends,
// isolation state, pure local prevention decisions) live in `trapd-response`.
// They are re-exported so call sites keep their `prevention::<module>` paths.
pub use trapd_response::{
    firewall, isolation_state, local_prevention, network, quarantine, response,
};
#[cfg(windows)]
pub use trapd_response::{winfirewall, winproc};

use std::path::PathBuf;

// Prevention paths derive from the shared, $HOME-independent layout in
// [`crate::paths`], so they honour TRAPD_STATE_DIR / TRAPD_CONFIG_DIR exactly
// like device_id, credentials and the FIM baseline.  Under systemd-as-root they
// resolve to /var/lib/trapd and /etc/trapd; in a non-root test run they follow
// the overrides, so quarantine and the command verifier work there too.

pub use trapd_response::quarantine::quarantine_dir;
/// Replay-protection store — JSON list of accepted command-nonces.
/// Durable outbox of command results awaiting backend acknowledgement.
pub fn command_result_outbox() -> PathBuf {
    crate::paths::state_dir().join("command_results.json")
}
pub fn nonce_store() -> PathBuf {
    crate::paths::state_dir().join("command_nonces.json")
}
/// Public key used to verify backend-issued response commands.
pub fn command_pubkey_path() -> PathBuf {
    crate::paths::config_dir().join("command_signing.pub")
}
/// Local boot-time IoC policy file (optional).
pub fn local_policy_path() -> PathBuf {
    crate::paths::config_dir().join("policy.json")
}

/// What the agent can prove about the current time. Nothing yet: the signed
/// time response (B-0041 D5) does not exist, so time-limited indicators only
/// monitor. The proof belongs here once the agent verifies one.
pub fn current_time_trust() -> ioc_authorization::TimeTrust {
    ioc_authorization::TimeTrust::Uncertain
}

/// Ensure the on-disk state hierarchy exists.  Best-effort; logs but never
/// fails the agent because prevention is opt-in.
pub fn ensure_state_dirs() {
    for path in [crate::paths::state_dir().to_path_buf(), quarantine_dir()] {
        if let Err(e) = std::fs::create_dir_all(&path) {
            tracing::warn!(path = %path.display(), error = %e, "cannot create prevention state dir");
        }
    }
}
