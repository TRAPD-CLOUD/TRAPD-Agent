//! What the trust service needs from this host: pinned keys, identity, clocks
//! and the config format of this build.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
#[cfg(any(target_os = "linux", windows))]
use trapd_command::trust::{service::TrustService, store::LegacyFiles};
use trapd_command::trust::{
    service::{AuthenticConfig, Authority, Keys},
    time::Clock,
};

use crate::config::AgentConfig;
use crate::selfprotect::posture::clock;

pub struct HostClock;

impl Clock for HostClock {
    fn wall(&self) -> DateTime<Utc> {
        Utc::now()
    }
    fn boot_ms(&self) -> u64 {
        clock::monotonic_ms()
    }
    #[cfg(not(windows))]
    fn boot_id(&self) -> Option<String> {
        clock::boot_id()
    }
    /// Not the prefetcher's counter that `clock::boot_id` reads: it is
    /// undocumented and may be missing, and without an id no elapsed time counts.
    #[cfg(windows)]
    fn boot_id(&self) -> Option<String> {
        use crate::collectors::windows::registry::{volatile_id, Hive};
        volatile_id(Hive::LocalMachine, "SOFTWARE\\TRAPD\\Agent\\Boot", "Id")
    }
}

pub struct HostAuthority;

impl Authority for HostAuthority {
    fn keys(&self) -> Result<Keys> {
        let creds =
            crate::enrollment::load_persisted_blocking().context("this agent is not enrolled")?;
        let command_key = crate::prevention::command_pubkey_path();
        // Pins an offered root first: a backend sends a delegation only to an
        // agent that reports a pinned root.
        if let Err(e) = self.installation_root() {
            tracing::warn!(error = %e, "installation root unusable");
        }
        let built = crate::sigv2::build_from_pins(&creds.agent_id, &creds.project_id)?;
        Ok(Keys {
            v1: crate::prevention::commands::load_verifying_key(&command_key)?,
            v2: Some(built.verifier),
            control: built.control,
            agent_id: creds.agent_id.clone(),
        })
    }

    fn authenticate_config(
        &self,
        keys: &Keys,
        wire: &Value,
        now: DateTime<Utc>,
    ) -> std::result::Result<AuthenticConfig, String> {
        let wire: crate::config::WireConfig =
            serde_json::from_value(wire.clone()).map_err(|_| "malformed config".to_string())?;
        let opened = crate::config::open_wire(&keys.v1, keys.v2.as_deref(), &wire, now)?;
        let envelope = &opened.envelope;
        if envelope.agent_id != keys.agent_id {
            return Err("config addressed to another agent".into());
        }
        envelope.config.validate_tls_pins()?;
        Ok(AuthenticConfig {
            issued_at: envelope.issued_at,
            config: opened.raw_config,
            policy: opened.policy,
        })
    }

    fn normalize(&self, config: &Value) -> Option<Value> {
        serde_json::from_value::<AgentConfig>(config.clone())
            .and_then(serde_json::to_value)
            .ok()
    }

    #[cfg(target_os = "linux")]
    fn installation_root(&self) -> Result<Option<trapd_sig::RootSet>> {
        super::installation_root::pinned(
            &crate::update::trust_state::trust_state_dir(),
            &crate::update::release_key_dir(),
        )
    }
}

#[cfg(any(target_os = "linux", windows))]
pub type HostService = TrustService<HostAuthority, HostClock>;

/// Open the real trust record of this host for writing.
#[cfg(any(target_os = "linux", windows))]
pub fn open_service() -> Result<HostService> {
    let dir = crate::update::trust_state::trust_state_dir();
    // Any other account could not protect the directory, only lock itself out.
    #[cfg(windows)]
    anyhow::ensure!(
        crate::winacl::is_local_system(),
        "only the agent service can own the trust record"
    );
    crate::update::trust_state::TrustState::open().ensure_dir()?;
    #[cfg(target_os = "linux")]
    crate::paths::private_directory(&dir)?;
    #[cfg(windows)]
    crate::update::trust_state::verify_windows_trust_dir(&dir)?;
    TrustService::open(
        &dir,
        LegacyFiles::in_state_dir(crate::paths::state_dir()),
        HostAuthority,
        HostClock,
    )
}
