//! A trust service for tests of the agent: real signatures, files, commits and
//! (on Linux) the real socket protocol; only keys, identity and clock are
//! fixed. Installed per thread, so tests cannot affect each other.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use trapd_command::trust::control_keys;
use trapd_command::trust::protocol::{Request, Response};
use trapd_command::trust::service::{AuthenticConfig, Authority, Keys, TrustService};
use trapd_command::trust::store::LegacyFiles;
use trapd_command::trust::time::Clock;
use trapd_sig::policy_trust::content_sha256;
use trapd_sig::{
    CompositeSigner, Context, Ed25519Signer, Identity, MemoryEpochStore, Scope, TrustStore,
    Verifier, VerifierPolicy,
};

use super::{host, Reached};
use crate::config::AgentConfig;

pub const AGENT: &str = "agent_trust_host";
const PROJECT: &str = "proj-host";
const INST: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";
const TENANT: &str = "5c1d2e3f-1111-4222-8333-944455556666";

type Backend = Box<dyn FnMut(&Request) -> Result<Reached>>;

thread_local! {
    static BACKEND: RefCell<Option<Backend>> = const { RefCell::new(None) };
    static DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

pub(super) fn answer(request: &Request) -> Option<Result<Reached>> {
    BACKEND.with(|b| b.borrow_mut().as_mut().map(|f| f(request)))
}

/// Never the machine's own directory.
pub(super) fn trust_dir() -> PathBuf {
    DIR.with(|d| d.borrow().clone())
        .unwrap_or_else(|| PathBuf::from("/nonexistent/trapd-trust"))
}

pub fn key_bytes() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[1; 32])
        .verifying_key()
        .to_bytes()
}

pub fn verifier() -> Verifier {
    let mut trust = TrustStore::new();
    trust.insert(
        signer()
            .trusted_key([Context::Command, Context::Config, Context::Time], None)
            .unwrap(),
    );
    Verifier::new(
        trust,
        VerifierPolicy::production_default(),
        Identity {
            agent_id: AGENT.into(),
            project_id: Some(PROJECT.into()),
            ..Default::default()
        },
    )
}

fn signer() -> CompositeSigner {
    CompositeSigner::new(vec![Box::new(Ed25519Signer::from_seed(&[1; 32]))]).unwrap()
}

/// With the trust directory: the helper runs on a thread of its own.
pub struct TestAuthority(PathBuf);

impl Authority for TestAuthority {
    fn keys(&self) -> Result<Keys> {
        // As `HostAuthority`, with the directories of this host.
        let dir = &self.0;
        let root = self.installation_root()?;
        let stored = control_keys::load(dir, AGENT, root.as_ref());
        let mut built = crate::sigv2::build_with(
            AGENT,
            PROJECT,
            &dir.with_file_name("command_signing.pub"),
            &dir.with_file_name("release"),
            &crate::sigv2::EpochFiles {
                policy: Box::<MemoryEpochStore>::default(),
                control: Box::<MemoryEpochStore>::default(),
            },
            &stored,
        )?;
        built.control.root_key_ids = root.map(|r| r.key_ids().to_vec()).unwrap_or_default();
        Ok(Keys {
            agent_id: AGENT.into(),
            v1: ed25519_dalek::VerifyingKey::from_bytes(&key_bytes())?,
            v2: Some(built.verifier),
            control: built.control,
        })
    }
    fn installation_root(&self) -> Result<Option<trapd_sig::RootSet>> {
        #[cfg(target_os = "linux")]
        return super::installation_root::stored(&self.0);
        #[cfg(not(target_os = "linux"))]
        Ok(None)
    }
    fn authenticate_config(
        &self,
        keys: &Keys,
        wire: &Value,
        now: DateTime<Utc>,
    ) -> std::result::Result<AuthenticConfig, String> {
        host::HostAuthority.authenticate_config(keys, wire, now)
    }
    fn normalize(&self, config: &Value) -> Option<Value> {
        host::HostAuthority.normalize(config)
    }
}

/// The host clock plus an adjustable wall offset.
#[derive(Clone, Default)]
pub struct TestClock(pub Arc<AtomicI64>);

impl Clock for TestClock {
    fn wall(&self) -> DateTime<Utc> {
        Utc::now() + chrono::Duration::seconds(self.0.load(Ordering::SeqCst))
    }
    fn boot_ms(&self) -> u64 {
        host::HostClock.boot_ms()
    }
    fn boot_id(&self) -> Option<String> {
        Some("test-boot".into())
    }
}

pub type TestService = TrustService<TestAuthority, TestClock>;

/// A host with its own trust and state directory. Removed on drop, together
/// with the thread's service.
pub struct TestHost {
    pub root: PathBuf,
    pub clock: TestClock,
}

impl TestHost {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!("trapd-trust-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("trust")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        // As the package makes it. With a umask of 0002 the group could write
        // to it, and the agent refuses an installation root in such a place.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(root.join("trust"), mode).unwrap();
        }
        write_pubkey(&root);
        DIR.with(|d| *d.borrow_mut() = Some(root.join("trust")));
        Self {
            root,
            clock: TestClock::default(),
        }
    }
    pub fn trust(&self) -> PathBuf {
        self.root.join("trust")
    }
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }
    pub fn service(&self) -> TestService {
        // The record has one owner; the previous one goes first.
        BACKEND.with(|b| *b.borrow_mut() = None);
        let open = || {
            TrustService::open(
                &self.trust(),
                LegacyFiles::in_state_dir(&self.state()),
                TestAuthority(self.trust()),
                self.clock.clone(),
            )
        };
        // Another test between fork and exec may still hold the lock of a
        // service this one has just dropped.
        for _ in 0..200 {
            if let Ok(service) = open() {
                return service;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        open().unwrap()
    }
    /// The helper answers.
    pub fn up(&self) {
        let mut service = self.service();
        self.answer_with(move |r| Ok(Reached::Answer(Box::new(service.handle(r.clone())))));
    }
    /// Nobody listens.
    pub fn down(&self) {
        self.answer_with(|_| Ok(Reached::Absent));
    }
    /// The helper commits and dies before it answers.
    pub fn loses_answers(&self) {
        let mut service = self.service();
        self.answer_with(move |r| {
            let _: Response = service.handle(r.clone());
            anyhow::bail!("connection reset")
        });
    }
    pub(super) fn answer_with(&self, f: impl FnMut(&Request) -> Result<Reached> + 'static) {
        BACKEND.with(|b| *b.borrow_mut() = Some(Box::new(f)));
    }
}

impl Drop for TestHost {
    fn drop(&mut self) {
        BACKEND.with(|b| *b.borrow_mut() = None);
        DIR.with(|d| *d.borrow_mut() = None);
        super::KNOWN.with(|k| *k.write().unwrap() = None);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn write_pubkey(dir: &Path) -> PathBuf {
    let path = dir.join("command_signing.pub");
    std::fs::write(&path, key_bytes()).unwrap();
    path
}

fn sign(context: Context, issued: i64, expires: Option<i64>, payload: &Value) -> Value {
    let env = signer()
        .sign(
            context,
            Scope::agent(PROJECT, AGENT),
            issued,
            expires,
            payload,
        )
        .unwrap();
    serde_json::to_value(env).unwrap()
}

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap()
}

/// A signed config that polls every `poll_secs`; `revision` adds a statement.
pub fn config_wire(poll_secs: u64, revision: Option<u64>, epoch_request: Option<u64>) -> Value {
    config_wire_at(poll_secs, revision, epoch_request, 1)
}

pub fn config_wire_at(
    poll_secs: u64,
    revision: Option<u64>,
    epoch_request: Option<u64>,
    membership_epoch: u64,
) -> Value {
    let config = serde_json::to_value(AgentConfig {
        config_poll_interval_secs: poll_secs,
        ..Default::default()
    })
    .unwrap();
    let issued = Utc::now().timestamp();
    let mut payload = json!({"issued_at": at(issued), "agent_id": AGENT, "config": config});
    if let Some(epoch) = epoch_request {
        payload["sig_control_epoch"] = epoch.into();
    }
    if let Some(revision) = revision {
        payload["policy"] = json!({"v":1,"installation_id":INST,"tenant_id":TENANT,
            "agent_id":AGENT,"control_epoch":1,"revision":revision,"membership_epoch":membership_epoch,
            "trust_generation":1,"content_sha256":content_sha256(&config).unwrap()});
    }
    sign(Context::Config, issued, None, &payload)
}

pub fn signed_time(nonce: &str, server_time: i64) -> Value {
    sign(
        Context::Time,
        server_time,
        None,
        &json!({"v":1,"installation_id":INST,"agent_id":AGENT,"nonce":nonce,
                "server_time":server_time}),
    )
}

/// A signed command, bound to the statement of [`config_wire`] or not.
pub fn command_wire(payload: Value, bound: bool) -> (uuid::Uuid, Value) {
    let (id, issued) = (uuid::Uuid::new_v4(), Utc::now().timestamp());
    let mut command = json!({"command_id":id,"issued_at":at(issued),"expires_at":at(issued + 300),
        "agent_id":AGENT,"nonce":uuid::Uuid::new_v4(),"payload":payload});
    if bound {
        command["binding"] = json!({"v":1,"installation_id":INST,"control_epoch":1,
            "membership_epoch":1,"trust_generation":1});
    }
    (
        id,
        sign(Context::Command, issued, Some(issued + 300), &command),
    )
}
