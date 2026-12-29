//! Decision table, property, replay, crash and concurrency tests of the trust
//! record. The clock, the keys and the config check are fakes; signatures,
//! files and commits are real.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use trapd_sig::policy_trust::{content_sha256, PolicyStatement};
use trapd_sig::{
    CompositeSigner, Context, Ed25519Signer, Identity, MlDsaSigner, PartSigner, RootSet, Scope,
    SigAlg, SignedEnvelope, TrustStore, Verifier, VerifierPolicy,
};
use uuid::Uuid;

use super::control_keys::{self, ControlKeysReport, KeySource, Stored};
use super::protocol::*;
use super::record::*;
use super::service::*;
use super::store::{self, LegacyFiles};
use super::time::*;
use crate::commands::WireCommand;

const AGENT: &str = "agent_trust";
const PROJECT: &str = "proj-1";
const INST: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";
const TENANT: &str = "5c1d2e3f-1111-4222-8333-944455556666";
const T0: i64 = 1_767_225_600;

// ── Fakes ───────────────────────────────────────────────────────────────────

struct FakeTime {
    wall_ms: i64,
    boot_ms: u64,
    boot: u32,
}

#[derive(Clone)]
struct FakeClock(Arc<Mutex<FakeTime>>);

impl FakeClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(FakeTime {
            wall_ms: T0 * 1000,
            boot_ms: 50_000,
            boot: 1,
        })))
    }
    /// Time passes: both clocks move.
    fn pass(&self, secs: i64) {
        let mut t = self.0.lock().unwrap();
        t.wall_ms += secs * 1000;
        t.boot_ms += secs as u64 * 1000;
    }
    fn step_wall(&self, secs: i64) {
        self.0.lock().unwrap().wall_ms += secs * 1000;
    }
    fn reboot(&self, down_secs: i64) {
        let mut t = self.0.lock().unwrap();
        t.wall_ms += down_secs * 1000;
        t.boot_ms = 1000;
        t.boot += 1;
    }
}

impl Clock for FakeClock {
    fn wall(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.0.lock().unwrap().wall_ms).unwrap()
    }
    fn boot_ms(&self) -> u64 {
        self.0.lock().unwrap().boot_ms
    }
    fn boot_id(&self) -> Option<String> {
        Some(self.0.lock().unwrap().boot.to_string())
    }
}

fn signer(seed: u8, hybrid: bool) -> CompositeSigner {
    let mut parts: Vec<Box<dyn PartSigner>> = vec![Box::new(Ed25519Signer::from_seed(&[seed; 32]))];
    if hybrid {
        parts.push(Box::new(
            MlDsaSigner::from_seed(SigAlg::MlDsa65, &[seed; 32]).unwrap(),
        ));
    }
    CompositeSigner::new(parts).unwrap()
}

struct FakeHost {
    agent: String,
    root: Option<RootSet>,
    trust_dir: PathBuf,
}

impl Authority for FakeHost {
    fn keys(&self) -> anyhow::Result<Keys> {
        let pinned = signer(1, false)
            .trusted_key([Context::Command, Context::Config, Context::Time], None)
            .unwrap();
        let mut control = ControlKeysReport::default();
        // As the agent's own `sigv2` does it.
        let trusted = match control_keys::load(&self.trust_dir, &self.agent, self.root.as_ref()) {
            Stored::None => vec![pinned],
            Stored::Active(c) => {
                control.source = KeySource::Delegated;
                control.epoch = c.floor().epoch;
                c.verifying_keys()
            }
            Stored::Damaged { floor, .. } => {
                control.source = KeySource::Damaged;
                control.epoch = floor.map_or(0, |f| f.epoch);
                Vec::new()
            }
        };
        let mut trust = TrustStore::new();
        for key in trusted {
            control.key_ids.push(key.key_id().to_string());
            trust.insert(key);
        }
        Ok(Keys {
            control,
            agent_id: self.agent.clone(),
            v1: ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key(),
            v2: Some(Arc::new(Verifier::new(
                trust,
                VerifierPolicy::production_default(),
                Identity {
                    agent_id: self.agent.clone(),
                    project_id: Some(PROJECT.into()),
                    ..Default::default()
                },
            ))),
        })
    }
    fn authenticate_config(
        &self,
        keys: &Keys,
        wire: &Value,
        now: DateTime<Utc>,
    ) -> Result<AuthenticConfig, String> {
        let env: SignedEnvelope =
            serde_json::from_value(wire.clone()).map_err(|e| e.to_string())?;
        let v = keys
            .v2
            .as_ref()
            .unwrap()
            .verify(&env, Context::Config, now.timestamp())
            .map_err(|e| e.to_string())?;
        Ok(AuthenticConfig {
            issued_at: serde_json::from_value(v.payload["issued_at"].clone())
                .map_err(|e| e.to_string())?,
            config: v.payload["config"].clone(),
            policy: v.payload.get("policy").cloned(),
        })
    }
    fn normalize(&self, config: &Value) -> Option<Value> {
        Some(config.clone())
    }
    fn installation_root(&self) -> anyhow::Result<Option<RootSet>> {
        Ok(self.root.clone())
    }
}

type Service = TrustService<FakeHost, FakeClock>;

struct Host {
    root: PathBuf,
    clock: FakeClock,
    installation_root: Option<RootSet>,
}

impl Host {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("trapd-trust-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("trust")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        Self {
            root,
            clock: FakeClock::new(),
            installation_root: None,
        }
    }
    fn trust(&self) -> PathBuf {
        self.root.join("trust")
    }
    fn state(&self, name: &str) -> PathBuf {
        self.root.join("state").join(name)
    }
    fn open_as(&self, agent: &str) -> anyhow::Result<Service> {
        TrustService::open(
            &self.trust(),
            LegacyFiles::in_state_dir(&self.root.join("state")),
            FakeHost {
                agent: agent.into(),
                root: self.installation_root.clone(),
                trust_dir: self.trust(),
            },
            self.clock.clone(),
        )
    }
    /// Retries briefly: another test may be between fork and exec and still
    /// hold the lock of a service this one has just dropped.
    fn reopen_as(&self, agent: &str) -> Service {
        for _ in 0..200 {
            if let Ok(s) = self.open_as(agent) {
                return s;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.open_as(agent).unwrap()
    }
    fn open(&self) -> Service {
        self.reopen_as(AGENT)
    }
    fn stored(&self) -> TrustRecord {
        store::read(&self.trust(), AGENT).unwrap().unwrap()
    }
    fn now(&self) -> i64 {
        self.clock.wall().timestamp()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// ── Messages ────────────────────────────────────────────────────────────────

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap()
}

#[derive(Clone, Copy)]
struct Stmt {
    epoch: u64,
    rev: u64,
    member: u64,
    gen: u64,
    content: u64,
}

const S1: Stmt = Stmt {
    epoch: 1,
    rev: 7,
    member: 1,
    gen: 1,
    content: 1,
};

fn config_wire(issued: i64, config: &Value, policy: Option<Value>) -> Value {
    let mut p = json!({"issued_at": at(issued), "agent_id": AGENT, "config": config});
    if let Some(policy) = policy {
        p["policy"] = policy;
    }
    let env = signer(1, false)
        .sign(
            Context::Config,
            Scope::agent(PROJECT, AGENT),
            issued,
            None,
            &p,
        )
        .unwrap();
    serde_json::to_value(env).unwrap()
}

fn policy(s: Stmt) -> Value {
    json!({"v":1,"installation_id":INST,"tenant_id":TENANT,"agent_id":AGENT,
           "control_epoch":s.epoch,"revision":s.rev,"membership_epoch":s.member,
           "trust_generation":s.gen,
           "content_sha256":content_sha256(&json!({"c": s.content})).unwrap()})
}

fn stated(s: Stmt) -> Request {
    Request::Config {
        wire: config_wire(T0, &json!({"c": s.content}), Some(policy(s))),
    }
}

fn binding(s: Stmt) -> Value {
    json!({"v":1,"installation_id":INST,"control_epoch":s.epoch,
           "membership_epoch":s.member,"trust_generation":s.gen})
}

struct Cmd {
    id: Uuid,
    nonce: Uuid,
    issued: i64,
    ttl: i64,
    payload: Value,
    binding: Option<Value>,
}

impl Cmd {
    fn new(issued: i64, kind: &str, binding: Option<Value>) -> Self {
        let payload = match kind {
            "kill_pid" => json!({"kind":"kill_pid","pid":4242}),
            "isolate_network" => json!({"kind":kind,"allowlist_ips":[]}),
            "block_ip" => json!({"kind":kind,"ip":"192.0.2.1","ttl_secs":60}),
            "list_directory" => json!({"kind":kind,"path":"/etc"}),
            _ => json!({ "kind": kind }),
        };
        Self {
            id: Uuid::new_v4(),
            nonce: Uuid::new_v4(),
            issued,
            ttl: 300,
            payload,
            binding,
        }
    }
    fn wire(&self) -> WireCommand {
        self.wire_by(1)
    }
    fn wire_by(&self, seed: u8) -> WireCommand {
        let mut p = json!({"command_id":self.id,"issued_at":at(self.issued),
            "expires_at":at(self.issued + self.ttl),"agent_id":AGENT,"nonce":self.nonce,
            "payload":self.payload});
        if let Some(b) = &self.binding {
            p["binding"] = b.clone();
        }
        WireCommand::V2(
            signer(seed, false)
                .sign(
                    Context::Command,
                    Scope::agent(PROJECT, AGENT),
                    self.issued,
                    Some(self.issued + self.ttl),
                    &p,
                )
                .unwrap(),
        )
    }
    fn request(&self) -> Request {
        Request::Command {
            wire: Box::new(self.wire()),
            last_try: true,
        }
    }
}

fn config(s: &mut Service, r: Request) -> ConfigOutcome {
    match s.handle(r).answer {
        Answer::Config(o) => o,
        other => panic!("{other:?}"),
    }
}

fn command(s: &mut Service, r: Request) -> CommandOutcome {
    match s.handle(r).answer {
        Answer::Command(o) => o,
        other => panic!("{other:?}"),
    }
}

fn refused_config(o: ConfigOutcome) -> String {
    match o {
        ConfigOutcome::Refused { reason } => reason,
        other => panic!("{other:?}"),
    }
}

fn refusal(o: CommandOutcome) -> String {
    match o {
        CommandOutcome::Refused { reason, .. } => reason,
        other => panic!("{other:?}"),
    }
}

/// Looked up by action id alone: a fresh nonce matches no entry.
fn action_consumed(record: &TrustRecord, id: Uuid) -> bool {
    record.is_consumed(&Uuid::new_v4().simple().to_string(), Some(id))
}

fn runs(o: CommandOutcome) -> bool {
    matches!(o, CommandOutcome::Execute { .. })
}

fn nonce(s: &mut Service) -> Option<String> {
    match s.handle(Request::NewTimeNonce {}).answer {
        Answer::TimeNonce(n) => n,
        other => panic!("{other:?}"),
    }
}

fn signed_time(nonce: &str, server_time: i64) -> Value {
    let env = signer(1, false)
        .sign(
            Context::Time,
            Scope::agent(PROJECT, AGENT),
            server_time,
            None,
            &json!({"v":1,"installation_id":INST,"agent_id":AGENT,"nonce":nonce,"server_time":server_time}),
        )
        .unwrap();
    serde_json::to_value(env).unwrap()
}

fn sync_time(s: &mut Service, server_time: i64) -> Response {
    let n = nonce(s).unwrap();
    s.handle(Request::SignedTime {
        envelope: signed_time(&n, server_time),
    })
}

/// A service that accepted [`S1`].
fn strict(host: &Host) -> Service {
    let mut s = host.open();
    assert_eq!(config(&mut s, stated(S1)), ConfigOutcome::Accepted {});
    s
}

// ── Policy ──────────────────────────────────────────────────────────────────

#[test]
fn statements_are_committed_with_their_content_before_they_are_confirmed() {
    let host = Host::new();
    let mut s = strict(&host);
    let stored = host.stored();
    assert_eq!(stored.config(), Some(&json!({"c": 1})));
    assert_eq!(stored.counter, 1);
    assert_eq!(config(&mut s, stated(S1)), ConfigOutcome::AlreadyApplied {});
    assert_eq!(host.stored(), stored, "nothing changes on a repeat");
    // A wrong hash: tuple and content must belong together.
    let bad = Request::Config {
        wire: config_wire(T0, &json!({"c": 2}), Some(policy(Stmt { rev: 8, ..S1 }))),
    };
    assert_eq!(
        refused_config(config(&mut s, bad)),
        "policy_content_mismatch"
    );
    for (offer, want) in [
        (Stmt { rev: 6, ..S1 }, "policy_stale"),
        (
            Stmt {
                rev: 8,
                gen: 2,
                ..S1
            },
            "trust_generation_mismatch",
        ),
        (Stmt { content: 2, ..S1 }, "trust_conflict"),
    ] {
        assert_eq!(refused_config(config(&mut s, stated(offer))), want);
        assert_eq!(host.stored().accepted, stored.accepted);
    }
    // The conflict is reported until a newer statement resolves it.
    let report = s.handle(Request::Status {}).status.unwrap().report.unwrap();
    assert_eq!(report.conflict.unwrap().revision, 7);
    let next = Stmt {
        rev: 8,
        member: 2,
        ..S1
    };
    assert_eq!(config(&mut s, stated(next)), ConfigOutcome::Accepted {});
    assert_eq!(host.stored().conflict, None);
    assert_eq!(
        refused_config(config(&mut s, stated(Stmt { rev: 9, ..S1 }))),
        "membership_epoch_rollback"
    );
    // The state survives the helper.
    drop(s);
    let mut s = host.open();
    assert_eq!(refused_config(config(&mut s, stated(S1))), "policy_stale");
}

#[test]
fn after_a_statement_the_old_formats_are_no_downgrade_path() {
    let host = Host::new();
    let mut s = host.open();
    // Without one, configs are ordered by issue time as before.
    let old = |t: i64, c: u64| Request::Config {
        wire: config_wire(t, &json!({"c": c}), None),
    };
    assert_eq!(config(&mut s, old(T0, 5)), ConfigOutcome::Accepted {});
    assert_eq!(config(&mut s, old(T0, 5)), ConfigOutcome::AlreadyApplied {});
    assert!(refused_config(config(&mut s, old(T0, 6))).starts_with("stale config"));
    assert!(refused_config(config(&mut s, old(T0 - 1, 5))).starts_with("stale config"));
    // … and a binding has nothing to be compared with, valid or not.
    let foreign = Stmt {
        epoch: 9,
        member: 9,
        gen: 9,
        ..S1
    };
    for b in [None, Some(binding(foreign)), Some(json!("x"))] {
        assert!(runs(command(&mut s, Cmd::new(T0, "kill_pid", b).request())));
    }
    assert_eq!(nonce(&mut s), None, "no time is requested yet");

    assert_eq!(config(&mut s, stated(S1)), ConfigOutcome::Accepted {});
    assert_eq!(
        refused_config(config(&mut s, old(T0 + 60, 6))),
        "policy_statement_required"
    );
    let list = |b| Cmd::new(T0, "list_directory", b).request();
    assert!(runs(command(&mut s, list(Some(binding(S1))))));
    for (b, want) in [
        (None, "rejected_binding_missing"),
        (Some(json!("x")), "rejected_binding_invalid"),
        (
            Some(binding(Stmt { epoch: 2, ..S1 })),
            "rejected_epoch_mismatch",
        ),
        (
            Some(binding(Stmt { member: 2, ..S1 })),
            "rejected_epoch_mismatch",
        ),
        (
            Some(binding(Stmt { gen: 2, ..S1 })),
            "rejected_trust_generation",
        ),
    ] {
        assert_eq!(refusal(command(&mut s, list(b))), want);
    }
}

#[test]
fn a_command_refused_for_its_epoch_stays_refused_when_the_epoch_arrives() {
    let host = Host::new();
    let mut s = strict(&host);
    let next = Stmt {
        rev: 8,
        member: 2,
        ..S1
    };
    let early = Cmd::new(T0, "list_directory", Some(binding(next)));
    assert_eq!(
        refusal(command(&mut s, early.request())),
        "rejected_epoch_mismatch"
    );
    config(&mut s, stated(next));
    assert_eq!(
        refusal(command(&mut s, early.request())),
        "command or nonce already seen"
    );
}

#[test]
fn forged_foreign_and_replayed_commands_consume_nothing() {
    let host = Host::new();
    let mut s = strict(&host);
    let before = host.stored();
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    let forged = Request::Command {
        wire: Box::new(cmd.wire_by(9)),
        last_try: true,
    };
    refusal(command(&mut s, forged));
    refusal(command(
        &mut s,
        Cmd::new(T0 - 400, "list_directory", Some(binding(S1))).request(),
    ));
    assert_eq!(host.stored(), before);
    assert!(runs(command(&mut s, cmd.request())));
    // Same command, and another one that reuses only its nonce or its id.
    let mut same_nonce = Cmd::new(T0, "list_directory", Some(binding(S1)));
    same_nonce.nonce = cmd.nonce;
    let mut same_id = Cmd::new(T0, "list_directory", Some(binding(S1)));
    same_id.id = cmd.id;
    for replay in [&cmd, &same_nonce, &same_id] {
        assert_eq!(
            refusal(command(&mut s, replay.request())),
            "command or nonce already seen"
        );
    }
}

// ── Time ────────────────────────────────────────────────────────────────────

#[test]
fn destructive_commands_need_a_signed_time_newer_than_their_issue() {
    let host = Host::new();
    let mut s = strict(&host);
    for kind in ["kill_pid", "isolate_network", "block_ip"] {
        let cmd = Cmd::new(host.now(), kind, Some(binding(S1)));
        let first = Request::Command {
            wire: Box::new(cmd.wire()),
            last_try: false,
        };
        assert_eq!(command(&mut s, first), CommandOutcome::NeedsTime {});
        // Not consumed: a newer signed time makes it runnable.
        host.clock.pass(2);
        sync_time(&mut s, host.now());
        assert!(runs(command(&mut s, cmd.request())), "{kind}");

        // The final answer is final, also once time is certain.
        let cmd = Cmd::new(host.now(), kind, Some(binding(S1)));
        assert_eq!(
            refusal(command(&mut s, cmd.request())),
            "rejected_time_uncertain"
        );
        host.clock.pass(2);
        sync_time(&mut s, host.now());
        assert_eq!(
            refusal(command(&mut s, cmd.request())),
            "command or nonce already seen"
        );
    }
    // Lifting a restriction never waits for the time channel.
    host.clock.step_wall(-500);
    let release = Cmd::new(host.now() + 500, "deisolate_network", Some(binding(S1)));
    assert!(runs(command(&mut s, release.request())));
}

#[test]
fn ceilings_apply_only_after_a_statement() {
    let host = Host::new();
    let mut s = host.open();
    let mut long = Cmd::new(T0, "kill_pid", Some(binding(S1)));
    long.ttl = 901;
    assert!(runs(command(&mut s, long.request())));
    config(&mut s, stated(S1));
    host.clock.pass(2);
    sync_time(&mut s, host.now());
    let mut long = Cmd::new(T0, "kill_pid", Some(binding(S1)));
    long.ttl = 901;
    assert!(refusal(command(&mut s, long.request())).contains("exceeds 900s"));
    let mut long = Cmd::new(T0, "list_directory", Some(binding(S1)));
    long.ttl = 86_400;
    assert!(runs(command(&mut s, long.request())));
}

#[test]
fn a_time_response_counts_once_and_only_for_the_latest_request() {
    let host = Host::new();
    let mut s = strict(&host);
    let old = nonce(&mut s).unwrap();
    let new = nonce(&mut s).unwrap();
    assert!(old != new && new.len() == 32);
    let bound = |r: &Response| r.status.as_ref().unwrap().time.lower_bound;
    let r = s.handle(Request::SignedTime {
        envelope: signed_time(&old, T0 + 9999),
    });
    assert!(matches!(r.answer, Answer::Failed(_)) && bound(&r).is_none());
    // The failed answer spent the request.
    let r = s.handle(Request::SignedTime {
        envelope: signed_time(&new, T0),
    });
    assert!(matches!(r.answer, Answer::Failed(_)) && bound(&r).is_none());
    let n = nonce(&mut s).unwrap();
    let good = Request::SignedTime {
        envelope: signed_time(&n, T0),
    };
    let r = s.handle(good.clone());
    assert_eq!(bound(&r), Some(T0));
    assert!(matches!(s.handle(good).answer, Answer::Failed(_)), "replay");
}

#[test]
fn clock_changes_suspend_reboot_and_restore_never_extend_validity() {
    let host = Host::new();
    let mut s = strict(&host);
    sync_time(&mut s, T0);
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    // Suspend for an hour with the wall clock set back afterwards: the
    // monotonic clock counted it, the command is over.
    host.clock.pass(3600);
    host.clock.step_wall(-3600);
    assert!(refusal(command(&mut s, cmd.request())).contains("expired"));
    let st = s.handle(Request::Status {}).status.unwrap();
    assert_eq!(st.time.fresh_signed, None, "a jump makes time uncertain");
    assert!(st.time.lower_bound.unwrap() >= T0 + 3590);
    sync_time(&mut s, T0 + 3600);

    // Reboot with the wall clock reset to long ago: the stored bound stands.
    drop(s);
    host.clock.reboot(0);
    host.clock.step_wall(-86_400);
    let mut s = host.open();
    let st = s.handle(Request::Status {}).status.unwrap();
    assert_eq!(st.time.fresh_signed, None);
    assert!(st.time.lower_bound.unwrap() >= T0 + 3590);
    assert!(refusal(command(&mut s, cmd.request())).contains("expired"));
    let kill = Cmd::new(T0 + 3600, "kill_pid", Some(binding(S1)));
    assert_eq!(
        refusal(command(&mut s, kill.request())),
        "rejected_time_uncertain"
    );

    // A clock ahead is not adopted as an anchor.
    host.clock.step_wall(10 * 86_400);
    let st = s.handle(Request::Status {}).status.unwrap();
    assert!(st.time.lower_bound.unwrap() < T0 + 3700);
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Whatever happens to the host's clocks, the bound never passes the signer's
/// true time and, within what was ever signed, never goes down.
#[test]
fn the_bound_never_exceeds_true_time_and_never_falls_within_a_boot() {
    for seed in 1..400u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let clock = FakeClock::new();
        let mut truth_ms = T0 * 1000;
        let mut state = TimeState::default();
        let mut stored: Option<TimeAnchor> = None;
        let mut last = i64::MIN;
        for _ in 0..80 {
            match rng.below(6) {
                0 | 1 => {
                    // Real time passes; the monotonic clock may run 0.05 % fast.
                    let ms = rng.below(4_000_000);
                    truth_ms += ms as i64;
                    let mut t = clock.0.lock().unwrap();
                    t.wall_ms += ms as i64;
                    t.boot_ms += ms + ms / 2000;
                }
                2 => clock.step_wall(rng.below(2_000_000) as i64 - 1_000_000),
                3 => {
                    let down = rng.below(5000) as i64;
                    truth_ms += down * 1000;
                    clock.reboot(down);
                    state = TimeState::new(stored.clone());
                    last = stored.as_ref().map_or(i64::MIN, |a| a.server_time);
                }
                _ => {
                    // The response was signed up to 5 s before it arrives.
                    let signed = truth_ms / 1000 - rng.below(5) as i64;
                    let anchor = state.anchor_for(signed, &clock);
                    if TimeState::must_persist(stored.as_ref(), &anchor) {
                        stored = Some(anchor.clone());
                    }
                    state.adopt(anchor, signed, &clock);
                }
            }
            if let Some(bound) = state.view(&clock).lower_bound {
                assert!(bound * 1000 <= truth_ms, "seed {seed}");
                assert!(bound >= last, "seed {seed}");
                last = bound;
            }
        }
    }
}

/// A boot id that does not change with a reboot, or is missing, may only make
/// the bound too low: the monotonic clock restarts at zero.
#[test]
fn a_wrong_or_missing_boot_id_never_raises_the_bound() {
    struct Odd(Option<String>, u64);
    impl Clock for Odd {
        fn wall(&self) -> DateTime<Utc> {
            at(0)
        }
        fn boot_ms(&self) -> u64 {
            self.1
        }
        fn boot_id(&self) -> Option<String> {
            self.0.clone()
        }
    }
    for id in [Some("same".to_string()), None] {
        let anchor = TimeState::default().anchor_for(T0, &Odd(id.clone(), 5_000_000));
        // Up again for this long after the reboot, which took no time at all.
        for up_ms in [0, 4_999_999, 5_000_000, 9_000_000, 90_000_000u64] {
            let view = TimeState::new(Some(anchor.clone())).view(&Odd(id.clone(), up_ms));
            let bound = view.lower_bound.unwrap();
            assert!(
                (T0..=T0 + (up_ms / 1000) as i64).contains(&bound),
                "{up_ms}"
            );
            assert_eq!(view.fresh_signed, None);
        }
    }
}

// ── Monotonicity over arbitrary sequences ───────────────────────────────────

#[test]
fn no_sequence_lowers_tuple_epoch_generation_or_counter() {
    for seed in 1..6u64 {
        let host = Host::new();
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut s = host.open();
        let mut last: Option<TrustReport> = None;
        for _ in 0..60 {
            let offer = Stmt {
                epoch: 1 + rng.below(3),
                rev: 1 + rng.below(5),
                member: 1 + rng.below(3),
                gen: 1 + rng.below(2),
                content: rng.below(3),
            };
            match rng.below(5) {
                0..=2 => {
                    s.handle(stated(offer));
                }
                3 => {
                    s.handle(Cmd::new(T0, "list_directory", Some(binding(offer))).request());
                }
                _ => {
                    drop(s);
                    s = host.open();
                }
            }
            let now = s.handle(Request::Status {}).status.unwrap().report;
            if let (Some(a), Some(b)) = (&last, &now) {
                assert!((b.control_epoch, b.revision) >= (a.control_epoch, a.revision));
                assert!(b.membership_epoch >= a.membership_epoch);
                assert_eq!(b.trust_generation, a.trust_generation);
                assert!(b.counter >= a.counter);
            }
            assert!(last.is_none() || now.is_some());
            last = now;
        }
    }
}

// ── Migration, corruption and crashes ───────────────────────────────────────

fn write_legacy(host: &Host, nonce: Uuid, id: Uuid) {
    std::fs::write(
        host.state("config_issued_at.json"),
        serde_json::to_vec(&json!({"issued_at": at(T0), "config": {"c": 3}})).unwrap(),
    )
    .unwrap();
    std::fs::write(
        host.state("command_nonces.json"),
        serde_json::to_vec(
            &json!([{"command_id": id, "nonce": nonce, "expires_at": at(T0 + 300)}]),
        )
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn old_replay_files_are_copied_once_and_then_mean_nothing() {
    let host = Host::new();
    let cmd = Cmd::new(T0, "kill_pid", None);
    write_legacy(&host, cmd.nonce, cmd.id);
    let mut s = host.open();
    let stale = Request::Config {
        wire: config_wire(T0 - 1, &json!({"c": 4}), None),
    };
    refused_config(config(&mut s, stale.clone()));
    refusal(command(&mut s, cmd.request()));
    // Emptied, falsified, corrupted, removed; with and without a restart.
    for attack in [
        Some(&b"[]"[..]),
        Some(&b"{\"issued_at\":\"2001-01-01T00:00:00Z\"}"[..]),
        Some(&b"garbage"[..]),
        None,
    ] {
        for f in ["config_issued_at.json", "command_nonces.json"] {
            match attack {
                Some(b) => std::fs::write(host.state(f), b).unwrap(),
                None => std::fs::remove_file(host.state(f)).unwrap(),
            }
        }
        refused_config(config(&mut s, stale.clone()));
        refusal(command(&mut s, cmd.request()));
        drop(s);
        s = host.open();
        refused_config(config(&mut s, stale.clone()));
        refusal(command(&mut s, cmd.request()));
    }
}

#[test]
fn another_identity_gets_its_own_record_and_cannot_reset_the_first() {
    let host = Host::new();
    let mut s = strict(&host);
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    assert!(runs(command(&mut s, cmd.request())));
    drop(s);
    write_legacy(&host, Uuid::new_v4(), Uuid::new_v4());
    let mut other = host.reopen_as("agent_other");
    assert!(other
        .handle(Request::Status {})
        .status
        .unwrap()
        .report
        .is_none());
    assert_eq!(other.record().unwrap().legacy, None, "no second migration");
    drop(other);
    let mut s = host.open();
    refusal(command(&mut s, cmd.request()));
    assert_eq!(config(&mut s, stated(S1)), ConfigOutcome::AlreadyApplied {});
}

#[test]
fn a_damaged_record_or_old_file_fails_closed() {
    let cmd = Cmd::new(T0, "list_directory", None);
    let fails = |host: &Host| {
        let mut s = host.open();
        for r in [Request::Status {}, cmd.request(), stated(S1)] {
            let r = s.handle(r);
            assert!(matches!(r.answer, Answer::Failed(_)));
            assert_eq!(r.status, None);
        }
    };
    let host = Host::new();
    std::fs::write(host.state("command_nonces.json"), b"garbage").unwrap();
    fails(&host);
    assert_eq!(store::identities(&host.trust()).unwrap(), 0);

    let host = Host::new();
    drop(strict(&host));
    let path = store::record_path(&host.trust(), AGENT);
    let good = std::fs::read(&path).unwrap();
    let mut other: Value = serde_json::from_slice(&good).unwrap();
    other["accepted"]["content"] = json!({"c": 2});
    let mut unknown: Value = serde_json::from_slice(&good).unwrap();
    unknown["extra"] = json!(1);
    for bad in [
        Vec::new(),
        good[..good.len() / 2].to_vec(),
        b"{}".to_vec(),
        serde_json::to_vec(&other).unwrap(),
        serde_json::to_vec(&unknown).unwrap(),
    ] {
        std::fs::write(&path, &bad).unwrap();
        fails(&host);
        assert_eq!(std::fs::read(&path).unwrap(), bad, "never replaced");
    }
}

/// A command confirmed for execution whose completion was never reported.
#[test]
fn a_crash_after_consumption_is_reported_and_never_runs_again() {
    let host = Host::new();
    let mut s = strict(&host);
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    let done = Cmd::new(T0, "list_directory", Some(binding(S1)));
    assert!(runs(command(&mut s, cmd.request())));
    assert!(runs(command(&mut s, done.request())));
    s.handle(Request::Finish {
        command_id: done.id,
        interrupted: false,
    });
    drop(s);

    let mut s = host.open();
    let open = |s: &mut Service| match s.handle(Request::OpenCommands {}).answer {
        Answer::OpenCommands(o) => o,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        open(&mut s),
        vec![OpenCommand {
            command_id: cmd.id,
            action: "list_directory".into()
        }]
    );
    refusal(command(&mut s, cmd.request()));
    let end = Request::Finish {
        command_id: cmd.id,
        interrupted: true,
    };
    s.handle(end);
    assert!(open(&mut s).is_empty());
    let entry = |id| {
        let r = host.stored();
        r.consumed
            .iter()
            .find(|c| c.action_id == Some(id))
            .unwrap()
            .state
    };
    assert_eq!(entry(cmd.id), ConsumedState::Interrupted);
    assert_eq!(entry(done.id), ConsumedState::Finished);
    refusal(command(&mut s, cmd.request()));
}

/// The commit writes a temp file, syncs it, renames it and syncs the
/// directory. These are all states a crash can leave on disk.
#[test]
fn every_state_between_two_write_steps_is_a_consistent_record() {
    let host = Host::new();
    let mut s = strict(&host);
    let path = store::record_path(&host.trust(), AGENT);
    let old = std::fs::read(&path).unwrap();
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    assert!(runs(command(&mut s, cmd.request())));
    drop(s);
    let new = std::fs::read(&path).unwrap();
    let name = path.file_name().unwrap().to_str().unwrap().to_string();
    for cut in [0, 1, new.len() / 2, new.len()] {
        // Killed before the rename: the old record counts, the command was
        // not confirmed yet and may be consumed (once) afterwards.
        std::fs::write(&path, &old).unwrap();
        let tmp = host.trust().join(format!(".{name}.tmp.{}", Uuid::new_v4()));
        std::fs::write(&tmp, &new[..cut]).unwrap();
        let mut s = host.open();
        assert!(!tmp.exists(), "left-over temp files are removed");
        assert!(runs(command(&mut s, cmd.request())));
        refusal(command(&mut s, cmd.request()));
    }
    // Killed after the rename, before the confirmation: consumed, not run.
    std::fs::write(&path, &new).unwrap();
    refusal(command(&mut host.open(), cmd.request()));
}

#[test]
fn nothing_is_confirmed_when_the_commit_fails() {
    let host = Host::new();
    let mut s = strict(&host);
    let before = host.stored();
    let path = store::record_path(&host.trust(), AGENT);
    let saved = std::fs::read(&path).unwrap();
    // A directory in place of the record: the rename cannot succeed.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), b"").unwrap();
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    let next = Stmt {
        rev: 8,
        content: 2,
        ..S1
    };
    assert!(matches!(s.handle(cmd.request()).answer, Answer::Failed(_)));
    assert!(matches!(s.handle(stated(next)).answer, Answer::Failed(_)));
    assert_eq!(s.record(), Some(&before), "memory follows the disk");
    std::fs::remove_dir_all(&path).unwrap();
    std::fs::write(&path, saved).unwrap();
    assert!(runs(command(&mut s, cmd.request())));
}

/// How a replacement can fail on Windows: before anything changed (another
/// process has the record open without sharing deletion) or, for the caller,
/// after it (the error comes from the flush). Whatever the disk holds then, no
/// command is confirmed twice and nothing accepted is taken back.
#[test]
fn a_failing_replacement_is_never_a_confirmation_or_a_second_execution() {
    let host = Host::new();
    let mut s = strict(&host);
    let real = s.store.replace;
    let denied: store::Replace = |_, _| anyhow::bail!("sharing violation");
    let late: store::Replace = |path, bytes| {
        std::fs::write(path, bytes)?;
        anyhow::bail!("write-through failed")
    };
    for (n, (fault, on_disk)) in [(denied, false), (late, true)].into_iter().enumerate() {
        for restart in [false, true] {
            let counter = s.record().unwrap().counter;
            let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
            s.store.replace = fault;
            assert!(matches!(s.handle(cmd.request()).answer, Answer::Failed(_)));
            assert_eq!(s.record().unwrap().counter, counter);
            assert_eq!(action_consumed(&host.stored(), cmd.id), on_disk);
            s.store.replace = real;
            if restart {
                drop(s);
                s = host.open();
            }
            // The redelivery runs at most once: never if the disk already has
            // it and this is a new process, which reports it as interrupted.
            let again = command(&mut s, cmd.request());
            if restart && on_disk {
                refusal(again);
            } else {
                assert!(runs(again), "fault {n}, restart {restart}");
            }
            refusal(command(&mut s, cmd.request()));
            assert!(host.stored().counter > counter);
        }
        assert_eq!(host.stored().statement().unwrap().revision, S1.rev);
    }
}

/// The same with the real error: an antivirus or backup program that holds the
/// record open. The next attempt after it let go succeeds.
#[cfg(windows)]
#[test]
fn a_record_held_open_by_another_program_fails_closed() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let host = Host::new();
    let mut s = strict(&host);
    let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(store::record_path(&host.trust(), AGENT))
        .unwrap();
    assert!(matches!(s.handle(cmd.request()).answer, Answer::Failed(_)));
    drop(held);
    assert!(!action_consumed(&host.stored(), cmd.id));
    assert!(runs(command(&mut s, cmd.request())));
    refusal(command(&mut s, cmd.request()));
}

/// Kills a real writer process at arbitrary points: whatever it confirmed is
/// on disk, and the record is readable every time.
#[test]
fn a_killed_writer_never_loses_a_confirmed_consumption() {
    use std::io::BufRead;
    const ENV: &str = "TRAPD_TEST_TRUST_WRITER";
    if let Some(root) = std::env::var_os(ENV) {
        let host = std::mem::ManuallyDrop::new(Host {
            root: root.into(),
            clock: FakeClock::new(),
            installation_root: None,
        });
        let mut s = host.open();
        loop {
            let cmd = Cmd::new(T0, "list_directory", Some(binding(S1)));
            assert!(runs(command(&mut s, cmd.request())));
            println!("confirmed {}", cmd.id);
        }
    }
    let host = Host::new();
    drop(strict(&host));
    let mut confirmed = Vec::new();
    for round in 0..8u32 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "trust::tests::a_killed_writer_never_loses_a_confirmed_consumption",
                "--nocapture",
            ])
            .env(ENV, &host.root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        // Let it get going, then kill it somewhere inside a later commit.
        let wait = 1 + round as usize * 2;
        let mut ids = |n: usize| {
            lines
                .by_ref()
                .map_while(Result::ok)
                .filter_map(|l| l.split("confirmed ").nth(1).map(str::to_string))
                .take(n)
                .collect::<Vec<_>>()
        };
        confirmed.extend(ids(wait));
        std::thread::sleep(std::time::Duration::from_micros(u64::from(round) * 700));
        child.kill().unwrap();
        child.wait().unwrap();
        // Whole lines only: a torn last line was not a confirmation anyone read.
        confirmed.extend(ids(usize::MAX).into_iter().filter(|l| l.len() == 36));
        let record = host.stored();
        for id in &confirmed {
            assert!(action_consumed(&record, id.parse().unwrap()), "{id}");
        }
        assert_eq!(record.counter, 1 + record.consumed.len() as u64);
    }
    assert!(confirmed.len() >= 8);
}

#[test]
fn a_second_writer_is_refused() {
    let host = Host::new();
    let _first = host.open();
    assert!(host.open_as(AGENT).is_err());
}

#[test]
fn of_many_simultaneous_consumers_exactly_one_wins() {
    let host = Host::new();
    let service = Arc::new(Mutex::new(strict(&host)));
    for _ in 0..10 {
        let cmd = Arc::new(Cmd::new(T0, "list_directory", Some(binding(S1))));
        let wins: usize = (0..8)
            .map(|_| {
                let (service, cmd) = (Arc::clone(&service), Arc::clone(&cmd));
                std::thread::spawn(move || {
                    let r = cmd.request();
                    usize::from(runs(command(&mut service.lock().unwrap(), r)))
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .sum();
        assert_eq!(wins, 1);
    }
}

// ── Replay list limits ──────────────────────────────────────────────────────

fn entry(expires_at: i64, state: ConsumedState) -> Consumed {
    Consumed {
        kind: ConsumedKind::Command,
        nonce: Uuid::new_v4().simple().to_string(),
        action_id: Some(Uuid::new_v4()),
        action: None,
        expires_at,
        state,
    }
}

#[test]
fn entries_are_forgotten_only_when_provably_expired_and_never_while_open() {
    let mut r = TrustRecord::new(AGENT);
    r.consumed.push(entry(10, ConsumedState::Consumed));
    for i in 0..1100 {
        r.consumed.push(entry(i, ConsumedState::Finished));
    }
    let len = r.consumed.len();
    let mut unknown = r.clone();
    unknown
        .consume(entry(9999, ConsumedState::Finished), None)
        .unwrap();
    assert_eq!(
        unknown.consumed.len(),
        len + 1,
        "no trusted time, no pruning"
    );
    r.consume(entry(9999, ConsumedState::Finished), Some(5000))
        .unwrap();
    assert_eq!(r.consumed.len(), 1025);
    assert_eq!(
        r.consumed[0].state,
        ConsumedState::Consumed,
        "open one kept"
    );

    let mut full = TrustRecord::new(AGENT);
    full.consumed = (0..MAX_CONSUMED)
        .map(|_| entry(9999, ConsumedState::Finished))
        .collect();
    assert!(full
        .consume(entry(1, ConsumedState::Finished), Some(1))
        .is_err());
    assert_eq!((full.consumed.len(), full.counter), (MAX_CONSUMED, 0));
}

// ── Recovery ────────────────────────────────────────────────────────────────

mod recovery {
    use super::*;
    use std::sync::OnceLock;
    use trapd_sig::policy_trust::{RecoveryAction, RecoveryPurpose, StoredChallenge};
    use trapd_sig::{PublicKeyPart, SlhDsaSigner};

    const RAISE: RecoveryPurpose = RecoveryPurpose::RaiseTrustGeneration;
    const RELEASE: RecoveryPurpose = RecoveryPurpose::Deisolate;

    fn parts(s: &CompositeSigner) -> Vec<(SigAlg, Vec<u8>)> {
        let k = s.trusted_key([Context::Audit], None).unwrap();
        k.algorithms()
            .map(|a| (a, k.public_key(a).unwrap().to_vec()))
            .collect()
    }

    fn root(seed: u8) -> CompositeSigner {
        let s = [seed; 24];
        CompositeSigner::new(vec![
            Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
            Box::new(Ed25519Signer::from_seed(&[seed; 32])),
        ])
        .unwrap()
    }

    fn root_set() -> RootSet {
        RootSet::from_keys(vec![parts(&root(5))]).unwrap()
    }

    /// Signed once: an SLH-DSA signature takes seconds in a debug build.
    fn delegation() -> SignedEnvelope {
        static D: OnceLock<SignedEnvelope> = OnceLock::new();
        D.get_or_init(|| {
            let key: Vec<_> = parts(&signer(6, true))
                .iter()
                .map(|(a, k)| PublicKeyPart::new(*a, k))
                .collect();
            let (from, to) = (T0, T0 + 86_400);
            root(5)
                .sign(
                    Context::RecoveryDelegation,
                    Scope::global(),
                    from,
                    Some(to),
                    &json!({"v":1,"role":"agent_recovery","installation_id":INST,
                        "tenant_id":TENANT,"epoch":1,"not_before":from,"not_after":to,
                        "purposes":["deisolate","raise_trust_generation"],"key":key}),
                )
                .unwrap()
        })
        .clone()
    }

    fn payload(c: &RecoveryChallenge) -> Value {
        let parameters = match c.action {
            RecoveryAction::Deisolate {} => json!({}),
            RecoveryAction::RaiseTrustGeneration {
                new_trust_generation,
            } => json!({ "new_trust_generation": new_trust_generation }),
        };
        json!({"v":1,"installation_id":c.installation_id,"tenant_id":TENANT,
            "agent_id":c.agent_id,"control_epoch":c.control_epoch,
            "membership_epoch":c.membership_epoch,"trust_generation":c.trust_generation,
            "nonce":Uuid::new_v4().simple().to_string(),
            "action":c.action.purpose(),"target":c.agent_id,"parameters":parameters,
            "issued_at":T0,"expires_at":T0 + 900,
            "challenge":{"counter":c.counter,"value":c.value}})
    }

    fn message(p: &Value) -> Value {
        let authorization = signer(6, true)
            .sign(
                Context::Recovery,
                Scope::agent(PROJECT, AGENT),
                p["issued_at"].as_i64().unwrap(),
                p["expires_at"].as_i64(),
                p,
            )
            .unwrap();
        json!({"delegation": delegation(), "authorization": authorization})
    }

    fn rooted() -> Host {
        let mut host = Host::new();
        host.installation_root = Some(root_set());
        host
    }

    fn challenge(s: &mut Service, action: RecoveryPurpose) -> RecoveryChallenge {
        match s.handle(Request::RecoveryChallenge { action }).answer {
            Answer::RecoveryChallenge(c) => *c,
            other => panic!("{other:?}"),
        }
    }

    fn recover(s: &mut Service, message: &Value) -> Answer {
        s.handle(Request::Recover {
            message: message.clone(),
        })
        .answer
    }

    fn granted(answer: Answer) -> RecoveryGrant {
        match answer {
            Answer::Recovery(g) => g,
            other => panic!("{other:?}"),
        }
    }

    fn reason(answer: Answer) -> String {
        match answer {
            Answer::RecoveryRefused { reason } => reason,
            other => panic!("{other:?}"),
        }
    }

    fn open(s: &mut Service) -> Vec<Uuid> {
        match s.handle(Request::OpenRecoveries {}).answer {
            Answer::OpenRecoveries(o) => o.iter().map(|o| o.command_id).collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_raise_is_one_commit_and_ends_the_old_generation() {
        let host = rooted();
        let mut s = strict(&host);
        // Any consumption in between makes the challenge worthless.
        let stale = message(&payload(&challenge(&mut s, RAISE)));
        s.handle(Cmd::new(T0, "list_directory", Some(binding(S1))).request());
        assert_eq!(
            reason(recover(&mut s, &stale)),
            "recovery_challenge_mismatch"
        );

        let c = challenge(&mut s, RAISE);
        let msg = message(&payload(&c));
        let before = host.stored().counter;
        let grant = granted(recover(&mut s, &msg));
        let raised = RecoveryAction::RaiseTrustGeneration {
            new_trust_generation: 2,
        };
        assert_eq!(grant.action, raised);
        let r = host.stored();
        assert_eq!(r.statement().unwrap().trust_generation, 2);
        assert!(r.counter > before && r.challenge.is_none());
        assert_eq!(r.recovery_key.as_ref().unwrap().epoch, 1);
        // This is what the heartbeat reports and the backend follows.
        let report = s.handle(Request::Status {}).status.unwrap().report.unwrap();
        assert_eq!((report.trust_generation, report.counter), (2, r.counter));
        // Commands, policies and recoveries of the old generation are over.
        let old = Cmd::new(T0, "list_directory", Some(binding(S1)));
        assert_eq!(
            refusal(command(&mut s, old.request())),
            "rejected_trust_generation"
        );
        assert_eq!(
            refused_config(config(&mut s, stated(Stmt { rev: 8, ..S1 }))),
            "trust_generation_mismatch"
        );
        assert_eq!(reason(recover(&mut s, &msg)), "rejected_trust_generation");
        let new = Stmt {
            rev: 8,
            gen: 2,
            ..S1
        };
        assert_eq!(config(&mut s, stated(new)), ConfigOutcome::Accepted {});
    }

    #[test]
    fn the_open_challenge_is_durable_unique_and_shown_again() {
        let host = rooted();
        let mut s = strict(&host);
        let first = challenge(&mut s, RELEASE);
        let stored = |c: &RecoveryChallenge| {
            Some(StoredChallenge {
                counter: c.counter,
                value: c.value.clone(),
                action: c.action,
            })
        };
        assert_eq!(host.stored().challenge, stored(&first));
        drop(s);
        let mut s = host.open();
        assert_eq!(challenge(&mut s, RELEASE), first, "survives a restart");
        // Another action replaces it: the first answer is worth nothing now.
        let second = challenge(&mut s, RAISE);
        assert_ne!(second.value, first.value);
        assert_eq!(host.stored().challenge, stored(&second));
        assert_eq!(
            reason(recover(&mut s, &message(&payload(&first)))),
            "recovery_challenge_mismatch"
        );
        // An outdated one is replaced as well.
        s.handle(Cmd::new(T0, "list_directory", Some(binding(S1))).request());
        assert_ne!(challenge(&mut s, RAISE).value, second.value);
    }

    #[test]
    fn a_release_stays_open_until_closed_and_never_runs_again() {
        let host = rooted();
        let mut s = strict(&host);
        let msg = message(&payload(&challenge(&mut s, RELEASE)));
        let grant = granted(recover(&mut s, &msg));
        assert_eq!(grant.action, RecoveryAction::Deisolate {});
        assert_eq!(host.stored().statement().unwrap().trust_generation, 1);
        // The caller dies here. Neither restart nor replay runs it again.
        drop(s);
        let mut s = host.open();
        assert_eq!(open(&mut s), [grant.recovery_id]);
        assert_eq!(reason(recover(&mut s, &msg)), "recovery_challenge_mismatch");
        // Not mixed up with commands, which go to the result outbox.
        assert_eq!(
            s.handle(Request::OpenCommands {}).answer,
            Answer::OpenCommands(vec![])
        );
        s.handle(Request::Finish {
            command_id: grant.recovery_id,
            interrupted: true,
        });
        assert!(open(&mut s).is_empty());
        let state = |r: &TrustRecord| {
            r.consumed
                .iter()
                .find(|c| c.kind == ConsumedKind::Recovery)
                .unwrap()
                .state
        };
        assert_eq!(state(&host.stored()), ConsumedState::Interrupted);
        // A new challenge with the old authorisation nonce is still a replay.
        let mut again = payload(&challenge(&mut s, RELEASE));
        again["nonce"] = json!(grant.recovery_id.simple().to_string());
        assert_eq!(
            reason(recover(&mut s, &message(&again))),
            "recovery_already_used"
        );
    }

    #[test]
    fn every_bound_field_is_checked_and_a_refusal_changes_nothing() {
        let host = rooted();
        let mut s = strict(&host);
        for action in [RAISE, RELEASE] {
            let c = challenge(&mut s, action);
            let good = payload(&c);
            let before = std::fs::read(store::record_path(&host.trust(), AGENT)).unwrap();
            let other = |now: RecoveryPurpose| {
                if now == RAISE {
                    "deisolate"
                } else {
                    RAISE.as_str()
                }
            };
            let mut cases = vec![
                ("v", json!(2)),
                ("installation_id", json!(TENANT)),
                ("tenant_id", json!(INST)),
                ("agent_id", json!("agent_other")),
                ("target", json!("agent_other")),
                ("target", json!("*")),
                ("action", json!(other(action))),
                ("action", json!("run_script")),
                ("parameters", json!({"new_trust_generation": 3})),
                ("parameters", json!({"new_trust_generation": 1})),
                ("parameters", json!({"x": 1})),
                ("parameters", Value::Null),
                ("nonce", json!("short")),
                ("expires_at", json!(T0 + 901)),
                ("issued_at", json!(T0 - 1)),
                ("challenge", Value::Null),
                (
                    "challenge",
                    json!({"counter": c.counter, "value": "0".repeat(32)}),
                ),
                (
                    "challenge",
                    json!({"counter": c.counter, "value": c.value, "x": 1}),
                ),
                ("unknown", json!(1)),
            ];
            for field in ["control_epoch", "membership_epoch", "trust_generation"] {
                let own = good[field].as_u64().unwrap();
                cases.extend([own - 1, own + 1, own + 2].map(|n| (field, json!(n))));
            }
            for counter in [c.counter - 1, c.counter + 1] {
                cases.push(("challenge", json!({"counter": counter, "value": c.value})));
            }
            for (field, value) in cases {
                let mut p = good.clone();
                p[field] = value.clone();
                reason(recover(&mut s, &message(&p)));
                let after = std::fs::read(store::record_path(&host.trust(), AGENT)).unwrap();
                assert_eq!(before, after, "{field}={value}");
            }
            // The test's signer needs both ends of the window.
            for name in good.as_object().unwrap().keys() {
                if !["issued_at", "expires_at"].contains(&name.as_str()) {
                    let mut p = good.clone();
                    p.as_object_mut().unwrap().remove(name);
                    reason(recover(&mut s, &message(&p)));
                }
            }
            // Outside the signed payload.
            let msg = message(&good);
            let mut extra = msg.clone();
            extra["root"] = json!(root_set().to_json());
            let mut foreign = msg.clone();
            foreign["authorization"] = json!(signer(9, true)
                .sign(
                    Context::Recovery,
                    Scope::agent(PROJECT, AGENT),
                    T0,
                    Some(T0 + 900),
                    &good
                )
                .unwrap());
            let mut long = msg.clone();
            long["delegation"]["protected"] = json!("A".repeat(MAX_RECOVERY_BYTES));
            for bad in [extra, foreign, long, json!(null), json!([msg.clone()])] {
                assert_eq!(reason(recover(&mut s, &bad)), "recovery_message_invalid");
            }
            // After all of that the right answer still works.
            granted(recover(&mut s, &msg));
        }
    }

    /// Random agent states against random authorisations: exactly the one that
    /// names the whole state is accepted.
    #[test]
    fn only_a_complete_match_with_the_state_is_accepted() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut below = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut accepted = 0;
        for _ in 0..60 {
            let host = rooted();
            let mut s = host.open();
            let state = Stmt {
                epoch: 1 + below(2),
                rev: 1,
                member: 1 + below(2),
                gen: 1 + below(2),
                content: 1,
            };
            config(&mut s, stated(state));
            let action = if below(2) == 0 { RAISE } else { RELEASE };
            let c = challenge(&mut s, action);
            let offered = RecoveryChallenge {
                control_epoch: 1 + below(2),
                membership_epoch: 1 + below(2),
                trust_generation: 1 + below(2),
                ..c.clone()
            };
            let answer = recover(&mut s, &message(&payload(&offered)));
            assert_eq!(matches!(answer, Answer::Recovery(_)), offered == c);
            accepted += u32::from(offered == c);
        }
        assert!(accepted > 0, "no matching case was drawn");
    }

    #[test]
    fn without_a_root_or_a_statement_there_is_no_recovery() {
        let host = Host::new();
        let mut s = strict(&host);
        let ask = |action| Request::RecoveryChallenge { action };
        assert_eq!(
            reason(s.handle(ask(RAISE)).answer),
            "installation_root_missing"
        );
        let fake = RecoveryChallenge {
            installation_id: INST.into(),
            agent_id: AGENT.into(),
            control_epoch: 1,
            membership_epoch: 1,
            trust_generation: 1,
            counter: 1,
            value: "0".repeat(32),
            action: RecoveryAction::Deisolate {},
            root_key_ids: vec![],
        };
        assert_eq!(
            reason(recover(&mut s, &message(&payload(&fake)))),
            "installation_root_missing"
        );
        assert!(host.stored().challenge.is_none());

        let host = rooted();
        let mut s = host.open();
        for answer in [
            s.handle(ask(RELEASE)).answer,
            recover(&mut s, &message(&payload(&fake))),
        ] {
            assert_eq!(reason(answer), "recovery_not_ready");
        }
    }

    #[test]
    fn a_delegation_that_is_provably_over_is_refused_offline_too() {
        let host = rooted();
        let mut s = strict(&host);
        let c = challenge(&mut s, RELEASE);
        // The wall clock is no evidence, neither for nor against.
        host.clock.step_wall(400 * 86_400);
        let msg = message(&payload(&c));
        sync_time(&mut s, T0 + 86_400);
        assert_eq!(
            reason(recover(&mut s, &msg)),
            "recovery_delegation_not_valid"
        );
        let host = rooted();
        let mut s = strict(&host);
        let c = challenge(&mut s, RELEASE);
        host.clock.step_wall(400 * 86_400);
        granted(recover(&mut s, &message(&payload(&c))));
    }

    #[test]
    fn nothing_is_granted_when_the_commit_fails() {
        let host = rooted();
        let mut s = strict(&host);
        let msg = message(&payload(&challenge(&mut s, RAISE)));
        // A directory in place of the record: the rename cannot succeed.
        let (path, away) = (
            store::record_path(&host.trust(), AGENT),
            host.root.join("away"),
        );
        std::fs::rename(&path, &away).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), b"").unwrap();
        assert!(matches!(recover(&mut s, &msg), Answer::Failed(_)));
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::rename(&away, &path).unwrap();
        assert_eq!(host.stored().statement().unwrap().trust_generation, 1);
        granted(recover(&mut s, &msg));
    }

    /// Messages the backend's signer issued; see the README next to the file.
    #[test]
    fn messages_of_the_backend_signer_are_accepted() {
        let f: Value =
            serde_json::from_str(include_str!("../../tests/backend-recovery/messages.json"))
                .unwrap();
        let agent = f["agent_id"].as_str().unwrap();
        let root = RootSet::from_json(f["root_set"].to_string().as_bytes()).unwrap();
        for (name, action) in [
            ("deisolate", RecoveryAction::Deisolate {}),
            (
                "raise_trust_generation",
                RecoveryAction::RaiseTrustGeneration {
                    new_trust_generation: 5,
                },
            ),
        ] {
            let mut host = Host::new();
            host.installation_root = Some(root.clone());
            let mut record = TrustRecord::new(agent);
            let content = json!({"c": 1});
            record.accepted = Some(AcceptedPolicy {
                statement: PolicyStatement::parse(&json!({"v":1,
                    "installation_id":f["installation_id"],"tenant_id":f["tenant_id"],
                    "agent_id":agent,"control_epoch":f["control_epoch"],"revision":1,
                    "membership_epoch":f["membership_epoch"],
                    "trust_generation":f["trust_generation"],
                    "content_sha256":content_sha256(&content).unwrap()}))
                .unwrap(),
                content,
            });
            record.counter = f["challenge"]["counter"].as_u64().unwrap();
            record.challenge = Some(StoredChallenge {
                counter: record.counter,
                value: f["challenge"]["value"].as_str().unwrap().into(),
                action,
            });
            store::RecordStore::open(&host.trust())
                .unwrap()
                .commit(&record)
                .unwrap();
            let mut s = host.open_as(agent).unwrap();
            let msg = &f["messages"][name];
            let mut stripped = msg.clone();
            stripped["authorization"]["sigs"]
                .as_array_mut()
                .unwrap()
                .pop();
            assert_eq!(
                reason(recover(&mut s, &stripped)),
                "recovery_message_invalid"
            );
            assert_eq!(granted(recover(&mut s, msg)).action, action);
        }
    }
}

// ── Wire frames ─────────────────────────────────────────────────────────────

#[test]
fn frames_are_bounded_and_strict() {
    let cmd = Cmd::new(T0, "list_directory", None).request();
    let mut buf = Vec::new();
    write_frame(&mut buf, &cmd, MAX_REQUEST_BYTES).unwrap();
    let back: Request = read_frame(&mut &buf[..], MAX_REQUEST_BYTES).unwrap();
    assert!(matches!(back, Request::Command { .. }));
    assert!(read_frame::<Request>(&mut &buf[..buf.len() - 1], MAX_REQUEST_BYTES).is_err());
    assert!(read_frame::<Request>(&mut &buf[..], 10).is_err());
    assert!(read_frame::<Request>(&mut &[255u8, 255, 255, 255][..], MAX_REQUEST_BYTES).is_err());
    for bad in [r#"{"op":"nope"}"#, r#"{"op":"status","x":1}"#] {
        let mut f = (bad.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(bad.as_bytes());
        assert!(read_frame::<Request>(&mut &f[..], 100).is_err());
    }
}

#[test]
fn the_record_is_private() {
    let host = Host::new();
    drop(strict(&host));
    let path: &Path = &store::record_path(&host.trust(), AGENT);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!path.to_string_lossy().contains(AGENT));
    let _: PolicyStatement = host.stored().statement().unwrap().clone();
}

// ── Control keys ────────────────────────────────────────────────────────────

mod rotation {
    use super::*;
    use std::collections::HashMap;
    use std::sync::LazyLock;
    use trapd_sig::{DelegatedKey, Delegation, PublicKeyPart, Role, SlhDsaSigner};

    const DAY: i64 = 86_400;

    fn parts(s: &CompositeSigner) -> Vec<(SigAlg, Vec<u8>)> {
        let k = s.trusted_key([Context::Audit], None).unwrap();
        k.algorithms()
            .map(|a| (a, k.public_key(a).unwrap().to_vec()))
            .collect()
    }

    fn root(seed: u8) -> CompositeSigner {
        let s = [seed; 24];
        CompositeSigner::new(vec![
            Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
            Box::new(Ed25519Signer::from_seed(&[seed; 32])),
        ])
        .unwrap()
    }

    /// The installation root of these tests.
    const ROOT: u8 = 5;

    /// What one delegation says. Keys are signer seeds.
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct D {
        root: u8,
        cell: &'static str,
        epoch: u64,
        keys: Vec<(u8, bool)>,
        role: &'static str,
        from: i64,
        days: i64,
        release_floor: u64,
    }

    fn d(epoch: u64, keys: &[u8]) -> D {
        D {
            root: ROOT,
            cell: INST,
            epoch,
            keys: keys.iter().map(|k| (*k, false)).collect(),
            role: "control",
            from: T0,
            days: 30,
            release_floor: 0,
        }
    }

    /// Signed once each: SLH-DSA signatures are slow.
    fn signed(d: &D) -> Value {
        static CACHE: LazyLock<Mutex<HashMap<D, Value>>> = LazyLock::new(Mutex::default);
        if let Some(v) = CACHE.lock().unwrap().get(d) {
            return v.clone();
        }
        let role = match d.role {
            "control" => Role::Control,
            _ => Role::Maintenance,
        };
        let to = d.from + d.days * DAY;
        let payload = Delegation {
            cell: Some(d.cell.into()),
            epoch: d.epoch,
            release_policy_epoch: d.release_floor,
            keys: d
                .keys
                .iter()
                .map(|(seed, hybrid)| DelegatedKey {
                    role,
                    parts: parts(&signer(*seed, *hybrid))
                        .iter()
                        .map(|(a, k)| PublicKeyPart::new(*a, k))
                        .collect(),
                    not_after: to,
                })
                .collect(),
        };
        let env = root(d.root)
            .sign(
                Context::Delegation,
                Scope::global(),
                d.from,
                Some(to),
                &payload,
            )
            .unwrap();
        let v = serde_json::to_value(env).unwrap();
        CACHE.lock().unwrap().insert(d.clone(), v.clone());
        v
    }

    fn rooted() -> Host {
        let mut host = Host::new();
        host.installation_root = Some(RootSet::from_keys(vec![parts(&root(ROOT))]).unwrap());
        host
    }

    fn deliver(s: &mut Service, envelope: Value) -> ControlDelegationOutcome {
        match s.handle(Request::ControlDelegation { envelope }).answer {
            Answer::ControlDelegation(o) => o,
            other => panic!("{other:?}"),
        }
    }

    fn accept(s: &mut Service, d: &D) {
        assert_eq!(
            deliver(s, signed(d)),
            ControlDelegationOutcome::Accepted {},
            "epoch {}",
            d.epoch
        );
    }

    fn refuse(s: &mut Service, d: &D, want: &str) {
        assert_eq!(
            deliver(s, signed(d)),
            ControlDelegationOutcome::Refused {
                reason: want.into()
            }
        );
    }

    fn report(s: &mut Service) -> ControlKeysReport {
        let status = s.handle(Request::Status {}).status.unwrap();
        status.control_keys.unwrap()
    }

    fn id(seed: u8) -> String {
        signer(seed, false).key_id().to_string()
    }

    /// Whether a command signed with this key runs now.
    fn commands(s: &mut Service, seed: u8) -> bool {
        let now = s.handle(Request::Status {}).status.unwrap().time.effective;
        let wire = Cmd::new(now, "list_directory", Some(binding(S1))).wire_by(seed);
        let request = Request::Command {
            wire: Box::new(wire),
            last_try: true,
        };
        matches!(command(s, request), CommandOutcome::Execute { .. })
    }

    #[test]
    fn a_rotation_adds_the_next_key_and_then_retires_the_old_one() {
        let host = rooted();
        let mut s = strict(&host);
        assert_eq!(report(&mut s).source, KeySource::Pinned);
        assert!(commands(&mut s, 1) && !commands(&mut s, 2));

        accept(&mut s, &d(1, &[1, 2]));
        assert!(commands(&mut s, 1) && commands(&mut s, 2), "overlap");
        let r = report(&mut s);
        assert_eq!((r.source, r.epoch), (KeySource::Delegated, 1));
        assert!(r.key_ids.contains(&id(1)) && r.key_ids.contains(&id(2)));
        assert_eq!(
            deliver(&mut s, signed(&d(1, &[1, 2]))),
            ControlDelegationOutcome::AlreadyInForce {}
        );

        accept(&mut s, &d(2, &[2]));
        assert!(!commands(&mut s, 1), "retired");
        assert!(commands(&mut s, 2));
        // Durable, not a matter of this process.
        drop(s);
        let mut s = host.open();
        assert!(!commands(&mut s, 1) && commands(&mut s, 2));
        assert_eq!(report(&mut s).epoch, 2);
    }

    #[test]
    fn an_older_or_conflicting_delegation_changes_nothing() {
        let host = rooted();
        let mut s = strict(&host);
        accept(&mut s, &d(2, &[2]));
        // The replayed delegation that still lists the retired key.
        refuse(&mut s, &d(1, &[1, 2]), "control_delegation_stale");
        // A second copy of the backup asked for the same epoch (B-0020 §4a).
        refuse(&mut s, &d(2, &[3]), "trust_conflict");
        assert!(!commands(&mut s, 1) && commands(&mut s, 2) && !commands(&mut s, 3));
        assert_eq!(report(&mut s).epoch, 2);
    }

    #[test]
    fn only_the_installation_root_can_delegate() {
        let host = rooted();
        let mut s = strict(&host);
        // The vendor's root, or any other one, is not pinned here.
        let foreign = D {
            root: 9,
            ..d(1, &[2])
        };
        refuse(&mut s, &foreign, "unknown_key");
        // The current control key cannot name its successor, whatever id it claims.
        let mut forged = signed(&d(1, &[2]));
        let own: SignedEnvelope = signer(1, false)
            .sign(
                Context::Delegation,
                Scope::global(),
                T0,
                Some(T0 + DAY),
                &json!({}),
            )
            .unwrap();
        assert!(matches!(
            deliver(&mut s, serde_json::to_value(&own).unwrap()),
            ControlDelegationOutcome::Refused { .. }
        ));
        // Neither root signature may be missing.
        forged["sigs"].as_array_mut().unwrap().pop();
        assert!(matches!(
            deliver(&mut s, forged),
            ControlDelegationOutcome::Refused { .. }
        ));
        assert!(commands(&mut s, 1) && !commands(&mut s, 2));
        assert_eq!(report(&mut s).source, KeySource::Pinned);
    }

    #[test]
    fn a_delegation_is_bound_to_the_installation_its_role_and_ninety_days() {
        let host = rooted();
        let mut s = strict(&host);
        let other_installation = D {
            cell: "7c1d2e3f-1111-4222-8333-944455556666",
            ..d(1, &[2])
        };
        refuse(&mut s, &other_installation, "scope_mismatch");
        let invalid = "control_delegation_invalid";
        let long = D {
            days: 91,
            ..d(1, &[2])
        };
        refuse(&mut s, &long, invalid);
        let maintenance = D {
            role: "maintenance",
            ..d(1, &[2])
        };
        refuse(&mut s, &maintenance, invalid);
        refuse(&mut s, &d(0, &[2]), invalid);
        refuse(&mut s, &d(1, &[2, 3, 4]), invalid);
        let release = D {
            release_floor: 1,
            ..d(1, &[2])
        };
        refuse(&mut s, &release, invalid);
        let over = D {
            from: T0 - 40 * DAY,
            ..d(1, &[2])
        };
        refuse(&mut s, &over, "expired");
        assert_eq!(report(&mut s).source, KeySource::Pinned);
    }

    #[test]
    fn a_host_without_a_root_or_a_policy_statement_keeps_its_pinned_key() {
        let host = Host::new();
        let mut s = strict(&host);
        refuse(&mut s, &d(1, &[2]), "installation_root_missing");
        assert!(commands(&mut s, 1));
        let host = rooted();
        let mut s = host.open();
        refuse(&mut s, &d(1, &[2]), "policy_statement_required");
        assert_eq!(report(&mut s).source, KeySource::Pinned);
    }

    #[test]
    fn an_expired_delegation_stops_control_but_not_the_next_delegation() {
        let host = rooted();
        let mut s = strict(&host);
        accept(&mut s, &d(1, &[2]));
        host.clock.pass(31 * DAY);
        assert!(!commands(&mut s, 2));
        assert!(!commands(&mut s, 1), "no way back to the key file");
        let next = D {
            from: T0 + 31 * DAY,
            ..d(2, &[3])
        };
        accept(&mut s, &next);
        assert!(commands(&mut s, 3));
    }

    #[test]
    fn a_failed_commit_is_not_reported_and_a_crash_between_the_files_heals() {
        let host = rooted();
        let mut s = strict(&host);
        accept(&mut s, &d(1, &[1, 2]));
        // Nothing was written: no acknowledgement, the old state counts.
        s.store.replace = |_, _| anyhow::bail!("disk full");
        assert!(matches!(
            s.handle(Request::ControlDelegation {
                envelope: signed(&d(2, &[2]))
            })
            .answer,
            Answer::Failed(_)
        ));
        assert_eq!(report(&mut s).epoch, 1);
        assert!(commands_need_disk(&mut s));
        drop(s);

        // The delegation is durable, its floor is not, and nobody was told.
        let mut s = host.open();
        s.store.replace = |path, bytes| {
            anyhow::ensure!(!path.to_string_lossy().ends_with(".floor"), "power loss");
            std::fs::write(path, bytes)?;
            Ok(())
        };
        assert!(matches!(
            s.handle(Request::ControlDelegation {
                envelope: signed(&d(2, &[2]))
            })
            .answer,
            Answer::Failed(_)
        ));
        drop(s);
        let mut s = host.open();
        assert_eq!(report(&mut s).epoch, 2, "acknowledged after the restart");
        assert!(!commands(&mut s, 1) && commands(&mut s, 2));
        refuse(&mut s, &d(1, &[1, 2]), "control_delegation_stale");
        // The redelivery completes the floor.
        assert_eq!(
            deliver(&mut s, signed(&d(2, &[2]))),
            ControlDelegationOutcome::AlreadyInForce {}
        );
        let floor = std::fs::read_to_string(control_keys::floor_path(&host.trust(), AGENT));
        assert!(floor.unwrap().contains("\"epoch\":2"));
    }

    /// With a failing disk no command is consumed, whoever signed it.
    fn commands_need_disk(s: &mut Service) -> bool {
        let r = Cmd::new(T0, "list_directory", Some(binding(S1))).request();
        matches!(s.handle(r).answer, Answer::Failed(_))
    }

    #[test]
    fn damaged_state_trusts_no_key_and_is_repaired_by_a_redelivery() {
        let host = rooted();
        let mut s = strict(&host);
        accept(&mut s, &d(2, &[2]));
        let delegation = control_keys::delegation_path(&host.trust(), AGENT);
        let floor = control_keys::floor_path(&host.trust(), AGENT);
        let old = serde_json::to_vec(&signed(&d(1, &[1, 2]))).unwrap();
        for damage in [Some(&b"{"[..]), Some(&old), None] {
            match damage {
                Some(bytes) => std::fs::write(&delegation, bytes).unwrap(),
                None => std::fs::remove_file(&delegation).unwrap(),
            }
            let r = report(&mut s);
            assert_eq!((r.source, r.epoch), (KeySource::Damaged, 2));
            assert!(!commands(&mut s, 1), "never back to the key file");
            assert!(!commands(&mut s, 2));
            refuse(&mut s, &d(1, &[1, 2]), "control_delegation_stale");
            // No new ceremony: the current delegation is enough.
            accept(&mut s, &d(2, &[2]));
            assert!(commands(&mut s, 2));
        }
        // The delegation proves its own epoch, so a lost floor costs nothing.
        std::fs::write(&floor, "{").unwrap();
        assert!(commands(&mut s, 2));
        // Without both, nothing proves what is newest: an administrator decides.
        std::fs::write(&delegation, "{").unwrap();
        assert!(!commands(&mut s, 1) && !commands(&mut s, 2));
        refuse(&mut s, &d(2, &[2]), "control_delegation_state_damaged");
        std::fs::remove_file(&delegation).unwrap();
        std::fs::remove_file(&floor).unwrap();
        assert_eq!(report(&mut s).source, KeySource::Pinned);
        accept(&mut s, &d(2, &[2]));
    }

    #[test]
    fn a_hybrid_key_is_known_under_both_ids_and_state_belongs_to_one_agent() {
        let host = rooted();
        let mut s = strict(&host);
        let hybrid = D {
            keys: vec![(2, true)],
            ..d(1, &[])
        };
        accept(&mut s, &hybrid);
        let ids = report(&mut s).key_ids;
        assert!(ids.contains(&signer(2, true).key_id().to_string()) && ids.contains(&id(2)));
        assert!(commands(&mut s, 2));
        drop(s);
        // Another identity on this host starts from its own enrolment.
        let mut other = host.reopen_as("agent_other");
        assert_eq!(report(&mut other).source, KeySource::Pinned);
        assert_eq!(store::identities(&host.trust()).unwrap(), 2);
    }
}
