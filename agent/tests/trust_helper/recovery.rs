//! `trapdctl recovery` against the real helper: no agent is running, and
//! `trapdctl` runs in an empty network namespace, as on an isolated host.

use std::os::unix::fs::symlink;
use std::process::Output;
use std::sync::OnceLock;

use trapd_command::trust::record::{AcceptedPolicy, TrustRecord};
use trapd_command::trust::store::{self, RecordStore};
use trapd_sig::policy_trust::{content_sha256, PolicyStatement, RecoveryAction, StoredChallenge};
use trapd_sig::{
    CompositeSigner, Context, Ed25519Signer, MlDsaSigner, PartSigner, PublicKeyPart, RootSet,
    Scope, SigAlg, SignedEnvelope, SlhDsaSigner, Target,
};

use super::*;

const INST: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";
const TENANT: &str = "5c1d2e3f-1111-4222-8333-944455556666";
const T0: i64 = 1_767_225_600;

fn parts(s: &CompositeSigner) -> Vec<(SigAlg, Vec<u8>)> {
    let k = s.trusted_key([Context::Audit], None).unwrap();
    k.algorithms()
        .map(|a| (a, k.public_key(a).unwrap().to_vec()))
        .collect()
}

fn root_signer() -> CompositeSigner {
    let s = [5; 24];
    CompositeSigner::new(vec![
        Box::new(SlhDsaSigner::from_seeds(&s, &s, &s)),
        Box::new(Ed25519Signer::from_seed(&[5; 32])),
    ])
    .unwrap()
}

fn recovery_signer() -> CompositeSigner {
    let parts: Vec<Box<dyn PartSigner>> = vec![
        Box::new(Ed25519Signer::from_seed(&[6; 32])),
        Box::new(MlDsaSigner::from_seed(SigAlg::MlDsa65, &[6; 32]).unwrap()),
    ];
    CompositeSigner::new(parts).unwrap()
}

/// Signed once: an SLH-DSA signature is slow.
fn delegation() -> &'static SignedEnvelope {
    static D: OnceLock<SignedEnvelope> = OnceLock::new();
    D.get_or_init(|| {
        let key: Vec<_> = parts(&recovery_signer())
            .iter()
            .map(|(a, k)| PublicKeyPart::new(*a, k))
            .collect();
        root_signer()
            .sign(
                Context::RecoveryDelegation,
                Scope::global(),
                T0,
                Some(T0 + 86_400),
                &json!({"v":1,"role":"agent_recovery","installation_id":INST,"tenant_id":TENANT,
                    "epoch":1,"not_before":T0,"not_after":T0 + 86_400,
                    "purposes":["deisolate","raise_trust_generation"],"key":key}),
            )
            .unwrap()
    })
}

/// What the console returns for the challenge file `trapdctl` wrote.
fn console(challenge: &Value) -> Value {
    let c = |k: &str| challenge[k].clone();
    let request = &challenge["request"];
    let parameters = match request.get("new_trust_generation") {
        Some(g) => json!({ "new_trust_generation": g }),
        None => json!({}),
    };
    let scope = Scope {
        cell: None,
        tenant_id: Some(TENANT.into()),
        project_id: None,
        target: Target::Agent(AGENT.into()),
    };
    let authorization = recovery_signer()
        .sign(
            Context::Recovery,
            scope,
            T0,
            Some(T0 + 900),
            &json!({"v":1,"installation_id":c("installation_id"),"tenant_id":TENANT,
                "agent_id":c("agent_id"),"control_epoch":c("control_epoch"),
                "membership_epoch":c("membership_epoch"),"trust_generation":c("trust_generation"),
                "nonce":uuid::Uuid::new_v4().simple().to_string(),"action":request["action"],
                "target":c("target"),"parameters":parameters,"issued_at":T0,
                "expires_at":T0 + 900,"challenge":request["challenge"]}),
        )
        .unwrap();
    json!({"delegation": delegation(), "authorization": authorization})
}

fn statement(installation: &str, tenant: &str, epochs: [u64; 3]) -> AcceptedPolicy {
    let content = json!({});
    let [control, member, generation] = epochs;
    AcceptedPolicy {
        statement: PolicyStatement::parse(&json!({"v":1,"installation_id":installation,
            "tenant_id":tenant,"agent_id":AGENT,"control_epoch":control,"revision":7,
            "membership_epoch":member,"trust_generation":generation,
            "content_sha256":content_sha256(&content).unwrap()}))
        .unwrap(),
        content,
    }
}

impl Host {
    /// A host that accepted a policy, with a pinned root and a running helper.
    fn recoverable(name: &str) -> Self {
        let mut record = TrustRecord::new(AGENT);
        record.accepted = Some(statement(INST, TENANT, [1, 1, 1]));
        record.counter = 1;
        let set = RootSet::from_keys(vec![parts(&root_signer())]).unwrap();
        Self::with_record(name, &record, &set.to_json())
    }

    fn with_record(name: &str, record: &TrustRecord, root_set: &str) -> Self {
        let mut host = Self::new(name);
        RecordStore::open(&host.trust())
            .unwrap()
            .commit(record)
            .unwrap();
        std::fs::write(host.root.join("release/installation-root.json"), root_set).unwrap();
        symlink("trapd-agent", host.root.join("bin/trapdctl")).unwrap();
        host.start();
        host
    }

    /// Starts `$@` of `script` as `trapdctl` in a network namespace without
    /// even a loopback device that is up.
    fn offline(&self, script: &str, args: &[&str]) -> Command {
        let mut c = Command::new("unshare");
        c.args(["-n", "sh", "-c", script, "sh"])
            .arg(self.root.join("bin/trapdctl"))
            .args(args)
            .current_dir(&self.root)
            .env("TRAPD_STATE_DIR", self.root.join("state"))
            .env("TRAPD_CONFIG_DIR", self.root.join("config"))
            .env("TRAPD_LOG_DIR", self.root.join("log"))
            .env("TRAPD_TRUST_STATE_DIR", self.trust())
            .env("TRAPD_TRUST_SOCKET", self.root.join("trust/helper.sock"));
        c
    }

    fn ctl(&self, args: &[&str]) -> Output {
        self.offline(r#"exec "$@""#, args).output().unwrap()
    }

    fn challenge(&self, action: &str) -> Value {
        let out = self.root.join("challenge.json");
        let _ = std::fs::remove_file(&out);
        let done = self.ctl(&[
            "recovery",
            "challenge",
            "--action",
            action,
            "--out",
            "challenge.json",
        ]);
        assert_eq!(done.status.code(), Some(0), "{done:?}");
        let file: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        // The text for typing and the file say the same.
        let text = String::from_utf8(done.stdout).unwrap();
        assert!(text.contains(file["request"]["challenge"]["value"].as_str().unwrap()));
        assert!(text.contains(AGENT) && text.contains(INST));
        file
    }

    /// A valid answer to a new challenge, as `answer.json`.
    fn answer(&self, action: &str) {
        self.offer(&console(&self.challenge(action)));
    }

    fn offer(&self, message: &Value) {
        std::fs::write(self.root.join("answer.json"), message.to_string()).unwrap();
    }

    fn apply(&self) -> Output {
        self.ctl(&["recovery", "apply", "answer.json"])
    }

    fn stored(&self) -> TrustRecord {
        store::read(&self.trust(), AGENT).unwrap().unwrap()
    }

    fn generation(&self) -> u64 {
        self.stored().statement().unwrap().trust_generation
    }

    fn notes(&self) -> Vec<Value> {
        let Ok(dir) = std::fs::read_dir(self.root.join("state/recoveries")) else {
            return Vec::new();
        };
        dir.map(|e| serde_json::from_slice(&std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }

    fn isolated_on_record(&self) -> PathBuf {
        let path = self.root.join("state/isolation.json");
        std::fs::write(&path, r#"{"requested":[],"resolved":["192.0.2.1"]}"#).unwrap();
        path
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn a_raise_works_offline_once_and_without_the_agent() {
    if !root() {
        return;
    }
    let mut host = Host::recoverable("ctl-raise");
    host.answer("raise_trust_generation");
    // The open challenge survives a restart of the helper.
    host.kill();
    host.start();
    let done = host.apply();
    assert_eq!(done.status.code(), Some(0), "{done:?}");
    assert_eq!(host.generation(), 2);
    let status = host.ask(&json!({"op":"status"}));
    assert_eq!(status["status"]["report"]["trust_generation"], 2);
    let notes = host.notes();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["outcome"], "succeeded");

    let replay = host.apply();
    assert_eq!(replay.status.code(), Some(3), "{replay:?}");
    assert_eq!((host.generation(), host.notes().len()), (2, 1));
    // The file is never quoted back.
    let file = std::fs::read_to_string(host.root.join("answer.json")).unwrap();
    let signed: Value = serde_json::from_str(&file).unwrap();
    for out in [&done, &replay] {
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(out));
        assert!(!text.contains(signed["authorization"]["protected"].as_str().unwrap()));
    }
}

/// Real firewall rules in the namespace, lifted by the real release path.
#[test]
fn a_release_lifts_the_isolation_of_an_offline_host() {
    if !root() {
        return;
    }
    let host = Host::recoverable("ctl-release");
    let record = host.isolated_on_record();
    host.answer("deisolate");
    let script = r#"
set -e
nft -f - <<'EOF'
table inet trapd {
  chain isolate_allow { type filter hook output priority -150; policy accept; drop; }
}
EOF
nft list chain inet trapd isolate_allow | grep -qw drop
"$@"
! nft list chain inet trapd isolate_allow | grep -qw drop
"#;
    let done = host
        .offline(script, &["recovery", "apply", "answer.json"])
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    assert!(
        !record.exists(),
        "the isolation would come back at the next start"
    );
    assert_eq!(host.generation(), 1);
    assert_eq!(host.notes()[0]["action"], "deisolate");
    assert_eq!(host.apply().status.code(), Some(3));
}

#[test]
fn a_failed_release_uses_the_authorisation_up_and_says_so() {
    if !root() {
        return;
    }
    let host = Host::recoverable("ctl-failed");
    let record = host.isolated_on_record();
    host.answer("deisolate");
    // No firewall tool in PATH.
    let failed = host
        .offline(
            r#"PATH=/nonexistent exec "$@""#,
            &["recovery", "apply", "answer.json"],
        )
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(4), "{failed:?}");
    assert!(record.exists());
    assert_eq!(host.notes()[0]["outcome"], "failed");
    assert_eq!(host.apply().status.code(), Some(3));
}

#[test]
fn a_crash_at_any_step_is_reported_and_never_repeats_the_action() {
    if !root() {
        return;
    }
    let host = Host::recoverable("ctl-crash");
    let crash = |step: &str| {
        let out = host
            .offline(r#"exec "$@""#, &["recovery", "apply", "answer.json"])
            .env("TRAPD_TEST_CRASH_AT", step)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), None, "killed by a signal: {out:?}");
    };
    for step in ["consumed", "executed"] {
        let record = host.isolated_on_record();
        host.answer("deisolate");
        crash(step);
        assert_eq!(record.exists(), step == "consumed");
        let known = host.notes().len();
        // The same file again: reported, not run.
        let again = host.apply();
        assert_eq!(again.status.code(), Some(3), "{again:?}");
        assert!(stderr(&again).contains("was interrupted"), "{again:?}");
        assert_eq!(record.exists(), step == "consumed");
        let notes = host.notes();
        assert_eq!(notes.len(), known + 1);
        assert!(notes.iter().all(|n| n["outcome"] == "interrupted"));
        assert!(!stderr(&host.apply()).contains("was interrupted"), "once");
    }
    // A raise is part of the commit, so its effect is known after a crash.
    host.answer("raise_trust_generation");
    crash("consumed");
    assert_eq!(host.generation(), 2);
    let again = host.apply();
    assert_eq!(again.status.code(), Some(3), "{again:?}");
    assert!(!stderr(&again).contains("was interrupted"));
    assert_eq!(host.generation(), 2);
    assert!(host
        .notes()
        .iter()
        .any(|n| n["action"] == "raise_trust_generation" && n["outcome"] == "succeeded"));
}

/// The helper dies at arbitrary moments around the commit. Whatever `trapdctl`
/// saw, afterwards every raise is recorded once and none happened twice.
#[test]
fn a_killed_helper_never_loses_or_repeats_a_recovery() {
    if !root() {
        return;
    }
    let mut host = Host::recoverable("ctl-helper-kill");
    let (mut confirmed, mut lost) = (0, 0);
    for round in 0..24 {
        host.answer("raise_trust_generation");
        let before = host.generation();
        let mut apply = host
            .offline(r#"exec "$@""#, &["recovery", "apply", "answer.json"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(round * 4));
        host.kill();
        host.start();
        let done = apply.wait().unwrap().code();
        // Settles what the crash left open.
        host.challenge("deisolate");
        let raised = host.generation() - before;
        match done {
            Some(0) => assert_eq!(raised, 1),
            Some(3) => assert_eq!(raised, 0),
            _ => assert!(raised <= 1),
        }
        confirmed += u32::from(done == Some(0));
        lost += u32::from(done == Some(1));
        assert_eq!(host.notes().len() as u64, host.generation() - 1);
        assert_eq!(host.apply().status.code(), Some(3), "no replay");
    }
    eprintln!("confirmed {confirmed}, without an answer {lost}");
    assert!(confirmed > 0);
}

#[test]
fn of_two_simultaneous_applies_exactly_one_takes_effect() {
    if !root() {
        return;
    }
    let host = Host::recoverable("ctl-race");
    for round in 1..=4 {
        host.answer("raise_trust_generation");
        let codes: Vec<_> = std::thread::scope(|s| {
            let runs: Vec<_> = (0..2)
                .map(|_| s.spawn(|| host.apply().status.code().unwrap()))
                .collect();
            runs.into_iter().map(|r| r.join().unwrap()).collect()
        });
        assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "{codes:?}");
        assert!(codes.iter().any(|c| [1, 3].contains(c)), "{codes:?}");
        assert_eq!(host.generation(), 1 + round);
        assert_eq!(host.notes().len() as u64, round);
    }
    // Without the lock of `trapdctl` the helper alone decides the same way.
    let message = console(&host.challenge("deisolate"));
    let request = json!({"op":"recover","message":message});
    let granted: usize = std::thread::scope(|s| {
        let runs: Vec<_> = (0..4)
            .map(|_| s.spawn(|| host.ask(&request)["answer"]["recovery"].is_object()))
            .collect();
        runs.into_iter()
            .map(|r| usize::from(r.join().unwrap()))
            .sum()
    });
    assert_eq!(granted, 1);
}

#[test]
fn wrong_files_are_refused_and_leave_the_challenge_open() {
    if !root() {
        return;
    }
    let mut host = Host::recoverable("ctl-refuse");
    let challenge = host.challenge("raise_trust_generation");
    let before = host.stored();
    for (field, value) in [
        ("installation_id", json!(TENANT)),
        ("agent_id", json!("agent_other")),
        ("target", json!("agent_other")),
        ("control_epoch", json!(2)),
        ("membership_epoch", json!(2)),
        ("trust_generation", json!(2)),
        (
            "request",
            json!({"action":"deisolate","challenge":challenge["request"]["challenge"]}),
        ),
    ] {
        let mut wrong = challenge.clone();
        wrong[field] = value;
        host.offer(&console(&wrong));
        let out = host.apply();
        assert_eq!(out.status.code(), Some(3), "{field}: {out:?}");
        assert!(stderr(&out).contains("refused ("));
    }
    // A root in the file is an unknown field, never an anchor.
    let mut own_root = console(&challenge);
    own_root["root_set"] = json!({});
    host.offer(&own_root);
    assert_eq!(host.apply().status.code(), Some(3));
    std::fs::write(host.root.join("answer.json"), "not json").unwrap();
    assert_eq!(host.apply().status.code(), Some(3));
    // Files that are not even read.
    std::fs::write(host.root.join("answer.json"), " ".repeat(96 * 1024 + 1)).unwrap();
    assert_eq!(host.apply().status.code(), Some(1));
    std::fs::remove_file(host.root.join("answer.json")).unwrap();
    symlink("challenge.json", host.root.join("answer.json")).unwrap();
    assert_eq!(host.apply().status.code(), Some(1));
    std::fs::remove_file(host.root.join("answer.json")).unwrap();
    assert_eq!(host.apply().status.code(), Some(1));
    assert_eq!(host.stored(), before);

    // Usage, an unprivileged user, and a challenge file that exists.
    assert_eq!(host.ctl(&["recovery", "apply"]).status.code(), Some(2));
    let user = host
        .offline(
            r#"exec setpriv --reuid 65534 --regid 65534 --clear-groups "$@""#,
            &["recovery", "apply", "answer.json"],
        )
        .output()
        .unwrap();
    assert_eq!(user.status.code(), Some(1), "{user:?}");
    assert!(stderr(&user).contains("as root"), "{user:?}");
    let exists = host.ctl(&[
        "recovery",
        "challenge",
        "--action",
        "deisolate",
        "--out",
        "bin/trapd-agent",
    ]);
    assert_eq!(exists.status.code(), Some(1), "{exists:?}");

    // Without the helper nothing is decided; with it the answer still works.
    let challenge = host.challenge("raise_trust_generation");
    host.offer(&console(&challenge));
    host.kill();
    let socket = host.root.join("trust/helper.sock");
    std::fs::rename(&socket, host.root.join("away")).unwrap();
    assert_eq!(host.apply().status.code(), Some(1));
    std::fs::rename(host.root.join("away"), &socket).unwrap();
    host.start();
    assert_eq!(host.apply().status.code(), Some(0));
}

#[test]
fn without_a_pinned_root_every_recovery_is_refused() {
    if !root() {
        return;
    }
    let host = Host::recoverable("ctl-rootless");
    std::fs::remove_file(host.root.join("release/installation-root.json")).unwrap();
    // The vendor's release root next to it is not an anchor for recovery.
    let set = RootSet::from_keys(vec![parts(&root_signer())]).unwrap();
    std::fs::write(host.root.join("release/root-set.json"), set.to_json()).unwrap();
    let out = host.ctl(&["recovery", "challenge", "--action", "deisolate"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(stderr(&out).contains("installation_root_missing"));
    assert!(host.stored().challenge.is_none());
}

/// Files issued by the backend's own signer code, applied with `trapdctl`.
#[test]
fn files_of_the_backend_signer_are_applied() {
    if !root() {
        return;
    }
    let f: Value = serde_json::from_str(include_str!(
        "../../../crates/trapd-command/tests/backend-recovery/messages.json"
    ))
    .unwrap();
    let n = |k: &str| f[k].as_u64().unwrap();
    for (name, action) in [
        ("deisolate", RecoveryAction::Deisolate {}),
        (
            "raise_trust_generation",
            RecoveryAction::RaiseTrustGeneration {
                new_trust_generation: 5,
            },
        ),
    ] {
        let mut record = TrustRecord::new(AGENT);
        record.accepted = Some(statement(
            f["installation_id"].as_str().unwrap(),
            f["tenant_id"].as_str().unwrap(),
            [
                n("control_epoch"),
                n("membership_epoch"),
                n("trust_generation"),
            ],
        ));
        record.counter = f["challenge"]["counter"].as_u64().unwrap();
        record.challenge = Some(StoredChallenge {
            counter: record.counter,
            value: f["challenge"]["value"].as_str().unwrap().into(),
            action,
        });
        let host = Host::with_record(&format!("ctl-{name}"), &record, &f["root_set"].to_string());
        host.offer(&f["messages"][name]);
        let done = host.apply();
        assert_eq!(done.status.code(), Some(0), "{name}: {done:?}");
        assert_eq!(host.apply().status.code(), Some(3));
    }
}
