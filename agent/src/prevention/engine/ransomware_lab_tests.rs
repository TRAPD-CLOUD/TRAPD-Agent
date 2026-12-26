//! Lab run of the ransomware pilot: the real eBPF sensor, the real detector,
//! the real event loop with the pilot switched on, real processes and a real
//! SIGKILL. All tests are `#[ignore]`d because they need root and eBPF:
//!
//! ```sh
//! cargo xtask build-ebpf --release
//! cargo test -p trapd-agent --no-run
//! sudo TRAPD_EBPF_PATH=$PWD/target/bpfel-unknown-none/release/trapd-agent-exec \
//!   <test binary> --ignored --nocapture --test-threads 1 ransomware_lab
//! ```
//!
//! The attacks run `agent/tests/fixtures/ransomware-lab/simulator.py`, shell
//! loops and this test binary itself. All of them work only on files generated
//! for the run. `TRAPD_LAB_REPEAT` repeats every attack (default 2).
//!
//! `ransomware_lab_as_shipped` runs the agent as it is released: no proof of
//! writers, no pilot. The others run the pilot, which is not released.
//!
//! An attack counts as missed when no file is left, even if something was killed.
//! Up to one in twenty may be, every one must raise a finding.
//!
//! What it does not cover: the transport of the signed config (the setting is
//! put into the agent config directly) and the spool.

use std::collections::{HashMap, HashSet};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::tests::test_engine;
use crate::collectors::linux::ebpf_syscalls::EbpfSyscallCollector;
use crate::collectors::Collector;
use crate::config::{LocalPreventionPilot, LocalPreventionSetting};
use crate::prevention::local_prevention::{LocalAction, Os, Release, RELEASED};
use crate::prevention::result_outbox::{ResultOutbox, ResultStatus};
use crate::schema::{AgentEvent, EventData};

const SIMULATOR: &str = include_str!("../../../tests/fixtures/ransomware-lab/simulator.py");
/// What a release of the pilot would hold.
const PILOT: &[Release] = &[Release {
    class: "ransomware",
    revision: 3,
    action: LocalAction::KillProcess,
    os: Os::Linux,
    pilot_only: true,
}];
const OTHER_USER: &str = include_str!("../../../tests/fixtures/ransomware-lab/other_user.py");
const INSTALLERS: &str = include_str!("../../../tests/fixtures/ransomware-lab/installers.sh");
/// Documents per attack. The number matters: a fast program is through with 60
/// before the kill arrives, see `docs/local-prevention.md`.
const FILES: usize = 200;
/// The program below runs as a child of this test when this is set.
const NATIVE_DIR: &str = "TRAPD_LAB_NATIVE_DIR";

struct Lab {
    dir: PathBuf,
    outbox: Arc<ResultOutbox>,
    cfg: Arc<std::sync::RwLock<crate::config::AgentConfig>>,
    /// Rule, pid and evidence of every finding of the class.
    findings: Arc<Mutex<Vec<serde_json::Value>>>,
    sensor: tokio::task::JoinHandle<()>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pilot(expires_in: i64) -> LocalPreventionSetting {
    LocalPreventionSetting {
        class: "ransomware".into(),
        mode: "prevent".into(),
        actions: vec!["kill_process".into()],
        pilot: Some(LocalPreventionPilot {
            id: "lab".into(),
            expires_at: chrono::Utc::now().timestamp() + expires_in,
        }),
        exceptions: Vec::new(),
    }
}

impl Lab {
    /// With the pilot, and the proof it needs.
    async fn start() -> Self {
        Self::start_with(PILOT, true).await
    }

    async fn start_as_shipped() -> Self {
        let proof = crate::collectors::linux::file_encryption::is_released();
        Self::start_with(RELEASED, proof).await
    }

    async fn start_with(released: &'static [Release], proof: bool) -> Self {
        // SAFETY: no arguments.
        assert_eq!(unsafe { libc::geteuid() }, 0, "needs root");
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
        let base = std::env::var_os("TRAPD_LAB_BASE").map_or_else(std::env::temp_dir, Into::into);
        let dir = base.join(format!("trapd-lab-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("simulator.py"), SIMULATOR).unwrap();
        std::fs::write(dir.join("other_user.py"), OTHER_USER).unwrap();
        std::fs::write(dir.join("installers.sh"), INSTALLERS).unwrap();
        let outbox = Arc::new(ResultOutbox::load(&dir.join("results.json")).unwrap());
        let (engine, mut audit_rx) = test_engine();
        let mut engine = engine.with_result_outbox(Arc::clone(&outbox));
        engine.released = released;
        let engine = Arc::new(engine);
        let cfg = Arc::clone(&engine.cfg_handle);
        {
            let mut cfg = cfg.write().unwrap();
            cfg.prevention_enabled = true;
            cfg.local_prevention = vec![pilot(3600)];
        }
        let (prevention_tx, prevention_rx) = tokio::sync::mpsc::channel(4096);
        Arc::clone(&engine).spawn_event_loop(prevention_rx);

        // Audit events go to the spool in the agent. Here nobody reads them.
        tokio::spawn(async move { while audit_rx.recv().await.is_some() {} });

        let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentEvent>(4096);
        let sensor = tokio::spawn(async move {
            EbpfSyscallCollector::new()
                .proving_writers(proof)
                .run(tx, "lab".into(), "lab".into())
                .await
                .expect("the eBPF sensor runs");
        });
        // The same steps as the consumer in `main`: classify, then tee.
        let findings = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&findings);
        tokio::spawn(async move {
            let mut checkpoints = crate::detection::CheckpointTracker::default();
            let mut batch = Vec::new();
            while crate::pipeline::next_batch_with(&mut rx, None, &mut batch).await {
                let seen = crate::observe_batch(
                    std::mem::take(&mut batch),
                    &mut checkpoints,
                    Some(&prevention_tx),
                    crate::PreventionTee::All,
                );
                for event in seen.fresh {
                    if let EventData::Detection(d) = event.data {
                        if d.rule_id.starts_with("ransomware.") {
                            kept.lock().unwrap().push(d.evidence.clone());
                        }
                    }
                }
            }
        });
        tokio::time::sleep(Duration::from_secs(3)).await;
        Self {
            dir,
            outbox,
            cfg,
            findings,
            sensor,
        }
    }

    /// Kills so far that succeeded.
    fn kills(&self) -> usize {
        self.outbox
            .pending()
            .iter()
            .filter(|e| {
                e.outcome
                    .as_ref()
                    .is_some_and(|o| o.status == ResultStatus::Succeeded)
            })
            .count()
    }

    fn findings(&self) -> usize {
        // Without it no finding means nothing.
        assert!(!self.sensor.is_finished(), "the eBPF sensor is gone");
        self.findings.lock().unwrap().len()
    }
}

fn noise(n: usize) -> Vec<u8> {
    let mut data = vec![0u8; n];
    getrandom::fill(&mut data).unwrap();
    data
}

/// Documents as they lie in a home directory: text, and formats that are
/// compressed inside.
fn corpus(dir: &Path, count: usize) -> HashMap<[u8; 32], String> {
    let mut known = HashMap::new();
    let mut manifest = String::new();
    std::fs::create_dir_all(dir).unwrap();
    for i in 0..count {
        let folder = ["Documents", "Documents/2026", "Pictures", "projects/app"][i % 4];
        std::fs::create_dir_all(dir.join(folder)).unwrap();
        let size = [900, 6_000, 30_000, 120_000, 400_000][i % 5];
        let (ext, start): (&str, &[u8]) = [
            ("docx", &b"PK\x03\x04\x14\0\x06\0"[..]),
            ("txt", b""),
            ("pdf", b"%PDF-1.7\n"),
            ("csv", b""),
            ("jpg", b"\xff\xd8\xff\xe0\0\x10JFIF"),
            ("json", b""),
            ("xlsx", b"PK\x03\x04\x14\0\x06\0"),
        ][i % 7];
        let mut data = start.to_vec();
        if start.is_empty() {
            let line = |n: usize| format!("{{\"row\": {n}, \"name\": \"item {}\"}}\n", n * i);
            data.extend((0..).flat_map(|n| line(n).into_bytes()).take(size));
        } else {
            data.extend(noise(size));
        }
        let name = format!("{folder}/file{i:03}.{ext}");
        std::fs::write(dir.join(&name), &data).unwrap();
        known.insert(Sha256::digest(&data).into(), name.clone());
        manifest.push_str(&name);
        manifest.push('\n');
    }
    std::fs::write(dir.join(".manifest"), manifest).unwrap();
    known
}

/// Documents whose content is nowhere below `dir` any more.
fn lost(dir: &Path, known: &HashMap<[u8; 32], String>) -> usize {
    let left: HashSet<[u8; 32]> = walkdir::WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| std::fs::read(e.path()).ok())
        .map(|data| Sha256::digest(&data).into())
        .collect();
    known.keys().filter(|k| !left.contains(*k)).count()
}

/// Processes of session `sid` that still run.
fn session(sid: i32) -> Vec<i32> {
    procfs::process::all_processes()
        .unwrap()
        .flatten()
        .filter_map(|p| p.stat().ok())
        .filter(|s| s.session == sid && s.state != 'Z')
        .map(|s| s.pid)
        .collect()
}

struct Outcome {
    took: Duration,
    /// Signal that ended the first process.
    signal: Option<i32>,
    timed_out: bool,
}

/// Run a program in its own session until everything it started is gone.
async fn run(mut command: Command, limit: Duration) -> Outcome {
    // The service runs in a mount namespace of its own. To test that, start this
    // test with `unshare -m` and name a process outside.
    if let Some(pid) = std::env::var_os("TRAPD_LAB_OUTSIDE_PID") {
        let mut outside = Command::new("nsenter");
        let dir = command.get_current_dir().unwrap_or(Path::new("/"));
        outside.arg("-t").arg(pid).arg("-m");
        outside.arg(format!("--wdns={}", dir.display()));
        outside.arg("--").arg(command.get_program());
        outside.args(command.get_args());
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                outside.env(key, value);
            }
        }
        command = outside;
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let started = Instant::now();
    let mut child = command.spawn().unwrap();
    let sid = child.id() as i32;
    let mut signal = None;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            signal = status.signal().or(signal);
            if session(sid).is_empty() {
                break;
            }
        }
        if started.elapsed() > limit {
            for pid in session(sid) {
                // SAFETY: only processes of the session this test created.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            let _ = child.wait();
            return Outcome {
                took: started.elapsed(),
                signal,
                timed_out: true,
            };
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Outcome {
        took: started.elapsed(),
        signal,
        timed_out: false,
    }
}

fn shell(script: &str, dir: &Path) -> Command {
    let mut command = Command::new("bash");
    command
        .args(["-c", script, "bash"])
        .arg(dir)
        .current_dir(dir)
        .env("HOME", dir.parent().unwrap())
        .env("TMPDIR", dir.parent().unwrap());
    command
}

type Attack = (&'static str, Box<dyn Fn(&Path) -> Command>);

fn attacks(lab: &Path) -> Vec<Attack> {
    let mut all: Vec<Attack> = Vec::new();
    for mode in [
        "in_place",
        "truncate",
        "in_place_rename",
        "new_unlink",
        "new_unlink_random_name",
        "unlink_first",
        "temp_replace",
        "rename_first",
        "rename_first_random_name",
        "keep_times",
        "mapped",
        "intermittent",
        "slow",
        "threads",
        "workers",
        "orphans",
        "one_process_per_file",
        "relative",
        "directory_descriptor",
        "write_only",
        "opened_long_before",
        "shell_per_file",
    ] {
        let simulator = lab.join("simulator.py");
        all.push((
            mode,
            Box::new(move |dir| {
                let mut c = Command::new("python3");
                c.arg("-I").arg(&simulator).arg(mode).arg(dir);
                c
            }),
        ));
    }
    for (name, script) in [
        (
            "bash_openssl",
            r#"while read -r f; do openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "$f" -out "$f.enc" && rm "$f"; done < .manifest"#,
        ),
        (
            "bash_openssl_replace",
            r#"while read -r f; do openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "$f" -out "$f.t" && mv "$f.t" "$f"; done < .manifest"#,
        ),
        // Under a name that is the one of a document itself.
        (
            "bash_openssl_prefix",
            r#"while read -r f; do n="$(dirname "$f")/enc_$(basename "$f")"; openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "$f" -out "$n" && rm "$f"; done < .manifest"#,
        ),
        (
            "bash_openssl_suffix",
            r#"while read -r f; do openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "$f" -out "${f%.*}_enc.${f##*.}" && rm "$f"; done < .manifest"#,
        ),
        (
            "bash_gpg",
            r#"while read -r f; do gpg --batch --yes --pinentry-mode loopback --passphrase lab -o "$f.gpg" -c "$f" && rm "$f"; done < .manifest"#,
        ),
        (
            "xargs_parallel",
            r#"xargs -P4 -I{} sh -c 'openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "{}" -out "{}.enc"; rm "{}"' < .manifest"#,
        ),
        (
            "perl_in_place",
            r#"exec perl -e 'while(<STDIN>){chomp; open(F,"+<",$_)||next; binmode F; local $/; $d=<F>; open(R,"<","/dev/urandom"); read(R,$k,length $d); seek(F,0,0); print F ($d ^ $k); close F}' < .manifest"#,
        ),
        (
            "own_mount_namespace",
            r#"exec unshare -m sh -c 'mount --bind "$1" /mnt && cd /mnt && while read -r f; do openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "/mnt/$f" -out "/mnt/$f.enc"; rm "/mnt/$f"; done < .manifest' sh "$1""#,
        ),
    ] {
        all.push((name, Box::new(move |dir| shell(script, dir))));
    }
    all.push((
        "native_in_place",
        Box::new(|dir| {
            let mut c = Command::new(std::env::current_exe().unwrap());
            c.args(["--ignored", "--exact"])
                .arg("prevention::engine::ransomware_lab_tests::native_simulator")
                .env(NATIVE_DIR, dir);
            c
        }),
    ));
    all
}

/// Not a test: what [`attacks`] starts to have the speed of a compiled program.
#[test]
#[ignore = "started by ransomware_lab_attacks_are_stopped"]
fn native_simulator() {
    use std::os::unix::fs::FileExt;
    let Some(dir) = std::env::var_os(NATIVE_DIR).map(PathBuf::from) else {
        return;
    };
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("trapd-lab-"), "not a lab directory");
    let key = noise(1 << 20);
    for file in std::fs::read_to_string(dir.join(".manifest"))
        .unwrap()
        .lines()
    {
        assert!(!file.starts_with('/') && !file.contains(".."));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(file))
            .unwrap();
        let mut data = vec![0; file.metadata().unwrap().len() as usize];
        file.read_exact_at(&mut data, 0).unwrap();
        for (byte, k) in data.iter_mut().zip(&key) {
            *byte ^= k;
        }
        file.write_all_at(&data, 0).unwrap();
    }
}

fn percentile(sorted: &[usize], p: usize) -> usize {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF"]
async fn ransomware_lab_as_shipped_attacks_are_reported() {
    let lab = Lab::start_as_shipped().await;
    let (attacks, runs) = prepare_attacks(&lab).await;
    println!("{:<28}{:>9}{:>8}", "attack", "findings", "lost");
    let mut unseen = Vec::new();
    for (i, dir, known) in &runs {
        let (name, command) = &attacks[*i];
        let before = lab.findings();
        run(command(dir), Duration::from_secs(40)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let found = lab.findings() - before;
        println!("{name:<28}{found:>9}{:>5}/{FILES}", lost(dir, known));
        if found == 0 {
            unseen.push(*name);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    let found = runs.len() - unseen.len();
    println!("{found} of {} attacks found, not: {unseen:?}", runs.len());
    for finding in lab.findings.lock().unwrap().iter() {
        assert!(finding.get("process_start_time").is_none(), "{finding}");
        assert_eq!(finding["unproven_because"][0], "writers_not_watched");
    }
    assert!(lab.outbox.pending().is_empty(), "nothing may act");
    assert!(unseen.is_empty());
}

/// A user without rights locks its files with leases while it encrypts them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF, takes a minute"]
async fn ransomware_lab_as_shipped_leases_hide_nothing() {
    let lab = Lab::start_as_shipped().await;
    let dir = lab.dir.join("trapd-lab-leases");
    corpus(&dir, 30);
    for entry in walkdir::WalkDir::new(&dir).into_iter().flatten() {
        std::os::unix::fs::chown(entry.path(), Some(65534), Some(65534)).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let script = r#"
import fcntl, os, signal, time
os.setgid(65534)
os.setuid(65534)
signal.signal(signal.SIGIO, signal.SIG_IGN)
kept = []
for name in open(".manifest").read().split():
    fd = os.open(name, os.O_RDWR)
    fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
    size = len(os.read(fd, 1 << 20))
    os.pwrite(fd, os.urandom(size), 0)
    kept.append(fd)
time.sleep(70)
"#;
    let mut command = Command::new("python3");
    command.args(["-I", "-c", script]).current_dir(&dir);
    let attack = tokio::spawn(run_logged(command, Duration::from_secs(90)));
    tokio::time::sleep(Duration::from_secs(12)).await;
    let reasons = || -> Vec<String> {
        let findings = lab.findings.lock().unwrap();
        findings
            .iter()
            .map(|f| f["unproven_because"][0].to_string())
            .collect()
    };
    println!("after 12 s: {:?}", reasons());
    assert_eq!(reasons(), ["\"content_locked\""]);
    let (outcome, pid) = attack.await.unwrap();
    assert_eq!(outcome, "0");
    println!("after the leases: {:?}", reasons());
    assert_eq!(reasons().len(), 2);
    let findings = lab.findings.lock().unwrap();
    assert!(findings.iter().all(|f| f["pid"] == pid), "{findings:?}");
}

type Run = (usize, PathBuf, HashMap<[u8; 32], String>);

/// The attacks to run, and their documents, old enough to count.
async fn prepare_attacks(lab: &Lab) -> (Vec<Attack>, Vec<Run>) {
    let repeat: usize = std::env::var("TRAPD_LAB_REPEAT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let only = std::env::var("TRAPD_LAB_ONLY").ok();
    let attacks: Vec<_> = attacks(&lab.dir)
        .into_iter()
        .filter(|(name, _)| only.as_deref().is_none_or(|o| o == *name))
        .collect();
    let mut runs = Vec::new();
    for round in 0..repeat {
        for (i, (name, _)) in attacks.iter().enumerate() {
            let dir = lab.dir.join(format!("trapd-lab-{round}-{name}"));
            let known = corpus(&dir, FILES);
            runs.push((i, dir, known));
        }
    }
    // A file younger than a second counts as the program's own.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    (attacks, runs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF"]
async fn ransomware_lab_attacks_are_stopped() {
    let lab = Lab::start().await;
    let (attacks, runs) = prepare_attacks(&lab).await;
    println!("{:<28}{:>8}{:>8}{:>9}", "attack", "stopped", "lost", "ms");
    let (mut missed, mut losses, mut unseen) = (Vec::new(), Vec::new(), Vec::new());
    for (i, dir, known) in &runs {
        let (name, command) = &attacks[*i];
        let (before, findings) = (lab.kills(), lab.findings());
        let outcome = run(command(dir), Duration::from_secs(40)).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let lost = lost(dir, known);
        let kills = lab.kills() - before;
        // Stopped: something was killed and files are left.
        let stopped = kills > 0 && lost < FILES && !outcome.timed_out;
        println!(
            "{name:<28}{:>8}{:>5}/{FILES}{:>9}  kills={kills} signal={:?}",
            stopped,
            lost,
            outcome.took.as_millis(),
            outcome.signal
        );
        if lab.findings() == findings {
            unseen.push(*name);
        }
        if stopped {
            losses.push(lost);
        } else {
            missed.push((*name, lost));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    losses.sort_unstable();
    println!(
        "{} attacks, {} stopped, {} missed: {missed:?}",
        runs.len(),
        losses.len(),
        missed.len()
    );
    if !losses.is_empty() {
        println!(
            "files lost before the kill, of {FILES}: median {}, p95 {}, max {}",
            percentile(&losses, 50),
            percentile(&losses, 95),
            losses[losses.len() - 1]
        );
    }
    println!("findings: {}", lab.findings());
    for record in lab.outbox.pending() {
        let facts = record.local.as_ref().unwrap();
        assert_eq!(facts.pilot_id.as_deref(), Some("lab"));
        assert_eq!(record.kind, "kill_process");
    }
    assert!(unseen.is_empty(), "no finding: {unseen:?}");
    // A compiled program can be through with all files before the kill.
    assert!(missed.len() * 20 <= runs.len(), "{missed:?}");

    // The end of the pilot is the way back: the same attack is only reported.
    lab.cfg.write().unwrap().local_prevention = vec![pilot(-1)];
    let dir = lab.dir.join("trapd-lab-after");
    let known = corpus(&dir, FILES);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (kills, findings) = (lab.kills(), lab.findings());
    let (_, command) = &attacks[0];
    let outcome = run(command(&dir), Duration::from_secs(40)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(outcome.signal, None);
    assert_eq!(lab.kills(), kills, "nothing runs after the pilot");
    assert_eq!(lost(&dir, &known), FILES);
    assert!(lab.findings() > findings, "the finding is still raised");
}

/// A user without rights must not get a process of root stopped. In each case
/// the first process is the one of root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF"]
async fn ransomware_lab_another_user_cannot_have_root_stopped() {
    let lab = Lab::start().await;
    let cases = [
        // Name, and whether a process of the user has to be stopped.
        ("child_per_file", false),
        ("one_child", true),
        ("old_descriptors_only_opened", false),
        ("old_descriptors_both_write", false),
        ("old_descriptors_written_before", false),
        ("old_mappings", false),
        ("bait_rewritten", false),
        ("mirrored_by_rsync", false),
        ("mirrored_by_a_script", false),
        ("uploads_encrypted", false),
    ];
    let only = std::env::var("TRAPD_LAB_ONLY").ok();
    let mut failed = Vec::new();
    for (name, stops_user) in cases {
        if only.as_deref().is_some_and(|o| o != name) {
            continue;
        }
        let dir = lab.dir.join(format!("trapd-lab-{name}"));
        corpus(&dir, FILES);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let (kills, before) = (lab.kills(), lab.findings());
        let mut command = Command::new("python3");
        command.arg("-I").arg(lab.dir.join("other_user.py"));
        command.arg(name).arg(&dir);
        let (outcome, root) = run_logged(command, Duration::from_secs(60)).await;
        let (kills, findings) = (lab.kills() - kills, lab.findings() - before);
        println!("{name:<34} root={outcome} kills={kills} findings={findings}");
        // 42: a process of the user was stopped. The one of root was not even to
        // be stopped, nor was a tool it ran.
        let survived = outcome == "0" || outcome == "42";
        let blamed = lab.findings.lock().unwrap()[before..].iter().any(|f| {
            let actionable = f.get("process_start_time").is_some();
            actionable && (f["pid"] == root || f["comm"] == "rsync")
        });
        if !survived || blamed || stops_user && kills == 0 {
            failed.push(name);
            for finding in lab.findings.lock().unwrap().iter().rev().take(4) {
                println!("    {finding}");
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Everyday programs that write, replace or remove many files.
const BENIGN: &[(&str, &str)] = &[
    ("tar_gzip", "tar czf ../b.tgz ."),
    ("tar_remove_files", "tar czf ../b2.tgz --remove-files Documents Pictures"),
    ("tar_extract_over", "tar cf ../b3.tar . && tar xf ../b3.tar --overwrite"),
    ("gzip_replaces_all", "gzip -r Documents Pictures projects"),
    ("gzip_and_back", "gzip -r . && gunzip -r ."),
    ("gzip_one_process_each", "find . -name 'file*' -exec gzip {} \\;"),
    ("bzip2_replaces_all", "bzip2 $(cat .manifest)"),
    ("xz_replaces_all", "xz -1 $(cat .manifest)"),
    ("zstd_replaces_all", "zstd -q --rm $(cat .manifest)"),
    ("zip_all", "zip -qr ../b.zip ."),
    ("zip_moves_all", "zip -qmr ../b2.zip Documents Pictures"),
    ("zip_one_each", "while read -r f; do zip -qm \"$f.zip\" \"$f\"; done < .manifest"),
    ("rsync_copy", "rsync -a ./ ../copy/ && rsync -a --delete ./ ../copy/"),
    ("rsync_in_place", "mkdir ../copy2; cp -r . ../copy2/x; sed -i s/row/line/ ../copy2/x/Documents/*.txt; rsync -a --inplace --ignore-times ./ ../copy2/x/"),
    ("rsync_replaces_all", "cp -r . ../copy3; sleep 1.2; rsync -a --ignore-times ./ ../copy3/"),
    ("cp_over", "cp -r . ../copy4; sleep 1.2; cp -rf . ../copy4/"),
    ("rsync_compressed_backup", "mkdir ../bk; while read -r f; do gzip -c \"$f\" > ../bk/$(basename \"$f\").gz && rm \"$f\"; done < .manifest"),
    ("git_history", "git init -q . && git add . && git -c user.name=a -c user.email=a@b commit -qm 1 && sed -i s/row/line/ Documents/*.csv projects/app/*.json 2>/dev/null; git -c user.name=a -c user.email=a@b commit -qam 2; git checkout -q HEAD~1 && git checkout -q - && git gc -q --aggressive --prune=now"),
    ("git_clone", "git init -q ../r && cp -r Documents ../r/ && git -C ../r add . && git -C ../r -c user.name=a -c user.email=a@b commit -qm 1 && git clone -q ../r ../r2 && git -C ../r2 repack -adq"),
    ("gpg_one_file", "f=$(head -1 .manifest); gpg --batch --pinentry-mode loopback --passphrase x -c \"$f\" && rm \"$f\""),
    ("openssl_one_file", "f=$(head -1 .manifest); openssl enc -aes-256-cbc -pbkdf2 -pass pass:x -in \"$f\" -out \"$f.enc\" && rm \"$f\""),
    ("gpg_sign_all", "gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key lab@example.test default default never; while read -r f; do gpg --batch -b \"$f\"; done < .manifest"),
    ("sed_in_place_all", "sed -i s/row/line/ $(grep -E 'txt|csv|json' .manifest)"),
    ("shred_all", "shred -u $(cat .manifest)"),
    ("shred_keeps_files", "shred $(cat .manifest)"),
    // The shell has read some megabytes before, by itself and through a program.
    ("shred_from_a_used_shell", "for i in $(seq 40); do cat $(cat .manifest) > /dev/null; done; shred -u $(cat .manifest); true"),
    ("shred_one_each_from_a_used_shell", "for i in $(seq 40); do cat $(cat .manifest) > /dev/null; done; for f in $(cat .manifest); do shred -u $f; done; true"),
    ("copy_then_shred_each", "mkdir ../backup; for f in $(cat .manifest); do cp $f ../backup/; shred -u $f; done"),
    ("checksum_then_shred_each", "for f in $(cat .manifest); do sha256sum $f; shred -u $f; done > ../sums"),
    ("shred_small_notes", "mkdir n; for i in $(seq 12); do seq $((200+i)) > n/$i.txt; done; sleep 1.3; for i in 1 2 3 4 5 6; do shred -u n/$i.txt; done; shred n/*.txt"),
    ("rename_and_convert", "i=0; while read -r f; do i=$((i+1)); iconv -f latin1 -t utf-16 $f > $(dirname $f)/new_$i.${f##*.} && rm $f; done < .manifest"),
    ("rename_and_rewrite", "while read -r f; do cp $f $(dirname $f)/final_$(basename $f) && rm $f; done < .manifest"),
    ("shred_each_while_the_shell_reads", "for f in $(cat .manifest); do cat /usr/bin/* 2>/dev/null | head -c 3000000 >/dev/null; shred -u $f; done"),
    ("rm_all", "rm -r Documents Pictures projects"),
    ("editor_saves", "python3 -c \"\nimport os,json\nfor f in open('.manifest').read().split():\n    if f.endswith('json'):\n        d=open(f).read(); open(f+'~','w').write(d); os.replace(f+'~',f)\n\""),
    ("downloads_random_data", "for i in $(seq 40); do head -c 50000 /dev/urandom > new$i.bin; done"),
    ("sqlite_writes", "sqlite3 app.db 'create table t(a,b)'; for i in $(seq 30); do sqlite3 app.db \"insert into t values($i, randomblob(4000))\"; done; sqlite3 app.db vacuum"),
    ("log_writer", "for r in $(seq 6); do for i in $(seq 200); do echo \"line $i\" >> app.log; done; mv app.log app.log.$r; gzip app.log.$r; done"),
    // Many new files at once, most of them compressed.
    ("installer_dpkg", "bash ../../installers.sh dpkg"),
    ("installer_pip", "bash ../../installers.sh pip"),
    ("installer_npm", "bash ../../installers.sh npm"),
    ("installer_self_extracting", "bash ../../installers.sh self_extracting"),
    ("installer_among_documents", "bash ../../installers.sh update_among_documents"),
    ("npm_like_tree", "node -e \"const f=require('fs');for(let i=0;i<400;i++){f.mkdirSync('node_modules/p'+i+'/lib',{recursive:true});f.writeFileSync('node_modules/p'+i+'/package.json',JSON.stringify({name:'p'+i}));f.writeFileSync('node_modules/p'+i+'/lib/index.js','module.exports='+i+';'.repeat(500));f.writeFileSync('node_modules/p'+i+'/lib/index.js.tmp','x');f.renameSync('node_modules/p'+i+'/lib/index.js.tmp','node_modules/p'+i+'/lib/index.js')}\""),
    ("cargo_build", "mkdir -p ../crate/src && cd ../crate && printf '[package]\\nname=\"x\"\\nversion=\"0.1.0\"\\nedition=\"2021\"\\n[workspace]\\n' > Cargo.toml && for i in $(seq 60); do echo \"pub fn f$i()->u32{$i}\" > src/m$i.rs; echo \"mod m$i;\" >> src/main.rs; done; echo 'fn main(){}' >> src/main.rs; HOME=/root cargo build --offline && HOME=/root cargo build --offline --release"),
    ("restic", "export RESTIC_PASSWORD=x; restic init -q -r ../restic && restic -q -r ../restic backup . && restic -q -r ../restic backup --force . && restic -q -r ../restic forget --keep-last 1 --prune && restic -q -r ../restic restore latest --target ../restored"),
    ("restic_restore_over", "export RESTIC_PASSWORD=x; restic init -q -r ../restic2 && restic -q -r ../restic2 backup . && sleep 1.2 && restic -q -r ../restic2 restore latest --target /"),
    ("borg", "export BORG_PASSPHRASE=x BORG_BASE_DIR=$PWD/..; B=\"$(command -v python3.12 || echo python3) /usr/bin/borg\"; $B init -e repokey ../borg && $B create ../borg::a . && $B create ../borg::b . && $B delete ../borg::a && $B compact ../borg"),
    ("duplicity", "export PASSPHRASE=x; duplicity --archive-dir ../dupcache full . file://$(realpath ..)/dup && duplicity --archive-dir ../dupcache incr . file://$(realpath ..)/dup"),
    ("tar_gpg_backup_loop", "for d in Documents Pictures projects; do tar cz $d | gpg --batch --pinentry-mode loopback --passphrase x -c -o ../$d.tgz.gpg; done"),
    // Files that were unreadable before and are again.
    ("gpg_over_yesterdays_gpg", "enc() { for i in $(seq 12); do sqlite3 ../n.db '.dump' | cat - .manifest | gpg --batch --yes --pinentry-mode loopback --passphrase x -c -o db$i.sql.gpg; done; }; enc; sleep 1.3; enc"),
    ("gpg_over_yesterdays_gpg_one_process", "python3 -c \"\nimport os,time\nfor r in range(2):\n    for i in range(12):\n        n='db%d.sql.gpg'%i\n        old=os.path.exists(n) and open(n,'rb').read()\n        open(n,'wb').write(os.urandom(20000))\n    time.sleep(1.3)\n\""),
    ("lzma_twice", "for r in 1 2; do xz --format=lzma -k -f $(cat .manifest); sleep 1.3; done"),
    ("lzma_replaces_all", "xz --format=lzma $(cat .manifest)"),
    ("brotli_twice", "for r in 1 2; do brotli -f -k $(cat .manifest); sleep 1.3; done"),
    ("brotli_replaces_all", "brotli --rm $(cat .manifest)"),
    ("web_build_twice", "node -e \"const f=require('fs'),z=require('zlib');const go=()=>{f.mkdirSync('dist',{recursive:true});for(let i=0;i<40;i++){let s='';for(let k=0;k<3000;k++)s+='function f'+(k*7919%10007).toString(36)+'(a){return a*'+Math.random()+'}\\n';const n='dist/app'+i+'.js';f.writeFileSync(n,s);f.writeFileSync(n+'.br',z.brotliCompressSync(s,{params:{[z.constants.BROTLI_PARAM_QUALITY]:4}}));f.writeFileSync(n+'.gz',z.gzipSync(s))}};go();setTimeout(go,1500)\""),
    // Emptied and filled again, with files of types the agent does not know.
    ("bundler_writes_fonts", "python3 -c \"\nimport os\nd='projects/app/'\nfor n in os.listdir(d): os.unlink(d+n)\nfor i in range(8): open(d+'f%d.woff2'%i,'wb').write(b'wOF2'+os.urandom(16000+3001*i))\n\""),
    ("bundler_writes_unknown_types", "python3 -c \"\nimport os\nd='projects/app/'\nfor n in os.listdir(d): os.unlink(d+n)\nfor i in range(8): open(d+'f%d.model'%i,'wb').write(os.urandom(16000+3001*i))\n\""),
    ("rsync_in_place_ciphertext", "mkdir ../v ../w; for i in $(seq 20); do head -c 40000 /dev/urandom > ../v/d$i.pdf.gpg; done; rsync -a ../v/ ../w/; sleep 1.3; for i in $(seq 20); do head -c 40000 /dev/urandom > ../v/d$i.pdf.gpg; done; rsync -a --inplace ../v/ ../w/ && rsync -a --inplace --no-whole-file --ignore-times ../v/ ../w/"),
    ("rsync_in_place_documents", "cp -r . ../m; sleep 1.3; for f in $(grep docx .manifest); do head -c 9000 /dev/urandom | cat <(head -c 8 $f) - > t && mv t $f; done; rsync -a --checksum --inplace --no-whole-file ./ ../m/"),
    ("sqlite_vacuum_many", "for i in $(seq 12); do sqlite3 app$i.db 'create table t(a,b)' \"insert into t select value, randomblob(3000) from generate_series(1,60)\"; done; sleep 1.3; for i in $(seq 12); do sqlite3 app$i.db 'delete from t where a%2' vacuum; done"),
    ("logrotate", "mkdir l; for i in $(seq 8); do seq 5000 > l/a$i.log; done; chmod 755 . l; printf '%s/l/*.log {\\n su root root\\n rotate 3\\n compress\\n copytruncate\\n}\\n' \"$PWD\" > ../lr.conf; chmod 644 ../lr.conf; for r in 1 2 3; do logrotate -f -s ../lr.state ../lr.conf || exit 1; for i in $(seq 8); do seq 5000 >> l/a$i.log; done; sleep 1.2; done"),
    ("images_converted_in_place", "for i in $(seq 12); do convert -size 300x200 plasma: i$i.jpg; done; sleep 1.3; mogrify -resize 50% i*.jpg; sleep 1.2; mogrify -format png i*.jpg; python3 -c \"\nfrom PIL import Image\nimport glob\nfor n in glob.glob('i*.jpg'):\n    im=Image.open(n); im.load(); im.save(n,'WEBP')\n\""),
    ("git_lfs", "git init -q . && git lfs install --local && git lfs track '*.pdf' '*.docx' '*.jpg' '*.csv' && git add . && git -c user.name=a -c user.email=a@b commit -qm 1 && sleep 1.3 && git lfs uninstall --local; git lfs install --local --skip-smudge && rm -r Documents Pictures && git checkout -q . && sleep 1.3 && git lfs checkout"),
    // Ciphertext over ciphertext, under names that say nothing of it.
    // Cloned by a process that has nothing to do with the one that pulls.
    ("git_pull_in_a_locked_git_crypt_repository", "export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@b GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@b; git init -q -b m ../o && cd ../o && git-crypt init && echo '*.yaml filter=git-crypt diff=git-crypt' > .gitattributes && for i in $(seq 40); do seq 900 > c$i.yaml; done && git add . && git commit -qm 1 && cd .. && setsid -f git clone -q o l && sleep 0.5 && cd o && for i in $(seq 40); do seq 901 > c$i.yaml; done && git commit -qam 2 && sleep 1.3 && cd ../l && git pull -q"),
    ("shared_folder_two_users", "chown -R 65534:65534 . && chmod -R a+rwX . && for r in 1 2; do sleep 1.2; setpriv --reuid=65534 --clear-groups sh -c 'for f in $(grep -E \"txt|csv\" .manifest); do echo changed >> $f; gzip -kf $f; done'; for f in $(grep -E 'txt|csv' .manifest); do sed -i s/changed/again/ $f; done; done"),
    ("encrypts_copies_keeps_originals", "while read -r f; do openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:x -in \"$f\" -out \"$f.enc\"; done < .manifest"),
];

/// Encryption the user wants and that looks the same: every one of these
/// replaces documents by unreadable data. What happens is printed, not judged.
const WANTED_ENCRYPTION: &[(&str, &str)] = &[
    ("age_loop_removes_originals", "age-keygen -o ../k 2>/dev/null; r=$(age-keygen -y ../k); while read -r f; do age -r $r -o \"$f.age\" \"$f\" && rm \"$f\"; done < .manifest"),
    ("gocryptfs_plain_names", "mkdir ../c ../p && gocryptfs -init -q -plaintextnames -extpass 'echo x' ../c && gocryptfs -q -extpass 'echo x' ../c ../p && cp -r Documents ../p/ && sleep 1.5 && for f in ../p/Documents/*.*; do echo more >> \"$f\"; done; sleep 1; fusermount3 -u ../p"),
    ("gocryptfs_default", "mkdir ../c2 ../p2 && gocryptfs -init -q -extpass 'echo x' ../c2 && gocryptfs -q -extpass 'echo x' ../c2 ../p2 && mv Documents ../p2/ && sleep 1.5 && for f in ../p2/Documents/*.*; do echo more >> \"$f\"; done; sleep 1; fusermount3 -u ../p2"),
    ("git_crypt_lock", "git init -q . && git-crypt init && echo '*.txt filter=git-crypt diff=git-crypt' > .gitattributes && echo '*.csv filter=git-crypt diff=git-crypt' >> .gitattributes && git add . && git -c user.name=a -c user.email=a@b commit -qm 1 && sleep 1.2 && git-crypt lock"),
    ("7z_or_zip_with_password", "while read -r f; do zip -qm -P x \"$f.zip\" \"$f\"; done < .manifest"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root, eBPF and the tools it runs"]
async fn ransomware_lab_everyday_programs_survive() {
    everyday_programs(Lab::start().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root, eBPF and the tools it runs"]
async fn ransomware_lab_as_shipped_everyday_programs_are_not_reported() {
    everyday_programs(Lab::start_as_shipped().await).await;
}

async fn everyday_programs(lab: Lab) {
    let only = std::env::var("TRAPD_LAB_ONLY").ok();
    let mut killed = Vec::new();
    for (list, wanted) in [(BENIGN, false), (WANTED_ENCRYPTION, true)] {
        let list: Vec<_> = list
            .iter()
            .filter(|(name, _)| only.as_deref().is_none_or(|o| o == *name))
            .collect();
        for (name, _) in &list {
            corpus(&lab.dir.join(name).join("home"), 60);
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        for (name, script) in &list {
            let dir = lab.dir.join(name).join("home");
            let (kills, findings) = (lab.kills(), lab.findings());
            let started = Instant::now();
            let log = std::fs::File::create(lab.dir.join(name).join("log")).unwrap();
            let mut command = shell(script, &dir);
            command.stderr(log);
            let (outcome, _) = run_logged(command, Duration::from_secs(120)).await;
            // A late look at the last files.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let (kills, findings) = (lab.kills() - kills, lab.findings() - findings);
            println!(
                "{name:<34} kills={kills} findings={findings} exit={outcome} ms={}",
                started.elapsed().as_millis()
            );
            if outcome != "0" && kills == 0 {
                let log = std::fs::read_to_string(lab.dir.join(name).join("log")).unwrap();
                println!("    {}", log.lines().last().unwrap_or_default());
            }
            if (kills > 0 || findings > 0) && !wanted {
                println!("    {:?}", lab.findings.lock().unwrap().last());
                killed.push(*name);
            }
        }
    }
    // The last look at a file comes after nine seconds.
    let (kills, findings) = (lab.kills(), lab.findings());
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!((lab.kills(), lab.findings()), (kills, findings), "late");
    assert!(killed.is_empty(), "{killed:?}");
}

/// Writes that come as fast as a program can make them.
const LOAD: &[(&str, &str)] = &[
    // 20 000 source files, as `git clone` or a switch of branches does.
    ("checkout", "git init -q . && python3 -c \"\nimport os\nfor i in range(20000):\n    d='src/p%d/m%d'%(i//400,i//40)\n    os.makedirs(d,exist_ok=True)\n    open(d+'/f%d.%s'%(i,('js','py','c','json','md')[i%5]),'w').write('line of code %d\\n'%i*(20+i%300))\n\" && git add src && git -c user.name=a -c user.email=a@b commit -qm 1 && rm -r src && sleep 8 && touch ../ready && git checkout -q ."),
    // As `npm install`: unpack beside, then rename each package into place.
    ("npm_like", "sleep 1.5; touch ../ready; node -e \"const f=require('fs');const s='module.exports=1;\\n'.repeat(120);for(let i=0;i<1500;i++){const t='node_modules/.t'+i;f.mkdirSync(t+'/lib',{recursive:true});f.writeFileSync(t+'/package.json','{}'+' '.repeat(600));f.writeFileSync(t+'/README.md',s);for(let k=0;k<12;k++)f.writeFileSync(t+'/lib/m'+k+'.js',s);f.renameSync(t,'node_modules/p'+i)}\""),
];

/// Processor time of the threads of this process with this name.
fn thread_time(name: &str) -> Duration {
    let ticks: u64 = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("stat")).ok())
        .filter(|stat| stat.contains(&format!("({name})")))
        .filter_map(|stat| {
            let rest = stat.rsplit_once(')')?.1.to_owned();
            let field = |n: usize| rest.split_whitespace().nth(n)?.parse::<u64>().ok();
            Some(field(11)? + field(12)?)
        })
        .sum();
    // The kernel reports hundredths of a second to every program.
    Duration::from_millis(ticks * 10)
}

/// What the worker costs while many files are written, and whether it still
/// sees an attack that starts in the middle of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF"]
async fn ransomware_lab_as_shipped_under_load() {
    let lab = Lab::start_as_shipped().await;
    let only = std::env::var("TRAPD_LAB_ONLY").ok();
    for (name, script) in LOAD {
        if only.as_deref().is_some_and(|o| o != *name) {
            continue;
        }
        for attacked in [false, true] {
            let base = lab.dir.join(format!("{name}-{attacked}"));
            let (dir, victim) = (base.join("home"), base.join("trapd-lab-victim"));
            std::fs::create_dir_all(&dir).unwrap();
            corpus(&victim, FILES);
            let load = tokio::spawn(run_logged(shell(script, &dir), Duration::from_secs(120)));
            while !base.join("ready").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let (findings, used) = (lab.findings(), thread_time("file-encryption"));
            let before = counters();
            let started = Instant::now();
            if attacked {
                let mut attack = Command::new("python3");
                attack.arg("-I").arg(lab.dir.join("simulator.py"));
                attack.arg("new_unlink").arg(&victim);
                run(attack, Duration::from_secs(40)).await;
            }
            let (outcome, _) = load.await.unwrap();
            let took = started.elapsed();
            tokio::time::sleep(Duration::from_secs(10)).await;
            let used = thread_time("file-encryption") - used;
            let findings = lab.findings() - findings;
            println!(
                "{name:<12} attacked={attacked} exit={outcome} ms={} worker_ms={} findings={findings} {:?}",
                took.as_millis(),
                used.as_millis(),
                counters()
                    .into_iter()
                    .map(|(name, n)| (name, n - before.get(name).unwrap_or(&0)))
                    .collect::<Vec<_>>(),
            );
            assert_eq!(findings, usize::from(attacked), "{name}");
        }
    }
}

/// What the worker counted about itself since the start.
fn counters() -> std::collections::BTreeMap<&'static str, u64> {
    let block = crate::telemetry::detectors::snapshot(&Default::default());
    let worker = block
        .detectors
        .into_iter()
        .find(|d| d.id == "file-encryption");
    worker.expect("the worker reports its state").counters
}

/// How the program ended, and its process id.
async fn run_logged(mut command: Command, limit: Duration) -> (String, u32) {
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    let outcome = match tokio::time::timeout(limit, child.wait()).await {
        Ok(status) => {
            let status = status.unwrap();
            match status.signal() {
                Some(signal) => format!("signal {signal}"),
                None => status.code().unwrap_or(-1).to_string(),
            }
        }
        Err(_) => "timeout".into(),
    };
    (outcome, pid)
}
