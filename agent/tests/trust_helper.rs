//! The real `trapd-agent trust-helper` behind an inherited socket, as systemd
//! starts it, and the agent's view of its files. The unit sandbox itself
//! (`ProtectSystem=strict`) needs a systemd host; here a mount namespace with
//! the same read-only trust directory stands in for it.
#![cfg(all(target_os = "linux", debug_assertions))]

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};

#[path = "trust_helper/recovery.rs"]
mod recovery;

const AGENT: &str = "agent_0123456789abcdef";

struct Host {
    root: PathBuf,
    listener: UnixListener,
    helper: Option<Child>,
}

impl Host {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("trapd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["state", "config", "log", "bin", "trust", "release"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let creds = json!({"agent_id": AGENT, "agent_secret": "s", "project_id": "p"});
        std::fs::write(root.join("state/credentials.json"), creds.to_string()).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        std::fs::write(root.join("config/command_signing.pub"), key.to_bytes()).unwrap();
        std::fs::copy(
            env!("CARGO_BIN_EXE_trapd-agent"),
            root.join("bin/trapd-agent"),
        )
        .unwrap();
        let listener = UnixListener::bind(root.join("trust/helper.sock")).unwrap();
        Self {
            root,
            listener,
            helper: None,
        }
    }

    /// Like systemd: socket on fd 3, `LISTEN_PID` naming the new process.
    fn start(&mut self) {
        let fd = self.listener.as_raw_fd();
        let mut command = Command::new("sh");
        command
            .args(["-c", "LISTEN_FDS=1 LISTEN_PID=$$ exec \"$0\" trust-helper"])
            .arg(self.root.join("bin/trapd-agent"))
            .env("TRAPD_STATE_DIR", self.root.join("state"))
            .env("TRAPD_CONFIG_DIR", self.root.join("config"))
            .env("TRAPD_LOG_DIR", self.root.join("log"))
            .env("TRAPD_TRUST_STATE_DIR", self.trust())
            .env("TRAPD_RELEASE_KEY_DIR", self.root.join("release"))
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        self.helper = Some(command.spawn().unwrap());
    }

    fn trust(&self) -> PathBuf {
        self.root.join("trust")
    }

    fn ask(&self, request: &Value) -> Value {
        ask(&self.root.join("trust/helper.sock"), request)
    }

    fn kill(&mut self) {
        if let Some(mut helper) = self.helper.take() {
            let _ = helper.kill();
            let _ = helper.wait();
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn ask(path: &Path, request: &Value) -> Value {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let body = request.to_string();
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(body.as_bytes()).unwrap();
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let mut answer = vec![0; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut answer).unwrap();
    serde_json::from_slice(&answer).unwrap()
}

/// The helper serves root only, so without root there is nothing to test.
fn root() -> bool {
    let root = nix::unistd::geteuid().is_root();
    if !root {
        eprintln!("not root: the trust helper refuses to run");
    }
    root
}

fn record(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
}

#[test]
fn helper_owns_the_record_and_survives_a_kill() {
    if !root() {
        return;
    }
    let mut host = Host::new("trust-e2e");
    host.start();
    let first = host.ask(&json!({"op":"status"}));
    assert_eq!(first["answer"], "done", "{first}");
    assert!(first["status"]["report"].is_null());
    let path = record(&host.trust()).expect("a record");
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&host.trust()), mode(&path)), (0o700, 0o600));

    // A forged config changes nothing.
    let before = std::fs::read(&path).unwrap();
    let forged = json!({"op":"config","wire":{"envelope":{},"signature":"AA=="}});
    assert_eq!(host.ask(&forged)["answer"]["config"]["result"], "refused");
    assert_eq!(std::fs::read(&path).unwrap(), before);

    host.kill();
    host.start();
    assert_eq!(host.ask(&json!({"op":"status"}))["answer"], "done");
}

#[test]
fn the_agent_can_ask_and_read_but_not_write() {
    if !root() {
        return;
    }
    let mut host = Host::new("trust-ro");
    host.start();
    host.ask(&json!({"op":"status"}));
    // The agent's mount namespace: the trust directory is read-only.
    let script = r#"
set -e
mount --bind "$1/trust" "$1/trust"
mount -o remount,ro,bind "$1/trust"
cat "$2" >/dev/null
for f in "$2" "$1/trust/policy-trust.lock" "$1/trust/new"; do
    if (echo x >> "$f") 2>/dev/null; then echo "wrote $f"; exit 1; fi
done
for f in "$2" "$1/trust/helper.sock"; do
    if rm -f "$f" 2>/dev/null; then echo "removed $f"; exit 1; fi
done
python3 -I -c '
import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
b=b"{\"op\":\"status\"}"; s.sendall(len(b).to_bytes(4,"big")+b)
assert len(s.recv(4))==4
' "$1/trust/helper.sock"
"#;
    let out = Command::new("unshare")
        .args(["-m", "sh", "-c", script, "sh"])
        .arg(&host.root)
        .arg(record(&host.trust()).unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn a_replaced_binary_hands_the_waiting_request_over() {
    if !root() {
        return;
    }
    let mut host = Host::new("trust-swap");
    host.start();
    host.ask(&json!({"op":"status"}));
    let bin = host.root.join("bin/trapd-agent");
    std::fs::copy(&bin, host.root.join("bin/new")).unwrap();
    std::fs::rename(host.root.join("bin/new"), &bin).unwrap();
    let socket = host.root.join("trust/helper.sock");
    let waiting = std::thread::spawn(move || ask(&socket, &json!({"op":"status"})));
    let status = host.helper.take().unwrap().wait().unwrap();
    assert!(status.success(), "{status}");
    // systemd sees the socket readable and starts the service again.
    host.start();
    assert_eq!(waiting.join().unwrap()["answer"], "done");
}
