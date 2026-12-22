//! The trust record on Windows: owned by the agent service, which answers the
//! MSI uninstall action over a named pipe.
//!
//! **Why no separate service.** The agent runs as LocalSystem. Microsoft lists
//! `SeDebugPrivilege` (enabled), `SeTakeOwnershipPrivilege`,
//! `SeRestorePrivilege` and `SeTcbPrivilege` for that account, so whatever DACL
//! a second service with its own SID put on the directory, a compromised agent
//! could rewrite it or the service itself. It would add privileged code and an
//! installer change without adding a boundary. The record is therefore
//! protected against unprivileged users only. The ACL also denies administrators
//! a plain write, but an administrator can become SYSTEM (B-0041 D4).
//!
//! **Why a pipe.** After the first policy statement an uninstall token needs a
//! signed time, which only the agent's heartbeat obtains. The uninstall action
//! runs before `StopServices`, so the agent is still there to be asked.

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use tracing::warn;
use trapd_command::trust::protocol::Request;

use super::owner::{ask_owner, ask_peer, route, serve_peer, Owner, Route};
use super::{host, Reached};
use crate::selfprotect::guard::ipc::{connect_named, Listener, PIPE_SDDL};
use crate::selfprotect::guard::{control, Peer};

const PIPE_NAME: &str = r"\\.\pipe\trapd-trust";
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than a commit takes on a slow disk.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
const REBIND_PAUSE: Duration = Duration::from_secs(5);
const ERROR_FILE_NOT_FOUND: i32 = 2;

static OWNER: OnceLock<Mutex<Owner>> = OnceLock::new();

/// Whether this process is the agent that owns the record.
pub(super) fn is_owner() -> bool {
    OWNER.get().is_some()
}

/// Make this process the owner of the record. Called once by the agent, before
/// anything asks for the trust state. Does nothing while the gate is closed.
pub fn start() {
    if !super::released(true) {
        return;
    }
    let owner = OWNER.get_or_init(|| {
        Mutex::new(Owner::new(|| {
            let mut service = host::open_service()?;
            Ok(Box::new(move |request| service.handle(request)))
        }))
    });
    tokio::spawn(serve(PIPE_NAME, PIPE_SDDL, owner, super::want_time));
}

pub(super) fn reach(request: &Request) -> Result<Reached> {
    match (route(super::released(true), is_owner()), OWNER.get()) {
        (Route::Absent, _) => Ok(Reached::Absent),
        (Route::InProcess, Some(owner)) => {
            Ok(Reached::Answer(Box::new(ask_owner(owner, request.clone()))))
        }
        _ => ask(PIPE_NAME, request, |pid| {
            pid == control::service_pid(Peer::Agent)
        }),
    }
}

/// One peer at a time; each has [`PEER_TIMEOUT`].
async fn serve(
    name: &'static str,
    sddl: &'static str,
    owner: &'static Mutex<Owner>,
    want_time: fn(),
) {
    loop {
        let error = match Listener::bind_named(name, sddl) {
            Ok(mut listener) => loop {
                match listener.accept().await {
                    Ok((mut peer, _)) => {
                        let served = serve_peer(&mut peer, owner, want_time);
                        match tokio::time::timeout(PEER_TIMEOUT, served).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => warn!(error = %e, "trust request not answered"),
                            Err(_) => warn!("trust request timed out"),
                        }
                    }
                    Err(e) => break e,
                }
            },
            // Also when somebody else already holds the name.
            Err(e) => e,
        };
        warn!(%error, "trust pipe unavailable; retrying");
        tokio::time::sleep(REBIND_PAUSE).await;
    }
}

/// Ask the service behind `name`. `trusted` judges the pid the system reports
/// for the server, before anything is sent. The client opens the pipe for
/// identification only (tokio's default), so a false server cannot act as us.
fn ask(
    name: &str,
    request: &Request,
    trusted: impl Fn(Option<u32>) -> bool + Sync,
) -> Result<Reached> {
    let exchange = async {
        let (mut stream, pid) = match connect_named(name).await {
            Ok(connected) => connected,
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(Reached::Absent),
            Err(e) => return Err(e).context("cannot reach the trust service"),
        };
        ensure!(
            pid.is_some() && trusted(pid),
            "the trust pipe does not belong to the agent service"
        );
        let response = ask_peer(&mut stream, request)
            .await
            .context("no answer from the trust service")?;
        Ok(Reached::Answer(Box::new(response)))
    };
    // Own thread and runtime: the callers are synchronous, some inside a runtime.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        tokio::time::timeout(ANSWER_TIMEOUT, exchange)
                            .await
                            .context("the trust service did not answer in time")?
                    })
            })
            .join()
            .unwrap_or_else(|_| anyhow::bail!("the trust request failed"))
    })
}

#[cfg(test)]
mod tests {
    use trapd_command::trust::protocol::Answer;
    use trapd_command::trust::time::Clock;

    use super::*;
    use crate::trust::test_support::TestHost;

    /// Everyone: the tests do not run as SYSTEM.
    const OPEN_SDDL: &str = "D:P(A;;GA;;;WD)";

    fn pipe_name() -> &'static str {
        Box::leak(format!(r"\\.\pipe\trapd-trust-{}", uuid::Uuid::new_v4()).into_boxed_str())
    }

    fn own_pid(pid: Option<u32>) -> bool {
        pid == Some(std::process::id())
    }

    #[test]
    fn the_closed_gate_leaves_no_owner_no_pipe_and_no_record() {
        start();
        assert!(!is_owner());
        assert!(matches!(
            reach(&Request::Status {}).unwrap(),
            Reached::Absent
        ));
        assert!(matches!(
            ask(PIPE_NAME, &Request::Status {}, |_| true).unwrap(),
            Reached::Absent
        ));
    }

    #[test]
    fn a_status_travels_over_a_real_pipe_and_a_foreign_server_is_refused() {
        let host = TestHost::new();
        let mut service = Some(host.service());
        let owner: &'static Mutex<Owner> = Box::leak(Box::new(Mutex::new(Owner::new(move || {
            let mut service = service.take().context("opened twice")?;
            Ok(Box::new(move |r| service.handle(r)))
        }))));
        let name = pipe_name();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.spawn(serve(name, OPEN_SDDL, owner, || {}));
        let status = Request::Status {};
        let ready = || matches!(ask(name, &status, own_pid), Ok(Reached::Answer(_)));
        assert!((0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            ready()
        }));
        // Several in a row: every connection gets a fresh instance.
        for _ in 0..5 {
            match ask(name, &status, own_pid).unwrap() {
                Reached::Answer(r) => assert_eq!(r.answer, Answer::Done),
                Reached::Absent => panic!("absent"),
            }
        }
        match ask(name, &Request::NewTimeNonce {}, own_pid).unwrap() {
            Reached::Answer(r) => assert!(matches!(r.answer, Answer::Failed(_))),
            Reached::Absent => panic!("absent"),
        }
        assert!(ask(name, &status, |_| false).is_err());
        assert!(ready(), "a client that left is not the end");
        // The name is taken: nobody can put a second server behind it.
        let _guard = runtime.enter();
        assert!(Listener::bind_named(name, OPEN_SDDL).is_err());
    }

    /// Exactly SYSTEM may connect. Any other user, administrators included, is
    /// refused by the DACL.
    #[test]
    fn only_system_gets_through_the_dacl() {
        assert_eq!(PIPE_SDDL, "D:P(A;;GA;;;SY)");
        if crate::winacl::is_local_system() {
            return;
        }
        let name = pipe_name();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let _listener = Listener::bind_named(name, PIPE_SDDL).unwrap();
        let error = ask(name, &Request::Status {}, |_| true).err().unwrap();
        let io = error.downcast_ref::<std::io::Error>().expect("an io error");
        assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn the_monotonic_clock_never_falls_behind_the_time_awake() {
        use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
        let mut awake = 0u64;
        // SAFETY: valid out-parameter.
        assert_ne!(unsafe { QueryUnbiasedInterruptTime(&mut awake) }, 0);
        let first = host::HostClock.boot_ms();
        // One timer tick of tolerance.
        assert!(first + 50 >= awake / 10_000, "{first} {awake}");
        std::thread::sleep(Duration::from_millis(60));
        assert!(host::HostClock.boot_ms() > first);
    }

    #[test]
    fn only_the_service_account_can_own_the_record() {
        if !crate::winacl::is_local_system() {
            assert!(host::open_service().is_err());
        }
    }

    /// Part of the VM acceptance in `deploy/README-windows.md`.
    #[test]
    #[ignore = "needs LocalSystem"]
    fn native_system_trust_directory_and_boot_id() {
        use crate::update::trust_state::{verify_windows_trust_dir, TrustState};
        assert!(crate::winacl::is_local_system(), "run as SYSTEM");
        let dir = std::env::temp_dir().join(format!("trapd-trust-{}", uuid::Uuid::new_v4()));
        let state = TrustState::new(dir.clone());
        state.ensure_dir().unwrap();
        verify_windows_trust_dir(&dir).unwrap();
        // What is created later inherits: SYSTEM writes, Administrators read.
        let file = dir.join("policy-trust-x.json");
        for content in [&b"1"[..], b"2"] {
            crate::paths::write_atomic(&file, content, 0o600).unwrap();
        }
        let sddl = crate::winacl::get_file_security(&file).unwrap();
        let dacl = crate::paths::acl_sddl::parse_dacl(&sddl).expect("a plain DACL");
        for ace in &dacl.aces {
            let expected = match ace.sid.as_str() {
                "SY" => 0x001F_01FF,
                "BA" => 0x0012_00A9,
                "OW" => 0x0002_0000,
                other => panic!("unexpected {other} in {sddl}"),
            };
            assert_eq!(ace.mask, expected, "{sddl}");
        }
        crate::winacl::set_dacl(&dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)").unwrap();
        assert!(verify_windows_trust_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let id = host::HostClock.boot_id().expect("a boot id");
        assert_eq!(host::HostClock.boot_id(), Some(id));
    }
}
