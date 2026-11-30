//! Non-fatal handling of signals whose default action would end the agent.
//!
//! `SIGHUP` and `SIGUSR1` terminate a process by default, and systemd counts a
//! `SIGHUP` exit as a clean one ("Deactivated successfully"): any root process
//! could silently cycle the agent with `kill -HUP`. The agent has no local
//! reload path (configuration arrives signed from the backend), so these
//! signals are ignored and logged instead. `SIGUSR2` is handled separately by
//! the suspend announcement (`heartbeat::suspend`). Orderly shutdown stays on
//! `SIGTERM` / `SIGINT`, and `SIGKILL` cannot be caught (KILL-SHIELD reports it).

use tracing::warn;

/// Signals the agent ignores (and logs) instead of exiting on.
#[cfg(unix)]
pub const IGNORED_SIGNALS: [(i32, &str); 2] =
    [(libc::SIGHUP, "SIGHUP"), (libc::SIGUSR1, "SIGUSR1")];

/// Install handlers so the agent and the guard survive [`IGNORED_SIGNALS`].
/// Synchronous install; call first thing in `main` (needs a Tokio runtime).
#[cfg(unix)]
pub fn install_ignore_handlers() {
    use tokio::signal::unix::{signal, SignalKind};
    for (signo, name) in IGNORED_SIGNALS {
        match signal(SignalKind::from_raw(signo)) {
            Ok(mut stream) => {
                tokio::spawn(async move {
                    while stream.recv().await.is_some() {
                        warn!(
                            signal = name,
                            "received {name}; ignored (the agent has no signal-driven reload)"
                        );
                    }
                });
            }
            Err(e) => warn!("could not install the {name} handler: {e}"),
        }
    }
}

/// For the synchronous watchdog process (no runtime): set `SIG_IGN` for
/// [`IGNORED_SIGNALS`] and `SIGUSR2`, so none of them ends the watchdog.
#[cfg(unix)]
pub fn ignore_in_sync_process() {
    use nix::sys::signal::{signal, SigHandler, Signal};
    for signo in IGNORED_SIGNALS
        .iter()
        .map(|(s, _)| *s)
        .chain([libc::SIGUSR2])
    {
        if let Ok(sig) = Signal::try_from(signo) {
            // SAFETY: SIG_IGN installs no Rust handler code.
            if let Err(e) = unsafe { signal(sig, SigHandler::SigIgn) } {
                warn!("could not ignore {sig}: {e}");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn sighup_and_sigusr1_do_not_terminate_the_process() {
        install_ignore_handlers();
        // Let the spawned listeners register before signalling ourselves.
        tokio::task::yield_now().await;
        for (signo, _) in IGNORED_SIGNALS {
            // SAFETY: plain kill(2) to our own pid.
            assert_eq!(unsafe { libc::kill(libc::getpid(), signo) }, 0);
        }
        // With the default disposition the test binary would already be dead.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    #[test]
    fn the_ignored_set_is_hup_and_usr1() {
        let names: Vec<_> = IGNORED_SIGNALS.iter().map(|(_, n)| *n).collect();
        assert_eq!(names, ["SIGHUP", "SIGUSR1"]);
    }
}
