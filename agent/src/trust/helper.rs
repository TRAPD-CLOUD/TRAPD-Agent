//! `trapd-agent trust-helper`: the root process that owns the trust record on
//! Linux, and the client that talks to it.
//!
//! Why a socket-activated service and not the `.path` spool of the update
//! helper: a command has to wait for a *confirmed* commit. A path unit starts
//! a process per change, coalesces changes that arrive together, stops after
//! too many starts and has no way to answer. The socket answers in the time of
//! the fsyncs, serialises callers and names the peer's uid.
//!
//! systemd owns the socket, so a request that arrives while the helper restarts
//! just waits. It lies in the trust directory, which is read-only for the agent:
//! under `/run` a compromised agent could put its own socket in its place and
//! answer the maintenance commands an administrator runs.

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use tracing::{info, warn};
use trapd_command::trust::protocol::{
    read_frame, write_frame, Answer, Request, Response, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};

use super::{host, Reached};

pub const SOCKET_PATH: &str = "/var/lib/trapd-trust/helper.sock";
/// A peer that stops talking must not hold up the next one for long.
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than the helper needs for a commit on a slow disk.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// Debug builds may point tests at another socket. Release builds never do:
/// the agent can write its own environment file.
pub(super) fn socket_path() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Some(path) = std::env::var_os("TRAPD_TRUST_SOCKET") {
            return PathBuf::from(path);
        }
    }
    PathBuf::from(SOCKET_PATH)
}

/// Uid of the process at the other end. For a socket systemd created that is
/// systemd's, i.e. root's.
fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid descriptor and out-parameters of the stated size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(cred.uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

// ── Client ──────────────────────────────────────────────────────────────────

pub(super) fn ask(path: &Path, request: &Request) -> Result<Reached> {
    let mut stream = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(Reached::Absent)
        }
        Err(e) => return Err(e).context("cannot reach the trust helper"),
    };
    let uid = peer_uid(&stream).context("cannot identify the trust helper")?;
    ensure!(
        uid == trusted_uid(),
        "the trust helper socket is not root's"
    );
    stream.set_write_timeout(Some(PEER_TIMEOUT))?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    write_frame(&mut stream, request, MAX_REQUEST_BYTES).context("cannot ask the trust helper")?;
    let response: Response =
        read_frame(&mut stream, MAX_RESPONSE_BYTES).context("no answer from the trust helper")?;
    Ok(Reached::Answer(Box::new(response)))
}

/// Root; in unit tests also the user that runs them.
fn trusted_uid() -> u32 {
    if cfg!(test) {
        nix::unistd::geteuid().as_raw()
    } else {
        0
    }
}

// ── Helper ──────────────────────────────────────────────────────────────────

/// Take over the listening socket from systemd (`sd_listen_fds`).
fn activated_listener() -> Result<UnixListener> {
    const FIRST_FD: i32 = 3;
    let var = |name: &str| std::env::var(name).ok();
    let ours = var("LISTEN_PID").and_then(|p| p.parse::<u32>().ok()) == Some(std::process::id());
    if !ours || var("LISTEN_FDS").as_deref() != Some("1") {
        bail!("trust-helper is started by trapd-trust.socket, not by hand");
    }
    // SAFETY: systemd passed exactly this descriptor to this process and
    // nothing else in it owns it.
    let listener = unsafe { UnixListener::from_raw_fd(FIRST_FD) };
    // SAFETY: plain flag change on the descriptor we now own.
    unsafe { libc::fcntl(FIRST_FD, libc::F_SETFD, libc::FD_CLOEXEC) };
    listener
        .local_addr()
        .context("the activated descriptor is not a unix socket")?;
    Ok(listener)
}

/// Identity of a file, to notice that an update replaced this binary.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Block until a peer is waiting.
fn wait_readable(listener: &UnixListener) -> Result<()> {
    let mut fd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut fd, 1, -1) } >= 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e).context("poll the trust socket");
        }
    }
}

pub fn run() -> Result<()> {
    ensure!(
        nix::unistd::geteuid().is_root(),
        "trust-helper needs to run as root"
    );
    let listener = activated_listener()?;
    let exe = std::env::current_exe().context("own binary path")?;
    let own = file_id(&exe);
    info!("trust helper ready");
    let mut service = Service(None);
    loop {
        wait_readable(&listener)?;
        // Checked before accepting: the waiting peer stays in the queue and
        // systemd starts the new binary for it.
        if own.is_none() || file_id(&exe) != own {
            info!("binary was replaced; handing over to the new version");
            return Ok(());
        }
        let (stream, _) = listener.accept().context("accept on the trust socket")?;
        if let Err(e) = serve(stream, &mut |r| service.handle(r)) {
            warn!(error = %e, "trust request not answered");
        }
    }
}

/// Opens the store on the first request and keeps trying: a helper that exits
/// on an error would run into systemd's start limit.
struct Service(Option<host::HostService>);

impl Service {
    fn handle(&mut self, request: Request) -> Response {
        if self.0.is_none() {
            match host::open_service() {
                Ok(s) => self.0 = Some(s),
                Err(e) => return failed(format!("{e:#}")),
            }
        }
        match self.0.as_mut() {
            Some(service) => service.handle(request),
            None => failed("trust service unavailable".into()),
        }
    }
}

fn failed(reason: String) -> Response {
    Response {
        status: None,
        answer: Answer::Failed(reason),
    }
}

/// One request, one answer.
pub(super) fn serve(
    mut stream: UnixStream,
    handle: &mut dyn FnMut(Request) -> Response,
) -> Result<()> {
    stream.set_read_timeout(Some(PEER_TIMEOUT))?;
    stream.set_write_timeout(Some(PEER_TIMEOUT))?;
    let uid = peer_uid(&stream)?;
    ensure!(uid == trusted_uid(), "refused a peer with uid {uid}");
    let request = read_frame(&mut Bounded::new(&stream), MAX_REQUEST_BYTES)?;
    let response = handle(request);
    write_frame(&mut stream, &response, MAX_RESPONSE_BYTES)
}

/// Caps the total time of a request, not only the pause between two reads.
struct Bounded<'a> {
    stream: &'a UnixStream,
    until: std::time::Instant,
}

impl<'a> Bounded<'a> {
    fn new(stream: &'a UnixStream) -> Self {
        Self {
            stream,
            until: std::time::Instant::now() + PEER_TIMEOUT,
        }
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if std::time::Instant::now() >= self.until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.read(buf)
    }
}
