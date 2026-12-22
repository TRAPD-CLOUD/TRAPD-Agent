//! The trust service inside the agent process (Windows) and its answers to
//! other processes. Platform neutral, so that Linux CI tests it; the pipe and
//! the identity checks are in `windows.rs`.

use std::sync::{Mutex, PoisonError};

use anyhow::{ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use trapd_command::trust::protocol::{
    read_frame, write_frame, Answer, Request, Response, MAX_RESPONSE_BYTES,
};

/// Another process may only ask for the status, which is a few bytes.
const MAX_PEER_REQUEST_BYTES: u32 = 4096;

/// Where a request of this process goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// No trust record on this platform: the previous rules.
    Absent,
    /// This process owns the record.
    InProcess,
    /// The agent service owns it.
    Pipe,
}

pub fn route(released: bool, is_owner: bool) -> Route {
    match (released, is_owner) {
        (false, _) => Route::Absent,
        (true, true) => Route::InProcess,
        (true, false) => Route::Pipe,
    }
}

pub type Handler = Box<dyn FnMut(Request) -> Response + Send>;

/// Opens the record on the first request and keeps trying while that fails.
pub struct Owner {
    open: Box<dyn FnMut() -> Result<Handler> + Send>,
    handler: Option<Handler>,
}

impl Owner {
    pub fn new(open: impl FnMut() -> Result<Handler> + Send + 'static) -> Self {
        Self {
            open: Box::new(open),
            handler: None,
        }
    }

    pub fn handle(&mut self, request: Request) -> Response {
        if self.handler.is_none() {
            match (self.open)() {
                Ok(handler) => self.handler = Some(handler),
                Err(e) => return failed(format!("{e:#}")),
            }
        }
        match self.handler.as_mut() {
            Some(handle) => handle(request),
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

/// A panic cannot leave a half-made decision behind: the service adopts a
/// record only after it is committed.
pub fn ask_owner(owner: &Mutex<Owner>, request: Request) -> Response {
    owner
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .handle(request)
}

/// Answer one peer. Everything but the status is refused: configs, commands
/// and signed time reach the record only through the agent itself. Whoever asks
/// for the status waits for a signed time, so the next heartbeat is due now.
pub async fn serve_peer<S>(stream: &mut S, owner: &Mutex<Owner>, want_time: fn()) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request: Request = receive(stream, MAX_PEER_REQUEST_BYTES).await?;
    let response = match request {
        Request::Status {} => {
            let response = crate::prevention::engine::blocking(|| ask_owner(owner, request));
            if response.status.as_ref().is_some_and(|s| s.report.is_some()) {
                want_time();
            }
            response
        }
        _ => failed("not available to other processes".into()),
    };
    send(stream, &response, MAX_RESPONSE_BYTES).await?;
    // Closing a pipe can discard what the peer has not read yet: let it close.
    let _ = stream.read(&mut [0u8; 1]).await;
    Ok(())
}

pub async fn ask_peer<S>(stream: &mut S, request: &Request) -> Result<Response>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send(stream, request, MAX_PEER_REQUEST_BYTES).await?;
    receive(stream, MAX_RESPONSE_BYTES).await
}

async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    value: &impl serde::Serialize,
    max: u32,
) -> Result<()> {
    let mut frame = Vec::new();
    write_frame(&mut frame, value, max)?;
    stream.write_all(&frame).await.context("send trust frame")
}

async fn receive<S: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    stream: &mut S,
    max: u32,
) -> Result<T> {
    let mut frame = vec![0u8; 4];
    stream.read_exact(&mut frame).await?;
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    ensure!(len <= max, "frame too large");
    stream.take(u64::from(len)).read_to_end(&mut frame).await?;
    read_frame(&mut frame.as_slice(), max)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::trust::test_support::{config_wire, TestHost};

    fn owner_of(host: &TestHost) -> Mutex<Owner> {
        let mut service = Some(host.service());
        Mutex::new(Owner::new(move || {
            let mut service = service.take().context("opened twice")?;
            Ok(Box::new(move |r| service.handle(r)))
        }))
    }

    async fn round_trip(owner: &Mutex<Owner>, request: &Request, want: fn()) -> Response {
        // Small buffer: frames arrive in pieces.
        let (mut client, mut server) = tokio::io::duplex(16);
        let ask = async {
            let answer = ask_peer(&mut client, request).await.unwrap();
            drop(client);
            answer
        };
        let (served, answer) = tokio::join!(serve_peer(&mut server, owner, want), ask);
        served.unwrap();
        answer
    }

    #[test]
    fn a_closed_gate_wins_over_everything() {
        assert_eq!(route(false, false), Route::Absent);
        assert_eq!(route(false, true), Route::Absent);
        assert_eq!(route(true, true), Route::InProcess);
        assert_eq!(route(true, false), Route::Pipe);
    }

    #[test]
    fn opening_is_retried_and_a_failure_confirms_nothing() {
        let host = TestHost::new();
        let mut service = Some(host.service());
        let mut attempts = 0;
        let mut owner = Owner::new(move || {
            attempts += 1;
            ensure!(attempts > 2, "the disk is not ready");
            let mut service = service.take().context("opened twice")?;
            Ok(Box::new(move |r| service.handle(r)))
        });
        for _ in 0..2 {
            let r = owner.handle(Request::Status {});
            assert!(r.status.is_none() && matches!(r.answer, Answer::Failed(_)));
        }
        for _ in 0..2 {
            assert_eq!(owner.handle(Request::Status {}).answer, Answer::Done);
        }
    }

    #[tokio::test]
    async fn a_peer_gets_the_status_and_starts_a_heartbeat_but_changes_nothing() {
        static WANTED: AtomicUsize = AtomicUsize::new(0);
        let want = || {
            WANTED.fetch_add(1, Ordering::SeqCst);
        };
        let host = TestHost::new();
        let owner = owner_of(&host);
        let r = round_trip(&owner, &Request::Status {}, want).await;
        assert!(r.status.unwrap().report.is_none());
        assert_eq!(WANTED.load(Ordering::SeqCst), 0, "no statement, no need");

        let wire = config_wire(60, Some(7), None);
        ask_owner(&owner, Request::Config { wire });
        let r = round_trip(&owner, &Request::Status {}, want).await;
        assert_eq!(r.status.unwrap().report.unwrap().revision, 7);
        assert_eq!(WANTED.load(Ordering::SeqCst), 1);

        for request in [
            Request::NewTimeNonce {},
            Request::OpenCommands {},
            Request::SignedTime {
                envelope: serde_json::json!({}),
            },
            Request::Finish {
                command_id: uuid::Uuid::new_v4(),
                interrupted: false,
            },
            Request::RecoveryChallenge {
                action: trapd_sig::policy_trust::RecoveryPurpose::Deisolate,
            },
            Request::Recover {
                message: serde_json::json!({}),
            },
            Request::OpenRecoveries {},
        ] {
            let r = round_trip(&owner, &request, want).await;
            assert!(r.status.is_none(), "{request:?}");
            assert!(matches!(r.answer, Answer::Failed(_)), "{request:?}");
        }
        assert_eq!(WANTED.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn junk_oversize_and_truncated_peers_are_errors() {
        let host = TestHost::new();
        let owner = owner_of(&host);
        for junk in [
            &[0xffu8; 8][..],
            b"\0\0\0\x02{}",
            b"\0\0",
            b"\0\0\0\x20{\"op\"",
            b"",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(junk).await.unwrap();
            drop(client);
            let served = serve_peer(&mut server, &owner, || panic!("no status was asked"));
            assert!(served.await.is_err(), "{junk:?}");
        }
        // The owner still works.
        assert_eq!(ask_owner(&owner, Request::Status {}).answer, Answer::Done);
    }

    #[tokio::test]
    async fn an_answer_that_never_comes_is_an_error_not_an_absent_service() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let vanish = async {
            let _: Request = receive(&mut server, 1024).await.unwrap();
            drop(server);
        };
        let (answer, ()) = tokio::join!(ask_peer(&mut client, &Request::Status {}), vanish);
        assert!(answer.is_err());
        let (mut client, _silent) = tokio::io::duplex(1024);
        let ask = ask_peer(&mut client, &Request::Status {});
        assert!(tokio::time::timeout(Duration::from_millis(50), ask)
            .await
            .is_err());
    }
}
