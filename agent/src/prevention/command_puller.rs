//! Long-poll loop that fetches signed response commands from the backend.
//!
//! Backend endpoint:
//!   `GET /api/v1/agents/{agent_id}/commands?wait=25`  →  `[SignedCommand | v2 SignedEnvelope, ...]`
//!
//! `wait` asks the backend to hold the request until a command is queued (or
//! 25 s pass), so a response command arrives in about one round trip. A backend
//! that predates it ignores the parameter and answers at once; the loop then
//! paces itself to the configured poll interval like before, so it can never
//! turn into a tight request loop. See [`next_pause`].
//!
//! Each command is verified by `Verifier`; accepted commands are dispatched
//! through `mpsc::Sender<CommandEnvelope>` to the `engine::Engine` which
//! actually executes them.  Rejected commands emit a `CommandRejected`
//! audit event but never crash the loop.
//!
//! A batch is decoded one command at a time. A command this agent cannot
//! decode, such as a kind added by a newer backend, is rejected on its own and
//! never holds back an isolation or release queued next to it.

use std::sync::Arc;

use tokio::sync::mpsc::Sender;
use tokio::time::{Duration, Instant};
use tracing::{debug, warn};

use crate::schema::{EventAction, Severity};

use super::audit::{AuditEmitter, AuditRecord};
use super::commands::{CommandEnvelope, Rejection, Verdict, Verifier, WireCommand};
use crate::trust::Decided;
use trapd_command::trust::protocol::CommandOutcome;

/// Number of consecutive failed polls before the puller emits a tamper-evident
/// audit event that the command channel may be severed.
const POLL_FAILURE_ALERT_THRESHOLD: u32 = 5;

/// How long the backend is asked to hold an empty poll open.
/// Upper bound for one polled command batch. Commands are small (scripts and
/// honeytoken bodies are a few KiB); the cap only stops a hostile or broken
/// backend from making the agent buffer an unbounded reply.
const MAX_COMMAND_BATCH_BYTES: usize = 16 * 1024 * 1024;

const LONG_POLL_WAIT_SECS: u64 = 25;
/// How long a batch waits for a signed time newer than its commands.
const SIGNED_TIME_WAIT: Duration = Duration::from_secs(15);
const SIGNED_TIME_POLL: Duration = Duration::from_secs(1);
/// Request timeout for a held poll: the hold plus slack for the round trip. The
/// shared control client's 30 s would sit too close to the 25 s hold.
const LONG_POLL_TIMEOUT: Duration = Duration::from_secs(LONG_POLL_WAIT_SECS + 15);

/// What one poll round-trip achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollOutcome {
    /// Transport error, non-2xx or malformed body.
    Failed,
    /// Reached the backend, nothing to run.
    Empty,
    /// At least one command was received (and dispatched or audited).
    Delivered,
}

/// How long to pause before the next poll.
///
/// A poll that took at least one interval was a genuine long-poll hold, so the
/// next one starts at once. One that returned sooner with nothing to do came
/// from a backend that does not hold requests; waiting out the rest of the
/// interval keeps that case at the old polling rate. After a delivery the loop
/// re-polls immediately: more commands may already be queued.
fn next_pause(outcome: PollOutcome, took: Duration, interval: Duration) -> Duration {
    match outcome {
        PollOutcome::Delivered => Duration::ZERO,
        PollOutcome::Empty => interval.saturating_sub(took),
        // Never retry a failing backend sooner than the normal interval.
        PollOutcome::Failed => interval,
    }
}

/// One element of a polled batch.
#[derive(Debug)]
enum Decoded {
    Command(Box<WireCommand>),
    /// Not a command this agent understands. `command_id` is set when the
    /// element still carries a well-formed one.
    Undecodable {
        command_id: Option<String>,
    },
}

/// Decode a polled batch element by element. Only a body that is not a JSON
/// array fails as a whole.
fn decode_batch(body: &[u8]) -> Result<Vec<Decoded>, serde_json::Error> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(body)?;
    Ok(items
        .into_iter()
        .map(|item| {
            let command_id = item
                .pointer("/envelope/command_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                .map(|id| id.to_string());
            match serde_json::from_value::<WireCommand>(item) {
                Ok(command) => Decoded::Command(Box::new(command)),
                Err(_) => Decoded::Undecodable { command_id },
            }
        })
        .collect())
}

pub struct CommandPuller {
    client: crate::http::BackendClient,
    url: String,
    tokens: Arc<crate::identity::SessionTokens>,
    verifier: Arc<Verifier>,
    audit: AuditEmitter,
    out: Sender<CommandEnvelope>,
    interval: Duration,
}

impl CommandPuller {
    pub fn new(
        backend_url: &str,
        agent_id: &str,
        tokens: Arc<crate::identity::SessionTokens>,
        verifier: Arc<Verifier>,
        audit: AuditEmitter,
        out: Sender<CommandEnvelope>,
        poll_secs: u64,
    ) -> anyhow::Result<Self> {
        let base = crate::http::normalize_base_url(backend_url);
        Ok(Self {
            client: crate::http::control_client()?,
            url: format!("{base}/api/v1/agents/{agent_id}/commands"),
            tokens,
            verifier,
            audit,
            out,
            interval: Duration::from_secs(poll_secs.max(2)),
        })
    }

    pub async fn run(self) {
        let mut consecutive_failures: u32 = 0;
        loop {
            let started = Instant::now();
            let outcome = self.poll_once().await;
            if outcome != PollOutcome::Failed {
                consecutive_failures = 0;
            } else {
                consecutive_failures += 1;
                // Escalate exactly once when crossing the threshold. A sustained
                // command-channel outage — e.g. an attacker severing it to block
                // an isolate_network command during an active incident — must
                // leave a tamper-evident audit record instead of being silently
                // swallowed at debug level.
                if consecutive_failures == POLL_FAILURE_ALERT_THRESHOLD {
                    warn!(
                        failures = consecutive_failures,
                        "command channel unreachable for {consecutive_failures} consecutive polls"
                    );
                    self.audit.record(
                        AuditRecord::failed(
                            EventAction::AgentTamper,
                            Severity::High,
                            "command_channel_unreachable",
                            self.url.clone(),
                            format!(
                                "{consecutive_failures} consecutive command-poll failures — \
                                 control channel may be severed"
                            ),
                        )
                        .details(
                            serde_json::json!({ "consecutive_failures": consecutive_failures }),
                        ),
                    );
                }
            }
            let pause = next_pause(outcome, started.elapsed(), self.interval);
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
        }
    }

    /// Perform one poll round-trip. `Failed` on any transport error, non-2xx or
    /// malformed response so the caller can count consecutive failures;
    /// otherwise `Empty` or `Delivered` (commands dispatched or audited).
    async fn poll_once(&self) -> PollOutcome {
        let bearer = self.tokens.current().await;
        let resp = match self
            .client
            .get(&self.url)
            .query(&[("wait", LONG_POLL_WAIT_SECS)])
            .timeout(LONG_POLL_TIMEOUT)
            .bearer_auth(&bearer)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!("command poll failed: {e}");
                return PollOutcome::Failed;
            }
        };

        if !resp.status().is_success() {
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                self.tokens.report_unauthorized(&bearer).await;
            }
            if resp.status().is_server_error() {
                warn!(status = %resp.status(), "backend command endpoint error");
            }
            return PollOutcome::Failed;
        }

        let body = match crate::http::bounded_body(resp, MAX_COMMAND_BATCH_BYTES).await {
            Ok(body) => body,
            Err(e) => {
                warn!("command poll body failed: {e}");
                return PollOutcome::Failed;
            }
        };
        let commands = match decode_batch(&body) {
            Ok(v) => v,
            Err(e) => {
                warn!("malformed command payload: {e}");
                return PollOutcome::Failed;
            }
        };
        if commands.is_empty() {
            return PollOutcome::Empty;
        }

        // One wait for the whole batch, so a silent time channel cannot hold
        // back the commands behind it again and again.
        let time_deadline = Instant::now() + SIGNED_TIME_WAIT;
        for decoded in commands {
            let cmd = match decoded {
                Decoded::Command(cmd) => *cmd,
                Decoded::Undecodable { command_id } => {
                    warn!(command_id = ?command_id, "undecodable command skipped");
                    self.audit.record(AuditRecord::failed(
                        EventAction::CommandRejected,
                        Severity::Medium,
                        "command_rejected",
                        command_id.clone().unwrap_or_else(|| "<unknown>".into()),
                        "command could not be decoded by this agent version",
                    ));
                    continue;
                }
            };
            match self.consume(&cmd, time_deadline).await {
                Verdict::Ok(envelope) => {
                    debug!(command_id = %envelope.command_id, "command verified");
                    if self.out.send(envelope).await.is_err() {
                        warn!("engine channel closed — dropping command");
                        return PollOutcome::Delivered;
                    }
                }
                Verdict::Rejected(rejection) => {
                    self.audit.record(
                        AuditRecord::failed(
                            EventAction::CommandRejected,
                            Severity::High,
                            "command_rejected",
                            cmd.audit_target(),
                            rejection.reason,
                        )
                        .command_id_opt(rejection.command_id.map(|id| id.to_string())),
                    );
                }
            }
        }
        PollOutcome::Delivered
    }

    /// Verify and consume one command. Where the trust record exists it
    /// decides, and nothing is returned for execution before it confirmed that
    /// the consumption is durable. A command that needs a newer signed time
    /// waits for the next heartbeat, which this requests at once.
    async fn consume(&self, cmd: &WireCommand, time_deadline: Instant) -> Verdict {
        loop {
            let last_try = Instant::now() >= time_deadline;
            let decided =
                crate::trust::consume_command(cmd, last_try, || self.verifier.verify_wire(cmd));
            let reject = |reason, command_id| Verdict::Rejected(Rejection { reason, command_id });
            return match decided {
                Ok(Decided::Legacy(verdict)) => verdict,
                Ok(Decided::Record(CommandOutcome::Execute { now })) => {
                    let now = chrono::DateTime::from_timestamp(now, 0).unwrap_or_default();
                    match self.verifier.authenticate_at(cmd, now) {
                        Ok(envelope) => Verdict::Ok(envelope),
                        Err(rejection) => Verdict::Rejected(rejection),
                    }
                }
                Ok(Decided::Record(CommandOutcome::Refused { reason, command_id })) => {
                    reject(reason, command_id)
                }
                Ok(Decided::Record(CommandOutcome::NeedsTime {})) => {
                    crate::trust::want_time();
                    tokio::time::sleep(SIGNED_TIME_POLL).await;
                    continue;
                }
                Err(e) => {
                    warn!(error = %e, "command not consumed");
                    reject("cannot persist replay protection".into(), None)
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::test_support::{
        command_wire, config_wire, signed_time, verifier, write_pubkey, TestHost, AGENT,
    };

    fn puller(host: &TestHost) -> CommandPuller {
        let key = write_pubkey(&host.root);
        let nonces = host.state().join("command_nonces.json");
        let verifier = Verifier::new(&key, AGENT.into(), &nonces)
            .unwrap()
            .with_v2(Arc::new(self::verifier()));
        let (audit, _) = tokio::sync::mpsc::channel(8);
        let (out, _) = tokio::sync::mpsc::channel(8);
        CommandPuller {
            client: crate::http::BackendClient::for_tests(),
            url: String::new(),
            tokens: crate::identity::SessionTokens::fixed("t"),
            verifier: Arc::new(verifier),
            audit: AuditEmitter::new(audit, AGENT.into(), "h".into()),
            out,
            interval: INTERVAL,
        }
    }

    fn accept_statement() {
        let done = crate::trust::admit_config(config_wire(60, Some(7), None), || ()).unwrap();
        assert!(matches!(done, Decided::Record(_)));
    }

    fn wire(kind: serde_json::Value, bound: bool) -> (uuid::Uuid, WireCommand) {
        let (id, wire) = command_wire(kind, bound);
        (id, serde_json::from_value(wire).unwrap())
    }

    fn rejected(verdict: Verdict) -> String {
        match verdict {
            Verdict::Rejected(r) => r.reason,
            Verdict::Ok(_) => panic!("accepted"),
        }
    }

    #[tokio::test]
    async fn a_command_runs_once_and_only_after_the_record_confirmed_it() {
        let host = TestHost::new();
        host.up();
        let p = puller(&host);
        let list = serde_json::json!({"kind":"list_directory","path":"/etc"});
        let (id, cmd) = wire(list.clone(), false);
        let now = Instant::now();
        assert!(matches!(p.consume(&cmd, now).await, Verdict::Ok(e) if e.command_id == id));
        rejected(p.consume(&cmd, now).await);
        assert!(
            !host.state().join("command_nonces.json").exists(),
            "the old store is no longer used"
        );
        // Committed but not confirmed, and not reachable at all.
        let (lost, cmd) = wire(list.clone(), false);
        host.loses_answers();
        rejected(p.consume(&cmd, now).await);
        host.up();
        rejected(p.consume(&cmd, now).await);
        host.down();
        rejected(p.consume(&wire(list, false).1, now).await);
        // After a restart both consumed commands are open, i.e. interrupted.
        host.up();
        let open: Vec<_> = crate::trust::open_commands()
            .unwrap()
            .into_iter()
            .map(|c| c.command_id)
            .collect();
        assert_eq!(open.len(), 2);
        assert!(open.contains(&id) && open.contains(&lost));
        crate::trust::finish_command(id, false);
        crate::trust::finish_command(lost, true);
        assert!(crate::trust::open_commands().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_destructive_command_waits_for_signed_time_and_is_refused_without() {
        let host = TestHost::new();
        host.up();
        accept_statement();
        let p = puller(&host);
        let kill = serde_json::json!({"kind":"kill_pid","pid":4242});
        assert_eq!(
            rejected(p.consume(&wire(kill.clone(), true).1, Instant::now()).await),
            "rejected_time_uncertain"
        );
        assert_eq!(
            rejected(
                p.consume(&wire(kill.clone(), false).1, Instant::now())
                    .await
            ),
            "rejected_binding_missing"
        );
        let (id, cmd) = wire(kill, true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let (verdict, ()) = tokio::join!(p.consume(&cmd, deadline), async {
            // The heartbeat that the waiting command asks for.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let nonce = crate::trust::beat().time_nonce.unwrap();
            let time = signed_time(&nonce, chrono::Utc::now().timestamp() + 2);
            let body = serde_json::json!({ "signed_time": time });
            crate::trust::accept_signed_time(&serde_json::to_vec(&body).unwrap());
        });
        assert!(matches!(verdict, Verdict::Ok(e) if e.command_id == id));
    }

    #[tokio::test]
    async fn without_a_record_or_helper_the_old_nonce_store_is_used() {
        let host = TestHost::new();
        host.down();
        let p = puller(&host);
        let (id, cmd) = wire(serde_json::json!({"kind":"kill_pid","pid":4242}), false);
        let now = Instant::now();
        assert!(matches!(p.consume(&cmd, now).await, Verdict::Ok(e) if e.command_id == id));
        rejected(p.consume(&cmd, now).await);
        assert!(host.state().join("command_nonces.json").exists());
    }

    const INTERVAL: Duration = Duration::from_secs(10);

    #[test]
    fn a_held_poll_is_followed_by_the_next_one_at_once() {
        let held = Duration::from_secs(25);
        assert_eq!(
            next_pause(PollOutcome::Empty, held, INTERVAL),
            Duration::ZERO
        );
    }

    #[test]
    fn an_instant_empty_answer_falls_back_to_the_poll_interval() {
        // A backend that ignores `wait` must not be hit in a tight loop.
        let pause = next_pause(PollOutcome::Empty, Duration::from_millis(40), INTERVAL);
        assert_eq!(pause, INTERVAL - Duration::from_millis(40));
        let zero = next_pause(PollOutcome::Empty, Duration::ZERO, INTERVAL);
        assert_eq!(zero, INTERVAL);
    }

    #[test]
    fn delivered_commands_trigger_an_immediate_re_poll() {
        assert_eq!(
            next_pause(PollOutcome::Delivered, Duration::from_millis(5), INTERVAL),
            Duration::ZERO
        );
    }

    #[test]
    fn failures_are_never_retried_faster_than_the_interval() {
        assert_eq!(
            next_pause(PollOutcome::Failed, Duration::from_millis(5), INTERVAL),
            INTERVAL
        );
        assert_eq!(
            next_pause(PollOutcome::Failed, Duration::from_secs(40), INTERVAL),
            INTERVAL
        );
    }

    fn command(kind: &str, id: &str) -> serde_json::Value {
        serde_json::json!({
            "envelope": {
                "command_id": id,
                "issued_at": "2026-11-10T08:00:00Z",
                "expires_at": "2026-11-10T08:05:00Z",
                "agent_id": "agent_1",
                "nonce": "7f0c3a1e-5a47-4e0e-9a7e-0d2f6c1b8a11",
                "payload": { "kind": kind },
            },
            "signature": "AA==",
        })
    }

    const RELEASE_ID: &str = "0b6f2f0a-3c1d-4b7e-8f55-2a9d6e4c1b70";
    const UNKNOWN_ID: &str = "c2a9d3b4-6e1f-4a58-9b0c-7d1e2f3a4b5c";

    #[test]
    fn an_unknown_command_does_not_hold_back_its_neighbours() {
        let body = serde_json::to_vec(&serde_json::json!([
            command("kind_from_a_newer_backend", UNKNOWN_ID),
            command("deisolate_network", RELEASE_ID),
        ]))
        .unwrap();
        let decoded = decode_batch(&body).unwrap();
        assert_eq!(decoded.len(), 2);
        match &decoded[0] {
            Decoded::Undecodable { command_id, .. } => {
                assert_eq!(command_id.as_deref(), Some(UNKNOWN_ID));
            }
            other => panic!("expected an undecodable command, got {other:?}"),
        }
        match &decoded[1] {
            Decoded::Command(cmd) => {
                assert_eq!(cmd.audit_target(), RELEASE_ID);
            }
            other => panic!("expected the release command, got {other:?}"),
        }
    }

    #[test]
    fn undecodable_command_diagnostics_discard_payload_text() {
        let wire = serde_json::to_vec(&[command("private-test-content", UNKNOWN_ID)]).unwrap();
        let decoded = decode_batch(&wire).unwrap();
        assert!(matches!(decoded[0], Decoded::Undecodable { .. }));
        assert!(!format!("{decoded:?}").contains("private-test-content"));
    }

    #[test]
    fn a_malformed_element_is_reported_without_an_invented_id() {
        let body = br#"[{"envelope": {"command_id": "<script>"}}, 7, null]"#;
        let decoded = decode_batch(body).unwrap();
        assert_eq!(decoded.len(), 3);
        for item in decoded {
            match item {
                Decoded::Undecodable { command_id, .. } => assert_eq!(command_id, None),
                other => panic!("expected an undecodable command, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_body_that_is_not_a_list_fails_as_a_whole() {
        assert!(decode_batch(br#"{"error":"nope"}"#).is_err());
        assert!(decode_batch(b"<html>").is_err());
        assert!(decode_batch(b"[]").unwrap().is_empty());
    }

    #[test]
    fn the_request_timeout_outlasts_the_hold() {
        assert!(LONG_POLL_TIMEOUT > Duration::from_secs(LONG_POLL_WAIT_SECS));
    }
}
