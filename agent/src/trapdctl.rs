//! `trapdctl`: the administrator's local tool, today with one group of
//! commands, the offline recovery of B-0041 D8.
//!
//! It is this same binary, reached through a `trapdctl` link next to it or as
//! `trapd-agent ctl …`, so it always speaks the protocol of the installed
//! helper and is covered by the same signed update.
//!
//! It never judges a recovery file. The trust helper does, from its own pins
//! and record. It reads no `agent.env`: the agent can write that file, and this
//! process runs as root outside the agent's sandbox.

const USAGE: &str = "\
usage: trapdctl recovery challenge --action <deisolate|raise_trust_generation> [--out <file>]
       trapdctl recovery apply <file>

Recovers this endpoint without a network connection. Run as root.

exit codes: 0 done, 1 error (nothing was used up unless stated), 2 usage,
            3 refused, 4 authorisation used but the action failed or its result is unknown";

const ERROR: i32 = 1;
const USAGE_ERROR: i32 = 2;
#[cfg(target_os = "linux")]
const REFUSED: i32 = 3;
#[cfg(target_os = "linux")]
const UNFINISHED: i32 = 4;

/// The arguments after the program name, if this start is for `trapdctl`.
pub fn requested(args: impl IntoIterator<Item = String>) -> Option<Vec<String>> {
    let mut args = args.into_iter();
    let program = args.next()?;
    let name = std::path::Path::new(&program).file_stem()?;
    if name == "trapdctl" {
        return Some(args.collect());
    }
    (args.next()? == "ctl").then(|| args.collect())
}

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Challenge { action: String, out: Option<String> },
    Apply { file: String },
}

fn parse(args: &[String]) -> Option<Command> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let action = |a: &str| {
        trapd_sig::policy_trust::RecoveryPurpose::ALL
            .iter()
            .any(|p| p.as_str() == a)
            .then(|| a.to_string())
    };
    match args[..] {
        ["--help" | "-h" | "help"] | ["recovery", "--help" | "-h"] => Some(Command::Help),
        ["recovery", "challenge", "--action", a] => Some(Command::Challenge {
            action: action(a)?,
            out: None,
        }),
        ["recovery", "challenge", "--action", a, "--out", out]
        | ["recovery", "challenge", "--out", out, "--action", a] => Some(Command::Challenge {
            action: action(a)?,
            out: Some(out.into()),
        }),
        ["recovery", "apply", file] if !file.starts_with('-') => {
            Some(Command::Apply { file: file.into() })
        }
        _ => None,
    }
}

/// Returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let Some(command) = parse(args) else {
        eprintln!("{USAGE}");
        return USAGE_ERROR;
    };
    let result = match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(0)
        }
        command => perform(command),
    };
    result.unwrap_or_else(|e| {
        eprintln!("trapdctl: {e:#}");
        ERROR
    })
}

#[cfg(not(target_os = "linux"))]
fn perform(_: Command) -> anyhow::Result<i32> {
    anyhow::bail!(
        "offline recovery is not available on this platform: \
         the agent has no protected trust record here yet"
    )
}

#[cfg(target_os = "linux")]
use linux::perform;

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;

    use anyhow::{bail, ensure, Context, Result};
    use serde_json::{json, Value};
    use trapd_command::trust::protocol::{RecoveryChallenge, MAX_RECOVERY_BYTES};
    use trapd_sig::policy_trust::{RecoveryAction, RecoveryPurpose};

    use super::{Command, REFUSED, UNFINISHED};
    use crate::trust::recovery::{self, Decision, Exclusive, Outcome};

    pub fn perform(command: Command) -> Result<i32> {
        ensure!(
            nix::unistd::geteuid().is_root(),
            "run this as root (sudo trapdctl …)"
        );
        // Best effort: a second initialisation in tests is harmless.
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter("warn")
            .try_init();
        ensure!(
            crate::enrollment::load_persisted_strict_blocking()?.is_some(),
            "this agent is not enrolled"
        );
        let Some(held) = Exclusive::acquire()? else {
            bail!(
                "the recovery lock is held. If no other trapdctl is running, the agent holds it: \
                 stop it with `systemctl stop trapd-guard trapd-agent`, then run this again"
            );
        };
        for id in recovery::settle_open(&held)? {
            eprintln!(
                "warning: the earlier recovery {id} was interrupted. Whether it lifted the \
                 isolation is unknown; it will not be repeated."
            );
        }
        match command {
            Command::Challenge { action, out } => challenge(&action, out.as_deref()),
            Command::Apply { file } => apply(Path::new(&file)),
            Command::Help => Ok(0),
        }
    }

    fn refused(code: &str) -> i32 {
        eprintln!("refused ({code}): {}", explain(code));
        REFUSED
    }

    /// Says what to do, not which check a forged file came closest to passing.
    fn explain(code: &str) -> &'static str {
        match code {
            "installation_root_missing" => {
                "no installation root is pinned on this host, so no recovery can be verified. \
                 See \"Installation root\" in the offline recovery runbook."
            }
            "recovery_not_ready" => {
                "this agent has not accepted a policy with a trust record yet, so there is \
                 nothing to recover."
            }
            "recovery_message_invalid" => {
                "the file is damaged, incomplete or was not issued for this installation."
            }
            "recovery_scope_mismatch" => "the file was issued for another agent or tenant.",
            "recovery_delegation_not_valid" | "recovery_delegation_stale" | "trust_conflict" => {
                "the recovery key is not valid for this agent. It needs a new delegation by the \
                 installation root."
            }
            "recovery_purpose_not_delegated" => "the recovery key may not authorise this action.",
            "rejected_epoch_mismatch"
            | "rejected_trust_generation"
            | "recovery_parameters_invalid" => {
                "the file does not match the current trust state of this agent. Compare the \
                 values of `trapdctl recovery challenge` with the console."
            }
            "recovery_challenge_mismatch" | "recovery_already_used" => {
                "the file does not answer the open challenge. It was used already, or the \
                 challenge has been replaced. Create a new challenge and a new file."
            }
            _ => "the trust helper refused it.",
        }
    }

    // ── challenge ───────────────────────────────────────────────────────────

    /// Everything the console asks for. `request` is the body of
    /// `POST /api/v1/agents/:id/recovery` without the administrator's reason.
    fn document(c: &RecoveryChallenge) -> Value {
        let mut request = json!({
            "action": c.action.purpose(),
            "challenge": {"counter": c.counter, "value": c.value},
        });
        if let RecoveryAction::RaiseTrustGeneration {
            new_trust_generation,
        } = c.action
        {
            request["new_trust_generation"] = new_trust_generation.into();
        }
        json!({
            "format": "trapd/recovery-challenge/v1",
            "installation_id": c.installation_id,
            "agent_id": c.agent_id,
            "target": c.agent_id,
            "control_epoch": c.control_epoch,
            "membership_epoch": c.membership_epoch,
            "trust_generation": c.trust_generation,
            "allowed_actions": RecoveryPurpose::ALL,
            "installation_root": c.root_key_ids,
            "request": request,
        })
    }

    fn text(c: &RecoveryChallenge) -> String {
        let actions = RecoveryPurpose::ALL.map(RecoveryPurpose::as_str).join(", ");
        let raise = match c.action {
            RecoveryAction::RaiseTrustGeneration {
                new_trust_generation,
            } => format!("  New trust generation  {new_trust_generation}\n"),
            RecoveryAction::Deisolate {} => String::new(),
        };
        format!(
            "Recovery challenge\n\n\
             Request the recovery of this agent in the console with:\n\
             \x20 Action                {}\n{raise}\
             \x20 Counter               {}\n\
             \x20 Value                 {}\n\n\
             Compare with the console:\n\
             \x20 Agent (target)        {}\n\
             \x20 Installation          {}\n\
             \x20 Control epoch         {}\n\
             \x20 Membership epoch      {}\n\
             \x20 Trust generation      {}\n\
             \x20 Installation root     {}\n\
             \x20 Allowed actions       {actions}\n\n\
             Then run: trapdctl recovery apply <downloaded file>\n\
             The challenge works once, and only until this agent accepts its next command or policy.",
            c.action.purpose().as_str(),
            c.counter,
            c.value,
            c.agent_id,
            c.installation_id,
            c.control_epoch,
            c.membership_epoch,
            c.trust_generation,
            c.root_key_ids.join(", "),
        )
    }

    fn challenge(action: &str, out: Option<&str>) -> Result<i32> {
        let purpose = RecoveryPurpose::ALL
            .into_iter()
            .find(|p| p.as_str() == action)
            .context("unknown action")?;
        let c = match recovery::challenge(purpose)? {
            Decision::Granted(c) => c,
            Decision::Refused(code) => return Ok(refused(&code)),
        };
        if let Some(out) = out {
            use std::io::Write;
            // Never replaces a file: this runs as root on a path that was typed.
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out)
                .with_context(|| format!("cannot create {out}"))?;
            writeln!(file, "{:#}", document(&c))?;
            file.sync_all()?;
        }
        println!("{}", text(&c));
        Ok(0)
    }

    // ── apply ───────────────────────────────────────────────────────────────

    fn apply(path: &Path) -> Result<i32> {
        let bytes = crate::paths::bounded_regular_bytes(path, MAX_RECOVERY_BYTES as u64)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidData => {
                    anyhow::anyhow!("not a regular file of at most {MAX_RECOVERY_BYTES} bytes")
                }
                _ => e.into(),
            })
            .with_context(|| format!("cannot read {}", path.display()))?;
        let Ok(message) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(refused("recovery_message_invalid"));
        };
        let grant = match recovery::consume(message).context(
            "no confirmation; run `trapdctl recovery challenge` to see the current state",
        )? {
            Decision::Granted(grant) => grant,
            Decision::Refused(code) => return Ok(refused(&code)),
        };
        let id = grant.recovery_id;
        crash_point("consumed");
        let done = recovery::execute(grant.action);
        crash_point("executed");
        let outcome = match done {
            Ok(()) => Outcome::Succeeded,
            Err(_) => Outcome::Failed,
        };
        if let Err(e) = recovery::close(id, grant.action.purpose(), outcome) {
            eprintln!("warning: the outcome could not be recorded: {e:#}");
        }
        if let Err(e) = done {
            eprintln!(
                "The authorisation {id} is used up, but the action failed: {e:#}\n\
                 Fix the cause, then create a new challenge."
            );
            return Ok(UNFINISHED);
        }
        match grant.action {
            RecoveryAction::Deisolate {} => println!("Host isolation lifted (recovery {id})."),
            RecoveryAction::RaiseTrustGeneration {
                new_trust_generation,
            } => println!(
                "Trust generation raised to {new_trust_generation} (recovery {id}). Commands and \
                 policies of the old generation are void. The agent reports it with its next \
                 heartbeat."
            ),
        }
        Ok(0)
    }

    /// Lets a test stop the process at a fixed step. Debug builds only.
    fn crash_point(step: &str) {
        if cfg!(debug_assertions)
            && std::env::var_os("TRAPD_TEST_CRASH_AT").is_some_and(|s| s == step)
        {
            std::process::abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(Into::into).collect()
    }

    #[test]
    fn it_answers_to_its_link_and_to_the_ctl_verb_only() {
        for (line, want) in [
            (
                "/usr/bin/trapdctl recovery apply f",
                Some("recovery apply f"),
            ),
            ("trapdctl", Some("")),
            ("trapd-agent ctl recovery", Some("recovery")),
            ("trapd-agent", None),
            ("trapd-agent recovery", None),
            ("trapd-agent maintenance ctl", None),
        ] {
            assert_eq!(requested(args(line)), want.map(args), "{line}");
        }
        assert_eq!(requested([]), None);
    }

    #[test]
    fn only_listed_actions_and_exact_arguments_are_accepted() {
        assert_eq!(
            parse(&args("recovery challenge --action deisolate --out f")),
            Some(Command::Challenge {
                action: "deisolate".into(),
                out: Some("f".into())
            })
        );
        assert_eq!(
            parse(&args("recovery apply f")),
            Some(Command::Apply { file: "f".into() })
        );
        for bad in [
            "",
            "recovery",
            "recovery challenge",
            "recovery challenge --action",
            "recovery challenge --action run_script",
            "recovery challenge --action deisolate --action deisolate",
            "recovery challenge --action deisolate extra",
            "recovery apply",
            "recovery apply a b",
            "recovery apply --root",
            "recovery apply a --root b",
        ] {
            assert_eq!(parse(&args(bad)), None, "{bad}");
        }
    }
}
