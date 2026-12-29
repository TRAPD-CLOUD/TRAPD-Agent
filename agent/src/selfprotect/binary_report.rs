//! What the heartbeat says about the agent's own program: which one runs and
//! whether the release key vouches for it.
//!
//! The backend remembers it. An agent that ran a signed program and later
//! reports none, or another program under the same version, was manipulated,
//! and that memory is out of reach for somebody on the host.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::guard::witness::{Observation, SignatureState};

/// Looking means hashing the whole program, so not on every beat.
const REFRESH: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    Valid,
    Missing,
    Invalid,
    /// No release key on this host to check with.
    NoKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BinaryReport {
    /// Digest of the running program, taken when it started.
    pub sha256: String,
    /// State of the installed program and its signature now.
    pub signature: Signature,
}

static RUNNING: OnceLock<String> = OnceLock::new();
static LAST: Mutex<Option<(Instant, Signature)>> = Mutex::new(None);

/// Called by the startup check, which hashes the program anyway.
pub fn note_running(sha256_hex: &str) {
    let _ = RUNNING.set(sha256_hex.to_owned());
}

pub fn classify(now: &Observation, has_key: bool) -> Signature {
    match now.signature {
        _ if !has_key => Signature::NoKey,
        SignatureState::Valid(_) => Signature::Valid,
        // Between the unpacking and the configuration of a signed package.
        _ if now.packaged => Signature::Valid,
        SignatureState::Missing => Signature::Missing,
        SignatureState::Invalid => Signature::Invalid,
    }
}

/// Look again if the last look is too old. Blocking.
pub fn refresh() {
    let fresh = |at: Instant| at.elapsed() < REFRESH;
    if LAST
        .lock()
        .is_ok_and(|l| l.is_some_and(|(at, _)| fresh(at)))
    {
        return;
    }
    let seen = super::binary_integrity::signature_now();
    match seen {
        Ok(signature) => {
            if let Ok(mut last) = LAST.lock() {
                *last = Some((Instant::now(), signature));
            }
        }
        // Being replaced right now: the next beat looks again.
        Err(e) => tracing::debug!(error = %e, "the agent program could not be checked"),
    }
}

/// `None` until both are known.
pub fn current() -> Option<BinaryReport> {
    let (_, signature) = LAST.lock().ok().and_then(|l| *l)?;
    Some(BinaryReport {
        sha256: RUNNING.get()?.clone(),
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_has_its_own_word() {
        let see = |signature, packaged| Observation {
            hash: String::new(),
            signature,
            packaged,
        };
        for (now, has_key, expected) in [
            (see(SignatureState::Valid([0; 64]), false), true, "valid"),
            (see(SignatureState::Missing, false), true, "missing"),
            (see(SignatureState::Invalid, false), true, "invalid"),
            (see(SignatureState::Invalid, true), true, "valid"),
            (see(SignatureState::Invalid, false), false, "no_key"),
        ] {
            let word = serde_json::to_value(classify(&now, has_key)).unwrap();
            assert_eq!(word, expected);
        }
    }
}
