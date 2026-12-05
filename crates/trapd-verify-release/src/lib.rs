//! Offline verification of a TRAPD v2 release (plan phase 4, item 4.7).
//!
//! ```text
//! root set (pinned) -> delegation (expiry, epoch) -> release statement
//!                   -> artifact bytes (SHA-256 + size), optional eBPF companion
//! ```
//!
//! This is the one implementation of the chain outside the agent. The
//! `trapd-verify-release` binary (used by the installers, which download it
//! pinned by digest) and `cargo xtask verify-release` both call [`verify`];
//! the cryptography itself is [`trapd_sig::verify_release_bundle`], the same
//! function the agent's updater uses.
//!
//! No network, no clock other than the `now` the caller passes, no state: an
//! installer that has persisted a delegation epoch passes it as
//! [`Request::min_delegation_epoch`].

use std::fmt;
use std::io::Read;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use trapd_sig::{ReleaseBundle, RootSet, SignedEnvelope};

/// Root set compiled into the verifier: the same file the agent pins
/// (`agent/trust/root-set.json`). Empty until the root ceremony.
pub const COMPILED_ROOT_SET: &str = include_str!("../../../agent/trust/root-set.json");

/// Where a release statement may say an artifact was published. Mirrors the
/// agent's updater (`agent/src/update/manifest.rs`) and the installers.
pub const ALLOWED_URL_PREFIXES: [&str; 2] = [
    "https://github.com/trapd-cloud/trapd-agent/releases/download/",
    "https://updates.trapd.de/agent/releases/",
];

/// Upper bound for a signed artifact (same as the installers).
pub const MAX_ARTIFACT_BYTES: u64 = 200 * 1024 * 1024;

/// Upper bound for bundle, delegation and root set files. A bundle with an
/// SLH-DSA-192s root signature is about 30 KB.
pub const MAX_INPUT_BYTES: u64 = 1024 * 1024;

/// Why a verification failed. Each kind has its own process exit code so a
/// script can tell "the release is bad" from "I was called wrongly".
#[derive(Debug)]
pub enum Failure {
    /// Bad command line.
    Usage(String),
    /// An input file is missing, unreadable, too large or not valid JSON.
    Input(String),
    /// No root set: the compiled one is empty and none was supplied.
    NoRootSet,
    /// Root -> delegation -> statement does not verify (signature, expiry,
    /// epoch downgrade, missing hybrid part, wrong role, ...).
    Chain(trapd_sig::Error),
    /// The (verified) statement is malformed or does not match what the
    /// caller expects (version, platform, asset name).
    Statement(String),
    /// An artifact's size or SHA-256 differs from the signed statement.
    Artifact(String),
}

impl Failure {
    /// Process exit code. 0 is success.
    pub fn exit_code(&self) -> u8 {
        match self {
            Failure::Usage(_) => 2,
            Failure::Input(_) => 3,
            Failure::NoRootSet => 4,
            Failure::Chain(_) => 10,
            Failure::Statement(_) => 11,
            Failure::Artifact(_) => 12,
        }
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Failure::Usage(_) => "usage",
            Failure::Input(_) => "input",
            Failure::NoRootSet => "no_root_set",
            Failure::Chain(e) => e.code(),
            Failure::Statement(_) => "statement_mismatch",
            Failure::Artifact(_) => "artifact_mismatch",
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Usage(m) => write!(f, "usage: {m}"),
            Failure::Input(m) => write!(f, "input: {m}"),
            Failure::NoRootSet => f.write_str("no root set: none compiled in and none supplied"),
            Failure::Chain(e) => write!(f, "release chain does not verify: {e}"),
            Failure::Statement(m) => write!(f, "release statement: {m}"),
            Failure::Artifact(m) => write!(f, "artifact: {m}"),
        }
    }
}

impl std::error::Error for Failure {}

/// Expectations on the verified statement. `None` = not checked.
#[derive(Debug, Default, Clone)]
pub struct Expect {
    pub version: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    /// File name the main artifact was published under.
    pub asset_name: Option<String>,
    /// File name of the eBPF companion; requires the statement to have one.
    pub ebpf_asset_name: Option<String>,
}

pub struct Request<'a> {
    pub root: &'a RootSet,
    pub bundle: &'a ReleaseBundle,
    /// Replaces the bundle's own delegation (e.g. a fresher one from the CDN
    /// that still lists the same release key). Verified against the root set
    /// exactly like the embedded one.
    pub delegation: Option<&'a SignedEnvelope>,
    /// Unix seconds, for the delegation and statement expiry checks.
    pub now: i64,
    /// Highest delegation epoch the caller accepted before (0 = none).
    pub min_delegation_epoch: u64,
    pub artifact: Option<&'a Path>,
    pub ebpf_artifact: Option<&'a Path>,
    pub expect: Expect,
}

/// Result of a successful verification.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub sha256: String,
    pub size: u64,
    pub root_key_id: String,
    pub delegation_epoch: u64,
    pub delegation_expires_at: i64,
    pub release_policy_epoch: u64,
    pub release_key_id: String,
    /// Whether the main artifact's bytes were checked.
    pub artifact_verified: bool,
    /// Whether the eBPF companion's bytes were checked.
    pub ebpf_verified: bool,
    #[serde(skip)]
    pub statement: serde_json::Value,
}

/// Parse a root set file (`trapd/root-set/v1`).
pub fn parse_root_set(bytes: &[u8]) -> Result<RootSet, Failure> {
    RootSet::from_json(bytes).map_err(|e| Failure::Input(format!("root set: {e}")))
}

/// The root set to verify against: `explicit` if given, else the compiled
/// set, else `fallback` (the agent's rule: a root set file next to the
/// release key only counts while the compiled set is empty).
pub fn select_root_set(
    explicit: Option<&[u8]>,
    fallback: Option<&[u8]>,
) -> Result<RootSet, Failure> {
    let set = match explicit {
        Some(bytes) => parse_root_set(bytes)?,
        None => {
            let compiled = parse_root_set(COMPILED_ROOT_SET.as_bytes())?;
            match (compiled.is_empty(), fallback) {
                (true, Some(bytes)) => parse_root_set(bytes)?,
                _ => compiled,
            }
        }
    };
    if set.is_empty() {
        return Err(Failure::NoRootSet);
    }
    Ok(set)
}

/// Read a small JSON input with a size bound.
pub fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, Failure> {
    let f = std::fs::File::open(path).map_err(|e| Failure::Input(format!("{what}: {e}")))?;
    let mut buf = Vec::new();
    f.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Failure::Input(format!("{what}: {e}")))?;
    if buf.len() as u64 > MAX_INPUT_BYTES {
        return Err(Failure::Input(format!(
            "{what}: larger than {MAX_INPUT_BYTES} bytes"
        )));
    }
    Ok(buf)
}

struct SignedArtifact<'a> {
    name: &'a str,
    sha256: &'a str,
    size: u64,
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> Result<&'a str, Failure> {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Failure::Statement(format!("missing or non-string {key:?}")))
}

fn valid_asset_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Shape of one artifact entry (`{url, sha256, size}`), bound to `tag`.
fn signed_artifact<'a>(v: &'a serde_json::Value, tag: &str) -> Result<SignedArtifact<'a>, Failure> {
    let url = str_field(v, "url")?;
    let name = ALLOWED_URL_PREFIXES
        .iter()
        .find_map(|p| url.strip_prefix(p))
        .and_then(|rest| rest.strip_prefix(tag))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|name| valid_asset_name(name))
        .ok_or_else(|| {
            Failure::Statement("artifact URL is not a release asset of this version".into())
        })?;
    let sha256 = str_field(v, "sha256")?;
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Failure::Statement(
            "sha256 is not 64 lower-case hex digits".into(),
        ));
    }
    let size = v
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .filter(|s| (1..=MAX_ARTIFACT_BYTES).contains(s))
        .ok_or_else(|| Failure::Statement("size missing or out of range".into()))?;
    Ok(SignedArtifact { name, sha256, size })
}

fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Stream the file, compare size and SHA-256 with the signed values.
fn check_artifact(path: &Path, signed: &SignedArtifact<'_>, what: &str) -> Result<(), Failure> {
    let f = std::fs::File::open(path).map_err(|e| Failure::Input(format!("{what}: {e}")))?;
    let mut reader = f.take(signed.size + 1);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Failure::Input(format!("{what}: {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    if total != signed.size {
        return Err(Failure::Artifact(format!(
            "{what} size differs from the signed size"
        )));
    }
    if hex::encode(hasher.finalize()) != signed.sha256 {
        return Err(Failure::Artifact(format!(
            "{what} differs from the signed SHA-256"
        )));
    }
    Ok(())
}

fn expect_eq(what: &str, got: &str, want: &Option<String>) -> Result<(), Failure> {
    match want {
        Some(w) if w != got => Err(Failure::Statement(format!(
            "{what} is {got:?}, expected {w:?}"
        ))),
        _ => Ok(()),
    }
}

/// Root -> delegation -> release statement -> artifact(s).
pub fn verify(req: &Request<'_>) -> Result<Report, Failure> {
    let bundle;
    let bundle = match req.delegation {
        Some(d) => {
            bundle = ReleaseBundle {
                delegation: d.clone(),
                statement: req.bundle.statement.clone(),
            };
            &bundle
        }
        None => req.bundle,
    };
    let (v, d) =
        trapd_sig::verify_release_bundle(bundle, req.root, req.now, req.min_delegation_epoch)
            .map_err(Failure::Chain)?;

    let st = &v.payload;
    let version = str_field(st, "version")?;
    let os = str_field(st, "os")?;
    let arch = str_field(st, "arch")?;
    if !valid_version(version) {
        return Err(Failure::Statement(
            "version is not MAJOR.MINOR.PATCH".into(),
        ));
    }
    let tag = format!("v{version}");
    let main = signed_artifact(st, &tag)?;
    expect_eq("version", version, &req.expect.version)?;
    expect_eq("os", os, &req.expect.os)?;
    expect_eq("arch", arch, &req.expect.arch)?;
    expect_eq("asset name", main.name, &req.expect.asset_name)?;

    let ebpf = match st.get("ebpf") {
        None | Some(serde_json::Value::Null) => None,
        Some(e) => Some(signed_artifact(e, &tag)?),
    };
    if req.expect.ebpf_asset_name.is_some() || req.ebpf_artifact.is_some() {
        let e = ebpf
            .as_ref()
            .ok_or_else(|| Failure::Statement("statement has no eBPF companion".into()))?;
        expect_eq("eBPF asset name", e.name, &req.expect.ebpf_asset_name)?;
    }

    if let Some(p) = req.artifact {
        check_artifact(p, &main, "artifact")?;
    }
    if let (Some(p), Some(e)) = (req.ebpf_artifact, ebpf.as_ref()) {
        check_artifact(p, e, "eBPF artifact")?;
    }

    Ok(Report {
        version: version.to_string(),
        os: os.to_string(),
        arch: arch.to_string(),
        sha256: main.sha256.to_string(),
        size: main.size,
        root_key_id: d.root_key_id.clone(),
        delegation_epoch: d.delegation.epoch,
        delegation_expires_at: d.expires_at,
        release_policy_epoch: d.delegation.release_policy_epoch,
        release_key_id: v.key_id.clone(),
        artifact_verified: req.artifact.is_some(),
        ebpf_verified: req.ebpf_artifact.is_some(),
        statement: v.payload.clone(),
    })
}

#[cfg(test)]
mod tests;
