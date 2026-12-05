//! `trapd-verify-release`: verify a TRAPD v2 release bundle offline.
//!
//! Prints exactly one JSON line on stdout, `{"result":"ok",…}` or
//! `{"result":"fail","exit":N,"code":"…","error":"…"}`, and exits with
//! 0 (ok), 2 (usage), 3 (input), 4 (no root set), 10 (chain), 11 (statement
//! mismatch) or 12 (artifact mismatch). See `--help`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use trapd_sig::{ReleaseBundle, SignedEnvelope};
use trapd_verify_release::{read_bounded, select_root_set, verify, Expect, Failure, Request};

const HELP: &str = "\
trapd-verify-release: offline verifier for TRAPD v2 release bundles

USAGE:
  trapd-verify-release --bundle FILE [options]

Checks root set -> delegation (signatures, expiry, epoch) -> hybrid release
statement, then the artifact bytes against the signed SHA-256 and size.

OPTIONS:
  --bundle FILE                v2 release bundle ({\"delegation\",\"statement\"})
  --root-set FILE              verify against this root set instead of the
                               compiled one (publish-checked fingerprints)
  --root-set-fallback FILE     root set used only if the compiled one is empty
                               (same rule as the agent)
  --delegation FILE            use this delegation instead of the bundle's own
  --artifact FILE              check FILE against the statement's sha256/size
  --ebpf-artifact FILE         check FILE against the statement's eBPF entry
  --expect-version X.Y.Z       require this version
  --expect-os OS               require this os
  --expect-arch ARCH           require this arch
  --expect-asset-name NAME     require the artifact URL to name NAME
  --expect-ebpf-asset-name N   require an eBPF entry named N
  --min-delegation-epoch N     refuse delegations with a lower epoch
  --now UNIX_SECONDS           verification time (default: system clock)
  --version                    print the verifier version
  -h, --help                   this help

EXIT: 0 ok, 2 usage, 3 input, 4 no root set, 10 chain, 11 statement, 12 artifact
";

#[derive(Default)]
struct Args {
    bundle: Option<PathBuf>,
    root_set: Option<PathBuf>,
    root_set_fallback: Option<PathBuf>,
    delegation: Option<PathBuf>,
    artifact: Option<PathBuf>,
    ebpf_artifact: Option<PathBuf>,
    expect: Expect,
    min_delegation_epoch: u64,
    now: Option<i64>,
}

enum Cmd {
    Help,
    Version,
    Verify(Box<Args>),
}

fn parse(argv: &[String]) -> Result<Cmd, Failure> {
    let mut a = Args::default();
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        if flag == "-h" || flag == "--help" {
            return Ok(Cmd::Help);
        }
        if flag == "--version" {
            return Ok(Cmd::Version);
        }
        let value = it
            .next()
            .ok_or_else(|| Failure::Usage(format!("{flag} needs a value")))?
            .clone();
        let slot_path = |slot: &mut Option<PathBuf>| -> Result<(), Failure> {
            if slot.replace(PathBuf::from(&value)).is_some() {
                return Err(Failure::Usage(format!("{flag} given twice")));
            }
            Ok(())
        };
        let slot_str = |slot: &mut Option<String>| -> Result<(), Failure> {
            if slot.replace(value.clone()).is_some() {
                return Err(Failure::Usage(format!("{flag} given twice")));
            }
            Ok(())
        };
        match flag.as_str() {
            "--bundle" => slot_path(&mut a.bundle)?,
            "--root-set" => slot_path(&mut a.root_set)?,
            "--root-set-fallback" => slot_path(&mut a.root_set_fallback)?,
            "--delegation" => slot_path(&mut a.delegation)?,
            "--artifact" => slot_path(&mut a.artifact)?,
            "--ebpf-artifact" => slot_path(&mut a.ebpf_artifact)?,
            "--expect-version" => slot_str(&mut a.expect.version)?,
            "--expect-os" => slot_str(&mut a.expect.os)?,
            "--expect-arch" => slot_str(&mut a.expect.arch)?,
            "--expect-asset-name" => slot_str(&mut a.expect.asset_name)?,
            "--expect-ebpf-asset-name" => slot_str(&mut a.expect.ebpf_asset_name)?,
            "--min-delegation-epoch" => {
                a.min_delegation_epoch = value
                    .parse()
                    .map_err(|_| Failure::Usage(format!("{flag}: not a number")))?
            }
            "--now" => {
                a.now = Some(
                    value
                        .parse()
                        .map_err(|_| Failure::Usage(format!("{flag}: not a number")))?,
                )
            }
            other => return Err(Failure::Usage(format!("unknown option {other}"))),
        }
    }
    if a.bundle.is_none() {
        return Err(Failure::Usage("--bundle is required".into()));
    }
    Ok(Cmd::Verify(Box::new(a)))
}

fn json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T, Failure> {
    serde_json::from_slice(&read_bounded(path, what)?)
        .map_err(|_| Failure::Input(format!("{what}: not a valid {what}")))
}

fn system_now() -> Result<i64, Failure> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| Failure::Input("system clock is before 1970".into()))
}

fn run(a: &Args) -> Result<serde_json::Value, Failure> {
    let explicit = a
        .root_set
        .as_deref()
        .map(|p| read_bounded(p, "root set"))
        .transpose()?;
    // A missing fallback file simply means "no fallback".
    let fallback = match a.root_set_fallback.as_deref() {
        Some(p) if p.exists() => Some(read_bounded(p, "root set fallback")?),
        _ => None,
    };
    let root = select_root_set(explicit.as_deref(), fallback.as_deref())?;
    let bundle: ReleaseBundle = json(a.bundle.as_deref().expect("checked"), "bundle")?;
    let delegation: Option<SignedEnvelope> = a
        .delegation
        .as_deref()
        .map(|p| json(p, "delegation"))
        .transpose()?;
    let report = verify(&Request {
        root: &root,
        bundle: &bundle,
        delegation: delegation.as_ref(),
        now: match a.now {
            Some(n) => n,
            None => system_now()?,
        },
        min_delegation_epoch: a.min_delegation_epoch,
        artifact: a.artifact.as_deref(),
        ebpf_artifact: a.ebpf_artifact.as_deref(),
        expect: a.expect.clone(),
    })?;
    let mut out = serde_json::to_value(&report).map_err(|e| Failure::Input(e.to_string()))?;
    out["result"] = "ok".into();
    Ok(out)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let result = parse(&argv).and_then(|cmd| match cmd {
        Cmd::Help => {
            print!("{HELP}");
            Ok(None)
        }
        Cmd::Version => {
            println!("trapd-verify-release {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        Cmd::Verify(a) => run(&a).map(Some),
    });
    match result {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(out)) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "result": "fail",
                    "exit": e.exit_code(),
                    "code": e.code(),
                    "error": e.to_string(),
                })
            );
            ExitCode::from(e.exit_code())
        }
    }
}
