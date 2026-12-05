//! Command-line front end of [`crate::chain`]. Secrets only come from
//! environment variables or files, never from arguments.

use std::{env, path::Path, process::ExitCode};

use trapd_sig::{Context, PublicKeyPart, ReleaseBundle, Role, RootSet, SignedEnvelope};

use crate::{chain, release};

fn get<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn need<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    get(args, name).ok_or_else(|| format!("missing {name}"))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {path}: {e}"))
}

fn num<T: std::str::FromStr>(args: &[String], name: &str, default: Option<T>) -> Result<T, String> {
    match get(args, name) {
        Some(v) => v.parse().map_err(|_| format!("{name}: not a number")),
        None => default.ok_or_else(|| format!("missing {name}")),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn finish(r: Result<String, String>) -> ExitCode {
    match r {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(bytes).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|e| e.to_string())
    }
}

/// Raw public key at the end of a SubjectPublicKeyInfo DER: the BIT STRING
/// `03 len+1 00 <n bytes>` must close the structure.
fn spki_raw(der: &[u8], n: usize, what: &str) -> Result<Vec<u8>, String> {
    let l = der.len();
    if l < n + 3 || der[l - n - 1] != 0 || der[l - n - 2] as usize != n + 1 || der[l - n - 3] != 3 {
        return Err(format!("{what}: not an SPKI DER public key of {n} bytes"));
    }
    Ok(der[l - n..].to_vec())
}

fn parts_file(path: &str) -> Result<Vec<PublicKeyPart>, String> {
    serde_json::from_slice(&read(path)?).map_err(|e| format!("{path}: {e}"))
}

fn spec(args: &[String]) -> Result<chain::DelegationSpec, String> {
    let mut keys = Vec::new();
    for (flag, role) in [
        ("--release-pub", Role::Release),
        ("--control-pub", Role::Control),
        ("--maintenance-pub", Role::Maintenance),
    ] {
        for (i, a) in args.iter().enumerate() {
            if a == flag {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                keys.push((role, parts_file(p)?));
            }
        }
    }
    if keys.is_empty() {
        return Err("no delegated key (--release-pub / --control-pub / --maintenance-pub)".into());
    }
    Ok(chain::DelegationSpec {
        cell: get(args, "--cell").map(str::to_string),
        epoch: num(args, "--epoch", None)?,
        release_policy_epoch: num(args, "--release-policy-epoch", Some(0))?,
        keys,
        issued_at: num(args, "--issued-at", Some(now()))?,
        days: num(args, "--days", Some(365))?,
    })
}

fn root_set(args: &[String]) -> Result<RootSet, String> {
    let path = need(args, "--root-set")?;
    RootSet::from_json(&read(path)?).map_err(|e| format!("{path}: {e}"))
}

pub fn run(cmd: &str, args: &[String]) -> ExitCode {
    finish(match cmd {
        // The secret never goes to stdout (terminal scrollback, CI logs): it is
        // written to a new 0600 file; stdout carries only the public parts.
        "release-keygen-v2" => (|| {
            let out = Path::new(need(args, "--secret-out")?);
            let (secret, public) = chain::keygen_v2()?;
            write_private(out, secret.as_bytes())?;
            Ok(public)
        })(),
        "root-set" => (|| {
            // Build a root set from the ceremony's public keys (SPKI DER as
            // written by `openssl pkey -pubout -outform DER`).
            let slh = spki_raw(&read(need(args, "--slh-pub")?)?, 48, "SLH-DSA-SHAKE-192s")?;
            let ed = spki_raw(&read(need(args, "--ed25519-pub")?)?, 32, "Ed25519")?;
            let set = RootSet::from_keys(vec![vec![
                (trapd_sig::SigAlg::SlhDsaShake192s, slh),
                (trapd_sig::SigAlg::Ed25519, ed),
            ]])
            .map_err(|e| e.to_string())?;
            std::fs::write(need(args, "--out")?, set.to_json()).map_err(|e| e.to_string())?;
            // stdout: the key id, the fingerprint to publish and compare.
            Ok(set.key_ids()[0].clone())
        })(),
        "dev-root" => (|| {
            let out = Path::new(need(args, "--out")?);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let (secret, set) = chain::dev_root()?;
            write_private(
                &out.join("dev-root-secret.json"),
                &serde_json::to_vec_pretty(&secret).map_err(|e| e.to_string())?,
            )?;
            std::fs::write(out.join("root-set.json"), set.to_json()).map_err(|e| e.to_string())?;
            Ok(format!(
                "DEV ROOT (test only) {} written to {}",
                set.key_ids()[0],
                out.display()
            ))
        })(),
        "delegation-request" => (|| {
            let root = root_set(args)?;
            let key_id = need(args, "--root-key-id")?;
            if !root.key_ids().iter().any(|k| k == key_id) {
                return Err(format!("{key_id} is not in the root set"));
            }
            let out = Path::new(need(args, "--out")?);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let protected = chain::delegation_protected(&spec(args)?, key_id)?;
            let msg = trapd_sig::signing_input(Context::Delegation, key_id, &protected);
            std::fs::write(out.join("protected.json"), &protected).map_err(|e| e.to_string())?;
            std::fs::write(out.join("signing-input.bin"), &msg).map_err(|e| e.to_string())?;
            Ok(format!(
                "wrote protected.json and signing-input.bin to {}\nsigning-input sha256 = {}",
                out.display(),
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&msg))
            ))
        })(),
        "delegation-assemble" => (|| {
            let root = root_set(args)?;
            let protected = read(need(args, "--protected")?)?;
            let p: trapd_sig::Protected =
                serde_json::from_slice(&protected).map_err(|e| e.to_string())?;
            let env = chain::assemble_delegation(
                &root,
                &p.key_id,
                &protected,
                read(need(args, "--slh-sig")?)?,
                read(need(args, "--ed25519-sig")?)?,
            )?;
            serde_json::to_string(&env).map_err(|e| e.to_string())
        })(),
        "dev-delegation" => (|| {
            let secret: chain::DevRootSecret =
                serde_json::from_slice(&read(need(args, "--root-secret")?)?)
                    .map_err(|e| e.to_string())?;
            let env = chain::dev_delegation(&secret, &spec(args)?)?;
            serde_json::to_string(&env).map_err(|e| e.to_string())
        })(),
        "verify-release" => (|| {
            // Same library function as the installers' `trapd-verify-release`
            // binary; only the argument handling differs.
            let root = root_set(args)?;
            let bundle: ReleaseBundle = serde_json::from_slice(&read(need(args, "--bundle")?)?)
                .map_err(|e| format!("bundle: {e}"))?;
            let delegation: Option<SignedEnvelope> = get(args, "--delegation")
                .map(|p| serde_json::from_slice(&read(p)?).map_err(|e| format!("delegation: {e}")))
                .transpose()?;
            let report = trapd_verify_release::verify(&trapd_verify_release::Request {
                root: &root,
                bundle: &bundle,
                delegation: delegation.as_ref(),
                now: num(args, "--now", Some(now()))?,
                min_delegation_epoch: num(args, "--min-delegation-epoch", Some(0))?,
                artifact: get(args, "--artifact").map(Path::new),
                ebpf_artifact: get(args, "--ebpf-artifact").map(Path::new),
                expect: trapd_verify_release::Expect::default(),
            })
            .map_err(|e| format!("{e} ({})", e.code()))?;
            let mut out = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            out["statement"] = report.statement.clone();
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
        })(),
        _ => Err(format!("unknown command {cmd}")),
    })
}

/// `sign-release --v2 --delegation FILE` + the usual artifact flags. Key from
/// `RELEASE_SIGNING_KEY_V2`. Prints one v2 release bundle JSON line.
pub fn sign_release_v2(args: &[String]) -> ExitCode {
    finish((|| {
        let key = chain::release_key_v2(
            &env::var("RELEASE_SIGNING_KEY_V2")
                .map_err(|_| "RELEASE_SIGNING_KEY_V2 is not set".to_string())?,
        )?;
        let delegation: SignedEnvelope =
            serde_json::from_slice(&read(need(args, "--delegation")?)?)
                .map_err(|e| format!("delegation: {e}"))?;
        let file = need(args, "--file")?;
        let bytes = read(file)?;
        let ebpf = match (get(args, "--ebpf-asset-name"), get(args, "--ebpf-file")) {
            (Some(n), Some(p)) => Some((n, read(p)?)),
            (None, None) => None,
            _ => return Err("--ebpf-asset-name and --ebpf-file must be given together".into()),
        };
        let statement = release::statement(&release::Artifact {
            version: need(args, "--version")?,
            os: need(args, "--os")?,
            arch: need(args, "--arch")?,
            tag: need(args, "--tag")?,
            asset_name: need(args, "--asset-name")?,
            bytes: &bytes,
            ebpf: ebpf.as_ref().map(|(n, b)| (*n, b.as_slice())),
        })?;
        // binary.sig under the Ed25519 half of the delegated release key.
        let statement = release::add_binary_signature(&statement, &bytes, &key.ed25519)?;
        let bundle = chain::sign_bundle(&key, &statement, delegation, now())?;
        serde_json::to_string(&bundle).map_err(|e| e.to_string())
    })())
}
