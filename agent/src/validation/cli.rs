//! `trapd-agent validation list [--json]` and
//! `trapd-agent validation run --offline [--scenario ID]...`.
//!
//! `list` prints the compiled-in catalog. `run --offline` executes scenarios
//! on this host without a backend: it shows what the runner does (exit codes,
//! pids, cleanup) and needs root. Marking and the detection chain need the
//! running agent; this command proves the runner, not the detections.

use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::time::Duration;

pub fn run(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") => list(args.iter().any(|a| a == "--json")),
        Some("run") => run_offline(&args[1..]),
        _ => bail!(
            "usage: trapd-agent validation list [--json]\n       \
             trapd-agent validation run --offline [--scenario ID]..."
        ),
    }
}

fn list(json: bool) -> Result<()> {
    let c = trapd_validation::catalog();
    if json {
        println!("{}", serde_json::to_string_pretty(c)?);
        return Ok(());
    }
    println!("catalog version {}", c.catalog_version);
    for s in &c.scenarios {
        println!(
            "{:<34} {:<6} {:<10} R{} {:<9} {}",
            s.id,
            s.platform.as_str(),
            s.technique,
            s.risk,
            s.method.as_str(),
            s.title
        );
        for (i, v) in s.variants.iter().enumerate() {
            for step in &v.steps {
                println!("    v{i}: {}", step.describe());
            }
        }
    }
    Ok(())
}

fn run_offline(args: &[String]) -> Result<()> {
    if !args.iter().any(|a| a == "--offline") {
        bail!("only `validation run --offline` exists; online runs come from the console");
    }
    #[cfg(unix)]
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } != 0 {
        bail!("validation run needs root (the agent's own privileges)");
    }
    let mut requested = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--scenario" {
            match it.next() {
                Some(id) => requested.push(id.clone()),
                None => bail!("--scenario needs an id"),
            }
        }
    }
    let (scenarios, unknown) = super::run::select(&requested);
    if !unknown.is_empty() {
        bail!(
            "unknown scenario(s) for this platform: {}",
            unknown.join(", ")
        );
    }
    let run_id = uuid::Uuid::new_v4();
    let drops = || BTreeMap::new();
    let on_result = |r: &trapd_validation::ScenarioResult| {
        eprintln!(
            "{:<34} {:<20} exit={:?} cleanup={}{}",
            r.scenario,
            r.exec_status.as_str(),
            r.exit_code,
            r.cleanup,
            r.reason
                .as_deref()
                .map(|x| format!(" ({x})"))
                .unwrap_or_default()
        );
    };
    let opts = super::run::Options {
        run_id,
        trigger: trapd_validation::Trigger::Manual,
        state_dir: None,
        env: super::runner::Env {
            max_risk: 1,
            disabled: &[],
            observe: Duration::from_millis(200),
            drops: &drops,
            exists: &super::runner::path_exists,
            // Offline there is no memory scan to prove: the memfd scenario
            // reports `prerequisite_missing`.
            memory_scan: None,
        },
        settle: Duration::ZERO,
        on_result: &on_result,
    };
    let results = super::run::execute(&opts, &scenarios);
    println!("{}", serde_json::to_string_pretty(&results)?);
    if results.iter().any(|r| r.cleanup == "failed") {
        bail!("cleanup failed for at least one scenario");
    }
    Ok(())
}
