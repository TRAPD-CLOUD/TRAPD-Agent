//! `trapd-agent uninstall --token-file <path>`: remove an agent that
//! `install.sh` installed (Linux).
//!
//! The `.deb` is removed with apt, whose prerm runs the same token check. This
//! command is its counterpart for script installs: an enrolled agent goes only
//! with a valid, unused `uninstall` token for this agent, and nothing is touched
//! before the check passed. Like the package removal it keeps configuration,
//! keys and state, so a reinstall is the same device again.
//!
//! It protects the sanctioned way, not against root itself: root can always
//! delete files, which the running agent and the guard report as tampering.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};

use crate::{
    collectors::linux::perf_sysctl,
    selfprotect::{maintenance, stop_marker},
    update::units::{self, Layout},
};
use trapd_platform::paths;

const USAGE: &str = "usage: trapd-agent uninstall [--token-file <path>]";
const UNIT_DIR: &str = "/etc/systemd/system";
const BINARY: &str = "/usr/local/bin/trapd-agent";

/// In the order they are stopped: nothing may start the agent again while it
/// goes down, and the trust helper stays until the agent has closed its
/// finished commands through it.
const UNITS: &[&str] = &[
    "trapd-update.timer",
    "trapd-update.service",
    units::APPLY_PATH,
    "trapd-guard.service",
    units::AGENT_SERVICE,
    units::APPLY_SERVICE,
    units::TRUST_SOCKET,
    units::TRUST_SERVICE,
];

/// What `install.sh` and the signed update put on the host besides the units
/// and [`BINARY`].
const FILES: &[&str] = &[
    units::DECEPTION_DROPIN_PATH,
    "/usr/lib/systemd/system-sleep/trapd-agent",
    "/etc/logrotate.d/trapd",
    "/usr/lib/trapd-agent/trapd-agent-exec",
    "/usr/lib/trapd-agent/trapd-agent-exec.prev",
    "/usr/lib/trapd-agent/.trapd-agent-exec.new",
    "/usr/local/bin/trapd-update",
    "/usr/local/bin/trapdctl",
    "/usr/local/bin/trapd-agent.prev",
    "/usr/local/bin/trapd-agent.new",
    "/usr/local/bin/.trapd-agent.new",
    // Belongs to the stopped process.
    "/var/lib/trapd/pairing.txt",
];

/// Removed only when empty: an operator may keep own files there.
const DIRS: &[&str] = &[
    "/etc/systemd/system/trapd-agent.service.d",
    "/usr/lib/trapd-agent",
];

trait Systemd {
    fn run(&self, args: &[&str]) -> Result<()>;
    fn is_busy(&self, unit: &str) -> bool;
}

struct Host;

impl Systemd for Host {
    fn run(&self, args: &[&str]) -> Result<()> {
        units::systemctl_ok(args)
    }
    fn is_busy(&self, unit: &str) -> bool {
        units::UnitManager::is_busy(&units::Systemctl, unit)
    }
}

pub fn run(args: &[String]) -> Result<()> {
    let token_file = parse(args)?;
    ensure!(
        nix::unistd::geteuid().is_root(),
        "root rights are needed: run it with sudo"
    );
    match units::host_layout() {
        Some(Layout::Script) => {}
        Some(Layout::Deb) => bail!(
            "this agent was installed as a package: put the token in /etc/trapd/uninstall.token \
             and run `sudo apt-get remove trapd-agent`"
        ),
        None => bail!("this is not an agent that install.sh installed ({BINARY})"),
    }
    maintenance::authorize_uninstall(token_file)?;

    let root = Path::new("/");
    stop(root, &Host).inspect_err(|_| stop_marker::clear(paths::state_dir()))?;
    if let Err(e) = perf_sysctl::run(&["revert".to_owned()]) {
        eprintln!("warning: kernel.perf_event_paranoid was not set back: {e:#}");
    }
    remove(root, &Host)?;
    println!(
        "TRAPD Agent removed. Its settings and identity stay in /etc/trapd, /etc/trapd-release, \
         /var/lib/trapd, /var/lib/trapd-trust and /var/log/trapd for a later installation."
    );
    Ok(())
}

fn parse(args: &[String]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, path] if flag == "--token-file" && !path.is_empty() => Ok(Some(path.into())),
        _ => bail!(USAGE),
    }
}

fn at(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

fn unit_file(root: &Path, unit: &str) -> PathBuf {
    at(root, UNIT_DIR).join(unit)
}

/// Stop and disable the installed units. An agent or guard that still runs is
/// an error: its files must not disappear under it.
fn stop(root: &Path, systemd: &dyn Systemd) -> Result<()> {
    let installed = || UNITS.iter().filter(|u| unit_file(root, u).exists());
    let is_trust = |u: &str| [units::TRUST_SOCKET, units::TRUST_SERVICE].contains(&u);
    for unit in installed().filter(|u| !is_trust(u)) {
        if let Err(e) = systemd.run(&["stop", unit]) {
            eprintln!("warning: {e:#}");
        }
    }
    for unit in ["trapd-guard.service", units::AGENT_SERVICE] {
        ensure!(
            !systemd.is_busy(unit),
            "{unit} could not be stopped, nothing was removed; try again with a new token"
        );
    }
    // The next token check would need the trust helper, so not before here.
    for unit in installed().filter(|u| is_trust(u)) {
        if let Err(e) = systemd.run(&["stop", unit]) {
            eprintln!("warning: {e:#}");
        }
    }
    for unit in installed() {
        if let Err(e) = systemd.run(&["disable", unit]) {
            eprintln!("warning: {e:#}");
        }
    }
    Ok(())
}

/// Remove the files. One that cannot be removed does not keep the others: the
/// removal is authorized and cannot be repeated without the trust helper.
fn remove(root: &Path, systemd: &dyn Systemd) -> Result<()> {
    let mut failed = Vec::new();
    let units = UNITS.iter().map(|u| unit_file(root, u));
    for path in units.chain(FILES.iter().chain([&BINARY]).map(|f| at(root, f))) {
        if let Err(e) = remove_file(&path) {
            failed.push(format!("{e:#}"));
        }
    }
    for dir in DIRS {
        // Not empty or not there: both are fine.
        let _ = std::fs::remove_dir(at(root, dir));
    }
    if let Err(e) = systemd.run(&["daemon-reload"]) {
        eprintln!("warning: {e:#}");
    }
    ensure!(
        failed.is_empty(),
        "the agent is removed, but these files are left; delete them by hand: {}",
        failed.join("; ")
    );
    Ok(())
}

/// Unlinks the name itself, so a symbolic link is never followed.
fn remove_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
        busy: Option<&'static str>,
    }

    impl Systemd for Fake {
        fn run(&self, args: &[&str]) -> Result<()> {
            self.calls.borrow_mut().push(args.join(" "));
            Ok(())
        }
        fn is_busy(&self, unit: &str) -> bool {
            self.busy == Some(unit)
        }
    }

    fn put(root: &Path, path: &str) {
        let path = at(root, path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x").unwrap();
    }

    const KEPT: &[&str] = &[
        "/etc/trapd/agent.env",
        "/etc/trapd-release/maintenance_signing.pub",
        "/var/lib/trapd/credentials.json",
        "/var/lib/trapd-trust/record",
        "/var/log/trapd/events.ndjson",
    ];

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn installed() -> TestRoot {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = TestRoot(std::env::temp_dir().join(format!(
            "trapd-uninstall-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        for unit in UNITS {
            put(dir.path(), &format!("{UNIT_DIR}/{unit}"));
        }
        for file in FILES.iter().chain(KEPT).chain([&BINARY]) {
            put(dir.path(), file);
        }
        dir
    }

    #[test]
    fn only_a_token_file_is_accepted() {
        let args =
            |line: &str| -> Vec<String> { line.split_whitespace().map(Into::into).collect() };
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(
            parse(&args("--token-file /t")).unwrap(),
            Some(PathBuf::from("/t"))
        );
        for bad in [
            "--token-file",
            "abc.def",
            "--force",
            "--token-file /t --upgrading-product {x}",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn everything_but_settings_and_identity_is_removed() {
        let host = installed();
        let root = host.path();
        let systemd = Fake::default();
        stop(root, &systemd).unwrap();
        remove(root, &systemd).unwrap();
        for unit in UNITS {
            assert!(!unit_file(root, unit).exists(), "{unit}");
        }
        for path in FILES.iter().chain(DIRS).chain([&BINARY]) {
            assert!(!at(root, path).exists(), "{path}");
        }
        for path in KEPT {
            assert!(at(root, path).exists(), "{path}");
        }
        let calls = systemd.calls.borrow();
        let position = |call: &str| calls.iter().position(|c| c == call).expect(call);
        assert!(position("stop trapd-guard.service") < position("stop trapd-agent.service"));
        assert!(position("stop trapd-agent.service") < position("stop trapd-trust.socket"));
        assert_eq!(calls.last().unwrap(), "daemon-reload");
    }

    #[test]
    fn an_older_installation_without_all_units_can_be_removed() {
        let host = installed();
        std::fs::remove_file(unit_file(host.path(), "trapd-guard.service")).unwrap();
        let systemd = Fake::default();
        stop(host.path(), &systemd).unwrap();
        remove(host.path(), &systemd).unwrap();
        assert!(!systemd.calls.borrow().iter().any(|c| c.contains("guard")));
    }

    #[test]
    fn a_running_agent_keeps_its_files() {
        for unit in ["trapd-guard.service", units::AGENT_SERVICE] {
            let host = installed();
            let systemd = Fake {
                busy: Some(unit),
                ..Fake::default()
            };
            assert!(stop(host.path(), &systemd).is_err());
            let calls = systemd.calls.borrow();
            assert!(!calls
                .iter()
                .any(|c| c.contains("disable") || c.contains("trust")));
        }
    }

    #[test]
    fn a_file_that_cannot_be_removed_is_named_and_the_rest_goes() {
        let host = installed();
        let stuck = at(host.path(), "/usr/local/bin/trapd-update");
        std::fs::remove_file(&stuck).unwrap();
        std::fs::create_dir(&stuck).unwrap();
        let error = remove(host.path(), &Fake::default()).unwrap_err();
        assert!(format!("{error:#}").contains("trapd-update"), "{error:#}");
        assert!(!at(host.path(), BINARY).exists());
        assert!(!unit_file(host.path(), units::AGENT_SERVICE).exists());
    }

    #[test]
    fn files_of_the_operator_and_link_targets_stay() {
        let host = installed();
        let root = host.path();
        put(root, "/etc/systemd/system/trapd-agent.service.d/own.conf");
        put(root, "/srv/precious");
        let link = at(root, "/usr/local/bin/trapdctl");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(at(root, "/srv/precious"), &link).unwrap();
        remove(root, &Fake::default()).unwrap();
        assert!(at(root, "/etc/systemd/system/trapd-agent.service.d/own.conf").exists());
        assert!(at(root, "/srv/precious").exists());
        assert!(link.symlink_metadata().is_err());
    }

    /// A file `install.sh` starts to write must not be left behind.
    #[test]
    fn every_file_of_the_install_script_is_known() {
        let script = include_str!("../../deploy/install.sh");
        let mut seen = 0;
        for line in script.lines() {
            let Some((name, value)) = line.split_once("=\"/") else {
                continue;
            };
            let is_file = name.ends_with("_FILE") || name.ends_with("_BIN");
            if !is_file || !name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                continue;
            }
            let path = format!("/{}", value.trim_end_matches('"'));
            if path.starts_with("/etc/trapd") {
                continue; // settings and keys stay
            }
            let unit = path
                .strip_prefix(UNIT_DIR)
                .and_then(|p| p.strip_prefix('/'));
            assert!(
                path == BINARY
                    || FILES.contains(&path.as_str())
                    || unit.is_some_and(|u| UNITS.contains(&u)),
                "{path} is not removed"
            );
            seen += 1;
        }
        assert!(seen >= 11, "only {seen} files found in install.sh");
    }
}
