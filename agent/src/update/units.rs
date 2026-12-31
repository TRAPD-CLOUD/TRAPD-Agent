//! Self-repair of the systemd units the signed self-update depends on (Linux).
//!
//! The self-update replaces only the agent binary. Units written by an older
//! `install.sh` or `.deb` therefore stay as they were, and some releases need
//! newer ones: the v2 update chain needs `StateDirectory=trapd-trust` on the
//! apply helper, the control-epoch request needs a second `PathChanged=` and the
//! honeytoken drop-in must keep `/var/lib/trapd-trust` read-only for the agent.
//!
//! The policy trust helper (`trapd-trust.socket` / `.service`) is newer than
//! many installs, so the repair also creates its units and starts the socket.
//!
//! The expected unit content is compiled into this binary (`include_str!` of the
//! checked-in units), so it is covered by the signed release statement / bundle
//! of the binary, and nothing the agent can write (state dir, `agent.env`,
//! staging spool) influences it. The repair only ever runs in the root apply
//! helper:
//!
//! 1. `trapd-agent --apply-update` (any helper unit, also the 0.7.14 one) first
//!    calls [`stale`]. If every managed unit is current and the trust directory
//!    exists, the update proceeds as before.
//! 2. Otherwise the helper cannot fix it in place (its own unit is
//!    `ProtectSystem=strict` and unit directories are read-only there), so it
//!    asks systemd for a transient root unit running `trapd-agent
//!    --repair-units` from the same binary and exits *without* applying or
//!    writing any trust state. The staged offer stays where it is.
//! 3. `--repair-units` writes the stale files atomically (0644 root), creates
//!    the trust directory (0700 root), reloads systemd, restarts the path unit
//!    and, if the honeytoken drop-in changed, the agent. It then re-checks; only
//!    when everything is current does it start the apply helper again, now under
//!    the new unit. Any error ends the repair without re-triggering, so a
//!    failing repair cannot loop and the running binary stays untouched.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tracing::{info, warn};

pub const APPLY_SERVICE: &str = "trapd-agent-update.service";
pub const APPLY_PATH: &str = "trapd-agent-update.path";
pub const TRUST_SERVICE: &str = "trapd-trust.service";
pub const TRUST_SOCKET: &str = "trapd-trust.socket";
pub const AGENT_SERVICE: &str = "trapd-agent.service";
/// Name of the transient unit that runs `--repair-units`.
pub const REPAIR_UNIT: &str = "trapd-agent-unit-repair";

const DEB_APPLY_SERVICE: &str = include_str!("../../../deploy/deb/trapd-agent-update.service");
const DEB_APPLY_PATH: &str = include_str!("../../../deploy/deb/trapd-agent-update.path");
const DEB_TRUST_SERVICE: &str = include_str!("../../../deploy/deb/trapd-trust.service");
const DEB_TRUST_SOCKET: &str = include_str!("../../../deploy/deb/trapd-trust.socket");
const DECEPTION_DROPIN: &str = include_str!("../../../deploy/trapd-agent-deception.conf");

/// Only drop-in the repair manages; written by `install.sh` with
/// `TRAPD_ENABLE_DECEPTION=1` or by hand from the `.deb` template. Updated only
/// when present: the repair never enables the opt-in.
pub const DECEPTION_DROPIN_PATH: &str = "/etc/systemd/system/trapd-agent.service.d/deception.conf";

/// Directories a unit file may be rewritten in (after resolving symlinks).
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Install layout, derived from where the running binary lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// `.deb`: `/usr/bin/trapd-agent`.
    Deb,
    /// `install.sh`: `/usr/local/bin/trapd-agent`.
    Script,
}

impl Layout {
    /// `None` for any other location (dev builds, custom layouts): the repair
    /// is skipped there instead of guessing paths.
    pub fn from_exe(exe: &Path) -> Option<Self> {
        match exe.to_str()? {
            "/usr/bin/trapd-agent" => Some(Self::Deb),
            "/usr/local/bin/trapd-agent" => Some(Self::Script),
            _ => None,
        }
    }
}

/// Expected content of the apply helper unit for `layout`. The `.deb` copy is
/// the source; `install.sh` differs only in the binary directory (a test keeps
/// the `install.sh` heredoc equal to this rendering).
pub fn apply_service(layout: Layout) -> String {
    match layout {
        Layout::Deb => DEB_APPLY_SERVICE.to_owned(),
        Layout::Script => DEB_APPLY_SERVICE
            .replace(
                "ExecStart=/usr/bin/trapd-agent --apply-update",
                "ExecStart=/usr/local/bin/trapd-agent --apply-update",
            )
            .replace("ReadWritePaths=/usr/bin ", "ReadWritePaths=/usr/local/bin "),
    }
}

/// Expected content of the trust helper unit, derived like [`apply_service`].
pub fn trust_service(layout: Layout) -> String {
    match layout {
        Layout::Deb => DEB_TRUST_SERVICE.to_owned(),
        Layout::Script => DEB_TRUST_SERVICE.replace(
            "ExecStart=/usr/bin/trapd-agent trust-helper",
            "ExecStart=/usr/local/bin/trapd-agent trust-helper",
        ),
    }
}

pub fn trust_socket() -> String {
    DEB_TRUST_SOCKET.to_owned()
}

pub fn apply_path() -> String {
    DEB_APPLY_PATH.to_owned()
}

pub fn deception_dropin() -> String {
    DECEPTION_DROPIN.to_owned()
}

/// Whether `path` is a managed unit file exactly as this binary ships it: a
/// plain file with one name that only root can change. The tamper watcher uses
/// it to tell the unit repair and package upgrades from a manipulation.
pub fn is_shipped(path: &Path, layout: Layout) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let expected = match name {
        APPLY_SERVICE => apply_service(layout),
        APPLY_PATH => apply_path(),
        TRUST_SERVICE => trust_service(layout),
        TRUST_SOCKET => trust_socket(),
        _ => return false,
    };
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let Ok(file) = crate::paths::open_bounded_regular(path, expected.len() as u64) else {
        return false;
    };
    let protected = file.metadata().is_ok_and(|m| {
        m.uid() == nix::unistd::geteuid().as_raw() && m.mode() & 0o022 == 0 && m.nlink() == 1
    });
    let mut found = Vec::new();
    protected
        && file
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut found)
            .is_ok()
        && found == expected.as_bytes()
}

/// Directive lines only: comments, blank lines and surrounding whitespace do
/// not count, so a unit written by `install.sh` (other comments) is current.
pub fn directives(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .collect()
}

/// What the repair talks to systemd through (mocked in tests).
pub trait UnitManager {
    /// `FragmentPath` of a loaded unit, `None` if systemd does not know it.
    fn fragment_path(&self, unit: &str) -> Result<Option<PathBuf>>;
    fn daemon_reload(&self) -> Result<()>;
    fn restart(&self, unit: &str) -> Result<()>;
    fn try_restart(&self, unit: &str) -> Result<()>;
    /// Enable for the next boot and start now.
    fn enable_now(&self, unit: &str) -> Result<()>;
    /// `active` or `activating` (or a state change in flight).
    fn is_busy(&self, unit: &str) -> bool;
    fn start_no_block(&self, unit: &str) -> Result<()>;
}

/// File system view: `root` is `/` in production, a temp dir in tests.
pub struct Host<'a> {
    pub root: &'a Path,
    pub trust_dir: &'a Path,
    pub layout: Layout,
    pub systemd: &'a dyn UnitManager,
}

/// One file whose directives differ from the compiled ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleFile {
    /// Absolute host path (without the test root).
    pub path: PathBuf,
    pub content: String,
    /// The agent must restart for the change to take effect.
    pub restarts_agent: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub files: Vec<StaleFile>,
    pub trust_dir_missing: bool,
}

impl Plan {
    pub fn is_current(&self) -> bool {
        self.files.is_empty() && !self.trust_dir_missing
    }
}

impl Host<'_> {
    fn on_host(&self, abs: &Path) -> PathBuf {
        let rel: PathBuf = abs
            .components()
            .filter(|c| !matches!(c, Component::RootDir | Component::Prefix(_)))
            .collect();
        self.root.join(rel)
    }

    /// Resolve symlinks and require the result inside [`UNIT_DIRS`], named
    /// after the unit. Returns the absolute host path (without the test root).
    fn checked_fragment(&self, unit: &str, fragment: &Path) -> Result<PathBuf> {
        let real = self
            .on_host(fragment)
            .canonicalize()
            .with_context(|| format!("units: resolve {}", fragment.display()))?;
        let root = self.root.canonicalize().context("units: resolve root")?;
        let abs = Path::new("/").join(
            real.strip_prefix(&root)
                .with_context(|| format!("units: {} escapes the root", fragment.display()))?,
        );
        let allowed = abs.file_name().and_then(|n| n.to_str()) == Some(unit)
            && UNIT_DIRS.iter().any(|dir| {
                abs.parent() == Some(Path::new(dir))
                    || self
                        .on_host(Path::new(dir))
                        .canonicalize()
                        .ok()
                        .and_then(|d| real.parent().map(|p| p == d))
                        .unwrap_or(false)
            });
        if !allowed {
            bail!(
                "units: {unit} is loaded from {}, outside the managed unit directories",
                abs.display()
            );
        }
        Ok(abs)
    }

    fn differs(&self, abs: &Path, expected: &str) -> Result<bool> {
        match std::fs::read_to_string(self.on_host(abs)) {
            Ok(current) => Ok(directives(&current) != directives(expected)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e).with_context(|| format!("units: read {}", abs.display())),
        }
    }
}

/// Which managed files differ from the compiled content.
pub fn stale(host: &Host<'_>) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut unit_dir = None;
    for (unit, expected) in [
        (APPLY_SERVICE, apply_service(host.layout)),
        (APPLY_PATH, apply_path()),
    ] {
        // Not loaded: not installed by install.sh / .deb (containers, dev
        // hosts). Nothing to repair, and nothing to invent.
        let Some(fragment) = host.systemd.fragment_path(unit)? else {
            continue;
        };
        let path = host.checked_fragment(unit, &fragment)?;
        if unit == APPLY_SERVICE {
            unit_dir = path.parent().map(Path::to_path_buf);
        }
        if host.differs(&path, &expected)? {
            plan.files.push(StaleFile {
                path,
                content: expected,
                restarts_agent: false,
            });
        }
    }
    // Older installs do not have the trust helper at all. It goes next to the
    // apply service, which shows that this host is managed and where.
    if let Some(unit_dir) = unit_dir {
        for (unit, expected) in [
            (TRUST_SERVICE, trust_service(host.layout)),
            (TRUST_SOCKET, trust_socket()),
        ] {
            let path = match host.systemd.fragment_path(unit)? {
                Some(fragment) => host.checked_fragment(unit, &fragment)?,
                None => unit_dir.join(unit),
            };
            if host.differs(&path, &expected)? {
                plan.files.push(StaleFile {
                    path,
                    content: expected,
                    restarts_agent: false,
                });
            }
        }
    }
    let dropin = Path::new(DECEPTION_DROPIN_PATH);
    let expected = deception_dropin();
    if host.on_host(dropin).exists() && host.differs(dropin, &expected)? {
        plan.files.push(StaleFile {
            path: dropin.to_path_buf(),
            content: expected,
            restarts_agent: true,
        });
    }
    plan.trust_dir_missing = !trust_dir_ok(host.trust_dir);
    Ok(plan)
}

fn trust_dir_ok(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(dir)
        .map(|m| {
            m.is_dir() && m.mode() & 0o7777 == 0o700 && m.uid() == nix::unistd::geteuid().as_raw()
        })
        .unwrap_or(false)
}

/// Create (or tighten) the trust directory: 0700, owned by the caller (root in
/// production). A symlink or non-directory in its place is an error.
fn ensure_trust_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(dir) {
        Ok(m) if !m.is_dir() => bail!("units: {} exists and is not a directory", dir.display()),
        Ok(m) => {
            if m.uid() != nix::unistd::geteuid().as_raw() {
                bail!("units: {} is owned by uid {}", dir.display(), m.uid());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("units: create {}", dir.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("units: stat {}", dir.display())),
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("units: chmod {}", dir.display()))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Repaired {
    pub files: Vec<PathBuf>,
    pub agent_restarted: bool,
}

/// `--repair-units`: write what [`stale`] reports, reload systemd and verify.
/// Returns an error (and changes nothing further) as soon as one step fails.
pub fn repair(host: &Host<'_>) -> Result<Repaired> {
    let plan = stale(host)?;
    for file in &plan.files {
        let target = host.on_host(&file.path);
        crate::paths::write_atomic(&target, file.content.as_bytes(), 0o644)
            .with_context(|| format!("units: write {}", file.path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("units: chmod {}", file.path.display()))?;
        info!(path = %file.path.display(), "units: rewrote stale unit file");
    }
    ensure_trust_dir(host.trust_dir)?;
    let mut agent_restarted = false;
    if !plan.files.is_empty() {
        host.systemd.daemon_reload()?;
        // A changed PathChanged= list is only picked up on restart.
        if plan
            .files
            .iter()
            .any(|f| f.path.file_name().and_then(|n| n.to_str()) == Some(APPLY_PATH))
        {
            host.systemd.restart(APPLY_PATH)?;
        }
        if plan
            .files
            .iter()
            .any(|f| f.path.file_name().and_then(|n| n.to_str()) == Some(TRUST_SOCKET))
        {
            // No-op while it is not running yet; see `ensure_trust_socket`.
            host.systemd.try_restart(TRUST_SOCKET)?;
        }
        if plan.files.iter().any(|f| f.restarts_agent) {
            host.systemd.try_restart(AGENT_SERVICE)?;
            agent_restarted = true;
        }
    }
    let after = stale(host)?;
    if !after.is_current() {
        bail!("units: still stale after repair: {after:?}");
    }
    Ok(Repaired {
        files: plan.files.into_iter().map(|f| f.path).collect(),
        agent_restarted,
    })
}

/// Bring up the trust socket on a managed host whose units are current. Not
/// part of [`stale`]: a socket that will not start must not block the signed
/// update that could fix it. The agent then stays without the new formats, or
/// refuses signed changes if it already has a trust record.
pub fn ensure_trust_socket(systemd: &dyn UnitManager) {
    match systemd.fragment_path(TRUST_SOCKET) {
        Ok(Some(_)) if !systemd.is_busy(TRUST_SOCKET) => {}
        Ok(_) => return,
        Err(e) => {
            warn!(error = %e, "units: cannot query the trust socket");
            return;
        }
    }
    match systemd.enable_now(TRUST_SOCKET) {
        Ok(()) => info!("units: trust socket enabled"),
        Err(e) => warn!(error = %e, "units: cannot start the trust socket"),
    }
}

/// After a successful repair: let the helper that requested it exit, then run
/// it again under the new unit so a staged offer / epoch request is processed.
pub fn retrigger_helper(systemd: &dyn UnitManager, wait: Duration) -> Result<()> {
    let deadline = Instant::now() + wait;
    while systemd.is_busy(APPLY_SERVICE) {
        if Instant::now() >= deadline {
            bail!("units: {APPLY_SERVICE} still running; staged work waits for the next trigger");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    systemd.start_no_block(APPLY_SERVICE)
}

/// Production [`UnitManager`]: `systemctl`.
pub struct Systemctl;

fn systemctl(args: &[&str]) -> Result<std::process::Output> {
    std::process::Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("units: run systemctl {}", args.join(" ")))
}

pub(crate) fn systemctl_ok(args: &[&str]) -> Result<()> {
    let out = systemctl(args)?;
    if !out.status.success() {
        bail!(
            "units: systemctl {} exited with {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

impl UnitManager for Systemctl {
    fn fragment_path(&self, unit: &str) -> Result<Option<PathBuf>> {
        let out = systemctl(&["show", "--property=FragmentPath", "--value", unit])?;
        if !out.status.success() {
            bail!("units: systemctl show {unit} exited with {}", out.status);
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        Ok((!path.is_empty()).then(|| PathBuf::from(path)))
    }
    fn daemon_reload(&self) -> Result<()> {
        systemctl_ok(&["daemon-reload"])
    }
    fn restart(&self, unit: &str) -> Result<()> {
        systemctl_ok(&["restart", unit])
    }
    fn try_restart(&self, unit: &str) -> Result<()> {
        systemctl_ok(&["try-restart", "--no-block", unit])
    }
    fn enable_now(&self, unit: &str) -> Result<()> {
        systemctl_ok(&["enable", "--now", unit])
    }
    fn is_busy(&self, unit: &str) -> bool {
        systemctl(&["is-active", unit])
            .map(|o| {
                let state = String::from_utf8_lossy(&o.stdout);
                matches!(
                    state.trim(),
                    "active" | "activating" | "reloading" | "deactivating"
                )
            })
            .unwrap_or(false)
    }
    fn start_no_block(&self, unit: &str) -> Result<()> {
        systemctl_ok(&["start", "--no-block", unit])
    }
}

/// Ask systemd for a transient root unit that runs `--repair-units` from
/// `exe`. Sandboxed to the unit directories and the trust directory. Returns
/// once the job is queued; the caller must exit without applying anything.
pub fn spawn_repair(exe: &Path) -> Result<()> {
    let exe = exe.to_str().context("units: binary path is not UTF-8")?;
    let out = std::process::Command::new("systemd-run")
        .args([
            &format!("--unit={REPAIR_UNIT}"),
            "--collect",
            "--no-block",
            "--quiet",
            "--property=Type=oneshot",
            "--property=TimeoutStartSec=180",
            "--property=NoNewPrivileges=yes",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=ReadWritePaths=-/etc/systemd/system -/usr/lib/systemd/system -/lib/systemd/system",
            "--property=StateDirectory=trapd-trust",
            "--property=StateDirectoryMode=0700",
            "--setenv=RUST_LOG=info",
            exe,
            "--repair-units",
        ])
        .output()
        .context("units: run systemd-run")?;
    if !out.status.success() {
        bail!(
            "units: systemd-run exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Whether this host is a systemd host the repair can manage.
pub fn host_layout() -> Option<Layout> {
    if !Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let layout = Layout::from_exe(&exe);
    if layout.is_none() {
        warn!(exe = %exe.display(), "units: unknown install layout, unit self-repair skipped");
    }
    layout
}

/// `trapd-agent --repair-units` (transient root unit started by the helper).
pub fn run_repair_cli() -> Result<()> {
    let Some(layout) = host_layout() else {
        bail!("units: not a managed systemd install");
    };
    let trust_dir = super::trust_state::trust_state_dir();
    let host = Host {
        root: Path::new("/"),
        trust_dir: &trust_dir,
        layout,
        systemd: &Systemctl,
    };
    let done = repair(&host)?;
    info!(files = ?done.files, agent_restarted = done.agent_restarted, "units: repaired");
    retrigger_helper(&Systemctl, Duration::from_secs(120))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;

    const INSTALL_SH: &str = include_str!("../../../deploy/install.sh");

    /// Body of `cat > "$<var>" <<'EOF' ... EOF` in install.sh.
    fn heredoc(var: &str) -> String {
        let start = format!("cat > \"${var}\" <<'EOF'\n");
        let from = INSTALL_SH
            .find(&start)
            .unwrap_or_else(|| panic!("{var} heredoc"))
            + start.len();
        let len = INSTALL_SH[from..].find("\nEOF\n").unwrap();
        INSTALL_SH[from..from + len].to_owned()
    }

    /// The apply units of 0.7.14 (directives only), as deployed in the field.
    const OLD_DEB_SERVICE: &str = "[Unit]\nDescription=TRAPD Agent apply staged update\nAfter=network.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/trapd-agent --apply-update\nEnvironment=TRAPD_STATE_DIR=/var/lib/trapd\nEnvironment=TRAPD_CONFIG_DIR=/etc/trapd\nEnvironment=TRAPD_LOG_DIR=/var/log/trapd\nEnvironment=RUST_LOG=info\nTimeoutStartSec=300\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nReadWritePaths=/usr/bin /usr/lib/trapd-agent /var/lib/trapd /etc/trapd\n";
    const OLD_PATH: &str = "[Unit]\nDescription=Watch for a staged TRAPD Agent update\n[Path]\nPathChanged=/var/lib/trapd/update/staged.offer.json\nUnit=trapd-agent-update.service\n[Install]\nWantedBy=multi-user.target\n";
    const OLD_DROPIN: &str = "[Service]\nProtectSystem=full\nProtectHome=false\nCapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER\n";

    #[derive(Default)]
    struct Fake {
        fragments: HashMap<&'static str, PathBuf>,
        calls: RefCell<Vec<String>>,
        busy_polls: RefCell<u32>,
    }

    impl UnitManager for Fake {
        fn fragment_path(&self, unit: &str) -> Result<Option<PathBuf>> {
            Ok(self.fragments.get(unit).cloned())
        }
        fn daemon_reload(&self) -> Result<()> {
            self.calls.borrow_mut().push("daemon-reload".into());
            Ok(())
        }
        fn restart(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("restart {unit}"));
            Ok(())
        }
        fn try_restart(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("try-restart {unit}"));
            Ok(())
        }
        fn enable_now(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("enable {unit}"));
            Ok(())
        }
        fn is_busy(&self, _unit: &str) -> bool {
            let mut n = self.busy_polls.borrow_mut();
            if *n > 0 {
                *n -= 1;
                true
            } else {
                false
            }
        }
        fn start_no_block(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("start {unit}"));
            Ok(())
        }
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(dir: &str, service: &str, path_unit: &str, dropin: Option<&str>) -> (Tmp, Fake) {
        let root = std::env::temp_dir().join(format!("trapd-units-{}", uuid::Uuid::new_v4()));
        let unit_dir = root.join(dir.trim_start_matches('/'));
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(unit_dir.join(APPLY_SERVICE), service).unwrap();
        std::fs::write(unit_dir.join(APPLY_PATH), path_unit).unwrap();
        if let Some(d) = dropin {
            let p = root.join(DECEPTION_DROPIN_PATH.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, d).unwrap();
        }
        let fake = Fake {
            fragments: HashMap::from([
                (APPLY_SERVICE, Path::new(dir).join(APPLY_SERVICE)),
                (APPLY_PATH, Path::new(dir).join(APPLY_PATH)),
            ]),
            ..Default::default()
        };
        (Tmp(root), fake)
    }

    #[test]
    fn layout_follows_the_binary_location_only() {
        assert_eq!(
            Layout::from_exe(Path::new("/usr/bin/trapd-agent")),
            Some(Layout::Deb)
        );
        assert_eq!(
            Layout::from_exe(Path::new("/usr/local/bin/trapd-agent")),
            Some(Layout::Script)
        );
        assert_eq!(Layout::from_exe(Path::new("/opt/x/trapd-agent")), None);
        assert_eq!(
            Layout::from_exe(Path::new("/usr/bin/trapd-agent.new")),
            None
        );
    }

    #[test]
    fn compiled_units_carry_the_v2_requirements() {
        for layout in [Layout::Deb, Layout::Script] {
            let svc = apply_service(layout);
            assert!(directives(&svc).contains(&"StateDirectory=trapd-trust"));
            assert!(directives(&svc).contains(&"StateDirectoryMode=0700"));
        }
        assert!(directives(&apply_path())
            .contains(&"PathChanged=/var/lib/trapd/update/control-epoch.request.json"));
        assert!(directives(&deception_dropin()).contains(&"ReadOnlyPaths=-/var/lib/trapd-trust"));
    }

    #[test]
    fn script_rendering_matches_the_install_sh_heredocs() {
        let svc = apply_service(Layout::Script);
        assert!(
            !directives(&svc).iter().any(|l| l.contains("/usr/bin")),
            "{svc}"
        );
        assert_eq!(directives(&svc), directives(&heredoc("APPLY_SERVICE_FILE")));
        assert_eq!(
            directives(&apply_path()),
            directives(&heredoc("APPLY_PATH_FILE"))
        );
        assert_eq!(
            directives(&deception_dropin()),
            directives(&heredoc("DECEPTION_DROPIN_FILE"))
        );
        let trust = trust_service(Layout::Script);
        assert!(!trust.contains("=/usr/bin/"), "{trust}");
        assert_eq!(
            directives(&trust),
            directives(&heredoc("TRUST_SERVICE_FILE"))
        );
        assert_eq!(
            directives(&trust_socket()),
            directives(&heredoc("TRUST_SOCKET_FILE"))
        );
    }

    #[test]
    fn current_units_with_other_comments_are_not_stale() {
        let (root, fake) = fixture(
            "/etc/systemd/system",
            &heredoc("APPLY_SERVICE_FILE"),
            &heredoc("APPLY_PATH_FILE"),
            Some(&heredoc("DECEPTION_DROPIN_FILE")),
        );
        let units = root.0.join("etc/systemd/system");
        std::fs::write(units.join(TRUST_SERVICE), heredoc("TRUST_SERVICE_FILE")).unwrap();
        std::fs::write(units.join(TRUST_SOCKET), heredoc("TRUST_SOCKET_FILE")).unwrap();
        let trust = root.0.join("trust");
        ensure_trust_dir(&trust).unwrap();
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Script,
            systemd: &fake,
        };
        assert!(stale(&host).unwrap().is_current());
    }

    #[test]
    fn repairs_0_7_14_deb_units_and_retriggers_the_helper() {
        let (root, fake) = fixture("/usr/lib/systemd/system", OLD_DEB_SERVICE, OLD_PATH, None);
        let trust = root.0.join("var/lib/trapd-trust");
        std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Deb,
            systemd: &fake,
        };
        let plan = stale(&host).unwrap();
        assert_eq!(plan.files.len(), 4);
        assert!(plan.trust_dir_missing);

        let done = repair(&host).unwrap();
        assert!(!done.agent_restarted);
        let svc =
            std::fs::read_to_string(root.0.join("usr/lib/systemd/system").join(APPLY_SERVICE))
                .unwrap();
        assert_eq!(svc, apply_service(Layout::Deb));
        let mode = std::fs::metadata(root.0.join("usr/lib/systemd/system").join(APPLY_PATH))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644);
        assert_eq!(
            std::fs::metadata(&trust).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            *fake.calls.borrow(),
            vec![
                "daemon-reload".to_owned(),
                format!("restart {APPLY_PATH}"),
                format!("try-restart {TRUST_SOCKET}")
            ]
        );
        let units = root.0.join("usr/lib/systemd/system");
        assert_eq!(
            std::fs::read_to_string(units.join(TRUST_SERVICE)).unwrap(),
            trust_service(Layout::Deb)
        );
        assert_eq!(
            std::fs::read_to_string(units.join(TRUST_SOCKET)).unwrap(),
            trust_socket()
        );
        assert!(stale(&host).unwrap().is_current());

        *fake.busy_polls.borrow_mut() = 1;
        retrigger_helper(&fake, Duration::from_secs(5)).unwrap();
        assert_eq!(
            fake.calls.borrow().last().unwrap(),
            &format!("start {APPLY_SERVICE}")
        );
    }

    #[test]
    fn old_deception_dropin_is_updated_and_restarts_the_agent() {
        let svc = apply_service(Layout::Script);
        let (root, fake) = fixture("/etc/systemd/system", &svc, &apply_path(), Some(OLD_DROPIN));
        let trust = root.0.join("trust");
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Script,
            systemd: &fake,
        };
        let units = root.0.join("etc/systemd/system");
        std::fs::write(units.join(TRUST_SERVICE), trust_service(Layout::Script)).unwrap();
        std::fs::write(units.join(TRUST_SOCKET), trust_socket()).unwrap();
        let done = repair(&host).unwrap();
        assert_eq!(done.files, vec![PathBuf::from(DECEPTION_DROPIN_PATH)]);
        assert!(done.agent_restarted);
        assert!(fake
            .calls
            .borrow()
            .contains(&format!("try-restart {AGENT_SERVICE}")));
    }

    #[test]
    fn absent_deception_dropin_is_never_created() {
        let (root, fake) = fixture("/etc/systemd/system", OLD_DEB_SERVICE, OLD_PATH, None);
        let trust = root.0.join("trust");
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Deb,
            systemd: &fake,
        };
        repair(&host).unwrap();
        assert!(!root
            .0
            .join(DECEPTION_DROPIN_PATH.trim_start_matches('/'))
            .exists());
    }

    #[test]
    fn fragment_outside_unit_dirs_is_refused_without_writing() {
        let (root, mut fake) = fixture("/etc/systemd/system", OLD_DEB_SERVICE, OLD_PATH, None);
        let elsewhere = root.0.join("var/lib/trapd");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(APPLY_SERVICE), OLD_DEB_SERVICE).unwrap();
        fake.fragments.insert(
            APPLY_SERVICE,
            PathBuf::from("/var/lib/trapd").join(APPLY_SERVICE),
        );
        let trust = root.0.join("trust");
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Deb,
            systemd: &fake,
        };
        assert!(repair(&host).is_err());
        assert_eq!(
            std::fs::read_to_string(elsewhere.join(APPLY_SERVICE)).unwrap(),
            OLD_DEB_SERVICE
        );
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn symlinked_fragment_into_an_agent_writable_dir_is_refused() {
        let (root, mut fake) = fixture("/etc/systemd/system", OLD_DEB_SERVICE, OLD_PATH, None);
        let target = root.0.join("var/lib/trapd/evil.service");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, OLD_DEB_SERVICE).unwrap();
        let link = root.0.join("etc/systemd/system/trapd-agent-update.service");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        fake.fragments.insert(
            APPLY_SERVICE,
            PathBuf::from("/etc/systemd/system").join(APPLY_SERVICE),
        );
        let trust = root.0.join("trust");
        let host = Host {
            root: &root.0,
            trust_dir: &trust,
            layout: Layout::Deb,
            systemd: &fake,
        };
        assert!(stale(&host).is_err());
    }

    #[test]
    fn trust_dir_in_place_of_a_file_or_symlink_fails_closed() {
        let root = Tmp(std::env::temp_dir().join(format!("trapd-units-{}", uuid::Uuid::new_v4())));
        std::fs::create_dir_all(&root.0).unwrap();
        let file = root.0.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_trust_dir(&file).is_err());
        let link = root.0.join("link");
        std::os::unix::fs::symlink(&root.0, &link).unwrap();
        assert!(ensure_trust_dir(&link).is_err());
        let loose = root.0.join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!trust_dir_ok(&loose));
        ensure_trust_dir(&loose).unwrap();
        assert!(trust_dir_ok(&loose));
    }

    #[test]
    fn trust_socket_is_started_once_and_only_where_installed() {
        let mut fake = Fake::default();
        ensure_trust_socket(&fake);
        assert!(fake.calls.borrow().is_empty(), "unknown to systemd");
        fake.fragments
            .insert(TRUST_SOCKET, PathBuf::from("/etc/systemd/system/x"));
        ensure_trust_socket(&fake);
        assert_eq!(*fake.calls.borrow(), vec![format!("enable {TRUST_SOCKET}")]);
        *fake.busy_polls.borrow_mut() = 1;
        ensure_trust_socket(&fake);
        assert_eq!(fake.calls.borrow().len(), 1, "already listening");
    }

    #[test]
    fn trust_units_confine_the_helper_and_keep_the_agent_out() {
        let service = trust_service(Layout::Deb);
        let service = directives(&service);
        for line in [
            "StateDirectory=trapd-trust",
            "StateDirectoryMode=0700",
            "ProtectSystem=strict",
            "PrivateNetwork=true",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=true",
            "StartLimitIntervalSec=0",
        ] {
            assert!(service.contains(&line), "{line}");
        }
        assert!(!service.iter().any(|l| l.starts_with("ReadWritePaths")));
        assert!(directives(&trust_socket()).contains(&"SocketMode=0600"));
        // The socket is where the agent cannot replace it.
        assert!(
            directives(&trust_socket()).contains(&"ListenStream=/var/lib/trapd-trust/helper.sock")
        );
        // The agent and guard units: read-only root, no write path that covers
        // the trust directory.
        for unit in [
            include_str!("../../../deploy/trapd-agent.service"),
            include_str!("../../../deploy/trapd-guard.service"),
        ] {
            let lines = directives(unit);
            assert!(lines.contains(&"ProtectSystem=strict"));
            for line in lines.iter().filter(|l| l.starts_with("ReadWritePaths=")) {
                for path in line["ReadWritePaths=".len()..].split_whitespace() {
                    let path = path.trim_start_matches(['-', '+']);
                    assert!(
                        !Path::new("/var/lib/trapd-trust").starts_with(path),
                        "{path}"
                    );
                }
            }
            assert!(!lines
                .iter()
                .any(|l| l.starts_with("StateDirectory=") && l.contains("trapd-trust")));
        }
    }

    #[test]
    fn retrigger_gives_up_while_the_helper_is_still_running() {
        let fake = Fake::default();
        *fake.busy_polls.borrow_mut() = u32::MAX;
        assert!(retrigger_helper(&fake, Duration::from_millis(600)).is_err());
        assert!(fake.calls.borrow().is_empty());
    }
}
