# Debian/Ubuntu package (`trapd-agent_<version>_amd64.deb`)

A ready-made package for the **hosted TRAPD service**. The service's public trust
anchors and backend URL are baked in at build time, so the install needs no
token and no configuration: the agent starts in pairing mode and shows a code
that the user enters in the TRAPD web interface. Self-hosters use the web
installer (`install.sh`), which embeds the anchors of their own server.

## Install

```sh
sudo apt install ./trapd-agent_<version>_amd64.deb
sudo cat /var/lib/trapd/pairing.txt   # code + page to enter it on (also printed by the install)
```

## Build

```sh
deploy/deb/build-deb.sh <version> <agent-binary> <ebpf-object> <trust-dir> <out-dir>
```

Needs `dpkg-deb` only. `<version>` may be `1.2.3`, `v1.2.3` or `1.2.3-beta.1`
(becomes `1.2.3~beta.1`, which sorts before `1.2.3`). The package is `amd64`
only (see *Limits*).

`<trust-dir>` must contain, and the build fails without any of them:

| File | Content | Installed to |
|---|---|---|
| `ca.crt` | PEM CA (bundle) that pins the backend | `/etc/trapd/ca.crt` |
| `command_signing.pub` | raw 32-byte Ed25519 **public** key | `/etc/trapd/command_signing.pub` |
| `release_signing.pub` | raw 32-byte Ed25519 **public** key | `/etc/trapd-release/release_signing.pub` |
| `backend_url` | one line, `https://host[:port][/path]` | `/usr/share/trapd-agent/backend_url`, copied into `agent.env` on first install |

Optional: `maintenance_signing.pub` (raw 32-byte Ed25519 **public** key of the
backend's maintenance-token signer) is installed to
`/etc/trapd-release/maintenance_signing.pub` and turns on **uninstall protection**
(see *Lifecycle*). The release workflow adds it from the repository variable
`TRAPD_HOSTED_MAINTENANCE_PUBKEY` and warns when it is not set.

Only public material belongs here. The build rejects a PEM private key in
`ca.crt`, but it **cannot** tell a raw 32-byte Ed25519 public key from a raw
32-byte private seed: stage the derived public keys, never the signing secrets.

`TRAPD_DEB_MAINTAINER` overrides the `Maintainer:` field (default is a
placeholder). `SOURCE_DATE_EPOCH` makes file times reproducible.

## Test

```sh
deploy/deb/test-deb.sh                # builds dummy packages, validates, installs in ubuntu:24.04 and debian:12
REQUIRE_DOCKER=1 deploy/deb/test-deb.sh   # CI: a missing Docker/image is an error, not a skip
```

The container part uses plain `dpkg` without systemd and a stubbed `systemctl`
to check the systemd code paths. It does not start the agent.

## Layout and the self-update

| Path | Notes |
|---|---|
| `/usr/bin/trapd-agent` | FHS location. The signed updater replaces `std::env::current_exe()`, i.e. exactly this file, so no `/usr/local/bin` is involved. |
| `/usr/bin/trapdctl` | link to `trapd-agent`; `sudo trapdctl status`, `trapdctl version`, and offline recovery, see `OFFLINE-RECOVERY.md`. |
| `/usr/lib/trapd-agent/trapd-agent-exec` | eBPF object, the updater's default target. |
| `/usr/lib/systemd/system/trapd-agent.service` | `deploy/trapd-agent.service` with the binary path rewritten (asserted at build time). |
| `/usr/lib/systemd/system/trapd-agent-update.{path,service}` | `deploy/deb/` copies of the units `install.sh` writes inline, with `/usr/bin` in `ReadWritePaths`. |
| `/etc/trapd/agent.env` | created by `postinst` only if absent; **not** a conffile, so edits and tokens survive upgrades. |
| `/etc/trapd/binary.sha256` | self-integrity baseline, refreshed by `postinst` on every install/upgrade. |
| `/etc/logrotate.d/trapd` | conffile. |

The legacy checksum-only `trapd-update` timer is **not** shipped: the release
key is baked in, so only the signed in-agent update applies.

Interaction between dpkg and the self-update:

- A package upgrade overwrites `/usr/bin/trapd-agent` and the eBPF object
  unconditionally, restarts the agent and refreshes the baseline. Packages are
  only offered when newer than the installed package version, so this does not
  downgrade a self-updated binary in practice.
- After a self-update the binary no longer matches the package's `md5sums`
  (`debsums` reports it). That is expected.
- The updater leaves `trapd-agent.prev` / `.trapd-agent.new` (and the eBPF
  equivalents) next to the binaries. dpkg does not know them; `postrm` removes
  them on `remove` and `purge`.
- The trust anchors are ordinary package files (not conffiles): a package
  upgrade replaces them, which is how anchors are rotated.

## Lifecycle

- **install**: refuses if a script-based install is present
  (`/usr/local/bin/trapd-agent` or `/etc/systemd/system/trapd-agent.service`),
  because that unit would shadow the packaged one. The message lists the removal
  steps; credentials in `/var/lib/trapd` are reused.
- **perf policy**: Ubuntu kernels default to `kernel.perf_event_paranoid=4`,
  which lets only CAP_SYS_ADMIN attach eBPF tracepoints; the unit has
  CAP_PERFMON, so every eBPF collector would fail. On such hosts `postinst`
  runs `trapd-agent perf-sysctl apply`: it writes
  `/etc/sysctl.d/60-trapd-perf.conf` (level 3, previous value recorded) and
  sets the running value. Level 3 still denies perf to unprivileged users.
  Hosts at 3 or lower are not touched. Debian's kernel at level 3 (its
  default) also refuses CAP_PERFMON; the agent then logs one ERROR with the
  fix and reports `coverage.process_sensor = "polling_perf_paranoid"`. The fix
  (level 2 through a sysctl.d drop-in, or CAP_SYS_ADMIN through a unit
  override) is the operator's choice: see `README-linux-install.md`
  (*eBPF and kernel.perf_event_paranoid*). `prerm` on removal runs
  `perf-sysctl revert`, which deletes the file and restores the recorded value
  unless an operator changed it meanwhile. To keep level 4, put
  `kernel.perf_event_paranoid = 4` in a later file such as
  `/etc/sysctl.d/99-local.conf`; eBPF telemetry is then unavailable and the
  agent reports `collector_failed`.
- **remove**: stops and disables the units, keeps `/var/lib/trapd`
  (credentials) and `/etc/trapd/agent.env`, so a reinstall keeps the device identity.
- **uninstall protection** (only packages built with `maintenance_signing.pub`):
  removing an enrolled agent needs a single-use maintenance token for this agent
  (purpose `uninstall`, issued in the console). Put it in
  `/etc/trapd/uninstall.token` (deleted after use) or point
  `TRAPD_MAINTENANCE_TOKEN_FILE` at it (`sudo TRAPD_MAINTENANCE_TOKEN_FILE=… apt-get remove trapd-agent`).
  Without a valid token `prerm` refuses and the package stays installed. The
  gate fails closed if the shipped key was deleted; `apt-get install --reinstall
  trapd-agent` restores it. Upgrades are never gated. A root user can still
  bypass a package script; the honest promise is that an unauthorized stop or
  removal is reported (`selfprotect.service_stop_requested`), not prevented.
  Once the agent has accepted a signed policy statement, the token may live at
  most 15 minutes and the running agent must reach the backend: the removal
  waits up to 90 seconds for a signed time and is otherwise refused with
  `rejected_time_uncertain`.
- **purge**: deletes `/var/lib/trapd`, `/var/log/trapd`, `/etc/trapd` and
  `/etc/trapd-release`. **This removes the device credentials and the mTLS key;
  the device has to pair again.** Symlinked data directories are unlinked, never followed.
- Without systemd (containers, chroots) or when `policy-rc.d` denies, units are
  not started; nothing fails.

## Guard pair

`trapd-guard.service` runs `trapd-agent guard` beside the agent (phase 09 L2). It is
`PartOf=trapd-agent.service` (stopping or restarting the agent does the same to the guard),
the agent `Wants=` it, and the guard only ever *starts* the agent (`systemctl start`, never
`restart`, which would propagate back). Each watches the other through
`/run/trapd/guard.sock` (root, `0600`, in the root-only runtime directory both units keep)
and a pidfd. A peer the kernel reports stopped (`kill -STOP`, ptrace stop; state `T`/`t`
in `/proc/<pid>/stat`) is killed and restarted after 5 s (finding reason `stopped`), a peer
that is running but silent after 30 s (reason `hung`), a dead one at once (reason `died`),
with at most 3 restarts per 10 minutes. The guard unit has no network, one
capability (`CAP_KILL`) and `Restart=on-failure`, so an authorized stop stays stopped.
Every 2 minutes the guard also compares the program with the last valid release signature
it saw (`/var/lib/trapd/binary_signature.json`): a signature that was removed or no longer
verifies, or an unsigned replacement, is reported even if `binary.sha256` was rewritten.
Findings are `selfprotect.peer_lost` / `selfprotect.peer_binary_tampered`; the guard leaves
them in `/var/lib/trapd/guard-events/` for the agent to ship. `TRAPD_GUARD=0` in
`agent.env` switches the pair off.

## Limits and open points

- `amd64` only. `aarch64` needs an arm64 agent build and is not covered.
- The package itself is not covered by the signed release statements; its first
  install is protected by the repository's SHA-256 file and by the channel it is
  fetched from (an apt repository with a signed `Release` file would be the next step).
- No `copyright` file (the repository has no license file yet), so `lintian`
  would warn; `lintian` was not run.
- The guard pair (restart through `systemctl start`, the `PartOf` propagation, the unit
  sandbox with `CAP_KILL` only) was not run under a real systemd either.
- Not tested against a real systemd: the units pass `systemd-analyze verify`
  syntax-wise, the install paths were tested with a stubbed `systemctl`.

## Honeytokens (opt-in)

The packaged service keeps `/home` and `/root` read-only for the agent, so
honeytoken decoys planted there fail. To allow them on a host that has
honeytoken paths configured, enable the shipped drop-in (it is never enabled by
the package, and it survives upgrades):

```sh
sudo install -D -m 0644 /usr/share/trapd-agent/deception.conf \
     /etc/systemd/system/trapd-agent.service.d/deception.conf
sudo systemctl daemon-reload && sudo systemctl restart trapd-agent
```

It sets `ProtectHome=false`, `ProtectSystem=full` and adds `CAP_DAC_OVERRIDE`,
`CAP_CHOWN` and `CAP_FOWNER`. Remove the file (and reload) to go back to the
read-only default. With `install.sh`, pass `TRAPD_ENABLE_DECEPTION=1`.
