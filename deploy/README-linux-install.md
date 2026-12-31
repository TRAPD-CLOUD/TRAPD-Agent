# Linux installation and legacy updater migration

`install.sh` requires **Python 3.9+ and OpenSSL 3+**, plus curl, sha256sum and
systemd. Python's standard library parses the existing release statements and
hashes artifacts; OpenSSL verifies Ed25519. No Python packages or downloaded
verification programs are installed or executed.

## Bootstrap trust

Obtain the release public key through an independently authenticated operator
channel. It is the same raw 32-byte Ed25519 key used by the signed agent updater,
not the command-signing key. Do not fetch it from the release being verified.
The installer itself must also come from a trusted, reviewed source: artifact
signatures cannot make an already malicious bootstrap script trustworthy.

Either provision the raw key at `/etc/trapd-release/release_signing.pub` (directory
root:root 0755, file root:root 0644), or supply its base64 encoding on first install:

```sh
# Download the bootstrap script from your trusted distribution channel; review it.
less install.sh
sudo TRAPD_RELEASE_PUBKEY_B64='<independently obtained public key>' \
  TRAPD_BACKEND_URL=https://api.example.com \
  bash install.sh
```

On Ubuntu (`kernel.perf_event_paranoid=4`) the installer lowers the level to 3
through `/etc/sysctl.d/60-trapd-perf.conf` so the agent can attach its eBPF
tracepoints with CAP_PERFMON; see `README-deb.md` (perf policy). Undo it with
`sudo /usr/local/bin/trapd-agent perf-sysctl revert`.

`/usr/local/bin/trapdctl` is a link to the agent binary: `sudo trapdctl status`,
`trapdctl version`, and offline recovery, see `OFFLINE-RECOVERY.md`.

## Uninstall

An enrolled agent is removed only with a maintenance token of the purpose
*Uninstall*. The console issues it (Assets, endpoint, *Maintenance token*) and
shows the command that asks for it. By hand, with the token in a file only root
can read:

```sh
sudo /usr/local/bin/trapd-agent uninstall --token-file /root/uninstall.token
```

The token is checked before anything is stopped, works once and only for this
agent. Without `/etc/trapd-release/maintenance_signing.pub` every removal is
refused; run the install command of the console again, it brings the key. Settings,
keys and identity stay for a later installation. An agent that never enrolled needs
no token. The check covers this command, not root itself: root can still delete the
files by hand, which the running agent and the guard report as tampering.

Device pairing is the default. For unattended enrollment, provision a root-owned mode-0600 file at `/etc/trapd/enrollment.token` and remove it after enrollment.

Releases come only from the release CDN: the version from
`https://updates.trapd.de/agent/channels/<channel>.json`, the files from
`https://updates.trapd.de/agent/releases/<tag>/` (no fallback to GitHub).
`TRAPD_UPDATE_CHANNEL` selects `stable` (default) or `beta`; see
`RELEASE-RUNBOOK.md` for the pointer format.

The installer verifies all three artifacts before replacing any executable:

- `release-linux.json` authenticates the Linux agent and its coupled eBPF object.
- `release-updater.json` authenticates `trapd-update.sh`, including self-refresh.

Both files use the existing `cargo xtask sign-release` format:
`{"payload":"<exact signed JSON bytes>","signature":"<base64 Ed25519>"}`.
Signatures cover version, OS/architecture, complete artifact URL, size and SHA256.
The verifier requires the requested tag and expected artifact names. Missing or
invalid signatures, missing companions, bad keys and altered files abort before
installation. Published `.sha256` files are informational and provide no fallback.
The `binary_signature` embedded in `release-linux.json` (Ed25519 over the raw
binary SHA-256, pinned key) is verified too and installed as
`/etc/trapd/binary.sig` (0600), so the agent's startup integrity check is
anchored in the release key rather than only in the root-writable
`binary.sha256`. An invalid one aborts; a release without one (and every v2
bundle install, whose signature is under a delegated key) removes any stale
`binary.sig` instead.
A replacement cannot downgrade the installed version; an unknown installed
version aborts. An equal version may be reinstalled for repair. On a new host,
release freshness still depends on selecting the intended signed release.

Existing pinned keys cannot be silently replaced with a different environment
value. Rotate that trust anchor explicitly through the independent provisioning
channel. The release key remains outside the agent-writable configuration tree.
Backend CA and command-signing-key provisioning are still required for the
control channel; this change does not alter its HTTPS/TLS policy.

## eBPF and kernel.perf_event_paranoid

The unit grants the agent `CAP_BPF` and `CAP_PERFMON`, not `CAP_SYS_ADMIN`.
Attaching an eBPF tracepoint or kprobe goes through `perf_event_open`, so the
host's `kernel.perf_event_paranoid` decides whether that is enough:

| Level | Typical host | With the unit's capabilities |
|---|---|---|
| 2 or lower | RHEL/Rocky/Alma 9, upstream kernels | eBPF works |
| 3 | Debian 12 (Debian's kernel patch) | **refused**: Debian's level 3 requires `CAP_SYS_ADMIN` |
| 4 | Ubuntu | refused; the installer and the package lower it to 3 (below), which Ubuntu's patch accepts with `CAP_PERFMON` |

When the attach is refused, the agent keeps running on `/proc` polling. It logs
one ERROR that starts with `eBPF sensors blocked: kernel.perf_event_paranoid=…`
and names the fix, the eBPF collectors are listed as failed, and the heartbeat
reports `coverage.process_sensor = "polling_perf_paranoid"` (shown as the
process source in the console) instead of `ebpf`. Polling misses short-lived
processes, file opens and connects; several detections need eBPF.

Neither the installer nor the package changes a level-3 host on its own: both
fixes widen what can use perf events, so the operator decides. Pick one and
restart the agent (`systemctl restart trapd-agent`):

- **Lower the level to 2** (unprivileged users may then profile their own
  processes, not the kernel or other users):

  ```sh
  echo 'kernel.perf_event_paranoid = 2' | sudo tee /etc/sysctl.d/61-trapd-perf-paranoid.conf
  sudo sysctl --system
  ```

  Use a file name other than `60-trapd-perf.conf`: that file belongs to
  `trapd-agent perf-sysctl` and is removed with the package.
- **Grant the agent `CAP_SYS_ADMIN`** with a unit override (`sudo systemctl
  edit trapd-agent`). Capability sets in drop-ins are added to the unit's:

  ```ini
  [Service]
  CapabilityBoundingSet=CAP_SYS_ADMIN
  ```

On Ubuntu (`kernel.perf_event_paranoid=4`) the installer lowers the level to 3
as described above; run `sudo trapd-agent perf-sysctl apply` if it was set back.

## Existing hosts

Old installed checksum-only updaters do **not** become safe just because this
repository changes. Before migrating them:

1. Disable their timer: `sudo systemctl disable --now trapd-update.timer`.
2. Provision the independent release key and install the trusted, reviewed new
   bootstrap script. Re-run it only against a release containing both signed
   statements. Do not rely on the old updater to authenticate its replacement.
3. Confirm the agent's signed update channel has both its release key and command
   key, and that `trapd-agent-update.path` is enabled. Backend rollout authorization
   remains mandatory for that channel.

The installer always disables the legacy daily timer. `sudo trapd-update` remains
an explicit manual recovery path; it checks the release key, signatures and
non-downgrade rule before updating itself or the agent. It does not provide the
backend rollout directive, health rollback or transactional recovery of the
normal signed agent updater. Use the latter for automatic fleet updates.

Releases without these new signed assets deliberately fail closed. There is no
insecure migration switch. Publish the signed release before distributing the
new installer to hosts.

## Release and maintenance

Release publication now requires `RELEASE_SIGNING_KEY`; an absent/invalid secret
fails the release job before GitHub publication. The existing Linux statement is
published separately and still registered with the backend alongside the Windows
statement. The updater-script statement is not an agent rollout record. Ordinary
pull-request CI does not require release secrets.

`release-verification.sh` is the shared source for the verifier embedded in both
standalone scripts. After editing it, regenerate and test:

```sh
python3 deploy/embed-release-verifier.py
python3 deploy/embed-release-verifier.py --check
python3 deploy/test-release-verification.py
```

The integration tests use temporary directories, real Ed25519 signatures and real
OpenSSL verification. Downloads and service operations are isolated; they do not
install software or change services on the test host.

## Changing the backend

The agent records the backend URL and the SHA-256 of `/etc/trapd/ca.crt` and
`/etc/trapd/command_signing.pub` it last ran with
(`/var/lib/trapd/backend_binding.json`). When any of them differs on
the next start, it raises a High `selfprotect.backend_changed` finding, tries
once to deliver it to the previous backend, queues it for the new one and
writes it to the local security log (event id 124). Only `https://` URLs are
accepted; the client refuses plain HTTP by design.

For a planned migration:

1. Announce the change; the finding on every host is expected and can be
   closed as authorised.
2. Update `TRAPD_BACKEND_URL` in `/etc/trapd/agent.env` (and `ca.crt` if the
   new backend uses a different CA) while the old backend is still reachable,
   so the previous backend receives the finding.
3. Restart the agent (`systemctl restart trapd-agent`).

An unannounced finding means someone with root redirected the agent's
telemetry: treat it as a compromise of the host.
