# Agent release runbook

How agent releases are signed, published and verified, where the keys live,
and what to do when a key has to change.

## Trust model in one paragraph

Two independent Ed25519 keys protect the fleet. The **release key** signs a
statement per artifact (version, platform, URL, SHA-256, size, optional eBPF
companion) in CI. The **command key** is held by the backend and signs the
update directive that tells a host to install a version. An agent installs an
update only when both signatures verify against the public keys pinned on the
host. A compromised backend therefore cannot mint a release, and a compromised
GitHub repository or CI cannot order hosts to install anything.

## Where each key lives

| Material | Location | Who can read it |
| --- | --- | --- |
| Release key seed (secret) | Secret `RELEASE_SIGNING_KEY` of the GitHub **environment** `release` in `TRAPD-Agent` (never a repository secret), plus one offline backup | `release` job only, after reviewer approval |
| Release public key | Repo variable `TRAPD_HOSTED_RELEASE_PUBKEY`; backend env `TRAPD_RELEASE_SIGNING_PUBKEY`; hosts at `/etc/trapd-release/release_signing.pub` (Windows: `config\release_signing.pub`) | Public |
| Command public key | Repo variable `TRAPD_HOSTED_COMMAND_PUBKEY`; hosts at `/etc/trapd/command_signing.pub` | Public |
| Maintenance public key | Repo variable `TRAPD_HOSTED_MAINTENANCE_PUBKEY` (uninstall/stop protection) | Public |
| Backend URL and CA | Repo variables `TRAPD_HOSTED_BACKEND_URL`, `TRAPD_HOSTED_CA_PEM` | Public |
| Publish token | Environment secret `TRAPD_RELEASE_PUBLISH_TOKEN` of `release` (CI) and backend env of the same name | CI and backend |
| Backend deploy key | Environment secret `TRAPD_BACKEND_DEPLOY_KEY` of `compat-gate`: a **read-only** deploy key of the backend repository | `compat-gate` job only |

`/etc/trapd-release` is read-only for the agent service. The agent can write
`/etc/trapd`, so the release key must never be placed there.

The release key never exists on a developer machine after generation. Keep the
offline backup on encrypted removable media or in a password manager vault that
only release owners can open. Do not store it in the backend, in Supabase, or in
any other repository.

## Before the first production release

1. **Replace the dev trust anchors.** As of 2026-11-26 the repo variables point
   at a development stack: `TRAPD_HOSTED_BACKEND_URL=https://dev.trapd.de` and
   `TRAPD_HOSTED_CA_PEM` is a *Caddy Local Authority* root. A build with these
   values pins a CA that production will never present. Set both to the
   production backend and its real CA before tagging a release meant for
   customers.
2. Set `TRAPD_HOSTED_MAINTENANCE_PUBKEY`; without it the Debian package ships
   without uninstall protection (the workflow only warns).
3. Confirm the backend has `TRAPD_RELEASE_SIGNING_PUBKEY` equal to
   `TRAPD_HOSTED_RELEASE_PUBKEY`. The backend refuses statements it cannot
   verify.

## Generating a release key (one time)

On an offline machine with a checkout of this repository:

```sh
cargo xtask release-keygen
```

It prints the secret seed and the public key, both base64.

1. Store the seed as the `RELEASE_SIGNING_KEY` secret
   of the `release` environment
   (`gh secret set RELEASE_SIGNING_KEY --env release -R TRAPD-CLOUD/TRAPD-Agent`), then write
   the offline backup. Clear the terminal and shell history.
2. Store the public key as `TRAPD_HOSTED_RELEASE_PUBKEY` and as
   `TRAPD_RELEASE_SIGNING_PUBKEY` in the backend environment.

The current key was generated on 2026-10-06.

## Release CDN and channels

Installers (`install.sh`, `trapd-update.sh`, `install.ps1`) download releases
only from the release CDN, `https://updates.trapd.de` (S3 bucket
`trapd-agent-releases` in eu-central-1 behind CloudFront). There is no
fallback to GitHub or any other location: one source of truth, and a CDN
outage makes installs fail rather than silently switch origin.

| Path | Content | Cache-Control | Mutable |
| --- | --- | --- | --- |
| `agent/releases/vX.Y.Z/<asset>` | every asset of the GitHub release, byte for byte | `public, max-age=31536000, immutable` | never |
| `agent/channels/stable.json`, `agent/channels/beta.json` | channel pointer | `public, max-age=60` | yes |

Channel pointer schema (exactly these three keys, nothing else):

```json
{"channel":"stable","version":"X.Y.Z","tag":"vX.Y.Z"}
```

`channel` must equal the file's channel, `version` is `MAJOR.MINOR.PATCH`
(no pre-release suffix) and `tag` is `v` + `version`. Installers reject any
other content. The pointer is **not signed**: it only selects a release. What
gets installed is still decided by the signed release statements (Linux) or the
pinned Authenticode signer (Windows), and installed Linux hosts never
downgrade. Someone who can write the pointer can at most hold new installs on
an older signed release.

`install.sh` and `trapd-update.sh` read `TRAPD_UPDATE_CHANNEL` (`stable`, the
default, or `beta`); `install.ps1` takes `-Channel stable|beta`. The internal
early-access ring is a backend rollout concept, not a CDN channel.

**Published objects are immutable.** The bucket policy denies a put under
`agent/releases/` without `If-None-Match` (so an existing object answers 412)
and denies every delete there, for everyone including the publisher role. A
published file can never be fixed in place; a broken release is fixed with a
new version.

Signed statements still name GitHub URLs
(`https://github.com/trapd-cloud/trapd-agent/releases/download/vX.Y.Z/...`):
agents in the field accept only that prefix for self-updates. The URL binds an
artifact to its tag and name; the installers check that binding and the
digest, not where they downloaded from. Agents from this version on also
accept `https://updates.trapd.de/agent/releases/`; switch `xtask` (and the
backend's registration prefix check) to the CDN once the minimum supported
agent version accepts it.

## Cutting a release (beta)

1. Bump the version in `agent/Cargo.toml`, merge to `main`, wait for green CI.
2. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. `release.yml` builds Linux, Windows exe and MSI (Authenticode-signed via
   SignPath when configured; until then a **beta** MSI is unsigned, #205), the
   eBPF object and the
   `.deb`, writes `SHA256SUMS` and SBOMs, signs `release-statements.ndjson`
   (fails hard without `RELEASE_SIGNING_KEY`; the `release` job runs in the
   `release` environment and waits for **one** reviewer approval that covers
   signing, publishing, registration and the CDN copy)
   and publishes the GitHub release
   as a **pre-release that is not marked latest**, titled
   `TRAPD Agent vX.Y.Z (Beta)`, so nothing that follows GitHub's "latest"
   release sees it before promotion.
4. If `TRAPD_BACKEND_URL` and `TRAPD_RELEASE_PUBLISH_TOKEN` are set, the
   workflow posts the statements to `/api/v1/agent-releases` with channel
   `beta`. New releases start **paused at 0 %** rollout; nothing reaches hosts
   until an operator raises the rollout.
5. The same `release` job then downloads the assets of the
   GitHub release, checks them against `SHA256SUMS` and the `.sha256` files,
   uploads them create-only to `agent/releases/vX.Y.Z/` (statements next,
   `SHA256SUMS` last: a release is complete once `SHA256SUMS` exists),
   re-downloads every file through `https://updates.trapd.de` and compares it,
   then writes `agent/channels/beta.json` and invalidates `/agent/channels/*`.
   Skipped with a notice while `vars.AWS_RELEASE_ROLE_ARN` is empty.
6. Verify the published release (next section) before raising the rollout.

If only the CDN steps fail, run the **`Release CDN republish`** workflow
(`cdn-republish.yml`, workflow_dispatch, input `tag`). It is idempotent: an
object that already exists with identical bytes is accepted, one with different
bytes fails. Never re-run the release workflow or job for a tag whose release
exists: it rebuilds the binaries, and the new bytes can never match the
published ones.
`set-channel` refuses to move a pointer to an older version than it currently
names; re-running an old release's job therefore fails at the pointer step
instead of moving beta backwards.

## Compatibility proof

A release can only be promoted with a signed compatibility attestation
(`compat-attestation.json`; decision B-0027 of the backend repository).
`release.yml` produces it in three jobs before the `release` job:

| Job | Does |
| --- | --- |
| `compat-events-linux` | Runs the built binary through the validation scenarios and records the events it emits (`agent/tests/compat_events_linux.sh`) |
| `compat-events-windows` | The same on Windows (`compat_events_windows.ps1`), on a GitHub-hosted runner or the one named by `vars.COMPAT_WINDOWS_RUNNER` |
| `compat-gate` | Runs the backend's gate over the candidate and every supported release, writes `compat-proof.json` |

`release` signs the proof and publishes the recordings as
`compat-events-<os>.json`. If any of the three jobs fails or is skipped, the
beta ships **without** a proof and stays beta; the fix is a new patch version.
If a job succeeded but its file does not reach `release` (v0.8.7 lost
`compat-events-linux.json` that way), `release` fails before it publishes
anything; re-run it.
Do not re-run a failed job after the release exists: GitHub re-runs the
dependent `release` job too (see above).

The supported releases come from `backend/compat/window.json` of the backend
repository, a generated file (`scripts/export-compat-window.sh` there). The gate
refuses a window that does not support the version in the public
`channels/stable.json`. Then export the window again, merge it, and re-run
`compat-gate` while no release exists yet; otherwise cut a new patch version.

The run log of `compat-gate` is public and names only the status per release and
level. To see the findings, download `compat-events-*.json` and run the gate in
a backend checkout (`backend/compat/README.md` there).

**Setup** (once; until then every release ships with a warning and no proof):

1. Create the environment `compat-gate`, deployment refs `v*` tags only: its
   secrets read the private backend repository, so restrict who may push `v*`
   tags. Required reviewers are possible, but `release` then waits for that
   review too; rejecting it ships the beta without a proof.
2. Add its secret `TRAPD_BACKEND_DEPLOY_KEY`, a read-only deploy key of the
   backend repository. Nothing else: the job does not contact a backend.
3. Optional: `vars.COMPAT_BACKEND_REF`, the backend ref to test against
   (default `dev`). Set it to the ref that is deployed if that differs.
4. Windows: the recording runs on `windows-latest`. Its sensors are user-mode
   ETW and the Security log, so it needs no driver, no reboot and no lab. The
   script sets the audit baseline that the MSI sets; without it the short-lived
   carriers of the scenarios have no command line and their rules cannot fire.
   If a hosted runner turns out to be unsuitable, run the script in an elevated
   shell on a disposable VM and set `vars.COMPAT_WINDOWS_RUNNER` to the label of
   such a runner. It must be online when a release is tagged: `release` waits
   for a queued recording.

### Recording a release that is already published

The gate compares the candidate with the recordings of the supported releases
in the backend repository. A supported release without a recording for a
platform, or without events for a scenario the gate expects, is `untested`, and
no new release gets a proof. The workflow **Compatibility recording**
(`compat-record.yml`) records a published release on both platforms:

```sh
gh workflow run compat-record.yml -R TRAPD-CLOUD/TRAPD-Agent -f tag=v0.7.16 -f runner_tag=v0.8.7
```

It checks the binaries against their signed statements, runs the scenarios of
`runner_tag` next to the agent of `tag`, and keeps `compat-events-linux` and
`compat-events-windows` as workflow artifacts for 30 days. Releases before
0.8.0 (Windows: before 0.8.5) cannot run scenarios themselves and need a newer
`runner_tag`. It publishes nothing. A person reviews the files and commits them
in the backend repository (`backend/compat/README.md` there). Never edit a
recording and never use one release's recording for another.

After a promotion, accept the release as a reference in the backend repository
(`backend/compat/README.md`) before tagging the next one, and export the support
window again in the same change; a supported release without reference data is
`untested` and blocks the next proof.

## Promoting a release to stable

Run the **Promote release** workflow (`promote-release.yml`, Actions tab or
`gh workflow run promote-release.yml -R TRAPD-CLOUD/TRAPD-Agent -f tag=vX.Y.Z`).
It promotes the same artifacts, nothing is rebuilt.

**Promote in the backend first** when step 4 is not configured. The backend
compares the proof with the releases it really supports; the public channel
cannot. If the backend refuses, do not promote publicly.

0. checks on a Windows runner that the published MSI matches its `.sha256`
   and carries a **valid Authenticode signature** (optionally from
   `vars.WINDOWS_SIGNER_SUBJECT`). Until SignPath is set up (#205) beta MSIs
   are unsigned; promoting one needs the input `allow_unsigned_windows`, which
   only overrides a *missing* signature (never a broken one) and leaves a
   warning with the actor in the run log. Remove that input once signing works;
1. checks that the GitHub release exists and carries a valid compatibility
   attestation of at most 30 days ("Compatibility proof" above), and that the CDN has the complete
   release (`SHA256SUMS`, `release-linux.json` and, for every version after
   0.7.16, `release-windows-msi.bundle.json`: the console's Windows installer
   refuses a release without it, so v0.7.17 to v0.8.7 cannot become stable);
2. writes `agent/channels/stable.json` and invalidates `/agent/channels/*`,
   then reads the pointer back through the CDN;
3. marks the GitHub release as a full release and as latest, and renames it
   to `TRAPD Agent vX.Y.Z` (drops "(Beta)");
4. calls `POST ${TRAPD_BACKEND_URL}/api/v1/agent-releases/promote` with
   the version, the attestation and the statements, and the publish token
   (skipped when not configured; anything but HTTP 200 fails the job).

Every step is idempotent: a failed run is fixed by running it again with the
same tag. Pointing stable at an older version than the current stable needs
the input `allow_downgrade` (rollback for new installs only; installed hosts
never downgrade) and works only for a release with a proof that is still valid.

### What a promotion requires, and where it comes from

| Evidence | Checked by | Produced by |
| --- | --- | --- |
| Complete release on the CDN (`SHA256SUMS`, `release-linux.json`) | `release-cdn.sh` | `release.yml` |
| Signed MSI statement (`release-windows-msi.bundle.json`), after 0.7.16 | `release-cdn.sh`, console installer | `release.yml`, only with `vars.TRAPD_PUBLISH_V2_BUNDLES=true`. In no release up to 0.8.7 |
| Valid Authenticode signature of the MSI | `promote-release.yml` | `windows-package.yml` once SignPath is configured (#205). Not produced today |
| Recorded events of the candidate, Linux and Windows | gate | `release.yml` |
| Recordings and inventories of every supported release, per platform | gate | `compat-record.yml`, then a reviewed commit in the backend repository. |
| Expected rules for every recorded scenario | gate | backend repository, `backend/compat/expectations.json` |
| At least one rolled-out stable release per platform (support window) | gate | operator: rollout in the backend |
| Passing gate and signed `compat-attestation.json`, at most 30 days old | `promote-release.yml`, backend | `release.yml` once the environment `compat-gate` is configured. Not produced today |
| Proof covers all releases still supported when promoting | backend | `backend/compat/window.json` of the backend repository when the tag was built |

Everything but the last four rows is fixed when the tag is built: a release that
lacks a file never gets it later. Prepare first, tag last.

### Distance between stable and beta

**Channel distance** (`channel-distance.yml`) runs weekly and after every beta.
It compares the two channel pointers and lists what the current beta lacks for a
promotion. The weekly run **fails** above a limit; after a beta it only warns. It
reads public data and never promotes. Run it by hand with
`python3 scripts/channel_distance.py`.

| Limit (**proposed**, owner to confirm) | Default | Override |
| --- | --- | --- |
| Published releases ahead of stable | 5 | `vars.CHANNEL_MAX_VERSIONS` |
| Days since the stable pointer was last written, while beta is newer | 30 | `vars.CHANNEL_MAX_DAYS` |

Raising a limit does not make a release promotable; it only hides the distance.

## First stable release of the 0.8 line

State on 2026-12-26: stable is 0.7.16 (promoted 2026-12-07), beta is 0.8.7, nine
releases ahead. **None of 0.7.17 to 0.8.7 can become stable**: they have no signed
MSI statement and no proof, and published files are immutable. The first stable
is a new version, called `vX` here. Do the steps in this order; a skipped one
costs another version number.

1. **Trust anchors.** Check "Before the first production release": a stable
   build must not carry the values of a development stack.
2. **Backend.** `backend/compat/window.json` is current, and 0.7.16 is
   registered as stable with a rollout above 0 % for Linux **and** Windows. If a
   platform has no such release, the gate refuses to run at all; a first stable
   without a reference is then an owner decision, not a workaround here.
3. **Gate environment.** Set up `compat-gate` ("Compatibility proof", *Setup*
   1 to 3).
4. **Reference recordings.** Read the window (step 2). Run *Compatibility
   recording* for every version in it, with `runner_tag` set to the newest beta.
   The first run is also the first run of the Windows recording at all. If it
   fails, fix the script before going on.
5. **Backend repository.** Review and commit the recordings and inventories, and
   add the expected rules of every scenario that is new since the last accepted
   recording. 0.8.7 brought three new Linux scenarios
   (`lnx.privesc.setuid_in_command`, `lnx.creds.file_in_command`,
   `lnx.persistence.startup_file`); without entries Linux is `untested` too.
6. **Trial.** Run *Compatibility recording* for the newest beta, then the gate in
   a backend checkout against those files. Go on only when it is `compatible` on
   both platforms.
7. **Signing.** `vars.TRAPD_PUBLISH_V2_BUNDLES` is `true`. Configure SignPath
   (#205). Without it the promotion needs `allow_unsigned_windows`, an owner
   decision that customers see as an unsigned installer.
8. **Tag `vX`** ("Cutting a release"). In the run, `compat-events-linux`,
   `compat-events-windows` and `compat-gate` are green, and the release carries
   `compat-attestation.json` and `release-windows-msi.bundle.json`. If not, find
   the cause and cut the next patch version.
9. **Try the upgrade** from 0.7.16 on one Linux and one Windows test host, by the
   paths below, while `vX` is still beta. Let it run for as long as the owner
   decides, but promote within 30 days of the tag: then the proof expires.
10. **Promote** `vX`, then raise the rollout in the backend in steps. A promotion
    leaves it paused at 0 %.
11. **Afterwards** accept the recordings of `vX` and export the support window in
    the backend repository before the next tag.

**Upgrade path from 0.7.16.** No intermediate version is needed; the release
policy epoch is still 0, so 0.7.16 accepts the statements of `vX`. The
compatibility proof does not cover updates; step 9 is their only test.

- *Linux:* the backend rollout (self-update) or `trapd-update.sh`. A self-update
  replaces the binary and the eBPF object only; `vX` repairs old systemd units
  itself ("Transition", step 1).
- *Windows:* the backend rollout replaces the executable; the new MSI is a major
  upgrade. Configuration and device identity survive both.
- When the rollout of `vX` starts, the support window becomes `vX` and 0.7.16.
  Older agents are shown as "upgrade required" and still get the update offer.

**Rollback.** There is none for installed hosts: agents refuse an older version
and the MSI refuses a downgrade. The way back is a fixed, newer version.

1. Pause or revoke `vX` in the backend. No further host is ordered to install it.
2. Stop new installs from getting it. The promote workflow cannot go back to
   0.7.16, even with `allow_downgrade`: that release has no attestation. An AWS
   administrator moves the pointer with the same script:

   ```sh
   RELEASE_CDN_DISTRIBUTION_ID=<distribution id> \
     scripts/release-cdn.sh set-channel stable v0.7.16 --allow-downgrade
   gh release edit v0.7.16 -R TRAPD-CLOUD/TRAPD-Agent --latest
   gh release edit vX -R TRAPD-CLOUD/TRAPD-Agent --prerelease
   ```

   This works for Windows only while the console still accepts the pinned MSI of
   0.7.16. Keep that exception until a second 0.8 release is stable.
3. Release the fix as a new version and promote it with its own proof.

## Recovering from a broken beta

Never try to overwrite or delete the published files: the bucket refuses, and
hosts may already have verified those bytes.

1. Revoke the release in the backend (`agent_releases.revoked = true`, or
   `paused = true` while investigating) so no agent is ordered to install it.
2. Do not promote it. New beta installs keep getting it while `beta.json`
   names it. If that must stop before the fix is out, an AWS administrator
   (the publisher role is only usable from GitHub Actions) points beta back at
   the previous good version with the script the workflows use:

   ```sh
   RELEASE_CDN_DISTRIBUTION_ID=<distribution id> \
     scripts/release-cdn.sh set-channel beta vX.Y.W --allow-downgrade
   ```
3. Fix, bump to the next patch version and release it normally; the release
   job moves beta forward to it.

## First-time setup of the release CDN publishing

1. GitHub environment `release` in `TRAPD-CLOUD/TRAPD-Agent`. Allow tags
   `v*` (for `release.yml`) and branch `main` (for `promote-release.yml`) in
   its deployment branch and tag policy, and add required reviewers if
   promotion should need a second person.
2. Repository variables `AWS_RELEASE_ROLE_ARN`
   (`arn:aws:iam::002556388605:role/github/trapd-agent-release-publisher`) and
   `RELEASE_CDN_DISTRIBUTION_ID` (the CloudFront distribution of
   `updates.trapd.de`). Both are identifiers, not secrets.
3. The role trusts GitHub OIDC only for
   `repo:TRAPD-CLOUD/TRAPD-Agent:environment:release` (audience
   `sts.amazonaws.com`) and may put `agent/releases/*` and `agent/channels/*`,
   get `agent/*`, and create/read invalidations of that one distribution. No
   AWS access keys are stored in GitHub.
4. Until the first promotion there is no `stable.json`, so default installs
   fail with a download error. Promote the first CDN release right after
   checking it.

## Verifying a published release

Run this from any machine; it only needs the public key. It checks the files
as the CDN serves them, which is what installers download.

```sh
mkdir rel && cd rel
for f in release-statements.ndjson release-linux.json trapd-agent-linux-x86_64 trapd-agent-exec; do
  curl -fsS --proto '=https' -o "$f" "https://updates.trapd.de/agent/releases/vX.Y.Z/$f"
done
python3 -I - "$(gh variable get TRAPD_HOSTED_RELEASE_PUBKEY -R TRAPD-CLOUD/TRAPD-Agent)" <<'EOF'
import base64, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
key = Ed25519PublicKey.from_public_bytes(base64.b64decode(sys.argv[1]))
def verified(entry):
    key.verify(base64.b64decode(entry["signature"]), entry["payload"].encode())
    return json.loads(entry["payload"])
for line in open("release-statements.ndjson"):
    p = verified(json.loads(line))
    print("signature ok:", p["os"], p["version"])
# Digests come only from a payload whose signature was just checked.
p = verified(json.load(open("release-linux.json")))
def sha(path): return hashlib.sha256(open(path, "rb").read()).hexdigest()
assert sha("trapd-agent-linux-x86_64") == p["sha256"], "binary digest mismatch"
assert sha("trapd-agent-exec") == p["ebpf"]["sha256"], "eBPF digest mismatch"
print("digests ok")
EOF
```

`verify` raises on a bad signature, so any traceback means: do not roll out.

Verification record:

| Release | Date | Result |
| --- | --- | --- |
| v0.7.11 | 2026-11-26 | Linux and Windows statements verify against `TRAPD_HOSTED_RELEASE_PUBKEY`; Linux binary and eBPF digests match |
| v0.8.7 | 2026-12-26 | Linux and Windows statements verify against `TRAPD_HOSTED_RELEASE_PUBKEY`; Linux binary and eBPF digests match |

## Rotating the release key

The agent pins exactly one release key and a self-update replaces only the
binary (and eBPF object), never the pinned key. **No installer rotates it
either**: the MSI installs `release_signing.pub` with `NeverOverwrite`, the
`.deb` and `install.sh` keep an existing `/etc/trapd-release/release_signing.pub`,
and `install.sh` / `release-verification.sh` reject a supplied key that differs
from the pin ("rotate trust out-of-band"). A package version is therefore no
proof that a host has the new key.

Planned rotation (for example yearly, or when a release owner leaves):

1. Generate the new key as above, but do not replace the secret yet.
2. Replace the pinned key out-of-band on every host, as root/SYSTEM:
   Linux `/etc/trapd-release/release_signing.pub` (mode 644, root:root),
   Windows `C:\ProgramData\TRAPD\config\release_signing.pub`. Then restart
   the agent service. Update `TRAPD_HOSTED_RELEASE_PUBKEY` so new installs pin
   the new key. Releases published during this step are still signed with the
   old key, so hosts that already rotated cannot self-update until step 3.
3. Verify the installed key on every host, not the package version
   (`sha256sum /etc/trapd-release/release_signing.pub`,
   `Get-FileHash C:\ProgramData\TRAPD\config\release_signing.pub`) against
   the SHA-256 of the new raw key.
4. Once all hosts carry the new key, replace `RELEASE_SIGNING_KEY` and
   `TRAPD_RELEASE_SIGNING_PUBKEY` (backend) with the new values.
5. Hosts that missed step 2 stop accepting self-updates; they keep running and
   need the key replaced by hand.

There is no automated rotation path today: hosts accept only one key, so there
is no overlap window. Supporting two pinned keys during rotation is a
follow-up.

## Suspected key compromise

1. Pause every rollout in the backend (`agent_releases.paused = true`) and set
   `revoked = true` on any release you did not build yourself. An
   attacker with only the release key still needs a command-key signed
   directive, so pausing removes the fast path.
2. Delete the `RELEASE_SIGNING_KEY` environment secret
   (`gh secret delete RELEASE_SIGNING_KEY --env release -R TRAPD-CLOUD/TRAPD-Agent`)
   so CI cannot sign further releases.
3. Generate a new key, rotate it out-of-band as above, and record the
   incident in `SECURITY.md` follow-up notes.
4. If the command key may also be affected, treat it as a fleet incident: both
   keys together allow arbitrary code on every host.

## Trust chain v2 (root → delegation → release), transition

See `ROOT-CEREMONY.md` for the root and delegations. Code status: everything
below is built and tested, but no production root, delegation or v2 release key
exists yet.

**Creating the v2 release key** (once, like the v1 key):

```sh
umask 077
cargo xtask release-keygen-v2 --secret-out release-v2.secret.json > release.pub.json
# release-v2.secret.json (0600, never printed) -> GitHub secret
#   RELEASE_SIGNING_KEY_V2 in the `release` environment, then shred it
# release.pub.json -> input for `delegation-request --release-pub`
```

**Signing a v2 bundle** (CI, once the secret and the delegation exist):

```sh
curl -fsS https://updates.trapd.de/agent/delegation/global.json > delegation.json
RELEASE_SIGNING_KEY_V2=… cargo xtask sign-release --v2 --delegation delegation.json \
  --file … --version … --os … --arch … --tag … --asset-name …
```

It prints one `{"delegation":…,"statement":…}` line. The agent accepts it in
the `release` field of an update directive wherever a v1 blob used to be.

**Registering in the backend:** `POST /api/v1/agent-releases` takes
`{payload, signature}` (v1), `{bundle}` (v2-only) or both (transition release;
v1 and bundle must name the same version/os/arch/sha256). The backend checks the
v1 signature against `TRAPD_RELEASE_SIGNING_PUBKEY` but only shape-checks the
bundle: the chain anchors in the offline root set, which only agents and
`verify-release` pin. The delegation is stored once per document and served at
`GET /api/v1/release-delegations`. Agents that pin a root set poll with
`release_format=2` and receive the bundle; agents without one (0.7.12-0.7.14)
receive the v1 blob, and a v2-only release is never offered to them.
`release.yml` registers each agent artifact (Linux and Windows) in one request
carrying its v1 statement and, when bundles were signed,
`release-<os>.bundle.json`; the updater bundle is never registered.

**Installers** (`install.sh`, `trapd-update.sh`) verify v2 bundles with the
standalone verifier `trapd-verify-release` (crate `crates/trapd-verify-release`,
the same library as `cargo xtask verify-release`). Rules:

- If a release publishes `release-linux.bundle.json` and
  `release-updater.bundle.json`, v2 verification is mandatory and the v1
  statements are ignored. Only a release with no bundle at all uses the v1
  Ed25519 path. A single bundle, a failed probe (anything but 200/403/404), an
  empty pin or a digest mismatch fails closed.
- The verifier comes from the release named by the committed pin block in
  `deploy/release-verification.sh` (`TRAPD_VERIFIER_TAG`,
  `TRAPD_VERIFIER_SHA256_X86_64`, `TRAPD_VERIFIER_SHA256_AARCH64`), never from
  the release being installed, and its SHA-256 is checked before it runs.
- Root set: the verifier's compiled set, else `/etc/trapd-release/root-set.json`.
- The installers keep no delegation epoch floor (`--min-delegation-epoch` 0);
  the agent's trust state enforces floors after install.

**Enabling v2 bundles for installers** (in this order; skipping a step breaks
installs, it never weakens them):

1. Release N publishes `trapd-verify-release-*` and `release-verifier.json`
   (every release does). The job summary shows the pin values.
2. Commit the pin values into `deploy/release-verification.sh`, run
   `python3 deploy/embed-release-verifier.py`, re-vendor `install.sh` into the
   console (`frontend/config/agent-install/install.sh` in the TRAPD repo) and
   deploy it.
3. Only then set `vars.TRAPD_PUBLISH_V2_BUNDLES=true`. The release job then
   signs `release-linux.bundle.json`, `release-updater.bundle.json`,
   `release-windows.bundle.json` (`trapd-agent-windows-x86_64.exe`) and
   `release-windows-msi.bundle.json` (the MSI), checks
   each with the freshly built verifier against the compiled root set (an
   empty root set fails the release), publishes them and registers the Linux
   and Windows agent bundles with the backend. `scripts/release-cdn.sh`
   uploads the first three together or not at all.

Until step 2 is deployed a release must not carry bundles, and v2-only
releases (no v1 statements) must not be pointed at by the channels installers
read: installers pinned before step 2 only understand v1. The Windows
installer (`install.ps1`) verifies the MSI by SHA-256 and Authenticode
thumbprint and is unchanged; `release-windows.bundle.json` is consumed only by
the agent's self-update (via the backend directive).

**MSI statement:** the console's own Windows installer (`/install.ps1`,
`frontend/lib/api/agent-installer.ts` in the TRAPD repo) checks the MSI against
`release-windows-msi.bundle.json` with `trapd-verify-release-windows-x86_64.exe`,
which it pins by tag and SHA-256. The statement names `os` `windows-msi`, so no
agent accepts it as a self-update. It is never registered in the backend. The
console accepts exactly one release without it, 0.7.16, whose MSI digest it
pins. Do not switch `vars.TRAPD_PUBLISH_V2_BUNDLES` off again: a release
without the bundle cannot become stable. Check a published one with:

```sh
./trapd-verify-release-linux-x86_64 --bundle release-windows-msi.bundle.json \
  --artifact trapd-agent-windows-x86_64.msi --expect-version X.Y.Z \
  --expect-os windows-msi --expect-arch x86_64 \
  --expect-asset-name trapd-agent-windows-x86_64.msi
```

**Fail-closed epoch guard:** a build with `BUILD_RELEASE_EPOCH >= 1` refuses
v1 statements, so its successors reach Linux and Windows hosts only as v2
bundles. The release job reads the constant from
`agent/src/update/trust_state.rs` and refuses to publish such a build unless
all four bundles were signed (`vars.TRAPD_PUBLISH_V2_BUNDLES=true`).

**Transition:**

1. Release N (transition release, `BUILD_RELEASE_EPOCH = 0`): accepts v1 blobs
   and v2 bundles. It is signed v1 as before. Its root set is pinned.
   Self-update replaces only the binary. Hosts that self-update from 0.7.14
   or older keep a `trapd-agent-update.service` without
   `StateDirectory=trapd-trust`, a `.path` unit without the control-epoch
   trigger and (if enabled) a honeytoken drop-in without
   `ReadOnlyPaths=-/var/lib/trapd-trust`. Release N repairs them itself: the
   expected unit content is compiled into the binary (so it is covered by the
   binary's signed release statement), and the first time its apply helper
   runs (next staged offer), it compares the installed units by directive.
   If they are stale, it applies nothing, asks systemd for a transient root
   unit `trapd-agent-unit-repair` (`trapd-agent --repair-units`), and exits.
   The repair rewrites the stale files atomically (0644 root), creates
   `/var/lib/trapd-trust` (0700 root), reloads systemd, restarts the `.path`
   unit (and the agent if the drop-in changed), re-checks, and only then
   starts the apply helper again under the new unit. Any error stops the
   repair, keeps the running binary, and leaves the staged offer for the next
   trigger. Only `trapd-agent-update.service`, `trapd-agent-update.path`,
   `trapd-trust.service`, `trapd-trust.socket` (both created if missing) and
   an existing `/etc/systemd/system/trapd-agent.service.d/deception.conf` are
   managed; a unit loaded from outside `/etc/systemd/system`,
   `/usr/lib/systemd/system` or `/lib/systemd/system` makes the helper fail
   closed. Tested under a real systemd by `deploy/test-unit-repair-systemd.sh
   <binary>` (0.7.14 units + new binary, privileged container).
2. Once release N is installed everywhere: publish releases as v2 bundles.
   The first v2 offer on a host triggers the unit repair above before it is
   applied, so it lands one helper run later. Check a host with
   `systemctl cat trapd-agent-update.service | grep StateDirectory=trapd-trust`
   and `journalctl -u trapd-agent-unit-repair`. A v2 update records the
   delegation epoch and release policy epoch in the trust state.
   The policy trust helper needs its socket: `systemctl is-active
   trapd-trust.socket`. Without it an agent does not advertise policy
   statements; one that already accepted a statement refuses signed changes.
   Never roll such a host back to a release without the helper: that release
   does not know the record and would fall back to the old replay files.
3. Release N+1 sets `BUILD_RELEASE_EPOCH = 1`, and new delegations carry
   `--release-policy-epoch 1`. From then on, v1 blobs are refused (no downgrade
   to v1 signatures).

**Customer verification:**

```sh
# Standalone binary from the release (check it against release-verifier.json
# or SHA256SUMS first); prints one JSON line, exit 0 only if everything holds.
./trapd-verify-release-linux-x86_64 --root-set root-set.json \
  --bundle release-linux.bundle.json --artifact trapd-agent-linux-x86_64 \
  --expect-version X.Y.Z --expect-os linux --expect-arch x86_64
# Same check from a source checkout:
cargo xtask verify-release --root-set agent/trust/root-set.json \
  --bundle bundle.json --artifact trapd-agent
```

Exit codes: 0 ok, 2 usage, 3 unreadable input, 4 no root set, 10 chain
(signature, expiry, epoch), 11 statement mismatch, 12 artifact mismatch.
