# Offline recovery

For the administrator of a Linux endpoint that the console can no longer reach
or command: it is isolated from the network, or its trust generation has to be
raised after a suspected compromise of a signing key. `trapdctl` on the
endpoint creates a challenge, the console signs an answer to it, `trapdctl`
applies that answer. The endpoint needs no network connection and the agent does
not have to run. No vendor key is involved.

| Action | Effect |
|---|---|
| `deisolate` | Lifts the host isolation, also for the next restart. |
| `raise_trust_generation` | Raises the trust generation by one. Commands and policies of the old generation are void on this endpoint. The agent reports the new value with its next heartbeat and the backend follows. |

## Before you need it

- The endpoint runs the policy trust helper: `systemctl status trapd-trust.socket`.
- It has accepted at least one policy with a trust record from the console.
- The installation root is pinned (next section).
- A valid recovery delegation is stored in the console.

Test all of it once per installation with a challenge; creating one changes
nothing on the endpoint.

## Installation root

Every recovery is verified against the **installation root**, the public key set
of your own installation. It is not TRAPD's release key. Without it every
recovery is refused with `installation_root_missing`.

Place the public file `root-set.json` of your installation as root, over a
channel you trust:

```bash
sudo install -m 0644 -o root -g root root-set.json /etc/trapd-release/installation-root.json
```

The trust helper copies it to `/var/lib/trapd-trust/installation-root.json` at
the first `trapdctl recovery` command. From then on only that copy counts and
later changes of the first file have no effect. (An agent build with control key
delegations pins it at the first heartbeat as well.) `trapdctl recovery challenge`
prints the fingerprint; compare it with the one of your installation.

The root itself comes from a key ceremony (ADR B-0020) whose production tooling
does not exist yet, and the root itself cannot be rotated: a wrong pin is corrected only by
removing the copy as root while no recovery is open. Until the ceremony is done,
use this in test installations only.

## Procedure

1. On the endpoint, over its own console, not the network:

   ```bash
   sudo trapdctl recovery challenge --action deisolate --out challenge.json
   ```

   Hosts that got this version by self-update have no `trapdctl` link yet; use
   `sudo trapd-agent ctl recovery …` there.
2. As an administrator with MFA, request the recovery of this agent from the
   console: `POST /api/v1/agents/<agent id>/recovery`. The body is `request` from
   the file plus a `reason` (3 to 500 characters). The console has no form for it
   yet. Check that agent and installation match. The reply is the file
   `trapd-recovery.json`.
3. Carry the downloaded file to the endpoint and apply it:

   ```bash
   sudo trapdctl recovery apply trapd-recovery.json
   ```

There is one open challenge per endpoint. Asking again for the same action shows
the same one; another action replaces it. It ends when it is used or when the
agent accepts any other command or policy, so apply the answer soon. The
endpoint cannot check the expiry time of the answer: offline it has no trusted
clock. Treat an unused file like a password until its challenge is replaced.

## Exit codes and refusals

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Error before a decision, e.g. not root, file unreadable or larger than 96 KiB, helper not running. If the connection to the helper broke, run `recovery challenge`: a different value means that the file was used up. |
| 2 | Wrong usage. |
| 3 | Refused; nothing was used up. The reason is printed. |
| 4 | The authorisation is used up but the action failed. Fix the cause and create a new challenge. |

| Reason | What to do |
|---|---|
| `installation_root_missing` | Pin the root, see above. |
| `recovery_not_ready` | The agent has not accepted a policy with a trust record. Offline recovery is not possible. |
| `recovery_message_invalid` | File damaged or not issued for this installation. Details for support: `journalctl -u trapd-trust`. |
| `recovery_scope_mismatch` | File of another agent or tenant. |
| `rejected_epoch_mismatch`, `rejected_trust_generation`, `recovery_parameters_invalid` | Console and endpoint disagree about the state; compare with `recovery challenge`. |
| `recovery_challenge_mismatch`, `recovery_already_used` | Used already or replaced. Create a new challenge. |
| `recovery_delegation_not_valid`, `recovery_delegation_stale`, `trust_conflict`, `recovery_purpose_not_delegated` | The recovery key needs a new delegation by the installation root. |

If `trapdctl` is interrupted after the authorisation was used, the action is
**not** repeated. The next run or agent start reports it as interrupted. Check
the isolation (`sudo nft list table inet trapd`) and create a new challenge if it
is still in place.

## Audit

The helper logs every consumption to the journal (`journalctl -u trapd-trust`).
The outcome is stored in `/var/lib/trapd/recoveries/` and sent by the agent as a
prevention event with `details.source = offline_recovery` once it is online.

## Not covered

- Windows and macOS: `trapdctl` refuses; there is no protected trust record yet.
- Delivery of a recovery over the network.
- A compromised agent running as root can replace the open challenge, which
  forces you to start over, or hold the lock that keeps two recoveries apart, so
  that `trapdctl` stops with "the recovery lock is held". It cannot create or
  apply an answer. Stop it first and start it again afterwards:
  `sudo systemctl stop trapd-guard trapd-agent`.
- Restoring a disk snapshot also restores the trust record (B-0041).
