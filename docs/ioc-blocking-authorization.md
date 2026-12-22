# When an IoC may block

**Behaviour change.** Block rules on IP addresses, networks and domains no longer
block. They are reported instead. This lasts until the agent can prove the current
time (signed time response, TRAPD-CLOUD/TRAPD#763). Decisions: TRAPD ADR B-0029
D9/D10 and B-0041 D5/D6.

An indicator goes stale: an address that belonged to an attacker last month may
belong to somebody else today. So each type may block for a limited time only, and
the agent must be able to prove that this time has not passed. Its own clock is not
proof. Without proof it monitors instead of blocking.

## What blocks now

| Rule type | May block for | In `<config>/policy.json` | In a signed `update_policy` |
|---|---|---|---|
| `ip`, `cidr` | 24 h | reported only | reported only |
| `domain` | 7 days | reported only | reported only |
| `sha256` | trusted origin: no expiry; other: 30 days | **blocks** | reported only |
| `comm`, `path_glob`, `parent_child`, `port` | not an indicator, no expiry | **blocks** | **blocks** |

- The local policy file is managed by the operator of the host, so its hashes count
  as trusted. The file format is unchanged and old files keep working.
- `update_policy` does not name the origin of a hash, so it counts as "other".
- Process name, path, parent/child and port rules are policy. They describe behaviour
  and do not go stale, so uncertain time does not affect them.
- Signed `block_ip` commands are operator decisions, not IoC matches. Unchanged.
- Automatic response to a detection of category `ioc` only alerts. Behavioural
  detections (ransomware, reverse shell, honeytoken and others) are unchanged.

If you need an address blocked today, use a signed `block_ip` command.

The durations are provisional defaults (`crates/trapd-command/src/ioc_authorization.rs`).

## How it shows

- **Each match:** a `prevention` event with `action: detected`, severity `high`, kind
  `network_alert` or `process_alert`, and `details.block_withheld`:
  `time_uncertain`, `ioc_expired` or `ioc_start_unknown`. The reason says
  "block not enforced".
- **Repeats:** the same rule, address and process (for files: rule and executable) is
  reported once per minute. The first match is always reported at once.
  `details.suppressed_repeats` counts the matches in between, in the next report or in
  one of its own. A count of the last minute is lost when the agent stops.
- **Protection state:** a `prevention` event of kind `ioc_protection_state` at start and
  on every change, with the number of rules that block and that only monitor.
- **Heartbeat:** `coverage.ioc_block_rules` = `{"enforced": n, "monitor_only": m}`.
  Optional field, absent without block rules.

## Blocks that are already installed

Firewall drops outlive the agent. The agent now records every drop a rule match
installs in `<state>/ioc_blocks.json`, before it installs it. At start, on every policy
update and once a minute it matches the recorded evidence again and lifts drops whose
rule is gone or may no longer block. Each lift is an `ip_unblocked` event with
`details.cause`.

An automatic drop never replaces an operator's block. If the firewall cannot be read, the
agent does not know whether there is one and installs no drop
(`details.block_refused: existing blocks unreadable`).

### After a restart

The rules of a signed `update_policy` are kept in memory only. After a restart the local
policy file applies until the next `update_policy` arrives. Until then:

- Drops of a signed **port rule** stay. Missing information does not end a policy rule
  (B-0041 D6). If no policy ever arrives, remove them with `unblock_ip`.
- Drops of a signed **indicator** are lifted (`policy_unavailable`), because nothing
  proves that it may still block.

### First start after the update

Decided by the product owner (2026-12-22): these blocks are lifted once, as B-0029
requires, although this can also remove an operator's block. Keeping them all would have
kept outdated ones too.

Versions before this one recorded nothing. On the first start after the update the agent
lifts every **single-address block without a deadline** in its own chain or rule group
(`details.cause: origin_unrecorded`, severity `high`, address in the reason), because that
is what a rule match installed. It lists these addresses once and only ever lifts those.
A permanent single-address block set earlier by a `block_ip` command looks the same and
is lifted too: **issue `block_ip` again if it is still needed.** Blocked networks, Windows
blocks with a stored deadline and host isolation are not touched. Linux rules do not
survive a reboot, so there this only concerns blocks set since the last one.

A lift that fails is reported once and retried after 1, 2, 4 ... up to 60 minutes.

### Damaged record

If `ioc_blocks.json` exists but cannot be read, the agent keeps **all** installed blocks,
because it cannot tell an operator's from its own. It reports this once with severity
`high` (kind `ioc_block_record_damaged`, with the kept addresses) and keeps a copy as
`ioc_blocks.json.damaged`. These blocks are no longer lifted automatically: check them
and remove outdated ones with `unblock_ip`.

## Limits

- The check runs with the prevention runtime. An agent in offline mode, or one whose
  local policy file cannot be parsed, does not lift old blocks.
- After a downgrade to a version without the record and a new upgrade, drops the old
  version installed in between are not recognised. Delete `<state>/ioc_blocks.json`
  before the upgrade to have them checked again.
- An address or domain in the local policy file has no signed start time. It stays
  `monitor only` (`ioc_start_unknown`) even with proven time.
- The Windows paths are covered by unit tests of the shared logic only; the native
  firewall part has not been run on a Windows host.
