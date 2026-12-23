# Local prevention

Local prevention is the agent acting on its own finding, without waiting for the
backend. The rules come from TRAPD ADR B-0028. **No action is released yet:** the
list `RELEASED` in `crates/trapd-response/src/local_prevention.rs` is empty, and
only the release gate K6 may fill it.

## When an action runs

All of this has to hold:

1. The finding is an alert of a rule in one of the detector classes below. Rules
   are listed by their exact id.
2. The class declares the action for this operating system.
3. The signed config sets the class to `prevent` and permits the action.
4. The action is released for this class revision and operating system. A release
   for pilots also needs an unexpired pilot and a proven time.
5. Process id and start time were observed together. The agent itself and system
   processes are never targets.
6. The intent is stored on disk.

| Class | Actions | Why the backend would be too late |
|---|---|---|
| `ransomware` | kill process, isolate host | encryption goes on during the round trip |
| `credential_dump` | kill process (Windows) | secrets that were read are lost |

Host-wide ransomware counters name no process, so they cannot act. Known-bad
hashes at process start are not a class: they follow `ioc-blocking-authorization.md`.

## Config

```json
"local_prevention": [
  { "class": "ransomware", "mode": "prevent", "actions": ["kill_process"],
    "pilot": { "id": "…", "expires_at": 1767225600 } }
]
```

Modes: `correlation_only`, `report_only`, `prevent`. A class without an entry, an
unknown mode and an expired pilot only report. Two entries for one class are
combined to the stricter one. `correlation_only` does not act; turning the alert
of a class into a signal is done with `rule_modes`.

The field is the last one of the signed config and is left out while empty. An
older agent refuses a v1 config that has it, so the console may only send it to
agents whose heartbeat has the `local_prevention` block. That block lists the
classes with their revision and, per action, `none`, `pilot` or `general`.

The older `auto_response_*` fields have no effect. They stay in the config
because v1 signatures cover them.

## Action record

Every action has an id derived from agent, finding, action and process. Its
record is stored before the action runs and sent until the backend confirms it:

`POST /api/v1/agents/{agent_id}/prevention-actions/{action_id}`

`status` is `succeeded`, `failed` or, when the agent stopped in between,
`interrupted_unknown`. An action with a stored record never runs again.
`process_start_time` is text, because Windows times do not fit a JSON number. 400, 404,
409 and 413 are final; the telemetry event of the action was sent anyway.

## Reversal

A kill cannot be undone. Isolation stays until a signed `deisolate_network`
command or an offline recovery (`deploy/OFFLINE-RECOVERY.md`) lifts it, also
after a restart.
