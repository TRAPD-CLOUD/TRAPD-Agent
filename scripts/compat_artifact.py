#!/usr/bin/env python3
"""Build a compatibility event artifact (trapd/compat-artifact/v1, TRAPD B-0027 D1).

    compat_artifact.py --os linux|windows --version X.Y.Z \\
        --events events.ndjson --results results.json > compat-events-<os>.json

events.ndjson is the local OCSF output of the agent under test (the same bytes
it would send), results.json the output of `trapd-agent validation run
--offline` that ran next to it. An event belongs to a scenario when it comes
from a process the runner started (pid and start time) or from a direct child
of one. Everything else the host did is left out.

The artifact is published with the release, so host identity is replaced and
the build fails, writing nothing, if something host-specific is left.
"""
import argparse
import ipaddress
import json
import re
import sys

FORMAT = "trapd/compat-artifact/v1"
HOST = "compat-host"
DEVICE_UID = "00000000-0000-4000-8000-00000000d0e5"
BOOT_ID = "00000000-0000-4000-8000-00000000b007"
RUN_ID = "00000000-0000-4000-8000-0000000000a1"
CONTAINER = "0" * 63 + "1"
USER = "compat-user"
# Built-in accounts that name nobody.
SYSTEM_USERS = {"root", "system", "nt authority\\system"}
VERSION_RE = re.compile(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
# A token that may be an IPv6 address; ipaddress decides.
IP6_RE = re.compile(r"(?<![\w:.])([0-9a-f:]*:[0-9a-f:]*:[0-9a-f:]*)(?![\w:])", re.IGNORECASE)
# Home directories never belong to a scenario.
HOME_RE = re.compile(r"/home/|[\\/]Users[\\/]", re.IGNORECASE)
ALLOWED_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "192.0.2.0/24", "0.0.0.0/32",
                                                    "::/127", "2001:db8::/32")]


class ArtifactError(Exception):
    pass


def trapd(event):
    return event["unmapped"]["trapd"]


def map_strings(value, fn):
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [map_strings(v, fn) for v in value]
    if isinstance(value, dict):
        return {k: map_strings(v, fn) for k, v in value.items()}
    return value


def account_names(value, key=""):
    """Account names anywhere in an event: *username fields and user objects."""
    if isinstance(value, list):
        return {n for v in value for n in account_names(v, key)}
    if not isinstance(value, dict):
        return set()
    names = set()
    for k, v in value.items():
        if isinstance(v, str) and v and (k.endswith("username") or (k == "name" and key.endswith("user"))):
            names.add(v)
        names |= account_names(v, k)
    return names


def sanitize(event):
    """Replace host identity in every string, then refuse what is left."""
    t = trapd(event)
    origin = t.get("origin") or {}
    data = t.get("data") or {}
    device = event["device"]
    known = [
        (device.get("uid"), DEVICE_UID),
        (origin.get("boot_id"), BOOT_ID),
        (origin.get("run_id"), RUN_ID),
        (data.get("container_id"), CONTAINER),
        # Last: a container's default hostname is a prefix of its id.
        (device.get("hostname"), HOST),
    ]
    # The mapping repeats the account (data.username, actor.user.name, ...).
    for user in account_names(event):
        if user.lower() in SYSTEM_USERS:
            continue
        domain, _, name = user.rpartition("\\")
        known += [(user, USER), (name, USER), (domain, HOST)]
    # Windows spells the host name in either case (HOST\user).
    subs = [(re.compile(rf"(?<!\w){re.escape(old)}(?!\w)", re.IGNORECASE), new) for old, new in known if old and old != new]

    def clean(text):
        for pattern, new in subs:
            text = pattern.sub(new, text)
        return text

    event = map_strings(event, clean)

    def check(text):
        if HOME_RE.search(text):
            raise ArtifactError("a home directory is left in a scenario event")
        for ip in IP_RE.findall(text) + IP6_RE.findall(text):
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(address in net for net in ALLOWED_NETS):
                raise ArtifactError("a host address is left in a scenario event")
        return text

    map_strings(event, check)
    return event


def generations(events):
    """Every start time the recording shows for a pid, as process or parent."""
    seen = {}
    for event in events:
        data = trapd(event).get("data")
        if not isinstance(data, dict):
            continue
        for pid, start in (("pid", "process_start_time"), ("ppid", "parent_start_time")):
            if data.get(pid) is not None and data.get(start) is not None:
                seen.setdefault(data[pid], set()).add(data[start])
    return seen


def belongs(event, steps, seen):
    data = trapd(event).get("data")
    if not isinstance(data, dict):
        return False
    for pid, start in steps:
        if data.get("pid") == pid:
            own = data.get("process_start_time")
            # Exit events, and other events of agents before 0.8, carry no start
            # time. A pid alone identifies nothing: they count only if the whole
            # recording shows this pid as this one process.
            if own == start or (own is None and seen.get(pid) == {start}):
                return True
        if data.get("ppid") == pid and data.get("parent_start_time") == start:
            return True
    return False


def read_events(path):
    events = []
    with open(path, encoding="utf-8-sig", errors="replace") as lines:
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                trapd(event), event["device"]
            except (ValueError, KeyError, TypeError) as e:
                # A torn or foreign line may hide exactly the event that broke.
                raise ArtifactError(f"line {number} of the agent output is not an event") from e
            events.append(event)
    return events


def build(os_name, version, events, results):
    if not VERSION_RE.fullmatch(version):
        raise ArtifactError(f"version must be MAJOR.MINOR.PATCH, got {version!r}")
    if not isinstance(results, list):
        raise ArtifactError("runner results are not a list")
    scenarios = []
    seen = generations(events)
    for result in results:
        name, status = result["scenario"], result["exec_status"]
        if status == "prerequisite_missing":
            # The gate reports it as untested when a rule is expected to fire.
            print(f"{name}: not run ({result.get('reason')})", file=sys.stderr)
            continue
        if status != "executed":
            raise ArtifactError(f"scenario {name} ended with status {status}")
        steps = [(s["pid"], s["process_start_time"]) for s in result["steps"]]
        found = [sanitize(e) for e in events if belongs(e, steps, seen)]
        print(f"{name}: {len(found)} events", file=sys.stderr)
        scenarios.append({"scenario": name, "events": found})
    if not any(s["events"] for s in scenarios):
        raise ArtifactError("the agent produced no event for any scenario")
    return {"format": FORMAT, "agent_version": version, "os": os_name, "scenarios": scenarios}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--os", required=True, choices=["linux", "windows"])
    parser.add_argument("--version", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--results", required=True)
    args = parser.parse_args()
    try:
        with open(args.results, encoding="utf-8-sig") as f:
            results = json.load(f)
        artifact = build(args.os, args.version, read_events(args.events), results)
    except (ArtifactError, OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    # One event per line keeps a review diff of an accepted artifact readable.
    head = {k: artifact[k] for k in ("format", "agent_version", "os")}
    body = ",\n".join(
        '{"scenario": %s, "events": [\n%s\n]}'
        % (json.dumps(s["scenario"]), ",\n".join(json.dumps(e, sort_keys=True) for e in s["events"]))
        for s in artifact["scenarios"]
    )
    sys.stdout.write(json.dumps(head)[:-1] + ', "scenarios": [\n' + body + "\n]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
