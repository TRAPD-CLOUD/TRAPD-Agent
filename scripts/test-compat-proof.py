#!/usr/bin/env python3
"""Tests for compat_artifact.py and compat-gate.sh (no docker, no backend)."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import compat_artifact as ca  # noqa: E402

HOSTNAME = "build-box"
CID = "ab" * 32


def event(pid=10, start=100, ppid=1, parent_start=50, **data):
    return {
        "metadata": {"version": "1.9.0", "uid": "e"},
        "device": {"uid": "device-1", "hostname": HOSTNAME},
        "unmapped": {"trapd": {
            "schema_version": 1, "class": "process", "action": "exec",
            "data": {"pid": pid, "ppid": ppid, "process_start_time": start,
                     "parent_start_time": parent_start, "container_id": CID, **data},
            "origin": {"boot_id": "boot-1", "run_id": "run-1", "sequence_number": 1},
        }},
    }


def result(scenario="s", status="executed", pid=10, start=100):
    r = {"scenario": scenario, "exec_status": status}
    if status == "executed":
        r["steps"] = [{"step": 0, "pid": pid, "process_start_time": start}]
    return r


class Artifact(unittest.TestCase):
    def build(self, events, results=None):
        return ca.build("linux", "1.2.3", events, results or [result()])

    def pids(self, artifact):
        return [e["unmapped"]["trapd"]["data"]["pid"] for e in artifact["scenarios"][0]["events"]]

    def test_keeps_only_scenario_processes_and_their_children(self):
        artifact = self.build([
            event(),
            event(pid=11, start=101, ppid=10, parent_start=100),
            event(pid=12, start=101, ppid=10, parent_start=None),  # unknown parent
            event(pid=13, start=1),  # unrelated
        ])
        self.assertEqual(self.pids(artifact), [10, 11])
        self.assertEqual((artifact["format"], artifact["agent_version"], artifact["os"]),
                         ("trapd/compat-artifact/v1", "1.2.3", "linux"))

    def test_an_unknown_start_time_is_never_attributed(self):
        unknown = event(start=None)
        self.assertEqual(self.pids(self.build([unknown, event(), unknown])), [10])
        with self.assertRaises(ca.ArtifactError):
            self.build([unknown])
        # Neither does a step without one match an event without one.
        self.assertFalse(ca.belongs(unknown, [(10, None)]))

    def test_host_identity_is_replaced_everywhere(self):
        original = event(cmdline=f"echo {HOSTNAME} boot-1", username="BUILD-BOX\\user", note=[CID])
        before = copy.deepcopy(original)
        text = json.dumps(self.build([original])).lower()
        for secret in (HOSTNAME, "boot-1", "device-1", "run-1", CID):
            self.assertNotIn(secret, text)
        self.assertEqual(original, before, "the input is not modified")

    def test_account_names_are_replaced_except_built_in_ones(self):
        def user(name):
            events = self.build([event(username=name)])["scenarios"][0]["events"]
            return events[0]["unmapped"]["trapd"]["data"]["username"]
        self.assertEqual(user("LAB\\alice"), ca.USER)
        for kept in ("root", "SYSTEM", "NT AUTHORITY\\SYSTEM"):
            self.assertEqual(user(kept), kept)

    def test_account_names_are_replaced_in_the_mapped_fields_too(self):
        e = event(username="LAB\\alice", cmdline="run as alice in LAB, malice")
        e["actor"] = {"user": {"name": "LAB\\alice"}, "process": {"user": {"name": "LAB\\bob"}}}
        text = json.dumps(self.build([e]))
        for name in ("LAB", "bob", " alice"):
            self.assertNotIn(name, text)
        self.assertIn("malice", text, "only whole names are replaced")

    def test_process_access_belongs_to_its_source_and_leaks_no_account(self):
        def access(start):
            e = event(pid=None, start=None, ppid=None, parent_start=None, source_pid=10,
                      source_start_time=start, source_user="LAB\\alice", target_pid=700,
                      target_start_time=1)
            e["unmapped"]["trapd"]["action"] = "process_access"
            return e
        events = self.build([access(100), access(99), access(None)])["scenarios"][0]["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["unmapped"]["trapd"]["data"]["source_user"], ca.USER)
        self.assertNotIn("alice", json.dumps(events))

    def test_container_id_that_starts_with_the_hostname(self):
        e = event()
        e["device"]["hostname"] = CID[:12]
        data = self.build([e])["scenarios"][0]["events"][0]["unmapped"]["trapd"]["data"]
        self.assertEqual(data["container_id"], ca.CONTAINER)

    def test_leaks_fail_the_build(self):
        for leak in ("connect 10.1.2.3", "8.8.8.8", "ping 10.1.2.3.", "fe80::1c2:3", "[2a01:4f8::1]:443", "/home/alice/x", "C:\\Users\\alice\\x"):
            with self.subTest(leak), self.assertRaises(ca.ArtifactError):
                self.build([event(cmdline=leak)])
        # The catalog's own addresses, and version numbers, are fine.
        self.build([event(cmdline="192.0.2.9 127.77.77.77 lib.so.1.2.3.4.5 999.1.1.1 ::1 [::]:80 2001:db8::7 12:30:01 std::fs")])

    def test_unrelated_host_events_cannot_fail_the_build(self):
        self.build([event(), event(pid=99, start=1, cmdline="10.0.0.1 /home/x")])

    def test_unusable_runs_are_refused(self):
        for events, results in (
            ([], [result()]),
            ([event(pid=99, start=1)], [result()]),
            ([event()], [result(status="prerequisite_missing")]),
            ([event()], [result(status="error")]),
            ([event()], {}),
        ):
            with self.subTest(results), self.assertRaises(ca.ArtifactError):
                ca.build("linux", "1.2.3", events, results)
        with self.assertRaises(ca.ArtifactError):
            ca.build("linux", "1.2", [event()], [result()])

    def test_cli_writes_nothing_for_a_broken_line(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r").write_text(json.dumps([result()]))
            args = [sys.executable, SCRIPTS / "compat_artifact.py", "--os", "linux", "--version",
                    "1.2.3", "--events", f"{d}/e", "--results", f"{d}/r"]
            (Path(d) / "e").write_text(json.dumps(event()) + "\n")
            ok = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout), self.build([event()]))
            for broken in ('{"torn', "{}"):
                (Path(d) / "e").write_text(json.dumps(event()) + "\n" + broken + "\n")
                bad = subprocess.run(args, capture_output=True, text=True)
                self.assertEqual((bad.returncode, bad.stdout), (1, ""))


FAKE_CLI = """#!/usr/bin/env python3
import json, os, sys
json.dump(sys.argv[1:], open(os.environ["FAKE_ARGS"], "w"))
sys.stdout.write(os.environ["FAKE_PROOF"])
sys.stderr.write("rule-secret-name")
sys.exit(int(os.environ["FAKE_EXIT"]))
"""


def proof(status="compatible", candidate="1.2.3", platforms=("linux", "windows")):
    level = {"status": status, "findings": ["rule-secret-name"]}
    return {"format": "trapd/compat-proof/v1", "status": status, "candidate": candidate,
            "results": [{"agent_version": candidate, "os": os_name, "status": status,
                         "level1_schema": level, "level2_fields": level, "level3_detection": level}
                        for os_name in platforms]}


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        compat = self.dir / "backend/backend/compat"
        (compat / "artifacts").mkdir(parents=True)
        (compat / "artifacts/1.0.0-linux.json").write_text("{}")
        (self.dir / "events").mkdir()
        self.events("linux")
        self.out = self.dir / "proof.json"
        self.out.write_text("stale")
        cli = self.dir / "cli"
        cli.write_text(FAKE_CLI)
        cli.chmod(0o755)

    def events(self, os_name, version="1.2.3", name=None):
        (self.dir / f"events/compat-events-{name or os_name}.json").write_text(
            json.dumps({"agent_version": version, "os": os_name}))

    def gate(self, code=0, output=None):
        output = json.dumps(proof()) if output is None else output
        env = {**os.environ, "DETECTION_CLI": str(self.dir / "cli"), "BACKEND_REVISION": "a" * 40,
               "FAKE_ARGS": str(self.dir / "args"), "FAKE_PROOF": output, "FAKE_EXIT": str(code)}
        run = subprocess.run(
            [SCRIPTS / "compat-gate.sh", "1.2.3", self.dir / "backend", self.dir / "window.json",
             self.dir / "events", self.out], env=env, capture_output=True, text=True)
        self.assertNotIn("rule-secret-name", run.stdout + run.stderr, "findings stay out of the public log")
        return run

    def assert_blocked(self, run):
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(self.out.exists(), "a blocked gate leaves no proof")

    def test_a_passing_gate_writes_the_proof(self):
        run = self.gate()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(json.loads(self.out.read_text()), proof())
        args = json.loads((self.dir / "args").read_text())
        self.assertEqual(args[args.index("--candidate") + 1], "1.2.3")
        self.assertEqual(args[args.index("--backend-revision") + 1], "a" * 40)

    def test_failing_levels_and_untested_block(self):
        for status in ("incompatible", "untested"):
            with self.subTest(status):
                run = self.gate(1, json.dumps(proof(status)))
                self.assert_blocked(run)
                self.assertIn(f"linux 1.2.3: {status}", run.stdout)

    def test_a_gate_that_cannot_run_blocks(self):
        for code, output in ((2, ""), (0, ""), (0, "not json"), (0, "{}"), (101, json.dumps(proof()))):
            with self.subTest(code=code, output=output):
                self.assert_blocked(self.gate(code, output))

    def test_exit_0_with_a_proof_that_does_not_pass_blocks(self):
        for bad in (proof("untested"), proof(candidate="1.2.4"), proof(platforms=("linux",)),
                    {**proof(), "format": "other"}):
            with self.subTest(bad["status"]):
                self.assert_blocked(self.gate(0, json.dumps(bad)))

    def test_events_must_be_the_candidates(self):
        self.events("linux", version="1.2.2")
        self.assert_blocked(self.gate())
        self.events("linux", name="windows")
        self.events("linux")
        self.assert_blocked(self.gate())
        for f in (self.dir / "events").iterdir():
            f.unlink()
        self.assert_blocked(self.gate())


if __name__ == "__main__":
    unittest.main()
