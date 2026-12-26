#!/usr/bin/env python3
"""Workflow supply-chain checks: pinned actions, one Rust version, and the
release job's artifact hand-over.

A tag such as `@v2` can be moved to other code by whoever controls the action.
Actions run in the jobs that build and publish the agent, so each one is pinned
to a commit; Dependabot (.github/dependabot.yml) proposes the updates.
"""
import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import textwrap
import time
import unittest

WORKFLOWS = {
    path.name: path.read_text(encoding="utf-8")
    for path in sorted((pathlib.Path(__file__).resolve().parent.parent / ".github/workflows").glob("*.y*ml"))
}


def steps(text):
    """The `- ...` items of every `steps:` list, as raw text."""
    return re.split(r"^      (?=- )", text, flags=re.M)[1:]


def step(text, name):
    found = [s for s in steps(text) if s.startswith(f"- name: {name}\n")]
    assert len(found) == 1, f"{len(found)} steps named {name!r}"
    return found[0]


def run_script(block):
    return textwrap.dedent(block.split("        run: |\n", 1)[1])


class WorkflowPins(unittest.TestCase):
    def test_every_action_is_pinned_to_a_commit(self):
        seen = 0
        for name, text in WORKFLOWS.items():
            for action in re.findall(r"^\s*(?:- )?uses:\s*(\S+)", text, re.M):
                if action.startswith("./"):
                    continue
                seen += 1
                with self.subTest(workflow=name, action=action):
                    self.assertRegex(action, r"@[0-9a-f]{40}$")
        self.assertGreater(seen, 0)

    def test_all_workflows_use_one_exact_rust_version(self):
        versions = {}
        for name, text in WORKFLOWS.items():
            uses = len(re.findall(r"toolchain: \$\{\{ env\.CI_TOOLCHAIN \}\}", text))
            # Every other use names its own pinned nightly.
            nightly = len(re.findall(r"toolchain: nightly-\d{4}-\d{2}-\d{2}$", text, re.M))
            self.assertEqual(text.count("uses: dtolnay/rust-toolchain@"), uses + nightly, name)
            if uses:
                versions[name] = re.findall(r"^  CI_TOOLCHAIN: \"(\d+\.\d+\.\d+)\"$", text, re.M)
        self.assertIn("release.yml", versions)
        self.assertEqual({tuple(v) for v in versions.values()}, {tuple(versions["release.yml"])}, versions)
        self.assertEqual(len(versions["release.yml"]), 1, versions)

    def test_jobs_that_run_clippy_install_it(self):
        # The runner's preinstalled stable has Clippy; a pinned version has only
        # what the job asks for.
        checked = 0
        for name, text in WORKFLOWS.items():
            for job in re.split(r"^  (?=[\w-]+:$)", text.split("\njobs:\n")[-1], flags=re.M):
                for tool, component in (("cargo clippy", "clippy"), ("cargo fmt", "rustfmt")):
                    if re.search(rf"^[^#\n]*{tool}", job, re.M):
                        checked += 1
                        with self.subTest(workflow=name, job=job.split(":")[0]):
                            self.assertRegex(job, rf"components: .*\b{component}\b")
        self.assertGreater(checked, 0)


class ReleaseArtifacts(unittest.TestCase):
    RELEASE = WORKFLOWS["release.yml"]

    def test_pattern_downloads_do_not_depend_on_the_number_of_matches(self):
        # Without merge-multiple, one match lands in `path` and several in
        # `path/<artifact>/` (actions/download-artifact v5 and later).
        seen = 0
        for name, text in WORKFLOWS.items():
            for block in steps(text):
                if "actions/download-artifact@" not in block:
                    continue
                seen += 1
                with self.subTest(workflow=name, step=block.splitlines()[0]):
                    if re.search(r"^          name: ", block, re.M):
                        continue
                    self.assertRegex(block, r"(?m)^          merge-multiple: true$")
        self.assertGreater(seen, 0)

    def take_over(self, files, recorded):
        block = step(self.RELEASE, "Take over the compatibility files")
        with tempfile.TemporaryDirectory() as temp:
            temp = pathlib.Path(temp)
            work = temp / "work"
            work.mkdir()
            for name in files:
                target = temp / "compat-in" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("{}")
            env = {"PATH": os.environ["PATH"], "RUNNER_TEMP": str(temp)}
            for key in ("LINUX_RECORDED", "WINDOWS_RECORDED", "PROOF_MADE"):
                self.assertIn(f"          {key}: ", block)
                env[key] = "true" if key in recorded else "false"
            result = subprocess.run(["bash", "-eo", "pipefail", "-c", run_script(block)], cwd=work, env=env,
                                    capture_output=True, text=True, timeout=30)
            return result, sorted(p.name for p in work.iterdir())

    def test_compat_files_are_taken_over_for_one_and_for_all_jobs(self):
        linux = "compat-events-linux/compat-events-linux.json"
        result, taken = self.take_over([linux], ["LINUX_RECORDED"])
        self.assertEqual((result.returncode, taken), (0, ["compat-events-linux.json"]), result.stdout)
        every = [linux, "compat-events-windows/compat-events-windows.json", "compat-proof/compat-proof.json"]
        result, taken = self.take_over(every, ["LINUX_RECORDED", "WINDOWS_RECORDED", "PROOF_MADE"])
        self.assertEqual((result.returncode, len(taken)), (0, 3), result.stdout)
        # No job succeeded: a beta still ships.
        result, taken = self.take_over([], [])
        self.assertEqual((result.returncode, taken), (0, []), result.stdout)

    def test_a_lost_compat_file_fails_the_release(self):
        # The v0.8.7 layout: the file directly in the download directory.
        result, taken = self.take_over(["compat-events-linux.json"], ["LINUX_RECORDED"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("compat-events-linux.json is missing", result.stdout)
        self.assertEqual(taken, [])

    def test_compat_downloads_match_the_take_over_paths_and_must_succeed(self):
        for title, name in (("Download the recorded Linux events", "compat-events-linux"),
                            ("Download the recorded Windows events", "compat-events-windows"),
                            ("Download the compatibility proof", "compat-proof")):
            with self.subTest(name=name):
                block = step(self.RELEASE, title)
                self.assertIn(f"          name: {name}\n", block)
                self.assertIn(f"          path: ${{{{ runner.temp }}}}/compat-in/{name}\n", block)
                self.assertNotIn("continue-on-error", block)

    def test_windows_is_recorded_by_default_and_for_every_release(self):
        job = re.search(r"^  compat-events-windows:\n(.*?)^  # Runs the backend", self.RELEASE, re.M | re.S).group(1)
        self.assertNotRegex(job, r"(?m)^    if:")
        self.assertNotIn("continue-on-error", job)
        self.assertIn("runs-on: ${{ vars.COMPAT_WINDOWS_RUNNER || 'windows-latest' }}\n", job)
        self.assertIn("if-no-files-found: error", job)
        # Reference and candidate come from the same kind of machine.
        self.assertIn("runs-on: ${{ vars.COMPAT_WINDOWS_RUNNER || 'windows-latest' }}\n", WORKFLOWS["compat-record.yml"])

    def test_recording_and_measuring_cannot_change_a_channel(self):
        for name in ("compat-record.yml", "channel-distance.yml"):
            with self.subTest(name):
                text = WORKFLOWS[name]
                self.assertIn("\npermissions:\n  contents: read\n\n", text)
                self.assertEqual(text.count("permissions:"), 1)
                for forbidden in ("secrets.", "secrets:", "environment:", "id-token", "write", "release-cdn.sh"):
                    self.assertNotIn(forbidden, text)

    def test_the_msi_statement_is_signed_checked_and_published(self):
        bundle = "release-windows-msi.bundle.json"
        sign = step(self.RELEASE, "Sign v2 release bundles (opt-in)")
        self.assertRegex(sign, rf"--os windows-msi [^>]*--file trapd-agent-windows-x86_64\.msi [^>]*> {re.escape(bundle)}")
        self.assertRegex(sign, rf"--bundle {re.escape(bundle)} [^>]*--expect-os windows-msi [^>]*--artifact trapd-agent-windows-x86_64\.msi")
        self.assertIn(bundle, step(self.RELEASE, "Require v2 bundles from release epoch 1"))
        self.assertIn(f"            {bundle}\n", step(self.RELEASE, "Create GitHub Release"))
        # "windows" is what agents accept as their own platform.
        statements = sign.split("cargo run ")
        self.assertFalse([s for s in statements if ".msi" in s.split("> release")[0] and "--os windows " in s])


class Promotion(unittest.TestCase):
    def attestation_step(self, **changes):
        """Runs the attestation check of promote-release.yml on a signed attestation."""
        block = step(WORKFLOWS["promote-release.yml"], "Require a valid compatibility attestation (TRAPD B-0027 D4.1)")
        with tempfile.TemporaryDirectory() as temp:
            temp = pathlib.Path(temp)
            work = temp / "compat"
            work.mkdir()
            (temp / "bin").mkdir()
            gh = temp / "bin/gh"  # the files are "downloaded" already
            gh.write_text("#!/bin/sh\n")
            gh.chmod(0o755)

            def openssl(*args):
                return subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=temp).stdout

            openssl("genpkey", "-algorithm", "ed25519", "-out", "key.pem")
            public = openssl("pkey", "-in", "key.pem", "-pubout", "-outform", "DER")[-32:]
            (work / "release-statements.ndjson").write_text("statements")
            payload = json.dumps({
                "release_id": "v1.2.3", "version": "1.2.3", "issued_at": int(time.time()) - 60,
                "manifest_sha256": hashlib.sha256(b"statements").hexdigest(),
                "proof": {"status": "compatible", "candidate": "1.2.3"}, **changes})
            (temp / "message").write_text("trapd/compat/v1\n" + payload)
            signature = openssl("pkeyutl", "-sign", "-inkey", "key.pem", "-rawin", "-in", "message")
            (work / "compat-attestation.json").write_text(json.dumps({
                "context": "trapd/compat/v1", "payload": payload, "signature": base64.b64encode(signature).decode()}))
            env = {"PATH": f"{temp / 'bin'}:{os.environ['PATH']}", "RUNNER_TEMP": str(temp), "TAG": "v1.2.3",
                   "REPO": "x/y", "PINNED_PUBKEY": base64.b64encode(public).decode()}
            return subprocess.run(["bash", "-e", "-c", run_script(block)], env=env, capture_output=True, text=True, timeout=30)

    def test_a_fresh_matching_proof_passes(self):
        result = self.attestation_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_stale_or_foreign_proof_stops_before_the_pointer_moves(self):
        now = int(time.time())
        for changes in ({"issued_at": now - 31 * 86400}, {"issued_at": now + 3600}, {"issued_at": None},
                        {"version": "1.2.4"}, {"proof": {"status": "untested", "candidate": "1.2.3"}}):
            with self.subTest(changes):
                self.assertNotEqual(self.attestation_step(**changes).returncode, 0)
        promote = WORKFLOWS["promote-release.yml"]
        self.assertLess(promote.index("Require a valid compatibility attestation"), promote.index("set-channel stable"))


if __name__ == "__main__":
    unittest.main()
