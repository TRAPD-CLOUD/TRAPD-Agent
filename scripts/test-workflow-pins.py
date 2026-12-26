#!/usr/bin/env python3
"""Workflow supply-chain checks: pinned actions, one Rust version, and the
release job's artifact hand-over.

A tag such as `@v2` can be moved to other code by whoever controls the action.
Actions run in the jobs that build and publish the agent, so each one is pinned
to a commit; Dependabot (.github/dependabot.yml) proposes the updates.
"""
import os
import pathlib
import re
import subprocess
import tempfile
import textwrap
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


if __name__ == "__main__":
    unittest.main()
