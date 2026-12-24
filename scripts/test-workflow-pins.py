#!/usr/bin/env python3
"""Workflow supply-chain checks: pinned actions and one Rust version.

A tag such as `@v2` can be moved to other code by whoever controls the action.
Actions run in the jobs that build and publish the agent, so each one is pinned
to a commit; Dependabot (.github/dependabot.yml) proposes the updates.
"""
import pathlib
import re
import unittest

WORKFLOWS = {
    path.name: path.read_text(encoding="utf-8")
    for path in sorted((pathlib.Path(__file__).resolve().parent.parent / ".github/workflows").glob("*.y*ml"))
}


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


if __name__ == "__main__":
    unittest.main()
