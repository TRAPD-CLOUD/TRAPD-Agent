#!/usr/bin/env python3
"""Every `#[ignore]`d test has a place where it runs, or a reason why not.

The list is scripts/ignored-tests.txt. Without this check a privileged test is
written once, run by hand once, and rots unnoticed.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST = ROOT / "scripts/ignored-tests.txt"
RUNNER = "agent/tests/native_linux_privileged.sh"
PRIVILEGED = {"ebpf", "mount-namespace", "network-namespace", "live-host"}

# The attribute, other attributes or comments below it, then the function.
IGNORED = re.compile(
    r"^[ \t]*#\[(?:ignore\b|cfg_attr\([^\n]*\bignore\b)[^\n]*\n"
    r"(?:[ \t]*(?:#\[|//)[^\n]*\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))? )?(?:async )?fn (\w+)",
    re.M,
)
ATTRIBUTE = re.compile(r"^[ \t]*#\[(?:ignore\b|cfg_attr\([^\n]*\bignore\b)", re.M)


def ignored_tests(text):
    return IGNORED.findall(text)


def sources():
    for top in ("agent", "crates", "xtask"):
        for path in sorted((ROOT / top).rglob("*.rs")):
            if "target" not in path.relative_to(ROOT).parts:
                yield path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")


def entries():
    for line in LIST.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            lane, test, *details = line.split(maxsplit=2)
            yield lane, test, details[0] if details else ""


class IgnoredTests(unittest.TestCase):
    def test_the_list_names_exactly_the_ignored_tests(self):
        found = set()
        for file, text in sources():
            names = ignored_tests(text)
            self.assertEqual(len(names), len(ATTRIBUTE.findall(text)), f"unreadable #[ignore] in {file}")
            found |= {f"{file}::{name}" for name in names}
        listed = [test for _, test, _ in entries()]
        self.assertEqual(len(listed), len(set(listed)), "listed twice")
        self.assertEqual(sorted(found - set(listed)), [], f"add these to {LIST.name}")
        self.assertEqual(sorted(set(listed) - found), [], f"remove these from {LIST.name}")

    def test_every_lane_really_runs_its_tests(self):
        runner = (ROOT / RUNNER).read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/privileged-linux.yml").read_text(encoding="utf-8")
        for lane, test, details in entries():
            with self.subTest(test=test):
                if lane in PRIVILEGED:
                    self.assertRegex(runner, rf"(?m)^  {lane}\)")
                    self.assertRegex(workflow, rf"{re.escape(RUNNER)} {lane}\b")
                elif lane == "other-job":
                    file, name_filter = details.split()
                    self.assertIn(name_filter, test.split("::")[1])
                    self.assertIn(name_filter, (ROOT / file).read_text(encoding="utf-8"))
                else:
                    self.assertEqual(lane, "manual")
                    self.assertTrue(details, "a manual test needs a reason")

    def test_the_search_finds_the_forms_in_use(self):
        text = (
            '#[tokio::test]\n    #[ignore = "x"]\n    async fn a() {}\n'
            "#[ignore]\n// why\n#[test]\nfn b() {}\n"
            '#[cfg_attr(unix, ignore = "x")]\nfn c() {}\n'
            "// #[ignore] in a comment\nfn d() {}\n"
        )
        self.assertEqual(ignored_tests(text), ["a", "b", "c"])


if __name__ == "__main__":
    unittest.main()
