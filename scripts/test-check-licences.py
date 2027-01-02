#!/usr/bin/env python3
"""Tests for check_licences.py."""
import pathlib
import unittest

from check_licences import accepts, crates, refused

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class Licences(unittest.TestCase):
    def test_or_needs_one_side_and_needs_both(self):
        for good in ("MIT", "MIT/Apache-2.0", "MIT OR LGPL-2.1-or-later", "GPL-3.0-only AND ISC OR MIT",
                     "(MIT OR GPL-3.0-only) AND ISC", "Apache-2.0 WITH LLVM-exception"):
            self.assertTrue(accepts(good), good)
        for bad in ("GPL-3.0-only", "MIT AND GPL-3.0-only", "MIT AND (SSPL-1.0 OR BUSL-1.1)", "LGPL-3.0-or-later",
                    "GPL-2.0-only WITH Classpath-exception-2.0"):
            self.assertFalse(accepts(bad), bad)

    def test_text_that_is_no_expression_is_an_error(self):
        for text in ("", "OR MIT", "MIT OR", "(MIT", "MIT ISC", "MIT )", "MIT WITH", "SEE LICENSE IN LICENSE.md"):
            with self.assertRaises(ValueError, msg=text):
                accepts(text)

    def test_a_missing_licence_is_refused_and_own_crates_are_skipped(self):
        found = crates({"packages": [
            {"name": "ours", "version": "0.1.0", "license": None, "source": None},
            {"name": "none", "version": "1.0.0", "license": None, "source": REGISTRY},
            {"name": "odd", "version": "1.0.0", "license": "MIT ISC", "source": REGISTRY},
            {"name": "fine", "version": "1.0.0", "license": "MIT", "source": REGISTRY},
        ]})
        self.assertEqual([name for name, _, _ in refused(found)], ["none", "odd"])

    def test_ci_runs_the_check(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("run: python3 scripts/check_licences.py\n", workflow)


if __name__ == "__main__":
    unittest.main()
