#!/usr/bin/env python3
"""Tests for channel_distance.py (no network)."""
import contextlib
import datetime as dt
import email.utils
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import channel_distance as cd  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)
COMPLETE = list(cd.EVIDENCE)


def days_ago(days):
    return NOW - dt.timedelta(days=days, minutes=1)


class Distance(unittest.TestCase):
    def run_main(self, stable="1.0.0", beta="1.1.0", promoted=1, releases=None, proof_age=1, args=(), env=None,
                 broken=None):
        """`releases`: version -> assets; `broken`: url part -> response."""
        releases = {"1.0.0": [], "1.1.0": COMPLETE} if releases is None else releases

        def get(url, headers=None):
            for part, response in (broken or {}).items():
                if part in url:
                    if isinstance(response, Exception):
                        raise response
                    return response
            for channel, version in (("stable", stable), ("beta", beta)):
                if url.endswith(f"/channels/{channel}.json"):
                    written = email.utils.format_datetime(days_ago(promoted), usegmt=True)
                    return json.dumps({"channel": channel, "version": version, "tag": f"v{version}"}), {"Last-Modified": written}
            if url.endswith("/compat-attestation.json"):
                if proof_age is None:
                    return None, None
                return json.dumps({"payload": json.dumps({"issued_at": int(days_ago(proof_age).timestamp())})}), {}
            self.assertIn("/releases?per_page=100&page=1", url)
            return json.dumps([{"tag_name": f"v{v}", "draft": False, "assets": [{"name": a} for a in assets]}
                               for v, assets in releases.items()]
                              + [{"tag_name": "v1.0.99", "draft": True, "assets": []},
                                 {"tag_name": "v.odd", "draft": False, "assets": []}]), {}

        out = io.StringIO()
        with tempfile.NamedTemporaryFile("r") as summary, \
                mock.patch.object(cd, "get", get), contextlib.redirect_stdout(out), \
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": summary.name, **(env or {})}, clear=True):
            code = cd.main(list(args))
            self.assertIn("### ", summary.read())
        return code, out.getvalue()

    def many(self, count):
        return {"1.0.0": [], **{f"1.0.{i}": [] for i in range(1, count)}, "1.1.0": COMPLETE}

    def test_within_both_limits(self):
        code, out = self.run_main(releases=self.many(cd.MAX_VERSIONS), promoted=cd.MAX_DAYS)
        self.assertEqual(code, 0, out)
        self.assertIn(f"Releases ahead of stable: {cd.MAX_VERSIONS} ", out)
        self.assertIn("carries the published evidence", out)
        self.assertIn("Authenticode", out, "what is not checked is said")

    def test_too_many_versions_or_days_fail(self):
        code, out = self.run_main(releases=self.many(cd.MAX_VERSIONS + 1))
        self.assertEqual(code, 1)
        self.assertIn("::error::", out)
        code, _ = self.run_main(promoted=cd.MAX_DAYS + 1)
        self.assertEqual(code, 1)

    def test_versions_are_ordered_as_numbers(self):
        releases = {"0.9.0": [], "0.9.2": [], "0.10.0": COMPLETE, "0.11.0": []}
        _, out = self.run_main(stable="0.9.0", beta="0.10.0", releases=releases)
        self.assertIn("ahead of stable: 2 (limit 5): 0.9.2, 0.10.0.", out)

    def test_old_stable_is_fine_while_it_is_the_newest(self):
        code, out = self.run_main(beta="1.0.0", promoted=400)
        self.assertEqual((code, "not behind" in out), (0, True))

    def test_every_missing_file_is_listed(self):
        for name in COMPLETE:
            with self.subTest(name):
                _, out = self.run_main(releases={"1.1.0": [a for a in COMPLETE if a != name]})
                self.assertIn(f"`{name}`", out)
                self.assertIn("1.1.0 cannot become stable", out)

    def test_a_stale_or_unpublished_proof_is_missing_evidence(self):
        _, out = self.run_main(proof_age=cd.PROOF_MAX_AGE_DAYS + 1)
        self.assertIn("days old", out)
        _, out = self.run_main(proof_age=None)
        self.assertIn("not on the release CDN", out)

    def test_warn_only_never_fails(self):
        for case in ({"promoted": 99}, {"broken": {"stable.json": (None, None)}}):
            code, out = self.run_main(args=["--warn-only"], **case)
            self.assertEqual(code, 0)
            self.assertIn("::warning::", out)
            self.assertNotIn("::error::", out)

    def test_unreadable_data_is_never_reported_as_fine(self):
        for broken in ({"stable.json": (None, None)},
                       {"beta.json": ("{}", {})},
                       {"beta.json": ('{"channel":"stable","version":"1.1.0"}', {"Last-Modified": "Mon, 07 Dec 2026 14:28:14 GMT"})},
                       {"per_page": ("not json", {})},
                       {"per_page": ("[]", {})},
                       {"per_page": cd.Unknown("HTTP 500")},
                       {"attestation": ("{}", {})}):
            with self.subTest(broken):
                code, out = self.run_main(broken=broken)
                self.assertEqual(code, 2, out)
                self.assertIn("could not be measured", out)

    def test_limits_can_be_overridden(self):
        self.assertEqual(self.run_main(promoted=5, env={"CHANNEL_MAX_DAYS": "4"})[0], 1)
        self.assertEqual(self.run_main(releases=self.many(9), env={"CHANNEL_MAX_VERSIONS": "9"})[0], 0)
        # An unset repository variable arrives as an empty string.
        self.assertEqual(self.run_main(env={"CHANNEL_MAX_DAYS": "", "CHANNEL_MAX_VERSIONS": ""})[0], 0)
        self.assertEqual(self.run_main(env={"CHANNEL_MAX_DAYS": "never"})[0], 2)


if __name__ == "__main__":
    unittest.main()
