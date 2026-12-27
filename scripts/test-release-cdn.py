#!/usr/bin/env python3
"""Exercise scripts/release-cdn.sh against a fake S3/CloudFront (no AWS, no network).

The fake `aws` enforces the real bucket policy: agent/releases/* is create-only
(a put without If-None-Match is denied, an existing key answers 412) and a
missing key answers AccessDenied, as it does without s3:ListBucket. The fake
`curl` serves the bucket as the CDN would.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "release-cdn.sh"
TAG = "v9.8.7"

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
root = pathlib.Path(os.environ["FAKE_BUCKET"])
log = open(os.environ["FAKE_LOG"], "a")
def opt(name):
    return args[args.index(name) + 1] if name in args else None
if args[:2] == ["s3api", "put-object"]:
    key = opt("--key")
    target = root / key
    log.write(json.dumps({"op": "put", "key": key, "if_none_match": opt("--if-none-match"),
                          "cache_control": opt("--cache-control"), "content_type": opt("--content-type")}) + "\n")
    if key.startswith("agent/releases/"):
        if opt("--if-none-match") != "*":
            sys.stderr.write("An error occurred (AccessDenied) when calling the PutObject operation: Access Denied\n"); sys.exit(254)
        if target.exists():
            sys.stderr.write("An error occurred (PreconditionFailed) when calling the PutObject operation: At least one of the pre-conditions you specified did not hold\n"); sys.exit(254)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(opt("--body"), target)
    print("{}")
elif args[:2] == ["s3api", "get-object"]:
    key = opt("--key")
    log.write(json.dumps({"op": "get", "key": key}) + "\n")
    if not (root / key).exists():
        sys.stderr.write("An error occurred (AccessDenied) when calling the GetObject operation: Access Denied\n"); sys.exit(254)
    shutil.copyfile(root / key, args[-1])
    print("{}")
elif args[:2] == ["cloudfront", "create-invalidation"]:
    log.write(json.dumps({"op": "invalidate", "distribution": opt("--distribution-id"), "paths": opt("--paths")}) + "\n")
    print("I123")
elif args[:2] == ["cloudfront", "wait"]:
    log.write(json.dumps({"op": "wait", "id": opt("--id")}) + "\n")
else:
    sys.stderr.write("unexpected aws call: %r\n" % args); sys.exit(2)
'''

FAKE_CURL = r'''#!/usr/bin/env python3
import os, pathlib, shutil, sys
args = sys.argv[1:]
url = next(a for a in args if a.startswith("https://"))
prefix = "https://updates.trapd.de/"
if not url.startswith(prefix):
    sys.exit(6)
source = pathlib.Path(os.environ["FAKE_BUCKET"]) / url[len(prefix):]
if not source.is_file():
    sys.exit(22)
shutil.copyfile(source, args[args.index("-o") + 1])
'''


class ReleaseCdn(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bucket = self.root / "bucket"
        self.bucket.mkdir()
        self.log = self.root / "aws.log"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, text in (("aws", FAKE_AWS), ("curl", FAKE_CURL)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        self.write_assets()
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", FAKE_BUCKET=str(self.bucket),
                        FAKE_LOG=str(self.log), RELEASE_CDN_DISTRIBUTION_ID="E32I6B42ZB898Y")

    def write_assets(self, binary=b"agent binary"):
        files = {
            "trapd-agent-linux-x86_64": binary,
            "trapd-agent-exec": b"ebpf",
            "trapd-update.sh": b"#!/bin/sh\n",
            "sbom-trapd-agent.cdx.json": b"{}",
            "release-windows-msi.bundle.json": b"{}",
            "release-linux.json": b'{"payload":"{}","signature":""}',
            "release-updater.json": b'{"payload":"{}","signature":""}',
            "release-statements.ndjson": b'{"payload":"{}","signature":""}\n',
        }
        for name, data in files.items():
            (self.assets / name).write_bytes(data)
        (self.assets / "trapd-agent-linux-x86_64.sha256").write_text(
            f"{hashlib.sha256(binary).hexdigest()}  trapd-agent-linux-x86_64\n")
        sums = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n"
                       for n in ("trapd-agent-linux-x86_64", "trapd-agent-exec", "trapd-update.sh", "sbom-trapd-agent.cdx.json"))
        (self.assets / "SHA256SUMS").write_text(sums)

    def run_cdn(self, *args):
        return subprocess.run(["bash", str(SCRIPT), *args], env=self.env, capture_output=True, text=True, timeout=60)

    def ops(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def puts(self):
        return [op for op in self.ops() if op["op"] == "put"]

    def publish(self):
        result = self.run_cdn("publish", TAG, str(self.assets))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result

    def pointer(self, channel):
        return (self.bucket / f"agent/channels/{channel}.json").read_text()

    def test_publish_uploads_create_only_with_marker_last(self):
        self.publish()
        puts = self.puts()
        keys = [p["key"].removeprefix(f"agent/releases/{TAG}/") for p in puts]
        self.assertEqual(sorted(keys), sorted(p.name for p in self.assets.iterdir()))
        self.assertEqual(keys[-1], "SHA256SUMS")
        self.assertEqual(keys[-4:-1], ["release-statements.ndjson", "release-linux.json", "release-updater.json"])
        for put in puts:
            self.assertEqual(put["if_none_match"], "*")
            self.assertEqual(put["cache_control"], "public, max-age=31536000, immutable")
        types = {p["key"].rsplit("/", 1)[-1]: p["content_type"] for p in puts}
        self.assertEqual(types["trapd-agent-linux-x86_64"], "application/octet-stream")
        self.assertEqual(types["release-linux.json"], "application/json")
        self.assertEqual(types["release-statements.ndjson"], "application/x-ndjson")
        self.assertEqual(types["sbom-trapd-agent.cdx.json"], "application/vnd.cyclonedx+json")
        self.assertEqual(types["SHA256SUMS"], "text/plain; charset=utf-8")
        for name in (p.name for p in self.assets.iterdir()):
            self.assertEqual((self.bucket / f"agent/releases/{TAG}/{name}").read_bytes(), (self.assets / name).read_bytes())

    def test_republish_of_identical_release_is_idempotent(self):
        self.publish()
        result = self.publish()
        self.assertIn("already published, identical", result.stdout)

    def test_republish_with_different_bytes_fails_and_keeps_original(self):
        self.publish()
        original = (self.bucket / f"agent/releases/{TAG}/trapd-agent-linux-x86_64").read_bytes()
        self.write_assets(binary=b"rebuilt binary")
        result = self.run_cdn("publish", TAG, str(self.assets))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("immutable", result.stderr)
        self.assertEqual((self.bucket / f"agent/releases/{TAG}/trapd-agent-linux-x86_64").read_bytes(), original)

    def test_local_checksum_mismatch_uploads_nothing(self):
        (self.assets / "trapd-agent-exec").write_bytes(b"tampered")
        self.assertNotEqual(self.run_cdn("publish", TAG, str(self.assets)).returncode, 0)
        self.assertEqual(self.puts(), [])

    def test_per_file_checksum_mismatch_uploads_nothing(self):
        (self.assets / "trapd-agent-linux-x86_64.sha256").write_text("0" * 64 + "  trapd-agent-linux-x86_64\n")
        self.assertNotEqual(self.run_cdn("publish", TAG, str(self.assets)).returncode, 0)
        self.assertEqual(self.puts(), [])

    def test_missing_statement_or_marker_uploads_nothing(self):
        for name in ("release-linux.json", "SHA256SUMS"):
            with self.subTest(name=name):
                data = (self.assets / name).read_bytes()
                (self.assets / name).unlink()
                self.assertNotEqual(self.run_cdn("publish", TAG, str(self.assets)).returncode, 0)
                self.assertEqual(self.puts(), [])
                (self.assets / name).write_bytes(data)

    def test_v2_bundles_go_after_artifacts_and_before_v1_statements(self):
        names = ["release-linux.bundle.json", "release-updater.bundle.json", "release-windows.bundle.json",
                 "release-windows-msi.bundle.json", "release-verifier.json"]
        for name in names:
            (self.assets / name).write_bytes(b"{}")
        self.publish()
        keys = [p["key"].removeprefix(f"agent/releases/{TAG}/") for p in self.puts()]
        self.assertEqual(sorted(keys[-9:-4]), sorted(names))
        self.assertEqual(keys[-4:-1], ["release-statements.ndjson", "release-linux.json", "release-updater.json"])

    def test_partial_v2_bundle_set_uploads_nothing(self):
        # Linux pair without the Windows bundle (and the other partial sets).
        bundles = ["release-linux.bundle.json", "release-updater.bundle.json", "release-windows.bundle.json"]
        for present in (bundles[:1], bundles[:2], bundles[2:]):
            with self.subTest(present=present):
                for name in bundles:
                    (self.assets / name).unlink(missing_ok=True)
                for name in present:
                    (self.assets / name).write_bytes(b"{}")
                result = self.run_cdn("publish", TAG, str(self.assets))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("complete set", result.stderr)
                self.assertEqual(self.puts(), [])

    def test_invalid_tags_and_channels_rejected(self):
        for args in (("publish", "v9.8.7-beta.1", str(self.assets)), ("publish", "../v9.8.7", str(self.assets)),
                     ("set-channel", "stable", "9.8.7"), ("set-channel", "internal", TAG),
                     ("set-channel", "stable", TAG, "--force")):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_cdn(*args).returncode, 0)
        self.assertEqual(self.ops(), [])

    def test_set_channel_writes_pointer_and_invalidates(self):
        self.publish()
        result = self.run_cdn("set-channel", "beta", TAG)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(json.loads(self.pointer("beta")), {"channel": "beta", "version": "9.8.7", "tag": TAG})
        put = self.puts()[-1]
        self.assertEqual(put["key"], "agent/channels/beta.json")
        self.assertEqual(put["cache_control"], "public, max-age=60")
        self.assertEqual(put["content_type"], "application/json")
        ops = self.ops()
        self.assertIn({"op": "invalidate", "distribution": "E32I6B42ZB898Y", "paths": "/agent/channels/*"}, ops)
        self.assertEqual(ops[-1], {"op": "wait", "id": "I123"})

    def test_set_channel_refuses_unpublished_or_incomplete_release(self):
        self.assertNotEqual(self.run_cdn("set-channel", "stable", TAG).returncode, 0)
        self.publish()
        (self.bucket / f"agent/releases/{TAG}/SHA256SUMS").unlink()
        self.assertNotEqual(self.run_cdn("set-channel", "stable", TAG).returncode, 0)
        self.assertFalse((self.bucket / "agent/channels/stable.json").exists())

    def test_stable_needs_the_msi_bundle_after_the_last_release_without_one(self):
        # The console's Windows installer refuses a release without it, except
        # 0.7.16, whose MSI it pins; a rollback to 0.7.16 must stay possible.
        (self.assets / "release-windows-msi.bundle.json").unlink()
        for tag in (TAG, "v0.7.17", "v0.7.16"):
            result = self.run_cdn("publish", tag, str(self.assets))
            self.assertEqual(result.returncode, 0, result.stderr)
        for tag in (TAG, "v0.7.17"):
            with self.subTest(tag=tag):
                result = self.run_cdn("set-channel", "stable", tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("release-windows-msi.bundle.json", result.stderr)
                self.assertFalse((self.bucket / "agent/channels/stable.json").exists())
        self.assertEqual(self.run_cdn("set-channel", "beta", TAG).returncode, 0)
        self.assertEqual(self.run_cdn("set-channel", "stable", "v0.7.16").returncode, 0)

    def test_set_channel_requires_distribution_id(self):
        self.publish()
        del self.env["RELEASE_CDN_DISTRIBUTION_ID"]
        self.assertNotEqual(self.run_cdn("set-channel", "stable", TAG).returncode, 0)
        self.assertFalse((self.bucket / "agent/channels/stable.json").exists())

    def test_downgrade_needs_explicit_flag(self):
        self.publish()
        newer = self.bucket / "agent/channels/stable.json"
        newer.parent.mkdir(parents=True, exist_ok=True)
        newer.write_text('{"channel":"stable","version":"9.10.0","tag":"v9.10.0"}\n')
        result = self.run_cdn("set-channel", "stable", TAG)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to move stable back", result.stderr)
        self.assertIn("9.10.0", self.pointer("stable"))
        result = self.run_cdn("set-channel", "stable", TAG, "--allow-downgrade")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(json.loads(self.pointer("stable"))["tag"], TAG)

    def test_same_version_pointer_is_rewritten(self):
        self.publish()
        for _ in range(2):
            result = self.run_cdn("set-channel", "stable", TAG)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_malformed_current_pointer_stops_the_move(self):
        self.publish()
        current = self.bucket / "agent/channels/stable.json"
        current.parent.mkdir(parents=True, exist_ok=True)
        current.write_text('{"channel":"stable","version":"1.0.0","tag":"v1.0.0","extra":1}')
        self.assertNotEqual(self.run_cdn("set-channel", "stable", TAG).returncode, 0)
        self.assertIn("extra", current.read_text())


if __name__ == "__main__":
    unittest.main()
