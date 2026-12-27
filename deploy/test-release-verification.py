#!/usr/bin/env python3
"""Exercise the real standalone shell entrypoints without root/network/services."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PREFIX = "https://github.com/trapd-cloud/trapd-agent/releases/download/v9.8.7/"
CDN_PREFIX = "https://updates.trapd.de/agent/releases/v9.8.7/"


class Harness(unittest.TestCase):
    """Fake host, CDN and tools; no tests of its own."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.host = self.root / "host"
        for directory in ["usr/local/bin", "usr/lib/trapd-agent", "etc/trapd", "etc/trapd-release", "etc/systemd/system", "etc/logrotate.d", "var/log", "var/lib"]:
            (self.host / directory).mkdir(parents=True, exist_ok=True)
        self.key = self.root / "private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True, capture_output=True)
        pub = subprocess.check_output(["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"])[-32:]
        self.trust = self.host / "etc/trapd-release/release_signing.pub"
        self.trust.write_bytes(pub)
        self.trust.chmod(0o644)
        self.trust.parent.chmod(0o755)
        self.old = b'#!/bin/sh\necho "trapd-agent v1.0.0"\n'
        self.agent = self.host / "usr/local/bin/trapd-agent"
        self.agent.write_bytes(self.old)
        self.agent.chmod(0o755)
        self.updater = self.host / "usr/local/bin/trapd-update"
        self.updater.write_text("old updater")
        self.ebpf = self.host / "usr/lib/trapd-agent/trapd-agent-exec"
        self.ebpf.write_bytes(b"old ebpf")
        for name, data in {"trapd-agent-linux-x86_64": b'#!/bin/sh\necho "trapd-agent v9.8.7"\n', "trapd-agent-exec": b"new ebpf", "trapd-update.sh": b'#!/bin/sh\necho refreshed > "$REFRESH_MARKER"\n'}.items():
            (self.assets / name).write_bytes(data)
            (self.assets / (name + ".sha256")).write_text(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
        self.sign()
        for channel in ("stable", "beta"):
            self.pointer(channel, dict(channel=channel, version="9.8.7", tag="v9.8.7"))
        self.fake("curl", '''#!/usr/bin/env python3
import os, pathlib, shutil, sys
args=sys.argv[1:]
url=next(a for a in args if a.startswith("https://"))
with open(os.environ["CURL_LOG"], "a") as log: log.write(url + "\\n")
source=pathlib.Path(os.environ["ASSETS"])/url.rsplit("/",1)[-1]
# Like the CDN (no ListBucket): a missing object is 403, not 404.
if not source.exists():
    if "-w" in args: print("403", end=""); sys.exit(0)
    sys.exit(22)
shutil.copyfile(source,args[args.index("-o")+1])
if "-w" in args: print("200", end="")
''')
        self.fake("systemctl", '#!/bin/sh\necho "$*" >> "$SERVICE_MARKER"\n')
        # Filesystem effects remain real; only root ownership is unavailable in CI.
        self.fake("install", '''#!/usr/bin/env python3
import os, subprocess, sys
args=sys.argv[1:]; clean=[]
while args:
 a=args.pop(0)
 if a in ("-o", "-g"): args.pop(0)
 else: clean.append(a)
sys.exit(subprocess.call(["/usr/bin/install", *clean]))
''')
        self.env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"], ASSETS=str(self.assets), SERVICE_MARKER=str(self.root / "services"), REFRESH_MARKER=str(self.root / "refreshed"), CURL_LOG=str(self.root / "curl.log"))
        for name in ["TRAPD_RELEASE_PUBKEY_B64", "TRAPD_UPDATE_NO_SELF_REFRESH", "TRAPD_UPDATE_CHANNEL"]:
            self.env.pop(name, None)

    def fake(self, name, text):
        p = self.bin / name
        p.write_text(text)
        p.chmod(0o755)

    def pointer(self, channel, content):
        text = content if isinstance(content, str) else json.dumps(content)
        (self.assets / (channel + ".json")).write_text(text)

    def spec(self, name, prefix=PREFIX):
        data = (self.assets / name).read_bytes()
        return dict(url=prefix + name, sha256=hashlib.sha256(data).hexdigest(), size=len(data))

    def ed25519(self, data):
        raw = self.root / "to-sign"
        raw.write_bytes(data)
        return subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key), "-in", str(raw)])

    def sign(self, version="9.8.7", os_name="linux", prefix=PREFIX, binary_signature=None):
        for filename, asset in [("release-linux.json", "trapd-agent-linux-x86_64"), ("release-updater.json", "trapd-update.sh")]:
            statement = dict(self.spec(asset, prefix), version=version, os=os_name, arch="x86_64")
            if asset != "trapd-update.sh":
                statement["ebpf"] = self.spec("trapd-agent-exec", prefix)
                if binary_signature is not None:
                    statement["binary_signature"] = binary_signature
            payload = json.dumps(statement, separators=(",", ":"))
            raw = self.root / "payload"
            raw.write_text(payload)
            signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key), "-in", str(raw)])
            (self.assets / filename).write_text(json.dumps(dict(payload=payload, signature=base64.b64encode(signature).decode())))

    def run_script(self, name, cwd=None, text=None):
        text = (HERE / name).read_text() if text is None else text
        # Redirect all deployment paths; bypass only the entrypoint root check.
        for prefix in ["/usr/local/bin", "/usr/lib/trapd-agent", "/usr/lib/systemd/system-sleep", "/etc", "/var/log", "/var/lib"]:
            text = text.replace(prefix, str(self.host) + prefix)
        text = text.replace('if [[ $EUID -ne 0 ]]; then', 'if false; then')
        script = self.root / name
        script.write_text(text)
        return subprocess.run(["bash", str(script)], env=self.env, cwd=cwd, capture_output=True, text=True, timeout=20)

    def assert_untouched(self):
        self.assertEqual(self.agent.read_bytes(), self.old)
        self.assertEqual(self.ebpf.read_bytes(), b"old ebpf")
        self.assertEqual(self.updater.read_text(), "old updater")
        self.assertFalse((self.root / "services").exists())
        self.assertFalse((self.root / "refreshed").exists())

    def fetched_urls(self):
        return (self.root / "curl.log").read_text().split()


class ReleaseVerification(Harness):
    def test_missing_trust_key_refuses_both_paths_before_changes(self):
        self.trust.unlink()
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_tampered_artifact_and_matching_unsigned_checksum_refused(self):
        (self.assets / "trapd-agent-linux-x86_64").write_bytes(b"malicious")
        (self.assets / "trapd-agent-linux-x86_64.sha256").write_text(hashlib.sha256(b"malicious").hexdigest())
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_tampered_updater_is_not_installed_or_executed(self):
        (self.assets / "trapd-update.sh").write_text("malicious")
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_bad_ebpf_prevents_all_changes(self):
        (self.assets / "trapd-agent-exec").write_bytes(b"bad ebpf")
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_wrong_version_or_platform_rejected(self):
        for version, platform in [("9.8.6", "linux"), ("9.8.7", "windows")]:
            self.sign(version, platform)
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(version=version, platform=platform, name=name):
                    self.assertNotEqual(self.run_script(name).returncode, 0)
                    self.assert_untouched()

    def test_missing_or_wrong_signature_rejected(self):
        manifest = self.assets / "release-updater.json"
        original = manifest.read_bytes()
        for contents in [None, b'{"payload":"{}","signature":"bad"}']:
            if contents is None:
                manifest.unlink()
            else:
                manifest.write_bytes(contents)
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(name=name, contents=contents):
                    result = self.run_script(name)
                    self.assertNotEqual(result.returncode, 0)
                    self.assert_untouched()
            manifest.write_bytes(original)

    def test_valid_signature_under_different_key_rejected(self):
        self.trust.write_bytes(bytes(32))
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_signed_asset_substitution_rejected(self):
        # Both statements are validly signed, but the updater cannot authorize
        # replacing the agent. Substitution must fail despite identical version.
        (self.assets / "release-linux.json").write_bytes((self.assets / "release-updater.json").read_bytes())
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_downgrade_rejected_before_self_refresh(self):
        self.old = b'#!/bin/sh\necho "trapd-agent v10.0.0"\n'
        self.agent.write_bytes(self.old)
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_bootstrap_from_out_of_band_key(self):
        self.env["TRAPD_RELEASE_PUBKEY_B64"] = base64.b64encode(self.trust.read_bytes()).decode()
        expected = self.trust.read_bytes()
        self.trust.unlink()
        self.agent.unlink()
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.trust.read_bytes(), expected)
        self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())

    def test_env_cannot_replace_pinned_key(self):
        self.env["TRAPD_RELEASE_PUBKEY_B64"] = base64.b64encode(bytes(32)).decode()
        self.assertNotEqual(self.run_script("install.sh").returncode, 0)
        self.assert_untouched()

    def test_env_bootstrap_rejects_unsafe_existing_key_directory(self):
        self.env["TRAPD_RELEASE_PUBKEY_B64"] = base64.b64encode(self.trust.read_bytes()).decode()
        self.trust.unlink()
        self.trust.parent.chmod(0o777)
        self.assertNotEqual(self.run_script("install.sh").returncode, 0)
        self.assert_untouched()
        self.trust.parent.chmod(0o755)
        self.trust.parent.rmdir()
        other = self.host / "key-redirect"
        other.mkdir()
        self.trust.parent.symlink_to(other, target_is_directory=True)
        self.assertNotEqual(self.run_script("install.sh").returncode, 0)
        self.assert_untouched()

    def test_manual_update_after_self_refresh_still_verifies_bundle(self):
        self.env["TRAPD_UPDATE_NO_SELF_REFRESH"] = "1"
        result = self.run_script("trapd-update.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())
        self.assertEqual(self.ebpf.read_bytes(), b"new ebpf")
        self.assertIn("restart trapd-agent", (self.root / "services").read_text())

    def test_valid_first_install_and_pinned_key(self):
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())
        self.assertEqual(self.ebpf.read_bytes(), b"new ebpf")
        self.assertEqual(self.updater.read_bytes(), (self.assets / "trapd-update.sh").read_bytes())

    def test_valid_self_refresh_executes_only_verified_script(self):
        result = self.run_script("trapd-update.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue((self.root / "refreshed").exists())

    def test_verifier_ignores_modules_planted_in_working_directory(self):
        # F13/F34: `python3 -` would put the caller's cwd first on sys.path.
        hostile = self.root / "hostile-cwd"
        hostile.mkdir()
        marker = self.root / "planted-ran"
        for module in ["json", "base64", "hashlib", "subprocess", "pathlib", "re"]:
            (hostile / (module + ".py")).write_text(f"open({str(marker)!r}, 'w').close()\nraise SystemExit(99)\n")
        for name in ["install.sh", "trapd-update.sh"]:
            result = self.run_script(name, cwd=hostile)
            self.assertFalse(marker.exists(), name + ": planted module was imported")
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_downloads_only_from_release_cdn_stable_pointer(self):
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                (self.root / "curl.log").unlink(missing_ok=True)
                result = self.run_script(name)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                urls = self.fetched_urls()
                self.assertEqual(urls[0], "https://updates.trapd.de/agent/channels/stable.json")
                for url in urls[1:]:
                    self.assertTrue(url.startswith(CDN_PREFIX), url)

    def test_beta_channel_reads_beta_pointer(self):
        self.env["TRAPD_UPDATE_CHANNEL"] = "beta"
        self.pointer("stable", "not used")
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.fetched_urls()[0], "https://updates.trapd.de/agent/channels/beta.json")

    def test_unknown_channel_refused_before_download(self):
        for channel in ["internal", "../stable", "Stable", "stable/../beta"]:
            self.env["TRAPD_UPDATE_CHANNEL"] = channel
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(channel=channel, name=name):
                    (self.root / "curl.log").unlink(missing_ok=True)
                    self.assertNotEqual(self.run_script(name).returncode, 0)
                    self.assertFalse((self.root / "curl.log").exists())
                    self.assert_untouched()

    def test_malformed_channel_pointer_refused(self):
        for content in [
            "",
            "[]",
            '{"channel":"stable","version":"9.8.7","tag":"v9.8.7","extra":1}',
            '{"channel":"stable","version":"9.8.7","tag":"v9.8.7","tag":"v9.8.7"}',
            '{"channel":"beta","version":"9.8.7","tag":"v9.8.7"}',
            '{"channel":"stable","version":"9.8.7","tag":"v9.8.6"}',
            '{"channel":"stable","version":"9.8.7-beta.1","tag":"v9.8.7-beta.1"}',
            '{"channel":"stable","version":"9.8.7/../x","tag":"v9.8.7/../x"}',
            '{"channel":"stable","version":9,"tag":"v9"}',
            '{"channel":"stable","version":"9.8.7","tag":"v9.8.7"}' + " " * 5000,
        ]:
            self.pointer("stable", content)
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(content=content[:80], name=name):
                    self.assertNotEqual(self.run_script(name).returncode, 0)
                    self.assert_untouched()

    def test_missing_channel_pointer_refused(self):
        (self.assets / "stable.json").unlink()
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_statements_signed_with_cdn_urls_accepted(self):
        self.sign(prefix=CDN_PREFIX)
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())

    def test_statements_signed_for_other_location_rejected(self):
        for prefix in [
            "https://updates.trapd.de/agent/releases/v9.8.6/",
            "https://updates.trapd.de/agent/channels/v9.8.7/",
            "https://evil.example/agent/releases/v9.8.7/",
            "http://updates.trapd.de/agent/releases/v9.8.7/",
            "https://github.com/other/repo/releases/download/v9.8.7/",
        ]:
            self.sign(prefix=prefix)
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(prefix=prefix, name=name):
                    self.assertNotEqual(self.run_script(name).returncode, 0)
                    self.assert_untouched()

    def signed_digest(self):
        return self.ed25519(hashlib.sha256((self.assets / "trapd-agent-linux-x86_64").read_bytes()).digest())

    def test_binary_signature_is_installed_by_both_paths(self):
        sig = self.signed_digest()
        self.sign(binary_signature=base64.b64encode(sig).decode())
        self.env["TRAPD_UPDATE_NO_SELF_REFRESH"] = "1"
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                (self.host / "etc/trapd/binary.sig").unlink(missing_ok=True)
                result = self.run_script(name)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                installed = self.host / "etc/trapd/binary.sig"
                self.assertEqual(installed.read_bytes(), sig)
                self.assertEqual(installed.stat().st_mode & 0o777, 0o600)
                self.agent.write_bytes(self.old)

    def test_forged_binary_signature_prevents_all_changes(self):
        other = self.ed25519(hashlib.sha256(b"some other binary").digest())
        for value in [base64.b64encode(other).decode(), base64.b64encode(b"x" * 63).decode(), 7]:
            with self.subTest(value=value):
                self.sign(binary_signature=value)
                old_sig = self.host / "etc/trapd/binary.sig"
                old_sig.write_bytes(b"old")
                for name in ["install.sh", "trapd-update.sh"]:
                    result = self.run_script(name)
                    self.assertNotEqual(result.returncode, 0)
                    self.assert_untouched()
                    self.assertEqual(old_sig.read_bytes(), b"old")

    def test_release_without_binary_signature_removes_stale_one(self):
        self.env["TRAPD_UPDATE_NO_SELF_REFRESH"] = "1"
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                (self.host / "etc/trapd/binary.sig").write_bytes(b"stale")
                result = self.run_script(name)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertFalse((self.host / "etc/trapd/binary.sig").exists())
                self.agent.write_bytes(self.old)

    @unittest.skipUnless(os.environ.get("TRAPD_TEST_XTASK"), "set TRAPD_TEST_XTASK")
    def test_rust_release_signer_output_is_accepted_by_bootstrap(self):
        private_der = subprocess.check_output(["openssl", "pkey", "-in", str(self.key), "-outform", "DER"])
        self.assertEqual(private_der[:16].hex(), "302e020100300506032b657004220420")
        signing_env = dict(self.env, RELEASE_SIGNING_KEY=base64.b64encode(private_der[-32:]).decode(), BINARY_SIGNING_KEY="")
        for filename, asset in [("release-linux.json", "trapd-agent-linux-x86_64"), ("release-updater.json", "trapd-update.sh")]:
            args = [os.environ["TRAPD_TEST_XTASK"], "sign-release", "--version", "9.8.7", "--os", "linux", "--arch", "x86_64", "--tag", "v9.8.7", "--asset-name", asset, "--file", str(self.assets / asset)]
            if asset != "trapd-update.sh":
                args += ["--ebpf-asset-name", "trapd-agent-exec", "--ebpf-file", str(self.assets / "trapd-agent-exec")]
            (self.assets / filename).write_bytes(subprocess.check_output(args, env=signing_env))
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())
        # The Rust signer embeds binary_signature; the installer persists it.
        self.assertEqual((self.host / "etc/trapd/binary.sig").read_bytes(), self.signed_digest())


# Real v2 chain with dev keys generated per run by xtask, checked by the real
# trapd-verify-release binary. Both binaries come from the environment (CI
# builds them); without them these tests are skipped, never faked.
XTASK = os.environ.get("TRAPD_TEST_XTASK")
VERIFIER = os.environ.get("TRAPD_TEST_VERIFY_RELEASE")


@unittest.skipUnless(XTASK and VERIFIER, "set TRAPD_TEST_XTASK and TRAPD_TEST_VERIFY_RELEASE")
class ReleaseVerificationV2(Harness):
    def setUp(self):
        super().setUp()
        dev = self.root / "dev"
        subprocess.run([XTASK, "dev-root", "--out", str(dev)], check=True, capture_output=True)
        secret = dev / "release.secret.json"
        public = subprocess.check_output([XTASK, "release-keygen-v2", "--secret-out", str(secret)], text=True)
        self.release_key = secret.read_text()
        assert self.release_key not in public and (secret.stat().st_mode & 0o777) == 0o600
        (dev / "release.pub").write_text(public.strip())
        delegation = subprocess.check_output([XTASK, "dev-delegation", "--root-secret", str(dev / "dev-root-secret.json"), "--release-pub", str(dev / "release.pub"), "--epoch", "1"])
        self.delegation = dev / "delegation.json"
        self.delegation.write_bytes(delegation)
        (self.host / "etc/trapd-release/root-set.json").write_bytes((dev / "root-set.json").read_bytes())
        self.sign_v2()
        verifier = (self.assets / "trapd-verify-release-linux-x86_64")
        verifier.write_bytes(Path(VERIFIER).read_bytes())
        self.pin = hashlib.sha256(verifier.read_bytes()).hexdigest()

    def sign_v2(self, version="9.8.7"):
        env = dict(os.environ, RELEASE_SIGNING_KEY_V2=self.release_key)
        common = ["sign-release", "--v2", "--delegation", str(self.delegation), "--version", version, "--os", "linux", "--arch", "x86_64", "--tag", "v" + version]
        linux = subprocess.check_output([XTASK, *common, "--asset-name", "trapd-agent-linux-x86_64", "--file", str(self.assets / "trapd-agent-linux-x86_64"), "--ebpf-asset-name", "trapd-agent-exec", "--ebpf-file", str(self.assets / "trapd-agent-exec")], env=env)
        (self.assets / "release-linux.bundle.json").write_bytes(linux)
        updater = subprocess.check_output([XTASK, *common, "--asset-name", "trapd-update.sh", "--file", str(self.assets / "trapd-update.sh")], env=env)
        (self.assets / "release-updater.bundle.json").write_bytes(updater)

    def run_script(self, name, cwd=None, pin=None, tag="v9.8.6"):
        # Pin the verifier the way a committed pin block would.
        original = (HERE / name).read_text()
        # Replaces whatever the committed pin block holds (empty or pinned).
        pinned = re.sub(r'^TRAPD_VERIFIER_TAG="[^"]*"$', f'TRAPD_VERIFIER_TAG="{tag}"', original, count=1, flags=re.M)
        pinned = re.sub(r'^TRAPD_VERIFIER_SHA256_X86_64="[^"]*"$', f'TRAPD_VERIFIER_SHA256_X86_64="{self.pin if pin is None else pin}"', pinned, count=1, flags=re.M)
        self.assertNotEqual(pinned, original)
        return super().run_script(name, cwd, text=pinned)

    def test_v2_bundle_installs_without_v1_statements(self):
        for name in ["release-linux.json", "release-updater.json"]:
            (self.assets / name).unlink()
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                (self.root / "curl.log").unlink(missing_ok=True)
                result = self.run_script(name)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertEqual(self.agent.read_bytes(), (self.assets / "trapd-agent-linux-x86_64").read_bytes())
                urls = self.fetched_urls()
                self.assertIn("https://updates.trapd.de/agent/releases/v9.8.6/trapd-verify-release-linux-x86_64", urls)
                self.assertFalse(any(u.endswith("/release-linux.json") for u in urls))

    def test_tampered_bundle_fails_closed_even_with_valid_v1(self):
        # Change the signed digest inside the statement to that of other bytes
        # (signatures untouched); the v1 statements on the CDN stay valid.
        bundle = json.loads((self.assets / "release-linux.bundle.json").read_text())
        protected = bundle["statement"]["protected"]
        urlsafe = "-" in protected or "_" in protected
        decode = base64.urlsafe_b64decode if urlsafe else base64.b64decode
        encode = base64.urlsafe_b64encode if urlsafe else base64.b64encode
        body = decode(protected + "=" * (-len(protected) % 4)).decode()
        digest = hashlib.sha256((self.assets / "trapd-agent-linux-x86_64").read_bytes()).hexdigest()
        self.assertIn(digest, body)
        evil = b"evil agent"
        (self.assets / "trapd-agent-linux-x86_64").write_bytes(evil)
        body = body.replace(digest, hashlib.sha256(evil).hexdigest()).replace('"size":' + str(len(b'#!/bin/sh\necho "trapd-agent v9.8.7"\n')), '"size":' + str(len(evil)))
        encoded = encode(body.encode()).decode()
        bundle["statement"]["protected"] = encoded if protected.endswith("=") else encoded.rstrip("=")
        (self.assets / "release-linux.bundle.json").write_text(json.dumps(bundle))
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                result = self.run_script(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("v2 release verification failed", result.stderr)
                self.assert_untouched()

    def test_tampered_artifact_fails_v2(self):
        (self.assets / "trapd-agent-exec").write_bytes(b"bad ebpf")
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_verifier_digest_mismatch_fails_closed(self):
        for pin in ["0" * 64, ""]:
            for name in ["install.sh", "trapd-update.sh"]:
                with self.subTest(name=name, pin=pin):
                    result = self.run_script(name, pin=pin)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("verifier", result.stderr)
                    self.assert_untouched()

    def test_tampered_verifier_binary_fails_closed(self):
        verifier = self.assets / "trapd-verify-release-linux-x86_64"
        verifier.write_text('#!/bin/sh\necho \'{"result":"ok"}\'\n')
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                result = self.run_script(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("pinned digest", result.stderr)
                self.assert_untouched()

    def test_partial_bundle_set_fails_closed(self):
        (self.assets / "release-updater.bundle.json").unlink()
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_v2_bundle_for_other_version_refused(self):
        self.sign_v2(version="9.8.8")
        for name in ["install.sh", "trapd-update.sh"]:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_script(name).returncode, 0)
                self.assert_untouched()

    def test_msi_statement_checks_with_the_console_installer_arguments(self):
        # Same signer call as release.yml, same verifier call as the console's
        # install.ps1 (os "windows-msi": no agent takes it as a self-update).
        name = "trapd-agent-windows-x86_64.msi"
        msi, bundle = self.assets / name, self.assets / "release-windows-msi.bundle.json"
        msi.write_bytes(b"msi bytes")
        bundle.write_bytes(subprocess.check_output(
            [XTASK, "sign-release", "--v2", "--delegation", str(self.delegation), "--version", "9.8.7", "--os", "windows-msi",
             "--arch", "x86_64", "--tag", "v9.8.7", "--asset-name", name, "--file", str(msi)],
            env=dict(os.environ, RELEASE_SIGNING_KEY_V2=self.release_key)))

        def verify(target=bundle, **expect):
            want = {"version": "9.8.7", "os": "windows-msi", "arch": "x86_64", "asset-name": name, **expect}
            result = subprocess.run(
                [VERIFIER, "--bundle", str(target), "--root-set-fallback", str(self.host / "etc/trapd-release/root-set.json"),
                 *[part for key, value in want.items() for part in (f"--expect-{key}", value)], "--artifact", str(msi)],
                capture_output=True, text=True)
            return result.returncode, json.loads(result.stdout)

        code, report = verify()
        self.assertEqual((code, report["result"], report["artifact_verified"]), (0, "ok", True))
        self.assertEqual(verify(os="windows")[0], 11)
        self.assertEqual(verify(version="9.8.8")[0], 11)
        self.assertEqual(verify(self.assets / "release-linux.bundle.json")[0], 11)
        msi.write_bytes(b"MSI bytes")
        self.assertEqual(verify()[0], 12)


if __name__ == "__main__":
    unittest.main()
