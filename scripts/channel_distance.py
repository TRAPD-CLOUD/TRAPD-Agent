#!/usr/bin/env python3
"""Measure how far the stable channel is behind beta, and say what blocks it.

    channel_distance.py [--warn-only]

Reads public data only (channel pointers and attestation on the release CDN,
release list on GitHub) and changes nothing: promoting stays a decision of the
owner through promote-release.yml.

Exit 1 when a limit is exceeded, 2 when the distance cannot be measured. With
--warn-only both are warnings and the exit code is 0 (release.yml: a beta must
not fail because stable is old).

Limits (PROPOSED defaults, for the owner to confirm; override them with the
repository variables CHANNEL_MAX_VERSIONS and CHANNEL_MAX_DAYS):

    MAX_VERSIONS  published releases newer than stable, up to beta
    MAX_DAYS      days since the stable pointer was last written, counted only
                  while beta is newer. 30 is also how long a proof stays valid.
"""
import argparse
import datetime as dt
import email.utils
import json
import os
import re
import sys
import urllib.error
import urllib.request

MAX_VERSIONS = 5
MAX_DAYS = 30
# The backend refuses an older proof (MAX_PROOF_AGE_SECS there).
PROOF_MAX_AGE_DAYS = 30

CDN = "https://updates.trapd.de/agent"
API = "https://api.github.com/repos"
VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
MAX_BYTES = 8 * 1024 * 1024

# What promote-release.yml, release-cdn.sh and the backend require of a
# release, by asset. Assets are immutable: a missing one never appears later.
EVIDENCE = {
    "compat-events-linux.json": "no Linux compatibility recording",
    "compat-events-windows.json": "no Windows compatibility recording",
    "compat-attestation.json": "no signed compatibility proof",
    "release-windows-msi.bundle.json": "no signed statement for the Windows MSI",
}
UNCHECKED = "Not checked here: the Authenticode signature of the MSI (promote-release.yml checks it)."


class Unknown(Exception):
    """The distance cannot be measured. Never reported as fine."""


def parse_version(text):
    match = VERSION_RE.fullmatch(text) if isinstance(text, str) else None
    return tuple(map(int, match.groups())) if match else None


def get(url, headers=None):
    """(body, headers), or (None, None) if the object does not exist."""
    request = urllib.request.Request(url, headers={"User-Agent": "channel-distance", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise Unknown(f"{url} is too large")
            return body, response.headers
    except urllib.error.HTTPError as e:
        # The CDN answers 403 for a missing object (no list permission).
        if e.code == 404 or (e.code == 403 and url.startswith(CDN)):
            return None, None
        raise Unknown(f"{url}: HTTP {e.code}") from e
    except OSError as e:
        raise Unknown(f"{url}: {e}") from e


def pointer(channel):
    """(version, time of the last write) of a channel."""
    body, headers = get(f"{CDN}/channels/{channel}.json")
    if body is None:
        raise Unknown(f"there is no {channel} channel")
    try:
        data = json.loads(body)
        version = data["version"]
        written = email.utils.parsedate_to_datetime(headers["Last-Modified"])
    except (ValueError, KeyError, TypeError) as e:
        raise Unknown(f"the {channel} pointer is malformed") from e
    if parse_version(version) is None or data.get("channel") != channel:
        raise Unknown(f"the {channel} pointer is malformed")
    return version, written


def published_releases(repo):
    """version -> asset names of every published release."""
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    found = {}
    for page in range(1, 11):
        body, _ = get(f"{API}/{repo}/releases?per_page=100&page={page}", headers)
        if body is None:
            raise Unknown("the release list is not readable")
        releases = json.loads(body)
        for release in releases:
            version = release["tag_name"].removeprefix("v")
            if not release["draft"] and parse_version(version):
                found[version] = {asset["name"] for asset in release["assets"]}
        if len(releases) < 100:
            return found
    raise Unknown("the release list is too long")


def proof_age_days(version, now):
    body, _ = get(f"{CDN}/releases/v{version}/compat-attestation.json")
    if body is None:
        return None
    try:
        return (now.timestamp() - int(json.loads(json.loads(body)["payload"])["issued_at"])) / 86400
    except (ValueError, KeyError, TypeError) as e:
        raise Unknown(f"the compatibility attestation of v{version} is malformed") from e


def missing_evidence(assets, proof_age):
    missing = [f"{text} (`{name}`)" for name, text in EVIDENCE.items() if name not in assets]
    if "compat-attestation.json" in assets:
        if proof_age is None:
            missing.append("the compatibility proof is not on the release CDN")
        elif proof_age > PROOF_MAX_AGE_DAYS:
            missing.append(f"the compatibility proof is {int(proof_age)} days old, at most {PROOF_MAX_AGE_DAYS} are accepted")
    return missing


def limit(name, default):
    text = os.environ.get(name, "").strip()
    if not text:
        return default
    if not re.fullmatch(r"\d{1,4}", text):
        raise Unknown(f"{name} is not a number: {text!r}")
    return int(text)


def measure(repo, now):
    """(limit exceeded, report lines)."""
    max_versions, max_days = limit("CHANNEL_MAX_VERSIONS", MAX_VERSIONS), limit("CHANNEL_MAX_DAYS", MAX_DAYS)
    stable, promoted = pointer("stable")
    beta, _ = pointer("beta")
    if parse_version(beta) <= parse_version(stable):
        return False, [f"Stable is {stable}, beta is {beta}: stable is not behind."]
    releases = published_releases(repo)
    if beta not in releases:
        raise Unknown(f"beta {beta} is not a published release")
    ahead = sorted((v for v in releases if parse_version(stable) < parse_version(v) <= parse_version(beta)), key=parse_version)
    days = (now - promoted).days
    lines = [
        f"Stable is {stable}, beta is {beta}.",
        f"Releases ahead of stable: {len(ahead)} (limit {max_versions}): {', '.join(ahead)}.",
        f"Days since stable last moved: {days} (limit {max_days}).",
    ]
    age = proof_age_days(beta, now) if "compat-attestation.json" in releases[beta] else None
    missing = missing_evidence(releases[beta], age)
    if missing:
        lines.append(f"{beta} cannot become stable. Missing: {'; '.join(missing)}. "
                     "Published files are immutable, so this needs a new version (deploy/RELEASE-RUNBOOK.md).")
    else:
        lines.append(f"{beta} carries the published evidence a promotion needs.")
    lines.append(UNCHECKED)
    return len(ahead) > max_versions or days > max_days, lines


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--warn-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        exceeded, lines = measure(os.environ.get("GITHUB_REPOSITORY", "TRAPD-CLOUD/TRAPD-Agent"),
                                  dt.datetime.now(dt.timezone.utc))
        code = 1 if exceeded else 0
        title = "The stable channel is too far behind beta" if exceeded else "Channel distance is within the limits"
    except (Unknown, ValueError, KeyError, TypeError) as e:
        code, title, lines = 2, "The distance between stable and beta could not be measured", [f"{type(e).__name__}: {e}"]
    print("\n".join([title, *lines]))
    if code:
        # Workflow command: one line, with % and line breaks escaped.
        text = " ".join([title + ".", *lines]).replace("%", "%25").replace("\r", " ").replace("\n", " ")
        print(f"::{'warning' if args.warn_only else 'error'}::{text}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(f"### {title}\n\n" + "".join(f"- {line}\n" for line in lines))
    return 0 if args.warn_only else code


if __name__ == "__main__":
    sys.exit(main())
