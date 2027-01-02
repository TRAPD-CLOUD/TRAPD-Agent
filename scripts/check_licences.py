#!/usr/bin/env python3
"""Licences of the crates the agent and its eBPF program are built from.

Every crate from outside needs a licence from ALLOWED. An unknown or missing
one fails, so a new dependency with other terms is noticed in its pull request.
`check_licences.py <file>` also writes the list as CSV.
"""
import csv
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFESTS = ("Cargo.toml", "trapd-agent-ebpf/Cargo.toml")

# Permissive licences only.
ALLOWED = {
    "0BSD", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause",
    "BSL-1.0", "CC0-1.0", "CDLA-Permissive-2.0", "ISC", "MIT", "MIT-0", "Unicode-3.0", "Unlicense", "Zlib",
}


def accepts(expression):
    """Evaluate an SPDX expression: OR needs one side, AND both. ValueError if it is none."""
    # `MIT/Apache-2.0` is the old form of OR in Cargo.toml.
    tokens = re.findall(r"[()]|[^\s()]+", expression.replace("/", " OR "))

    def take():
        if not tokens:
            raise ValueError(f'not an SPDX expression: "{expression}"')
        return tokens.pop(0)

    def term():
        token = take()
        if token == "(":
            value = either()
            if take() != ")":
                raise ValueError(f'no closing bracket: "{expression}"')
            return value
        if token in (")", "AND", "OR", "WITH"):
            raise ValueError(f'not an SPDX expression: "{expression}"')
        if tokens and tokens[0] == "WITH":
            take()
            token = f"{token} WITH {take()}"
        return token in ALLOWED

    def both():
        value = term()
        while tokens and tokens[0] == "AND":
            take()
            value = term() and value
        return value

    def either():
        value = both()
        while tokens and tokens[0] == "OR":
            take()
            value = both() or value
        return value

    value = either()
    if tokens:
        raise ValueError(f'not an SPDX expression: "{expression}"')
    return value


def crates(metadata):
    """(name, version, licence) of every crate from outside; workspace crates have no source."""
    return {(p["name"], p["version"], p["license"] or "") for p in metadata["packages"] if p["source"]}


def refused(packages):
    out = []
    for name, version, licence in sorted(packages):
        try:
            if not licence:
                out.append((name, version, "names no licence"))
            elif not accepts(licence):
                out.append((name, version, licence))
        except ValueError as error:
            out.append((name, version, str(error)))
    return out


def main(out=None):
    packages = set()
    for manifest in MANIFESTS:
        # Run from the root: trapd-agent-ebpf pins a nightly that this does not need.
        result = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path", manifest],
            cwd=ROOT, check=True, stdout=subprocess.PIPE,
        )
        packages |= crates(json.loads(result.stdout))
    if out:
        with open(out, "w", newline="", encoding="utf-8") as stream:
            csv.writer(stream).writerows([("name", "version", "licence"), *sorted(packages)])
    bad = refused(packages)
    for name, version, reason in bad:
        print(f"::error::{name} {version}: {reason}")
    print(f"{len(packages)} crates, {len(bad)} with a licence that is not accepted")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
