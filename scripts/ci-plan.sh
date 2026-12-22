#!/usr/bin/env bash
# Decides which CI jobs a run needs (ci.yml job `changes`). Writes key=value
# lines to $GITHUB_OUTPUT (or stdout):
#   run     false: nothing to do (draft PR, or a main push whose tree a green
#           full CI run already tested)
#   rust    false: only tooling outside every Rust build changed, so the
#           Rust build/test jobs can be skipped
#   sig     trapd-sig, xtask or the ceremony scripts changed (differential and
#           OpenSSL cross-check jobs)
#   bench   run the informational eBPF benchmark (scheduled/manual runs only)
#
# Fails closed: anything it cannot classify, a missing diff or an API error
# means a full run. Main pushes are never path-filtered, so a green run on
# main always ran every job (release.yml's ci-gate relies on that).
#
# Env: EVENT, DRAFT, BASE_SHA, HEAD_SHA, BEFORE_SHA, REPO, GH_TOKEN.
# Test hook: CI_PLAN_FILES (newline-separated file list) replaces the API diff,
# CI_PLAN_TESTED=true|false replaces the tested-tree lookup.
set -euo pipefail

out="${GITHUB_OUTPUT:-/dev/stdout}"
emit() { printf '%s=%s\n' "$1" "$2" >>"$out"; echo "plan: $1=$2 ($3)" >&2; }
full() { emit run true "$1"; emit rust true "$1"; emit sig true "$1"; emit bench "${2:-false}" "$1"; exit 0; }

# Changed files between two commits; empty output with status 1 = unknown.
changed_files() {
  if [ -n "${CI_PLAN_FILES+x}" ]; then [ -n "$CI_PLAN_FILES" ] || return 1; printf '%s\n' "$CI_PLAN_FILES"; return 0; fi
  [ -n "$1" ] && [ -n "$2" ] || return 1
  local files count
  files="$(gh api "repos/${REPO}/compare/$1...$2" --jq '.files[].filename')" || return 1
  count="$(printf '%s\n' "$files" | grep -c . || true)"
  # The compare API lists at most 300 files: treat a cut-off list as unknown.
  [ "$count" -gt 0 ] && [ "$count" -lt 300 ] || return 1
  printf '%s\n' "$files"
}

# Same acceptance rule as release.yml's ci-gate: an unexpired
# ci-tested-tree-<tree> artifact from a successful ci.yml run of this repository.
tree_tested() {
  if [ -n "${CI_PLAN_TESTED+x}" ]; then [ "$CI_PLAN_TESTED" = true ]; return; fi
  local tree ids id ok
  tree="$(gh api "repos/${REPO}/git/commits/${HEAD_SHA}" --jq '.tree.sha')" || return 1
  ids="$(gh api "repos/${REPO}/actions/artifacts?name=ci-tested-tree-${tree}&per_page=100" \
    --jq '.artifacts[] | select(.expired == false) | .workflow_run.id')" || return 1
  for id in $ids; do
    ok="$(gh api "repos/${REPO}/actions/runs/${id}" --jq \
      'select(.path == ".github/workflows/ci.yml" and .status == "completed" and .conclusion == "success"
        and .head_repository.full_name == env.REPO) | .id' 2>/dev/null || true)"
    if [ -n "$ok" ]; then echo "tree ${tree} was tested by run ${id}" >&2; return 0; fi
  done
  return 1
}

# Files whose change can alter a cache key or the build environment.
env_change='^(\.github/|Cargo\.(toml|lock)$|.*/Cargo\.lock$|.*rust-toolchain|\.cargo/|.*/\.cargo/)'
# Tooling that no Rust crate compiles in (include_str!/build.rs) and no Rust
# job runs. Everything else counts as Rust-relevant.
tooling='^(deploy/.*\.py$|scripts/.*\.py$|scripts/ocsf/|scripts/release-cdn\.sh$|\.claude/)'
sig_paths='^(crates/trapd-sig/|xtask/|deploy/ci/)'

case "${EVENT:-}" in
  schedule|workflow_dispatch) full "${EVENT} run" true ;;
  pull_request)
    if [ "${DRAFT:-false}" = true ]; then
      emit run false "draft pull request"; emit rust false draft; emit sig false draft; emit bench false draft; exit 0
    fi
    files="$(changed_files "${BASE_SHA:-}" "${HEAD_SHA:-}")" || full "diff unknown"
    if printf '%s\n' "$files" | grep -Eq "$env_change"; then full "workflow/toolchain/lockfile changed"; fi
    rust=false; sig=false
    if printf '%s\n' "$files" | grep -Evq "$tooling"; then rust=true; fi
    if printf '%s\n' "$files" | grep -Eq "$sig_paths"; then sig=true; fi
    emit run true "pull request"; emit rust "$rust" "path filter"; emit sig "$sig" "path filter"; emit bench false "pull request"
    ;;
  push)
    if [[ "${BEFORE_SHA:-}" =~ ^0+$ ]] || [ -z "${BEFORE_SHA:-}" ]; then full "new branch"; fi
    files="$(changed_files "${BEFORE_SHA:-}" "${HEAD_SHA:-}")" || full "diff unknown"
    # Keep the main caches fresh: a lockfile or toolchain change runs everything.
    if printf '%s\n' "$files" | grep -Eq "$env_change"; then full "workflow/toolchain/lockfile changed"; fi
    if tree_tested; then
      emit run false "tree already tested"; emit rust false tested; emit sig false tested; emit bench false tested; exit 0
    fi
    full "main push"
    ;;
  *) full "event ${EVENT:-unknown}" ;;
esac
