#!/usr/bin/env bash
# Run the ignored agent tests of one lane of scripts/ignored-tests.txt.
#
#   native_linux_privileged.sh LANE [TEST_BINARY]
#
# LANE: ebpf, mount-namespace, network-namespace or live-host. Needs root
# (through sudo) and, except for the last two, the eBPF object from
# `cargo xtask build-ebpf --release`; TRAPD_EBPF_PATH overrides its place.
# Use a disposable machine: the tests start and kill processes, and the eBPF
# programs watch the whole host. Without TEST_BINARY it is built.
#
# Each test runs in a process of its own. A test that is not in the binary is
# a failure, not a pass.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
lane=${1:?usage: $0 LANE [TEST_BINARY]}
binary=${2:-}
ebpf=${TRAPD_EBPF_PATH:-$root/target/bpfel-unknown-none/release/trapd-agent-exec}

if [[ -z "$binary" ]]; then
  binary=$(cd "$root" && cargo test --locked -p trapd-agent --bin trapd-agent --no-run --message-format=json | python3 -c '
import json,sys
for line in sys.stdin:
    message=json.loads(line)
    if message.get("reason")=="compiler-artifact" and message.get("profile",{}).get("test") and message.get("executable"):
        print(message["executable"])
')
fi
[[ -x "$binary" ]] || { echo "no test binary: $binary" >&2; exit 2; }
binary=$(realpath "$binary")

pass=("TRAPD_EBPF_PATH=$ebpf" "TRAPD_TEST_USER=${TRAPD_TEST_USER:-$(id -un)}" "PATH=$PATH")
case "$lane" in
  ebpf)
    # In a scope of its own: a CI runner is a system service, and the agent
    # never stops a process of one by itself, so no attack would be stopped.
    run=(sudo env "${pass[@]}" systemd-run --quiet --scope --slice=user.slice) ;;
  mount-namespace)
    # As the installed service: a mount namespace apart from PID 1's.
    run=(sudo systemd-run --quiet --pipe --wait -p ProtectSystem=strict
         -E "TRAPD_EBPF_PATH=$ebpf") ;;
  network-namespace)
    run=(sudo unshare -n) ;;
  live-host)
    run=(sudo env "${pass[@]}") ;;
  *)
    echo "unknown lane: $lane" >&2; exit 2 ;;
esac
if [[ "$lane" == ebpf || "$lane" == mount-namespace ]]; then
  [[ -f "$ebpf" ]] || { echo "no eBPF object: $ebpf" >&2; exit 2; }
fi

mapfile -t tests < <(awk -v lane="$lane" '$1 == lane { sub(/.*::/, "", $2); print $2 }' \
  "$root/scripts/ignored-tests.txt")
[[ ${#tests[@]} -gt 0 ]] || { echo "no tests in lane $lane" >&2; exit 2; }
all=$("$binary" --list --ignored 2>/dev/null | sed -n 's/: test$//p')

failed=()
for test in "${tests[@]}"; do
  echo "=== $test"
  path=$(grep -E "(^|::)$test\$" <<<"$all" || true)
  if [[ -z "$path" || "$path" == *$'\n'* ]]; then
    echo "not exactly one such test in the binary: '$path'"
    failed+=("$test")
  elif ! timeout --foreground 900 "${run[@]}" "$binary" --exact "$path" --ignored --nocapture --test-threads 1; then
    failed+=("$test")
  fi
done
echo
echo "$lane: $((${#tests[@]} - ${#failed[@]})) of ${#tests[@]} passed"
[[ ${#failed[@]} -eq 0 ]] || { printf 'FAILED %s\n' "${failed[@]}"; exit 1; }
