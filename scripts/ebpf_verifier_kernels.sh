#!/usr/bin/env bash
# Load every eBPF program through the verifier of older kernels.
#
# The CI runner's own kernel is recent and accepts constructs that older
# distribution kernels reject (for example uninitialised stack reads on 5.15,
# issue #217). This boots each kernel of scripts/ebpf-verifier-kernels.txt
# (Debian or RPM package, pinned by sha256) in QEMU (TCG, no KVM needed) inside
# an Ubuntu container and runs `ebpf_verifier_check` against the object.
# Nothing is attached.
#
# A passing verifier does not prove the fixed struct offsets the programs read
# (no CO-RE) are right for that kernel; it only proves the programs load.
#
# Usage: scripts/ebpf_verifier_kernels.sh <ebpf-object> <ebpf_verifier_check-binary>
# The checker must be statically linked (RUSTFLAGS="-C target-feature=+crt-static"
# with an explicit --target) against a baseline x86-64 libc: QEMU 6.2 TCG has no
# AVX, so a libc.a built for newer CPUs dies in the guest. CI builds it in
# rust:*-bookworm for that reason.
# Needs docker. Exit code is non-zero when any kernel rejects any program.
set -euo pipefail

obj="$(realpath "$1")"
checker="$(realpath "$2")"
if ! ldd "$checker" 2>&1 | grep -q 'statically linked'; then
    echo "::error::${checker} must be statically linked (see usage)" >&2
    exit 2
fi
list="${EBPF_KERNEL_LIST:-$(dirname "$0")/ebpf-verifier-kernels.txt}"
# Optional: only the labels in EBPF_TEST_KERNELS (space-separated).
read -ra ONLY <<< "${EBPF_TEST_KERNELS:-}"
cache="${EBPF_KERNEL_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/trapd-ebpf-kernels}"
mkdir -p "$cache"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/in/pkgs"
cp "$obj" "$work/in/obj"
cp "$checker" "$work/in/ebpf_verifier_check"

labels=()
while read -r label sha url; do
    [[ -z "$label" || "$label" == \#* ]] && continue
    if [ "${#ONLY[@]}" -gt 0 ] && [[ " ${ONLY[*]} " != *" $label "* ]]; then continue; fi
    file="$cache/${url##*/}"
    if ! echo "$sha  $file" | sha256sum -c --status 2>/dev/null; then
        curl -fsSL --retry 3 -o "$file.part" "$url"
        echo "$sha  $file.part" | sha256sum -c --quiet || { echo "::error::sha256 mismatch for $url"; exit 2; }
        mv "$file.part" "$file"
    fi
    ln "$file" "$work/in/pkgs/$label.${url##*.}" 2>/dev/null || cp "$file" "$work/in/pkgs/$label.${url##*.}"
    labels+=("$label")
done < "$list"
[ "${#labels[@]}" -gt 0 ] || { echo "::error::no kernel selected"; exit 2; }

cat > "$work/in/guest.sh" <<'GUEST'
#!/bin/bash
set -euo pipefail
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
    qemu-system-x86 busybox-static cpio rpm2cpio >/dev/null

R=/tmp/root
mkdir -p $R/{bin,proc,sys,dev}
cp /bin/busybox $R/bin/
for a in sh mount poweroff cat; do ln -s busybox "$R/bin/$a"; done
cp /in/ebpf_verifier_check /in/obj $R/bin/
cat > $R/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null
echo "KERNEL $(cat /proc/sys/kernel/osrelease)"
/bin/ebpf_verifier_check /bin/obj
echo "CHECK_EXIT $?"
poweroff -f
INIT
chmod +x $R/init
(cd $R && find . | cpio -o -H newc 2>/dev/null) | gzip > /tmp/initrd.gz

status=0
summary=()
for pkg in /in/pkgs/*; do
    label="$(basename "${pkg%.*}")"
    k="/tmp/k-$label"; mkdir -p "$k"
    case "$pkg" in
        *.deb) dpkg-deb -x "$pkg" "$k" ;;
        *.rpm) (cd "$k" && rpm2cpio "$pkg" | cpio -idm --quiet) ;;
    esac
    vmlinuz="$(find "$k" -type f -name 'vmlinuz*' ! -name '*.hmac' | head -n1)"
    echo "::group::verifier on $label ($vmlinuz)"
    # `-cpu max`: expose every feature TCG emulates, not the minimal qemu64 set.
    timeout 1200 qemu-system-x86_64 -cpu max -m 1024 -nographic -no-reboot \
        -kernel "$vmlinuz" -initrd /tmp/initrd.gz \
        -append "console=ttyS0 panic=-1 quiet loglevel=3" 2>&1 | tr -d '\r' | tee /tmp/console || true
    echo "::endgroup::"
    # A guest that does not boot, or a checker that fails on the object,
    # prints no summary line; that must not abort the loop (pipefail).
    result="$(grep -a -o 'loaded [0-9]*, failed [0-9]*' /tmp/console | tail -n1 || true)"
    exit_line="$(grep -a -o 'CHECK_EXIT [0-9]*' /tmp/console | tail -n1 || true)"
    if grep -aq '^CHECK_EXIT 0$' /tmp/console; then
        summary+=("ok    $label: $result")
    else
        summary+=("FAIL  $label: ${result:-no result} (${exit_line:-no CHECK_EXIT})")
        grep -a '^FAIL ' /tmp/console | sed "s/^/::error::$label: /" | cut -c1-400 || true
        status=1
    fi
    rm -rf "$k"
done
echo "== eBPF verifier summary =="
printf '%s\n' "${summary[@]}"
exit $status
GUEST
chmod +x "$work/in/guest.sh"

docker run --rm -v "$work/in:/in:ro" ubuntu:22.04 /in/guest.sh
