#!/usr/bin/env bash
# Fail if a shipped Linux ELF needs a glibc symbol version above the floor or
# a shared library outside glibc/libgcc (for example libssl, whose soname
# differs between distributions). Usage: scripts/check-glibc-floor.sh <elf>...
set -euo pipefail

FLOOR="${GLIBC_FLOOR:-2.28}"
# glibc and the GCC runtime are present on every supported distribution.
ALLOWED_NEEDED='^(libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libpthread\.so\.0|libdl\.so\.2|librt\.so\.1|libutil\.so\.1|ld-linux-x86-64\.so\.2)$'

status=0
for elf in "$@"; do
    max="$(objdump -T "$elf" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n1)"
    needed="$(readelf -dW "$elf" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
    echo "$elf: highest GLIBC_${max:-none}; NEEDED: $(echo $needed)"
    if [ -n "$max" ] && [ "$(printf '%s\n%s\n' "$FLOOR" "$max" | sort -V | tail -n1)" != "$FLOOR" ]; then
        echo "::error::$elf needs GLIBC_$max, above the GLIBC_$FLOOR floor"
        objdump -T "$elf" | sed -n 's/.*(GLIBC_\([0-9.]*\)) *\(.*\)/\1 \2/p' | while read -r v sym; do
            [ "$(printf '%s\n%s\n' "$FLOOR" "$v" | sort -V | tail -n1)" = "$FLOOR" ] || echo "  GLIBC_$v $sym"
        done
        status=1
    fi
    while read -r lib; do
        [ -z "$lib" ] && continue
        if ! [[ "$lib" =~ $ALLOWED_NEEDED ]]; then
            echo "::error::$elf links $lib, which is not part of glibc/libgcc"
            status=1
        fi
    done <<< "$needed"
done
exit $status
