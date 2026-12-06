#!/bin/bash
# shellcheck disable=SC2015,SC2034,SC1091,SC2329 # test assertions, stubs, TTY read by sourced code
# Unit tests for the share-entry and stale-run logic of trapd-root-ceremony.
# Runs on any Linux host with bash + coreutils; no image or QEMU needed.
#   deploy/ceremony/test/unit-test.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export LC_ALL=C.UTF-8
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# Load the functions only (everything before the command dispatch).
sed '/^case "\${1:-}" in/,$d' "$HERE/../trapd-root-ceremony" >"$T/lib.sh"
set +e; source "$T/lib.sh"; set +e; trap - EXIT INT TERM HUP; trap 'rm -rf "$T"' EXIT
clear_screen() { :; }
bold() { printf '%s\n' "$*"; }
# Same as the script's ask, but the prompt goes to stderr: writing it to
# /dev/fd/3 (a pipe here) would feed it back as input.
ask() { local __v; printf '%s ' "$2" >&2; IFS= read -r __v <"$TTY" || die "keine Eingabe"; printf -v "$1" '%s' "$__v"; }

fails=0
ok() { printf 'ok   %s\n' "$1"; }
nok() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
H=3f2a91c0aa11bb22cc33dd44ee55ff660123456789abcdef0011223344556677
expect_ok() { # expect_ok N INPUT WANT name
  local got
  if got=$(parse_share "$1" "$2" 2>"$T/err") && [ "$got" = "$3" ]; then ok "$4"; else nok "$4 (got '$got' $(cat "$T/err"))"; fi
}
expect_err() { # expect_err N INPUT REGEX name
  if parse_share "$1" "$2" >/dev/null 2>"$T/err"; then nok "$4 (accepted)"
  elif grep -qE "$3" "$T/err"; then ok "$4"; else nok "$4 (msg: $(cat "$T/err"))"; fi
}
G=$(printf '%s' "$H" | sed 's/..../& /g')
expect_ok 2 "$H" "2-$H" "hex only"
expect_ok 2 "$G" "2-$H" "groups with spaces"
expect_ok 2 "$(printf '%s' "$G" | tr a-f A-F)" "2-$H" "upper case"
expect_ok 2 "2-$H" "2-$H" "leading N-"
expect_ok 2 "2/$H" "2-$H" "leading N/ (US layout hyphen key)"
expect_ok 2 "2ß$H" "2-$H" "leading Nß (ß key)"
expect_ok 2 "2 - $G" "2-$H" "leading N - with spaces"
expect_ok 2 "2$H" "2-$H" "leading N without separator"
expect_ok 3 "3$H" "3-$H" "N without separator, share 3"
H3=3${H:1}
expect_ok 3 "$H3" "3-$H3" "hex that starts with N is not stripped"
expect_ok 1 "$H" "1-$H" "share 1"
expect_err 2 "${H:0:63}" 'Du hast 63 Zeichen.*64' "too short: count"
expect_err 2 "${H:0:63}" 'Es fehlen 1 Zeichen' "too short: missing"
expect_err 2 "${H}a" 'Du hast 65 Zeichen' "too long: count"
expect_err 2 "${H:0:10}o${H:11}" 'Ungültige Zeichen: o' "letter o shown"
expect_err 2 "${H:0:10}o${H:11}" 'Gültige Zeichen gezählt: 63 von 64' "invalid char count"
expect_err 2 "${H:0:10}$(printf '\033[A')${H:10}" 'Ungültige Zeichen: \^\[' "escape seq shown visibly"
expect_err 2 "${H:0:10}$(printf '\033[A')${H:10}" 'NumLock' "numlock hint"
expect_err 2 "3-$H" 'Ungültige Zeichen: -' "wrong share number not silently accepted"
expect_err 2 "" 'Du hast 0 Zeichen' "empty"

[ "$(diff_groups "2-$H" "2-$H")" = "" ] && ok "diff none" || nok "diff none"
B=${H:0:5}0${H:6}; B=${B:0:60}ffff
[ "$(diff_groups "2-$H" "2-$B")" = "2 16" ] && ok "diff groups 2 16" || nok "diff groups: $(diff_groups "2-$H" "2-$B")"

out=$(numbered_groups "$H" | sed -E 's/\x1b\[[0-9;]*m//g')
[ "$(printf '%s\n' "$out" | wc -l)" = 4 ] && grep -q ' 1: 3f2a' <<<"$out" && grep -q '16: 6677' <<<"$out" &&
  ! grep -q -- - <<<"$out" && ok "paper display: 16 numbered groups, no hyphen" || nok "paper display: $out"

# read_share loops on bad input, then accepts.
exec 3< <(printf '%s\n' "${H:0:60}" "2ß$G")
TTY=/dev/fd/3
read_share got 2 "Anteil 2:" >"$T/rs" 2>&1
[ "$got" = "2-$H" ] && grep -q 'Es fehlen 4' "$T/rs" && ok "read_share retry" || nok "read_share retry: $got $(cat "$T/rs")"
exec 3< <(printf '%s\n' "x" "4" "3" "$H")
TTY=/dev/fd/3
read_any_share got "Zweiter Anteil" >"$T/rs" 2>&1
[ "$got" = "3-$H" ] && [ "$(grep -c 'nur 1, 2 oder 3' "$T/rs")" = 2 ] && ok "read_any_share" || nok "read_any_share: $got"

# Stale-run cleanup.
LOG="$T/log"; : >"$LOG"
mk() { rm -rf "$T/pub" "$T/shr"; mkdir -p "$T/pub/TRAPD-ROOT/public" "$T/shr/TRAPD-ROOT-SHARE"; echo x >"$T/shr/TRAPD-ROOT-SHARE/share-1.txt"; echo y >"$T/pub/TRAPD-ROOT/root-keys.tar.age"; }
mk; exec 3< <(printf 'JA\n'); TTY=/dev/fd/3
( clear_stale_run "$T/pub/TRAPD-ROOT" "$T/shr/TRAPD-ROOT-SHARE" ) >/dev/null 2>&1
[ ! -e "$T/pub/TRAPD-ROOT" ] && [ ! -e "$T/shr/TRAPD-ROOT-SHARE" ] && ok "stale run deleted after JA" || nok "stale run not deleted"
mk; exec 3< <(printf 'ja\n'); TTY=/dev/fd/3
( clear_stale_run "$T/pub/TRAPD-ROOT" "$T/shr/TRAPD-ROOT-SHARE" ) >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && [ -e "$T/shr/TRAPD-ROOT-SHARE/share-1.txt" ] && ok "no JA: aborts, keeps files" || nok "no JA"
mk; rm -rf "$T/pub/TRAPD-ROOT"; exec 3< <(printf 'JA\n'); TTY=/dev/fd/3
( clear_stale_run "$T/pub/TRAPD-ROOT" "$T/shr/TRAPD-ROOT-SHARE" ) >/dev/null 2>&1
[ ! -e "$T/shr/TRAPD-ROOT-SHARE" ] && ok "only share stick stale" || nok "only share stick stale"
mk; echo '{}' >"$T/pub/TRAPD-ROOT/public/root-set.json"; exec 3< <(printf 'JA\n'); TTY=/dev/fd/3
( clear_stale_run "$T/pub/TRAPD-ROOT" "$T/shr/TRAPD-ROOT-SHARE" ) >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && [ -e "$T/pub/TRAPD-ROOT/public/root-set.json" ] && ok "finished ceremony never deleted" || nok "finished ceremony deleted"
rm -rf "$T/pub" "$T/shr"; mkdir -p "$T/pub" "$T/shr"
( clear_stale_run "$T/pub/TRAPD-ROOT" "$T/shr/TRAPD-ROOT-SHARE" ) </dev/null >/dev/null 2>&1 && ok "clean sticks: no question" || nok "clean sticks"
  awk '/^cmd_generate/,/^}/' "$T/lib.sh" | grep -n 'ROOT_SET" \] || die\|clear_stale_run' | head -2 | awk -F: 'NR==1{a=$1} NR==2{b=$1} END{exit !(a<b)}' && ok "generate checks root-set.json before cleanup" || nok "order in cmd_generate"

# USB-only check: generate refuses a non-USB disk, uebung accepts it.
blkid() { echo /dev/sdb1; }
lsblk() { case "$*" in *PKNAME*) echo sdb ;; *TRAN*) echo "$FAKE_TRAN" ;; esac; }
FAKE_TRAN=sata PRACTICE=0
if ( find_usb_label TRAPD-PUB ) >/dev/null 2>"$T/err"; then nok "generate accepted non-USB disk"
elif grep -q 'nicht auf einem USB' "$T/err"; then ok "generate refuses non-USB disk"; else nok "generate non-USB msg: $(cat "$T/err")"; fi
FAKE_TRAN=usb
[ "$(find_usb_label TRAPD-PUB)" = /dev/sdb1 ] && ok "generate accepts USB disk" || nok "generate USB"
FAKE_TRAN=sata
[ "$( set_practice; find_usb_label TRAPD-PUB 2>/dev/null)" = /dev/sdb1 ] && ok "uebung accepts non-USB disk" || nok "uebung non-USB"
unset -f blkid lsblk
( set_practice; [ "$PUB_DIR" = TRAPD-ROOT-UEBUNG ] && [ "$SHARE_DIR" = TRAPD-ROOT-SHARE-UEBUNG ] && [ "$ROOT_SET" = root-set.UEBUNG.json ] ) &&
  ok "uebung output names" || nok "uebung names"
[ "$PRACTICE" = 0 ] && [ "$PUB_DIR" = TRAPD-ROOT ] && [ "$ROOT_SET" = root-set.json ] && ok "default is real mode" || nok "default mode"
disp=$(sed -n '/^case "\${1:-}" in/,$p' "$HERE/../trapd-root-ceremony")
grep -qx '  generate) cmd_generate ;;' <<<"$disp" && grep -qx '  uebung) set_practice; cmd_generate ;;' <<<"$disp" &&
  [ "$(grep -c set_practice <<<"$disp")" = 1 ] && ok "only uebung enables practice mode" || nok "dispatch"
# Practice stale cleanup only touches *-UEBUNG folders.
( set_practice; mkdir -p "$T/p/TRAPD-ROOT" "$T/p/$PUB_DIR"; exec 3< <(printf 'JA\n'); TTY=/dev/fd/3
  clear_stale_run "$T/p/$PUB_DIR" "$T/p/$SHARE_DIR" ) >/dev/null 2>&1
[ -d "$T/p/TRAPD-ROOT" ] && [ ! -e "$T/p/TRAPD-ROOT-UEBUNG" ] && ok "uebung cleanup leaves real folder alone" || nok "uebung cleanup"

# ssss round trip with the canonical form (if ssss is installed).
if command -v ssss-split >/dev/null; then
  mapfile -t sh < <(printf '%s\n' "$H" | ssss-split -t 2 -n 3 -x -Q -s 256 2>/dev/null)
  a=$(parse_share 2 "$(printf '%s' "${sh[1]#*-}" | sed 's/..../& /g')") b=$(parse_share 3 "3ß${sh[2]#*-}")
  [ "$(combine "$a" "$b")" = "$H" ] && ok "ssss combine from hex-only entry" || nok "ssss combine"
else echo "skip ssss round trip (ssss not installed)"; fi

[ "$fails" -eq 0 ] && echo "ALL UNIT TESTS PASSED" || { echo "$fails FAILED"; exit 1; }
