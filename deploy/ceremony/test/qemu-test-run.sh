#!/bin/bash
# Inside the test container (see qemu-test.sh). /in: image.iso, xtask. /w: work.
set -euo pipefail
cd /w
XT=/in/xtask
EVID=/w/evidence.txt
: >"$EVID"
ev() { printf '%s\n' "$*" | tee -a "$EVID"; }

# OVMF with Secure Boot enforced and the Microsoft UEFI CA enrolled (Debian ovmf).
CODE=/usr/share/OVMF/OVMF_CODE_4M.ms.fd
VARS=/usr/share/OVMF/OVMF_VARS_4M.ms.fd
[ -f "$CODE" ] || CODE=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
ev "ovmf code=$(basename "$CODE") sha256=$(sha256sum "$CODE" | cut -c1-16) vars=$(basename "$VARS")"
ev "image sha256=$(sha256sum /in/image.iso | cut -d' ' -f1)"

# fat_disk FILE SIZE_MB LABEL: MBR + one FAT32 partition at 1 MiB (like Rufus).
fat_disk() {
  truncate -s "${2}M" "$1"
  echo 'start=2048, type=c, bootable' | sfdisk -q "$1"
  mkfs.fat -F 32 -n "$3" --offset 2048 "$1" $(((${2} - 1) * 1024)) >/dev/null
}
mput() { mcopy -o -s -i "$1@@1M" "${@:2}"; }

# Stick 1 as Rufus "ISO mode" writes it: ISO content copied onto FAT32.
fat_disk pub.img 1200 TRAPD-PUB
mkdir iso && xorriso -osirrox on -indev /in/image.iso -extract / iso 2>/dev/null
chmod -R u+w iso
# shellcheck disable=SC2046
(cd iso && mput ../pub.img $(ls -A) ::/)
fat_disk share.img 128 TRAPD-SHARE
fat_disk internal.img 128 INTERNAL   # internal SATA disk: must never be mounted

qemu() { # qemu VARSFILE usb-disks... ; extra internal disk via $INTERNAL
  local vars=$1; shift
  # shellcheck disable=SC2054
  local a=(qemu-system-x86_64 -machine q35,smm=on -accel tcg,thread=multi -cpu max -smp 4 -m 3072
    -global driver=cfi.pflash01,property=secure,value=on
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE"
    -drive "if=pflash,format=raw,unit=1,file=$vars"
    -display none -serial stdio -monitor none -no-reboot
    -netdev user,id=n1,restrict=on -device e1000,netdev=n1
    -netdev user,id=n2,restrict=on -device virtio-net-pci,netdev=n2
    -device qemu-xhci,id=xhci
    -drive "if=none,id=int,format=raw,file=${INTERNAL:-internal.img}" -device ide-hd,drive=int,bus=ide.0)
  local i=0 d
  for d in "$@"; do
    local boot=""
    [ "$i" = 0 ] && boot=",bootindex=0"   # stick 1 boots
    local ro=""
    [[ "$d" == *.iso ]] && ro=",readonly=on"
    a+=(-drive "if=none,id=u$i,format=raw,file=$d$ro" -device "usb-storage,bus=xhci.0,drive=u$i,removable=on$boot")
    i=$((i + 1))
  done
  printf '%s\n' "${a[@]}"
}
boot() { # boot MODE usb-disks...
  local mode=$1; shift
  cp "$VARS" "vars-$mode.fd"
  mapfile -t args < <(qemu "vars-$mode.fd" "$@")
  expect -f /t/drive.exp "$mode" /w/shares -- "${args[@]}" 2>&1 | tee "serial-$mode.log" | tr -d '\r' | sed -E 's/\x1b\[[0-9;?]*[A-Za-z]//g' | grep -aE '^(EVID|### )' | tee -a "$EVID"
  grep -q "### TEST PASS $mode" "serial-$mode.log" || { ev "FAIL: $mode (see serial log)"; tail -n 60 "serial-$mode.log"; exit 1; }
}

ev "== 1. generate (Rufus ISO-mode stick + share stick, two NICs, internal SATA disk)"
boot generate pub.img share.img
KID=$(grep -a 'EVID KEYID=' serial-generate.log | tr -d '\r' | sed 's/.*KEYID=//')

ev "== 2. host: check output, build a delegation request"
mkdir -p out && mcopy -s -i pub.img@@1M ::/TRAPD-ROOT out/
mcopy -s -i share.img@@1M ::/TRAPD-ROOT-SHARE out/
find out | sort | sed 's/^/  /' | tee -a "$EVID"
(cd out/TRAPD-ROOT/public && sha256sum -c SHA256SUMS) | tee -a "$EVID"
ev "root-set.json: $(tr -d '\n ' <out/TRAPD-ROOT/public/root-set.json | cut -c1-120)..."
grep -q "\"$KID\"" out/TRAPD-ROOT/public/root-set.json && ev "key id $KID present in root-set.json"
cmp out/TRAPD-ROOT/root-keys.tar.age out/TRAPD-ROOT-SHARE/root-keys.tar.age && ev "archive copies identical"
if grep -rlaE 'PRIVATE KEY|^[23]-[0-9a-f]{64}' out/TRAPD-ROOT; then ev "FAIL: secret on stick 1"; exit 1; fi
ev "stick 1: no private key, no paper share"
"$XT" release-keygen-v2 --secret-out release.secret.json >release.pub.json
"$XT" delegation-request --root-set out/TRAPD-ROOT/public/root-set.json --root-key-id "$KID" \
  --release-pub release.pub.json --epoch 1 --days 30 --out req | tee req.out
sed -n 's/^signing-input sha256 = //p' req.out >/w/shares.si
mmd -i pub.img@@1M ::/TRAPD-ROOT/req
mput pub.img req/protected.json req/signing-input.bin ::/TRAPD-ROOT/req/

ev "== 3. sign-delegation (share 1 from stick 2 + paper share 3)"
boot sign pub.img share.img
mcopy -s -i pub.img@@1M ::/TRAPD-ROOT/out signed
"$XT" delegation-assemble --root-set out/TRAPD-ROOT/public/root-set.json --protected req/protected.json \
  --slh-sig signed/slh.sig --ed25519-sig signed/ed.sig >delegation.json
ev "host delegation-assemble: OK ($(wc -c <delegation.json) bytes)"
cmp -s delegation.json signed/delegation.json && ev "offline delegation.json identical to host assembly"
head -c 1048576 /dev/urandom >trapd-agent-test
RELEASE_SIGNING_KEY_V2=$(cat release.secret.json) "$XT" sign-release --v2 --delegation delegation.json \
  --version 0.0.1 --os linux --arch x86_64 --tag v0.0.1 --asset-name trapd-agent-test \
  --file trapd-agent-test >bundle.json
"$XT" verify-release --root-set out/TRAPD-ROOT/public/root-set.json --bundle bundle.json \
  --delegation delegation.json --artifact trapd-agent-test >verify.json
ev "verify-release (root -> delegation -> release bundle): OK, root_key_id=$(grep -o '"root_key_id": *"[^"]*"' verify.json)"

ev "== 4. host: every 2-of-3 pair reconstructs the passphrase and opens the archive"
S1=$(tr -d '\r\n' <out/TRAPD-ROOT-SHARE/share-1.txt)
S2=$(sed -n 1p shares) S3=$(sed -n 2p shares)
for pair in "$S1 $S2" "$S1 $S3" "$S2 $S3"; do
  # shellcheck disable=SC2086 # intentional split of "a b"
  set -- $pair
  P=$(printf '%s\n%s\n' "$1" "$2" | ssss-combine -t 2 -x -Q 2>&1 >/dev/null)
  printf '%s\n' "$P" | script -qec "age -d -o check.tar out/TRAPD-ROOT/root-keys.tar.age" /dev/null >/dev/null
  tar -tf check.tar | tr '\n' ' ' | sed "s/^/  pair ${1%%-*}+${2%%-*}: /" | tee -a "$EVID"; echo | tee -a "$EVID"
  shred -u check.tar
done
P="" S1="" S2="" S3=""

ev "== 5. negative: dd-mode stick (raw ISO) + internal SATA disk labelled TRAPD-PUB"
fat_disk fake-internal.img 128 TRAPD-PUB
INTERNAL=fake-internal.img boot negative /in/image.iso
ev "ALL TESTS PASSED"
