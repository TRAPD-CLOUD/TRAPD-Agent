#!/bin/bash
# Runs inside the privileged debian:trixie build container (build-image.sh).
#   /in   read-only: deploy/ceremony; /stage read-only: xtask + BUILD-INFO
#   /out  writable: ISO and package manifest
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends live-build debootstrap xorriso \
  squashfs-tools mtools dosfstools grub-efi-amd64-bin grub-pc-bin syslinux \
  syslinux-common isolinux ca-certificates cpio >/dev/null

B=${BUILD_DIR:?}
mkdir -p "$B" && cd "$B"
MIRROR=${MIRROR:-http://deb.debian.org/debian/}

# Kernel command line. toram: the squashfs is copied to RAM and the stick is
# released; live-media=removable-usb: live-boot only probes USB media, never
# internal disks; console=ttyS0 first so the last console (tty0) is
# /dev/console, the serial line is only for the automated test.
APPEND="boot=live components toram live-media=removable-usb nopersistence noswap"
APPEND+=" console=ttyS0,115200n8 console=tty0 quiet"

lb config \
  --mode debian --distribution trixie --system live \
  --archive-areas main --parent-archive-areas main \
  --mirror-bootstrap "$MIRROR" --mirror-chroot "$MIRROR" --mirror-binary "$MIRROR" \
  --security true --updates true \
  --apt-recommends false --apt-indices false --cache false \
  --debian-installer none --binary-images iso-hybrid \
  --bootloaders "syslinux,grub-efi" --uefi-secure-boot enable \
  --firmware-binary false --firmware-chroot false --memtest none \
  --linux-flavours amd64 --linux-packages linux-image \
  --chroot-squashfs-compression-type xz \
  --iso-volume TRAPD-ROOT --iso-application "TRAPD root ceremony" \
  --iso-publisher "TRAPD" --source false --zsync false \
  --bootappend-live "$APPEND" --bootappend-live-failsafe none \
  >/dev/null

cp /in/live/packages.list.chroot config/package-lists/trapd.list.chroot
cp /in/live/hooks/*.hook.chroot config/hooks/normal/
cp -a /in/live/includes/. config/includes.chroot/
install -D -m 0755 /in/trapd-root-ceremony config/includes.chroot/usr/local/sbin/trapd-root-ceremony
install -D -m 0755 /stage/xtask config/includes.chroot/usr/local/bin/xtask
install -D -m 0644 /stage/BUILD-INFO config/includes.chroot/usr/local/share/trapd-ceremony/BUILD-INFO

# GRUB: our own copy of the default templates with a 5 s timeout and no beep.
mkdir -p config/bootloaders
cp -a /usr/share/live/build/bootloaders/grub-pc config/bootloaders/grub-pc
sed -i -e 's/^set default=0/set default=0\nset timeout=5/' -e '/^insmod play/d' -e '/^play /d' \
  config/bootloaders/grub-pc/config.cfg
cp -a /usr/share/live/build/bootloaders/syslinux_common config/bootloaders/ 2>/dev/null || true

lb build 2>&1 | tail -n 40
ISO=$(ls "$B"/*.iso)
cp "$ISO" /out/image.iso
cp "$B"/*.packages /out/image.packages
# Secure Boot chain on the ISO: Debian's Microsoft-signed shim as the removable-media loader.
xorriso -osirrox on -indev "$ISO" -extract /EFI/boot /tmp/efiboot >/dev/null 2>&1
ls -l /tmp/efiboot
cmp /tmp/efiboot/bootx64.efi /usr/lib/shim/shimx64.efi.signed 2>/dev/null && echo "bootx64.efi == shimx64.efi.signed" ||
  echo "note: bootx64.efi differs from builder shim (checked in chroot version)"
# Prove the offline properties on the built artifact, not only in the config.
if unsquashfs -l "$B"/binary/live/filesystem.squashfs |
  grep -E '/kernel/drivers/net/|/net/wireless/|/net/bluetooth/|NetworkManager|/sbin/ifup$|wpa_supplicant|dhclient'; then
  echo "network component found in squashfs" >&2
  exit 1
fi
echo "squashfs: no network drivers or tools"
