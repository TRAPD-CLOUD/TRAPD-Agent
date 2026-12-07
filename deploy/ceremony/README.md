# Root ceremony live image

Offline, Secure-Boot-capable live image for the procedure in
[`../ROOT-CEREMONY.md`](../ROOT-CEREMONY.md).

| File | Purpose |
|------|---------|
| `build-image.sh` | Builds the ISO: xtask in a pinned Rust container, then live-build in a pinned Debian 13 container |
| `live/lb-build.sh` | live-build configuration (runs inside the build container) |
| `live/packages.list.chroot` | Packages in the image |
| `live/hooks/0100-trapd-offline.hook.chroot` | Removes network software and network/radio/DMA-bus drivers, masks swap, rebuilds the initramfs |
| `live/includes/` | Root autologin, German keymap, module blocklist, rfkill unit, login banner |
| `trapd-root-ceremony` | The ceremony script (`generate`, `sign-delegation`) |
| `test/qemu-test.sh` | End-to-end test in QEMU + OVMF with Secure Boot and Microsoft keys |
| `test/unit-test.sh` | Share entry, error messages and stale-run cleanup of the script, without an image |

## Build

Needs Docker with privileged containers and network on the build host, ~6 GB
free disk while building (the work directory is removed afterwards).

```sh
deploy/ceremony/build-image.sh OUT_DIR [XTASK_COMMIT]
deploy/ceremony/test/qemu-test.sh OUT_DIR/<id>.iso OUT_DIR/<id>.xtask OUT_DIR/<id>.test-evidence.txt
```

Outputs `<id>.iso`, `<id>.iso.sha256`, `<id>.BUILD-INFO` (source commits,
xtask sha256, builder image digests), `<id>.packages` (every Debian package
version in the image) and `<id>.xtask` (the same xtask binary).

The xtask binary is built from `XTASK_COMMIT` (default pinned in
`build-image.sh`) via `git archive`, so uncommitted changes never reach it. Its
sha256 is written to `BUILD-INFO` inside the image, and the ceremony script
refuses to run if the binary does not match.

**Reproducibility.** Source commit, builder image digests, Rust toolchain and
`Cargo.lock` are pinned; Debian packages come from `deb.debian.org` at build
time and are recorded in `<id>.packages`. The ISO is therefore not bit-for-bit
reproducible. To rebuild against a fixed archive state set
`MIRROR=http://snapshot.debian.org/archive/debian/<YYYYMMDDTHHMMSSZ>/`
(slower). What matters for the ceremony is that the image used is the image
whose sha256 was checked before writing the stick.

## Secure Boot

The image boots through Debian's signed chain: `shimx64.efi` (signed by the
Microsoft UEFI CA 2011) → `grubx64.efi` (Debian) → `vmlinuz` (Debian), set up by
live-build's `--uefi-secure-boot enable`. Nothing in the boot path is built or
signed by us, so Secure Boot stays on. The kernel runs in lockdown
(`integrity`) and only loads Debian-signed modules.

Some PCs only trust the "Microsoft UEFI CA 2023" for third-party loaders. If
the firmware refuses the stick with a Secure Boot violation, the PC needs the
2011 third-party CA enabled (often "Allow Microsoft 3rd party UEFI CA") or a
newer Debian shim; do not switch Secure Boot off for the ceremony.

## Offline properties

* No network driver: `drivers/net`, wireless, Bluetooth, NFC, FireWire,
  Thunderbolt and rfkill modules are deleted from the squashfs and the
  initramfs; the build fails if network drivers or tools remain. A modprobe
  blocklist is a second barrier.
* No network software: no ifupdown, NetworkManager, wpa_supplicant, DHCP
  client, SSH; systemd-networkd/resolved/timesyncd are masked.
* The ceremony script refuses to start if any interface other than `lo` exists.
* `live-media=removable-usb`: live-boot only looks at USB media, never at the
  internal disk. `toram` copies the system into RAM. No fstab, no automounter,
  swap masked. The script mounts only partitions with the labels `TRAPD-PUB`
  and `TRAPD-SHARE`, only if they sit on a USB disk, and refuses otherwise.
* Stick 1 is writable and returns to the online PC; Secure Boot does not
  cover the squashfs/initrd. Rewrite it from the hash-checked ISO before
  every session that touches shares (see `ROOT-CEREMONY.md`).
* Secrets live in a private tmpfs that is shredded and unmounted at the end;
  power off clears RAM.

Residual risk: the PC's firmware, its Intel ME/AMD PSP and anything that
survives in it are outside what a live image can control. See
`ROOT-CEREMONY.md`.

## Serial console

The kernel command line contains `console=ttyS0` so `test/qemu-test.sh` can
drive the image. On a PC without a connected serial cable this has no effect.
