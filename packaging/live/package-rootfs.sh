#!/usr/bin/env bash
# Repackage a reviewed root filesystem without repeating acquisition or changing devices.
set -euo pipefail
build="${1:?dedicated build directory required}"
case "$build" in /var/tmp/guard-live-*) ;; *) exit 1;; esac
repo="$(cd "$(dirname "$0")/../.." && pwd)"
rootfs="$build/rootfs"
test -f "$rootfs/etc/debian_version"
test -f "$repo/work/linux/guard"
test ! -d "$rootfs/proc/1" || { echo 'Unmount build chroot proc before packaging'; exit 1; }
python3 "$repo/packaging/live/configure-privacy.py" "$rootfs"
chroot "$rootfs" update-initramfs -u -k all > "$build/privacy-initramfs.log" 2>&1
cp "$(find "$rootfs/boot" -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)" "$build/iso/casper/vmlinuz"
cp "$(find "$rootfs/boot" -maxdepth 1 -name 'initrd.img-*' | sort -V | tail -1)" "$build/iso/casper/initrd"
install -m755 "$repo/work/linux/guard" "$rootfs/opt/guard/guard"
install -m755 "$repo/work/linux/guard-cli" "$rootfs/opt/guard/guard-cli"
cp -R "$repo/modules/." "$rootfs/opt/guard/modules/"
cp -R "$repo/knowledge/." "$rootfs/opt/guard/knowledge/"
install -m755 "$repo/packaging/linux/guard-launch" "$rootfs/usr/local/bin/guard"
install -d "$rootfs/usr/share/doc/guard"
install -m644 "$repo/LICENSE" "$rootfs/usr/share/doc/guard/copyright"
if test -f "$repo/work/build-metadata/THIRD_PARTY_NOTICES.txt"; then install -m644 "$repo/work/build-metadata/THIRD_PARTY_NOTICES.txt" "$rootfs/usr/share/doc/guard/THIRD_PARTY_NOTICES"; fi
find "$rootfs/opt/guard/modules" -type f -name '*.pyc' -delete
chroot "$rootfs" dpkg-query -W --showformat='${Package} ${Version}\n' > "$build/iso/casper/filesystem.manifest"
chmod 755 "$rootfs"
if test -f "$build/iso/casper/filesystem.squashfs"; then
  mv "$build/iso/casper/filesystem.squashfs" "$build/filesystem.previous-$(date +%s).squashfs"
fi
mksquashfs "$rootfs" "$build/iso/casper/filesystem.squashfs" -root-mode 755 -comp zstd -Xcompression-level 8 -noappend -processors 2 > "$build/squashfs-final.log" 2>&1
unsquashfs -ll "$build/iso/casper/filesystem.squashfs" | head -2 || true
install -m644 "$repo/packaging/live/grub.cfg" "$build/iso/boot/grub/grub.cfg"
mkdir -p "$build/iso/.disk"
printf 'guard private development alpha\n' > "$build/iso/.disk/info"
grub-mkrescue -o "$build/guard-live-alpha.iso" "$build/iso" > "$build/iso-build-final.log" 2>&1
sha256sum "$build/guard-live-alpha.iso" > "$build/SHA256SUMS"
echo 'Repackaged Live ISO; inspect build log and boot-test before acceptance.'
