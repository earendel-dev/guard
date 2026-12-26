#!/usr/bin/env bash
# Build an offline Ubuntu LTS live image without writing any physical device.
set -euo pipefail
umask 077
repo="$(cd "$(dirname "$0")/../.." && pwd)"
build="${GUARD_LIVE_WORK:-/var/tmp/guard-live-alpha}"
desktop_build="${GUARD_LIVE_DESKTOP_BUILD:-$repo/work/linux}"
case "$build" in /var/tmp/guard-live-*) ;; *) echo 'Use a dedicated /var/tmp/guard-live-* build root' >&2; exit 1;; esac
test "$(id -u)" = 0 || { echo 'Root is needed for isolated debootstrap/chroot construction'; exit 1; }
test -f "$desktop_build/guard" && test -f "$desktop_build/guard-cli" || { echo 'Build the Linux desktop and CLI first'; exit 1; }
mkdir -p "$build/rootfs" "$build/iso/casper" "$build/iso/boot/grub"
rootfs="$build/rootfs"
for legacy in etc/pressguard/live-session etc/lightdm/lightdm.conf.d/20-pressguard.conf etc/xdg/autostart/pressguard.desktop; do
  if test -e "$rootfs/$legacy" || test -L "$rootfs/$legacy"; then
    echo "Legacy Live configuration found at $legacy. Use a clean Guard build root." >&2
    exit 1
  fi
done
if ! test -f "$rootfs/etc/debian_version"; then
  debootstrap --arch=amd64 --variant=minbase noble "$rootfs" https://archive.ubuntu.com/ubuntu > "$build/debootstrap.log" 2>&1
fi
cat > "$rootfs/etc/apt/sources.list" <<'EOF'
deb https://archive.ubuntu.com/ubuntu noble main universe restricted
deb https://archive.ubuntu.com/ubuntu noble-updates main universe restricted
deb https://security.ubuntu.com/ubuntu noble-security main universe restricted
EOF
cp /etc/resolv.conf "$rootfs/etc/resolv.conf"
cat > "$rootfs/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod 755 "$rootfs/usr/sbin/policy-rc.d"
python3 "$repo/packaging/live/configure-privacy.py" "$rootfs"
mountpoint -q "$rootfs/proc" || mount -t proc proc "$rootfs/proc"
if ! mountpoint -q "$rootfs/sys"; then mount --rbind /sys "$rootfs/sys"; mount --make-rslave "$rootfs/sys"; fi
if ! mountpoint -q "$rootfs/dev"; then mount --rbind /dev "$rootfs/dev"; mount --make-rslave "$rootfs/dev"; fi
trap 'umount -R "$rootfs/proc" "$rootfs/sys" "$rootfs/dev" 2>/dev/null || true' EXIT
chroot "$rootfs" /bin/bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y --no-install-recommends linux-firmware-minimal linux-image-generic initramfs-tools casper systemd-sysv dbus-x11 xserver-xorg lightdm xfce4 xfce4-terminal at-spi2-core python3 adb yara clamav bubblewrap fuse3 util-linux libwebkit2gtk-4.1-0 ca-certificates locales fonts-dejavu-core fonts-noto-core usbutils cryptsetup usbmuxd libimobiledevice-utils mtp-tools; apt-get clean' > "$build/packages.log" 2>&1
chroot "$rootfs" update-initramfs -u -k all > "$build/privacy-initramfs.log" 2>&1
install -d "$rootfs/opt/guard/modules" "$rootfs/opt/guard/knowledge" "$rootfs/etc/xdg/autostart"
install -m755 "$desktop_build/guard" "$rootfs/opt/guard/guard"
install -m755 "$desktop_build/guard-cli" "$rootfs/opt/guard/guard-cli"
cp -a "$repo/modules/." "$rootfs/opt/guard/modules/"
cp -a "$repo/knowledge/." "$rootfs/opt/guard/knowledge/"
install -m755 "$repo/packaging/linux/guard-launch" "$rootfs/usr/local/bin/guard"
install -m644 "$repo/packaging/linux/guard.desktop" "$rootfs/etc/xdg/autostart/guard.desktop"
# Do not mount internal storage or run update downloads automatically.
mkdir -p "$rootfs/etc/systemd/system" "$rootfs/etc/lightdm/lightdm.conf.d" "$rootfs/etc/udev/rules.d"
ln -sfn /dev/null "$rootfs/etc/systemd/system/udisks2.service"
ln -sfn /dev/null "$rootfs/etc/systemd/system/clamav-freshclam.service"
ln -sfn /dev/null "$rootfs/etc/systemd/system/apt-daily.timer"
ln -sfn /dev/null "$rootfs/etc/systemd/system/apt-daily-upgrade.timer"
printf '[Seat:*]\nautologin-user=guard\nautologin-user-timeout=0\nuser-session=xfce\n' > "$rootfs/etc/lightdm/lightdm.conf.d/20-guard.conf"
printf 'KERNEL=="sd*|nvme*|mmcblk*", ENV{UDISKS_IGNORE}="1"\n' > "$rootfs/etc/udev/rules.d/99-guard-no-automount.rules"
printf 'guard-live\n' > "$rootfs/etc/hostname"
printf 'en_US.UTF-8 UTF-8\nru_RU.UTF-8 UTF-8\nzh_CN.UTF-8 UTF-8\nfa_IR.UTF-8 UTF-8\n' > "$rootfs/etc/locale.gen"
chroot "$rootfs" locale-gen > "$build/locales.log" 2>&1
chroot "$rootfs" passwd -l root >/dev/null
cp "$(find "$rootfs/boot" -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)" "$build/iso/casper/vmlinuz"
cp "$(find "$rootfs/boot" -maxdepth 1 -name 'initrd.img-*' | sort -V | tail -1)" "$build/iso/casper/initrd"
chroot "$rootfs" dpkg-query -W --showformat='${db:Status-Status}\t${Package}\t${Version}\n' |
  awk '$1 == "installed" { print $2, $3 }' > "$build/iso/casper/filesystem.manifest"
test -s "$build/iso/casper/filesystem.manifest"
umount -R "$rootfs/proc" "$rootfs/sys" "$rootfs/dev"
trap - EXIT
python3 "$repo/packaging/live/configure-privacy.py" "$rootfs"
test ! -e "$build/iso/casper/filesystem.squashfs" || { echo 'Existing squashfs preserved; use a new build root'; exit 1; }
chmod 755 "$rootfs"
mksquashfs "$rootfs" "$build/iso/casper/filesystem.squashfs" -root-mode 755 -comp zstd -Xcompression-level 8 -noappend -processors 2 > "$build/squashfs.log" 2>&1
install -m644 "$repo/packaging/live/grub.cfg" "$build/iso/boot/grub/grub.cfg"
grub-mkrescue -o "$build/guard-live-alpha.iso" "$build/iso" > "$build/iso-build.log" 2>&1
sha256sum "$build/guard-live-alpha.iso" > "$build/SHA256SUMS"
if test -n "${GUARD_LIVE_BUILD_RECEIPT:-}"; then
  read -r iso_sha _ < "$build/SHA256SUMS"
  python3 "$repo/tools/live_inventory.py" --iso "$build/guard-live-alpha.iso" \
    --sha256 "$iso_sha" --build-receipt "$GUARD_LIVE_BUILD_RECEIPT" --output "$build/inventory"
fi
echo "Created $build/guard-live-alpha.iso; Secure Boot and physical USB boot require separate validation."
