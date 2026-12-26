#!/usr/bin/env bash
# Assemble a development Debian package without installing it on the build host.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
if [[ $# != 2 ]]; then
  echo 'Usage: build-deb.sh CLEAN_LINUX_BUILD NEW_OUTPUT_DIRECTORY' >&2
  exit 2
fi
build="$(realpath -e -- "$1")"
output="$(realpath -m -- "$2")"
if [[ -e "$output" || -L "$output" ]]; then
  echo 'Choose a new package output directory' >&2
  exit 1
fi
stage="$(mktemp -d /var/tmp/guard-deb-stage-XXXXXXXX)"
trap 'rm -rf -- "$stage"' EXIT
payload="$stage/payload"
revision="$(git -C "$repo" rev-parse HEAD)"
version="$(git -C "$repo" show "$revision:VERSION")"
timestamp="$(git -C "$repo" show -s --format=%ct "$revision")"
[[ "$version" =~ ^[0-9][0-9A-Za-z.+-]+$ ]]
install -d "$payload/DEBIAN" "$payload/opt/guard" "$payload/usr/bin" "$payload/usr/share/applications" "$payload/usr/share/doc/guard"
python3 - "$build" "$payload" "$revision" "$version" <<'PY'
import hashlib
import json
from pathlib import Path
import stat
import sys

build, stage = map(Path, sys.argv[1:3])
revision, version = sys.argv[3:]
receipt_file = build / 'build-receipt.json'
if not stat.S_ISREG(receipt_file.lstat().st_mode) or receipt_file.stat().st_size > 32768:
    raise SystemExit('Expected a bounded regular build receipt')
raw_receipt = receipt_file.read_bytes()
receipt = json.loads(raw_receipt)
if (receipt.get('schema') != 1 or receipt.get('kind') != 'LOCAL_DEVELOPMENT_NOT_RELEASE'
        or receipt.get('source_tree_dirty') is not False or receipt.get('platform') != 'Linux'
        or receipt.get('machine') != 'x86_64' or receipt.get('source_commit') != revision
        or receipt.get('version') != version):
    raise SystemExit('Expected a clean Linux amd64 build receipt for the selected commit')
for name in ('guard', 'guard-cli'):
    source = build / name
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 128 << 20:
        raise SystemExit(f'Expected a bounded regular binary: {name}')
    with source.open('rb') as stream:
        data = stream.read((128 << 20) + 1)
    if len(data) != info.st_size or hashlib.sha256(data).hexdigest() != receipt.get('sha256', {}).get(name):
        raise SystemExit(f'Binary hash does not match the receipt: {name}')
    path = stage / 'opt/guard' / name
    path.write_bytes(data)
    path.chmod(0o755)
(stage / 'usr/share/doc/guard/build-receipt.json').write_bytes(raw_receipt)
PY

# Copy tracked inputs from the exact source revision, never from a working directory.
git -C "$repo" archive "$revision" modules/android_posture/analyze.py | tar -xf - -C "$payload/opt/guard"
maintenance="$payload/opt/guard/maintenance"
install -d "$maintenance" "$payload/usr/lib/systemd/user"
for tool in guard_channel guard_wsl_engine_maintenance prepare_adb_update prepare_apk_signature_update prepare_clamav_update prepare_mvt_update prepare_yara_update prepare_yarax rebuild_python_runtime check_mobile_catalog; do
    git -C "$repo" show "$revision:tools/$tool.py" > "$maintenance/$tool.py"
done
git -C "$repo" show "$revision:modules/apk_signatures/analyze.py" > "$maintenance/apk-signatures.py"
git -C "$repo" show "$revision:knowledge/references/mobile-ioc-review-2026-12-14.json" > "$maintenance/mobile-review.json"
git -C "$repo" show "$revision:packaging/linux/guard-maintain" > "$payload/opt/guard/guard-maintain"
chmod 755 "$payload/opt/guard/guard-maintain"
git -C "$repo" show "$revision:packaging/linux/portable.sh" > "$payload/opt/guard/portable.sh"
python3 "$repo/tools/render_installer.py" uninstall.py > "$payload/opt/guard/uninstall.py"
python3 "$repo/tools/render_installer.py" guard-uninstall.desktop > "$payload/usr/share/applications/guard-uninstall.desktop"
for ext in service timer; do
    git -C "$repo" show "$revision:packaging/linux/guard-maintenance.$ext" > "$payload/usr/lib/systemd/user/guard-maintenance.$ext"
done
printf '%s\n' 'p6lffivsn8iIOBrUZdrMg5+fqSKd49mMYwbt8bbb6Io=' > "$payload/opt/guard/publisher.pub"
git -C "$repo" show "$revision:packaging/linux/guard-launch" > "$payload/usr/bin/guard"
git -C "$repo" show "$revision:packaging/linux/guard.desktop" > "$payload/usr/share/applications/guard.desktop"
git -C "$repo" show "$revision:LICENSE" > "$payload/usr/share/doc/guard/copyright"
chmod 755 "$payload/usr/bin/guard"
cat > "$payload/DEBIAN/control" <<EOF
Package: guard
Version: ${version/-/\~}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Guard contributors <guard@users.noreply.github.com>
Depends: libgtk-3-0t64, libwebkit2gtk-4.1-0, python3, adb, bubblewrap, fuse3, util-linux
Recommends: yara, clamav
Description: Desktop interface for mobile-device inspection tools
 ALPHA / NOT FOR PRODUCTION. Preserves and analyzes supported mobile evidence.
 No negative result proves a device is safe. Full master-spec acceptance is pending.
EOF
git -C "$repo" show "$revision:ui/package-lock.json" |
  python3 "$repo/tools/debian_inventory.py" "$payload" "$revision" "$timestamp"
find "$payload" -type d -exec chmod 755 {} +
find "$payload/opt/guard/modules" "$maintenance" "$payload/usr/share" "$payload/DEBIAN" -type f -exec chmod 644 {} +
find "$payload" -exec touch -h -d "@$timestamp" {} +
package="guard_${version}_amd64.deb"
SOURCE_DATE_EPOCH="$timestamp" dpkg-deb --root-owner-group --uniform-compression --build "$payload" "$stage/$package"
mkdir -- "$output"
install -m644 "$stage/$package" "$output/$package"
python3 "$repo/tools/render_installer.py" install-guard.py > "$output/install-guard.py"
git -C "$repo" show "$revision:packaging/windows/Install Guard in Ubuntu.ps1" > "$output/Install Guard in Ubuntu.ps1"
(cd "$output" && sha256sum -- "$package" install-guard.py 'Install Guard in Ubuntu.ps1' > SHA256SUMS)
dpkg-deb --info "$output/$package"
