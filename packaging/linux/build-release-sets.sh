#!/usr/bin/env bash
# Assemble the two signed installation sets from already reviewed inputs.
set -euo pipefail
umask 077
if [[ $# != 7 ]]; then
    echo 'Usage: build-release-sets.sh DEBIAN_DIRECTORY ENGINE_PROFILE UBUNTU_DEPENDENCIES NEW_OUTPUT KEY_DIRECTORY PUBLISHER_FINGERPRINT LICENSE_ZIP' >&2
    exit 2
fi
repo=$(cd "$(dirname "$0")/../.." && pwd)
base=$1
profile=$2
dependencies=$3
output=$4
signer=$5
fingerprint=$6
licenses=$7
[[ $(sha256sum < "$licenses" | cut -d" " -f1) == 4f226a8b3e000d43014ef4050c73bbe03c3dc4e0b564f735856c3a3f35fda060 ]]
[[ "$fingerprint" =~ ^[0-9a-f]{64}$ ]]
[[ ! -e "$output" && ! -L "$output" ]]
python3 "$repo/tools/sign_artifacts.py" "$base" --verify --trusted-fingerprint "$fingerprint"
shopt -s nullglob
packages=("$base"/guard_*_amd64.deb)
[[ ${#packages[@]} -eq 1 ]]
version=$(dpkg-deb -f "${packages[0]}" Version)
[[ "$version" =~ ^[0-9][A-Za-z0-9.+~-]+$ ]]
mkdir -- "$output"
for mode in online offline; do
    setdir="$output/$mode"
    mkdir -- "$setdir"
    install -m644 "${packages[0]}" "$setdir/"
    python3 "$repo/tools/render_installer.py" install-guard.py > "$setdir/install-guard.py"
    for name in Install Open Remove; do
        sed 's/$/\r/' "$repo/packaging/windows/$name.cmd" > "$setdir/$name.cmd"
    done
    python3 "$repo/tools/render_installer.py" install-and-launch.sh | sed "s/@FINGERPRINT@/$fingerprint/g" > "$setdir/Install Guard.sh"
    chmod 755 "$setdir/Install Guard.sh"
    install -m644 "$repo/packaging/linux/START.md" "$setdir/START.md"
    install -m644 "$repo/docs/DISTRIBUTION_NOTICES.md" "$setdir/THIRD_PARTY_NOTICES.md"
    install -m644 "$licenses" "$setdir/third-party-licenses.zip"
    install -m644 "$profile" "$setdir/guard-engine-profile.tar"
    if [[ "$mode" == offline ]]; then
        install -m644 "$dependencies" "$setdir/ubuntu-24.04-amd64-dependencies.tar"
    fi
    python3 "$repo/tools/sign_artifacts.py" "$setdir" --key-directory "$signer"
    python3 "$repo/tools/sign_artifacts.py" "$setdir" --verify --trusted-fingerprint "$fingerprint"
    python3 - "$setdir" "$output/guard-$version-ubuntu-amd64-$mode.zip" <<'PY'
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile

source, archive = map(Path, sys.argv[1:])
with ZipFile(archive, 'x', compression=ZIP_DEFLATED, compresslevel=3) as output:
    for path in sorted(source.iterdir()):
        output.write(path, path.name)
if archive.stat().st_size >= 2 << 30:
    raise SystemExit('Release archive exceeds the GitHub asset limit')
with ZipFile(archive) as checked:
    if checked.testzip() is not None:
        raise SystemExit('Release archive failed its readback check')
PY
done
(cd "$output" && sha256sum -- ./*.zip > SHA256SUMS)
