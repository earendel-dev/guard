#!/usr/bin/env bash
# Prepare verified public runtimes and fixtures in a fresh test directory.
set -euo pipefail
umask 077

root=${1:?Pass a new absolute owner-controlled test directory}
if [[ "$root" != /* ]]; then
    echo 'Supply an absolute test directory' >&2
    exit 2
fi
if [[ "$(uname -m)" != x86_64 || "$(/usr/bin/python3 -c 'import sys; print(sys.version_info[:2])')" != '(3, 12)' ]]; then
    echo 'The reviewed fixtures require Ubuntu amd64 and CPython 3.12' >&2
    exit 2
fi
mkdir -- "$root"
repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd -- "$repo"
/usr/bin/python3 -m venv "$root/venv"
pip=("$root/venv/bin/python" -m pip --isolated --no-cache-dir --disable-pip-version-check)

prepare_wheels() {
    local name=$1 lockfile=$2
    local wheel_dir="$root/$name-wheels"
    "${pip[@]}" download --index-url https://pypi.org/simple --require-hashes \
        --only-binary=:all: --no-deps --dest "$wheel_dir" -r "$lockfile"
    "${pip[@]}" install --require-hashes --only-binary=:all: --no-deps \
        --no-index --no-compile --find-links "$wheel_dir" --target "$root/$name-deps" -r "$lockfile"
}

prepare_wheels mvt requirements/mvt-linux-py312.lock
/usr/bin/python3 tools/package_mvt_runtime.py "$root/mvt-deps" "$root/mvt-runtime.tar"
prepare_wheels apksig requirements/apk-signatures-linux-py312.lock
/usr/bin/python3 tools/package_apk_signature_runtime.py "$root/apksig-deps" "$root/apk-runtime.tar"
/usr/bin/python3 tools/prepare_yarax.py --workspace "$root/yarax"

revision=184702d9d18877edf9e5296c4e191cf0aa2b5fbb
aosp="$root/apksig"
git init --quiet --template= "$aosp"
fetch_aosp() {
    GIT_TERMINAL_PROMPT=0 git -C "$aosp" -c http.followRedirects=false \
        -c http.lowSpeedLimit=1024 -c http.lowSpeedTime=25 -c fetch.fsckObjects=true fetch \
        --quiet --no-tags --depth=1 https://android.googlesource.com/platform/tools/apksig.git "$revision"
}
if ! fetch_aosp; then
    echo 'Retrying the pinned AOSP fixture fetch once.' >&2
    fetch_aosp
fi
test "$(git -C "$aosp" rev-parse FETCH_HEAD)" = "$revision"
git -C "$aosp" -c core.hooksPath=/dev/null checkout --quiet --detach "$revision"
echo 'Prepared the reviewed archives and pinned AOSP test APKs.'
