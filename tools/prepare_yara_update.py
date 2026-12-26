"""Build the reviewed YARA update in an unprivileged offline build namespace."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

VERSION = "4.6.0"
SOURCE = "https://github.com/VirusTotal/yara.git"
COMMIT = "6d47342e825e59f5d8f20874d0778332bcec83a6"
SIGNER = "761947AD52FE62278987C4192C4C3A4AF77219FB"
KEY_URL = "https://github.com/plusvic.gpg"
KEY_SHA256 = "56d07a7beb26f96f7624246dda940100fb638ecf4e1106b1c4424ba0b7f64120"
SHA256 = "9b43741bd8e9889ec08512838b8b11bf59477392656fd2a98f7e76495055f761"
SIZE = 609328
UBUNTU_ARCHIVE = "https://archive.ubuntu.com/ubuntu/pool/main/"
OS_BUILD_TOOLS = {
    "binutils": "2.42-4ubuntu2.10",
    "gcc": "4:13.2.0-7ubuntu1",
    "gcc-13": "13.3.0-6ubuntu2~24.04.1",
    "libc6-dev": "2.39-0ubuntu8.12",
    "make": "4.3-4.1build2",
    "pkgconf": "1.8.1-2build1",
}

# Paths and SHA-256 values were recorded from authenticated Ubuntu Noble APT
# indexes. dpkg-deb extracts data without invoking package maintainer scripts.
PACKAGES = (
    ("a/autoconf/autoconf_2.71-3_all.deb", "cc3f9f7a1e576173fb59c36652c0a67c6426feae752b352404ba92dfcb1b26c9"),
    ("a/automake-1.16/automake_1.16.5-1.3ubuntu1_all.deb", "5ae9a98e73545002cd891f028859941af2a3c760cb6190e635c7ef36953912de"),
    ("a/autotools-dev/autotools-dev_20220109.1_all.deb", "d909f0327b09d9a9136239caca975df89782fa28efd721c4eb4caea422d3fc5a"),
    ("libt/libtool/libtool_2.4.7-7build1_all.deb", "9d1d707179675d38e024bb13613b1d99e0d33fa6c45e5f3bcba19340781781d3"),
    ("m/m4/m4_1.4.19-4build1_amd64.deb", "30ea715845a1863abd55d11e47ab91513130bf347852d4cdeae69e9d98fa795c"),
    ("f/flex/flex_2.6.4-8.2build1_amd64.deb", "c5604f55827b50e3f568b4731b7799f86b147454c867be02bc141d9d8ce561ff"),
    ("b/bison/bison_3.8.2+dfsg-1ubuntu0.24.04.1_amd64.deb", "9d75084d1293f68f3c1a2ee677dea5baa4e010bac2d4c455d8e23177e97aa353"),
    ("f/file/libmagic-dev_5.45-3build1_amd64.deb", "811d5aa705b38562db147b68180126f181759c9c7daf5e02c957e850f8687dfc"),
    ("f/file/libmagic1t64_5.45-3build1_amd64.deb", "fc2319f342c437e044ccf854e0c95bd472a7eb0b9363e1f76ad1524ab04df68e"),
    ("j/jansson/libjansson-dev_2.14-2build2_amd64.deb", "0ac89018cbaeee7e9b40ed197dcf924970b6403184c3c087d9597f0c7e00397b"),
    ("j/jansson/libjansson4_2.14-2build2_amd64.deb", "0cf79113f5d193ce9af2be2ff4b2c3b30dd4e55a0b6c47f7d28f6c849ff3aa60"),
    ("o/openssl/libssl-dev_3.0.13-0ubuntu3.16_amd64.deb", "2b4734df0475e305ac03abb0a2cc5659651ed37ef02d967a1c4033a154cf714b"),
    ("o/openssl/libssl3t64_3.0.13-0ubuntu3.16_amd64.deb", "219f43b1cd836a4da550938db5fda93160d269d39a4edcf1f1ce698a470db797"),
)

BUILD = r"""
set -euo pipefail
umask 077
stage=$1
prereq=$stage/prereq
mkdir "$prereq"
for package in "$stage"/packages/*.deb; do dpkg-deb -x "$package" "$prereq"; done
export PATH="$prereq/usr/bin:/usr/bin:/bin"
export AC_MACRODIR="$prereq/usr/share/autoconf"
export autom4te_perllibdir="$prereq/usr/share/autoconf"
export AUTOMAKE_LIBDIR="$prereq/usr/share/automake-1.16"
export ACLOCAL_PATH="$prereq/usr/share/aclocal:/usr/share/aclocal"
export ACLOCAL_AUTOMAKE_DIR="$prereq/usr/share/aclocal-1.16"
export BISON_PKGDATADIR="$prereq/usr/share/bison"
export M4="$prereq/usr/bin/m4" AUTOCONF="$prereq/usr/bin/autoconf" AUTOM4TE="$prereq/usr/bin/autom4te"
export AUTOHEADER="$prereq/usr/bin/autoheader" AUTOMAKE="$prereq/usr/bin/automake-1.16"
export ACLOCAL="$prereq/usr/bin/aclocal-1.16" LIBTOOLIZE="$prereq/usr/bin/libtoolize"
export FLEX="$prereq/usr/bin/flex" BISON="$prereq/usr/bin/bison"
export SOURCE_DATE_EPOCH=1793102013
export CPPFLAGS="-I$prereq/usr/include -I$prereq/usr/include/x86_64-linux-gnu"
export LDFLAGS="-L$prereq/usr/lib/x86_64-linux-gnu -Wl,--build-id=sha1"
export CFLAGS="-O2 -g0 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map=$stage=."
export PKG_CONFIG_PATH="$prereq/usr/lib/x86_64-linux-gnu/pkgconfig"

# Relocate the extracted Autotools launchers and data with fixed /usr paths.
sed -i "s@/usr/share/autoconf@$prereq/usr/share/autoconf@g" \
    "$AUTOCONF" "$prereq/usr/share/autoconf/autom4te.cfg"
sed -i "s@/usr/share/automake-1.16@$prereq/usr/share/automake-1.16@g; s@/usr/share/aclocal@$prereq/usr/share/aclocal@g" \
    "$AUTOMAKE" "$ACLOCAL"
sed -i "s@/usr/share/libtool@$prereq/usr/share/libtool@g; s@/usr/share/aclocal@$prereq/usr/share/aclocal@g" \
    "$LIBTOOLIZE"

cd "$stage/source"
./bootstrap.sh >"$stage/bootstrap.log" 2>&1
./configure --disable-shared --enable-static --enable-dex --enable-macho \
    --enable-magic --enable-cuckoo --with-crypto >"$stage/configure.log" 2>&1
make -j 4 >"$stage/make.log" 2>&1
make -j 4 check >"$stage/check.log" 2>&1
strip --strip-unneeded yara
"""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run(command, env, cwd, timeout, log=None):
    if log is not None:
        with log.open("xb") as output:
            return run_process(command, env, cwd, timeout, output)
    return run_process(command, env, cwd, timeout, subprocess.PIPE)


def run_process(command, env, cwd, timeout, stdout):
    with subprocess.Popen(
        command, env=env, cwd=cwd, stdout=stdout, stderr=subprocess.STDOUT,
        text=True, start_new_session=True,
    ) as process:
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise
        if process.returncode:
            raise RuntimeError(f"{Path(command[0]).name} failed ({process.returncode}): {(output or '')[-1024:]}")
        return output


def download_once(url, expected, limit, destination):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(url, headers={"User-Agent": "Guard-preparation/1", "Accept-Encoding": "identity"})
    deadline = time.monotonic() + 35
    digest = hashlib.sha256()
    with opener.open(request, timeout=18) as response, destination.open("xb") as stream:
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("YARA download deadline exceeded")
            block = response.read1(min(64 << 10, limit + 1))
            if not block:
                break
            limit -= len(block)
            if limit < 0:
                raise ValueError("YARA download is larger than allowed")
            digest.update(block)
            stream.write(block)
    if time.monotonic() > deadline:
        raise TimeoutError("YARA download deadline exceeded")
    if digest.hexdigest() != expected:
        raise ValueError("YARA download checksum differs from the reviewed artifact")


def download(url, expected, limit, destination):
    try:
        download_once(url, expected, limit, destination)
        return
    except HTTPError as error:
        if error.code not in (408, 429, 500, 502, 503, 504):
            raise
    except (URLError, TimeoutError, ConnectionError):
        pass
    destination.unlink(missing_ok=True)
    download_once(url, expected, limit, destination)


def read_candidate(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or info.st_size != SIZE):
            raise ValueError("invalid YARA candidate file")
        data = stream.read(SIZE + 1)
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("YARA candidate checksum differs from the reviewed build")
    return data


def fetch_source(stage, env, *, version=VERSION, checkout=True):
    import re
    if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",version) or (checkout and version != VERSION):
        raise ValueError("unexpected YARA version")
    source = stage / "source"
    source.mkdir()
    key = stage / "publisher.gpg"
    download(KEY_URL, KEY_SHA256, 4096, key)
    run(["/usr/bin/gpg", "--batch", "--no-options", "--import", key], env, stage, 15)
    git = ["/usr/bin/git", "-C", source, "-c", "init.templateDir="]
    run(git + ["init", "--quiet"], env, stage, 10)
    run(
        ["/usr/bin/prlimit", "--fsize=8388608:8388608", "--"] + git
        + ["-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
           "fetch", "--quiet", "--no-tags", "--depth=1", SOURCE, f"refs/tags/v{version}"],
        env, stage, 40, stage / "git-fetch.log",
    )
    revision = run(git + ["rev-parse", "FETCH_HEAD^{commit}"], env, stage, 10).strip()
    if not re.fullmatch("[a-f0-9]{40}",revision) or (version == VERSION and revision != COMMIT):
        raise ValueError("official YARA tag moved from the reviewed commit")
    proof = run(git + ["-c", "gpg.program=/usr/bin/gpg", "verify-commit", "--raw", revision], env, stage, 15)
    if not any(line.startswith(f"[GNUPG:] VALIDSIG {SIGNER} ") for line in proof.splitlines()):
        raise ValueError("official YARA commit signer differs from the reviewed fingerprint")
    if checkout:
        run(git + ["checkout", "--quiet", "--detach", COMMIT], env, stage, 15)
    return revision


def build_candidate(stage, package_cache):
    env = {
        "HOME": str(stage), "GNUPGHOME": str(stage / "gpg"), "PATH": "/usr/bin:/bin",
        "LANG": "C", "TZ": "UTC", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https",
    }
    (stage / "gpg").mkdir(mode=0o700)
    packages = stage / "packages"
    packages.mkdir(mode=0o700)

    def stage_package(item):
        package, digest = item
        name = Path(package).name
        destination = packages / name
        if package_cache is None:
            download(UBUNTU_ARCHIVE + package, digest, 4 << 20, destination)
            return
        fd = os.open(package_cache / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 4 << 20:
                raise ValueError("invalid YARA dependency cache entry")
            data = stream.read((4 << 20) + 1)
        if len(data) != info.st_size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("cached YARA package checksum differs from the reviewed artifact")
        destination.write_bytes(data)

    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(stage_package, PACKAGES))
    fetch_source(stage, env)
    # The upstream API suite uses a sparse file just below 4 GiB.
    run([
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--clearenv", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives", "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", stage, stage, "--chdir", stage,
        "--setenv", "LANG", "C", "--setenv", "TZ", "UTC", "--setenv", "PATH", "/usr/bin:/bin",
        "--", "/usr/bin/prlimit", "--core=0:0", "--fsize=4294967296:4294967296", "--",
        "/usr/bin/bash", "-c", BUILD, "prepare-yara", stage,
    ], env, stage, 240, stage / "build.log")
    return read_candidate(stage / "source" / "yara")


def prepare(workspace, verify_only=False, package_cache=None):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64") or os.getuid() == 0:
        raise ValueError("reviewed YARA build requires unprivileged Linux amd64")
    workspace = Path(os.path.abspath(workspace))
    if workspace.resolve() != workspace:
        raise ValueError("YARA update workspace must not traverse symlinks")
    if not verify_only:
        workspace.mkdir(mode=0o700, exist_ok=True)
    info = workspace.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("YARA update workspace must be private and user-owned")
    executable = workspace / "yara"
    try:
        read_candidate(executable)
        return {"version": VERSION, "candidate": str(executable), "sha256": SHA256, "status": "VERIFIED_CACHE"}
    except FileNotFoundError:
        if verify_only:
            raise ValueError("verified local YARA candidate missing")
    if package_cache is not None:
        package_cache = Path(os.path.abspath(package_cache))
        cache = package_cache.stat()
        if (package_cache.resolve() != package_cache or not stat.S_ISDIR(cache.st_mode)
                or cache.st_uid != os.getuid() or stat.S_IMODE(cache.st_mode) != 0o700):
            raise ValueError("YARA package cache must be private and user-owned")
    local = dict(line.split("\t", 1) for line in subprocess.check_output(
        ["/usr/bin/dpkg-query", "-W", "-f", "${Package}\\t${Version}\\n", *OS_BUILD_TOOLS],
        text=True, timeout=10,
    ).splitlines())
    if local != OS_BUILD_TOOLS:
        raise ValueError("installed Ubuntu build toolchain differs from the reviewed build")
    stage = Path(tempfile.mkdtemp(prefix="guard-yara-build-", dir="/tmp"))
    try:
        data = build_candidate(stage, package_cache)
        with tempfile.NamedTemporaryFile(dir=workspace, delete=False) as temporary:
            pending = Path(temporary.name)
            temporary.write(data)
            temporary.flush()
            os.fchmod(temporary.fileno(), 0o700)
            os.fsync(temporary.fileno())
        try:
            os.link(pending, executable)
        except FileExistsError:
            read_candidate(executable)
        finally:
            pending.unlink()
    except Exception as error:
        raise RuntimeError(f"YARA preparation logs retained in {stage}: {error}") from error
    shutil.rmtree(stage)
    return {"version": VERSION, "candidate": str(executable), "sha256": SHA256, "status": "VERIFIED_BUILD"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--package-cache", type=Path,
                        help="private directory of previously authenticated Ubuntu pool packages")
    args = parser.parse_args()
    print(json.dumps(prepare(args.workspace, args.verify_only, args.package_cache)))
