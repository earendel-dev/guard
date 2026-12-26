"""Prepare the reviewed Cisco Talos ClamAV scanner bundle without running it."""

import argparse
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import signal
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


VERSION = "1.5.5"
ARCHIVE = f"clamav-{VERSION}.linux.x86_64.deb"
SIGNATURE = ARCHIVE + ".sig"
KEY = "cisco-talos.gpg"
SIGNER = "5BADCA2665EF59DCF8A23D8B707F0DB480836771"
RELEASE = f"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{VERSION}/"
PUBLIC_KEY = "https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/main/src/manual/" + KEY
ASSET_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
ASSETS = (
    (KEY, PUBLIC_KEY, 3858, "5bfca75f112f04b89cd992f5f925018e8dfc28e0e7f6e33f6a4c33ed9e29d911"),
    (SIGNATURE, RELEASE + SIGNATURE, 801, "fc5b3280babd60b95b9ba51d1c8bb3d1923f873b202f0e7a4c030008c8535bc4"),
    (ARCHIVE, RELEASE + ARCHIVE, 107577342, "fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c"),
)
# These five output names and hashes match Core's fixed ClamAVVendorFiles list.
FILES = {
    "usr/local/bin/clamscan": (
        "clamscan", 207064, "d5c88da1877829e0d80fe009156deb548ac5ff2658b2b1e999762aac855d5ccf",
    ),
    "usr/local/lib/libclamav.so.12.1.0": (
        "libclamav.so.12", 22057792, "d8bba01808d16d274f8e35bca3befa05b40c8b40b8181381a10f330a847d81f5",
    ),
    "usr/local/lib/libclammspack.so.0.8.0": (
        "libclammspack.so.0", 80376, "215371cfd585f8a8ce166352b3b64d6f212a675c66229a152688c552becb9f91",
    ),
    "usr/local/lib/libclamunrar.so.12.1.0": (
        "libclamunrar.so.12", 270536, "70e373601ff8ab467a032285876d37e79ca29064a38390b737c230a3b88acb3d",
    ),
    "usr/local/lib/libclamunrar_iface.so.12.1.0": (
        "libclamunrar_iface.so.12", 22792, "6fbd76ee865b9d5ffc34393d329f762f61c2f8e89db355e2bb4b1d68c69baf74",
    ),
}


class OfficialRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        url = urlsplit(new_url)
        if (urlsplit(request.full_url).hostname not in ASSET_HOSTS | {"github.com"}
                or url.scheme != "https" or url.netloc not in ASSET_HOSTS):
            raise ValueError("redirect left the official ClamAV asset hosts")
        return super().redirect_request(request, response, code, message, headers, new_url)


@contextmanager
def fixed_file(path, expected_size, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size != expected_size
                or private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600)):
            raise ValueError(f"invalid ClamAV input file: {Path(path).name}")
        yield stream


def copy_checked(read, path, size, expected_hash, *, timeout=180):
    digest = hashlib.sha256()
    deadline = time.monotonic() + timeout
    remaining = size
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        while remaining:
            if time.monotonic() > deadline:
                raise TimeoutError("ClamAV copy deadline exceeded")
            data = read(min(remaining, 64 << 10))
            if not data:
                raise ValueError(f"incomplete ClamAV asset: {path.name}")
            remaining -= len(data)
            digest.update(data)
            out.write(data)
        extra = read(1)
        if time.monotonic() > deadline:
            raise TimeoutError("ClamAV copy deadline exceeded")
        if extra or digest.hexdigest() != expected_hash:
            raise ValueError(f"ClamAV asset differs from reviewed bytes: {path.name}")
        out.flush()
        os.fsync(out.fileno())


def collect_assets(workspace, assets):
    if assets is None:
        opener = build_opener(ProxyHandler({}), OfficialRedirect())
    for name, url, size, digest in ASSETS:
        if assets is not None:
            with fixed_file(assets / name, size) as source:
                copy_checked(source.read, workspace / name, size, digest)
        else:
            request = Request(url, headers={"User-Agent": "Guard-maintenance/1", "Accept": "application/octet-stream"})
            with opener.open(request, timeout=20) as response:
                copy_checked(response.read1, workspace / name, size, digest, timeout=360 if name == ARCHIVE else 180)


def verify_signature(workspace, archive=ARCHIVE):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": str(workspace)}
    keyring = workspace / "talos.gpg"
    subprocess.run(
        ["/usr/bin/gpg", "--homedir", workspace, "--batch", "--no-options", "--dearmor",
         "--output", keyring, workspace / KEY],
        check=True, capture_output=True, timeout=15, env=env,
    )
    verified = subprocess.run(
        ["/usr/bin/gpgv", "--homedir", workspace, "--keyring", keyring, "--status-fd", "1",
         workspace / (archive+".sig"), workspace / archive],
        check=True, capture_output=True, text=True, timeout=20, env=env,
    )
    valid = [line.split() for line in verified.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if len(valid) != 1 or valid[0][2] != SIGNER or valid[0][-1] != SIGNER:
        raise ValueError("ClamAV release signer differs from the reviewed Cisco Talos primary key")


class BoundedTar:
    def __init__(self, source):
        self.source = source
        self.remaining = 512 << 20

    def read(self, size):
        data = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("ClamAV package exceeds unpacked stream limit")
        return data


def unpack_selected(package, output):
    found = set()
    with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", package],
                          stdout=subprocess.PIPE, start_new_session=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        def stop():
            if proc.poll() is not None:
                return
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        timer = threading.Timer(90, stop)
        timer.start()
        try:
            stream = BoundedTar(proc.stdout)
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for index, member in enumerate(archive):
                    if index >= 1024:
                        raise ValueError("ClamAV package exceeds member limit")
                    name = member.name.removeprefix("./")
                    if name not in FILES:
                        continue
                    target, size, digest = FILES[name]
                    if name in found or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.size != size:
                        raise ValueError(f"unexpected ClamAV package member: {target}")
                    found.add(name)
                    with archive.extractfile(member) as source:
                        copy_checked(source.read, output / target, size, digest)
            while stream.read(64 << 10):
                pass
            if proc.wait(timeout=5) != 0 or found != FILES.keys():
                raise ValueError("incomplete ClamAV scanner bundle")
        finally:
            timer.cancel()
            timer.join()
            stop()


def private_directory(directory):
    path = Path(directory).absolute()
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("ClamAV staging requires a canonical private directory owned by the current user")
    return path


def check_bundle(directory):
    directory = private_directory(directory)
    if {path.name for path in directory.iterdir()} != {item[0] for item in FILES.values()}:
        raise ValueError("unexpected files in existing ClamAV scanner bundle")
    for name, size, digest in FILES.values():
        with fixed_file(directory / name, size, private=True) as data:
            if hashlib.file_digest(data, "sha256").hexdigest() != digest:
                raise ValueError(f"ClamAV bundle differs from reviewed bytes: {name}")
    return directory


def prepare(directory, *, assets=None):
    """Return a verified five-file scanner directory. Existing assets enable offline use."""
    if os.getuid() == 0:
        raise ValueError("prepare ClamAV as the unprivileged profile owner")
    directory = private_directory(directory)
    output = directory / f"clamav-{VERSION}"
    if os.path.lexists(output):
        return check_bundle(output)
    assets = Path(assets) if assets is not None else None
    with tempfile.TemporaryDirectory(prefix=".clamav-stage-", dir=directory) as scratch:
        workspace = Path(scratch)
        collect_assets(workspace, assets)
        verify_signature(workspace)
        candidate = workspace / "scanner"
        candidate.mkdir(mode=0o700)
        unpack_selected(workspace / ARCHIVE, candidate)
        check_bundle(candidate)
        try:
            candidate.rename(output)
        except OSError as error:
            if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
        return check_bundle(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="existing owner-private output parent")
    parser.add_argument("--assets", type=Path, help="existing signed package files for offline use")
    args = parser.parse_args()
    print(prepare(args.directory, assets=args.assets))

def authenticate_candidate(version):
    """Authenticate a future Talos package in temporary storage without loading it."""
    import re
    if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",version):
        raise ValueError("invalid release name")
    archive = f"clamav-{version}.linux.x86_64.deb"
    release = f"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{version}/"
    opener = build_opener(ProxyHandler({}), OfficialRedirect())
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name, url, limit in [(KEY,PUBLIC_KEY,4096),(archive+".sig",release+archive+".sig",4096),
                                 (archive,release+archive,180<<20)]:
            digest=hashlib.sha256()
            with opener.open(Request(url,headers={"User-Agent":"Guard-maintenance/1"}),timeout=30) as src, (stage/name).open("xb") as dst:
                while chunk := src.read(65536):
                    if dst.tell()+len(chunk)>limit:
                        raise ValueError("oversized release file")
                    dst.write(chunk)
                    digest.update(chunk)
            if name==KEY and digest.hexdigest()!=ASSETS[0][3]:
                raise ValueError("unexpected Talos key")
        verify_signature(stage, archive)
        control = subprocess.check_output(["/usr/bin/dpkg-deb","-f",stage/archive,"Package","Version","Architecture"], timeout=15)
        if control.decode().splitlines() != ["Package: clamav", "Version: "+version+"-1", "Architecture: amd64"]:
            raise ValueError("unexpected signed package version or architecture")
        return digest.hexdigest()
