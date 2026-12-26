"""Prepare the reviewed optional YARA-X Python runtime; never execute or enroll it."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tarfile
import urllib.request
import zipfile

URL = 'https://files.pythonhosted.org/packages/1f/30/7dc732c9d5d25a0e7b114cf97b4c330b9071a66dcd5b7b3fd6fc9a65bd0e/yara_x-1.25.0-cp39-abi3-manylinux_2_28_x86_64.whl'
SHA256 = '89f2f7c4f2bf58808226d268a84272a24e29e53e87390512826b40a1fd5398a6'
SIZE = 10405172
VERSION = '1.25.0'
BASE_VERSION = '1.24.0'
BASE_RUNTIME_SHA256 = '491d487a1fcb527e9e9059337e4cf6db671ae4e3f01c0e5fc74dcaa2d94c8a90'


def prepare(root, fetch=None):
    return prepare_wheel(root, URL, SHA256, SIZE, f'yara-x-{VERSION}.whl', VERSION, fetch=fetch)


def prepare_wheel(root, url, sha256, size, wheel_name, version, max_files=64, *, fetch=None):
    if not isinstance(max_files, int) or not 1 <= max_files <= 4096:
        raise ValueError('Invalid wheel file budget')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('Reviewed profile requires Linux amd64')
    root = Path(root).absolute()
    if root.is_symlink():
        raise ValueError('Workspace link rejected')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = root.resolve()
    wheel = root / wheel_name
    if not wheel.exists():
        # An incomplete download is retained with its own name; never activate
        # or overwrite it, and never use pip installation hooks.
        pending = root / 'download.pending'
        with pending.open('xb') as output:
            if fetch is not None:
                output.write(fetch(url, size))
            else:
                with urllib.request.urlopen(url, timeout=40) as response:
                    total = 0
                    while block := response.read(65536):
                        total += len(block)
                        if total > size:
                            raise ValueError('Wheel exceeds pinned size')
                        output.write(block)
            output.flush()
            os.fsync(output.fileno())
        if pending.stat().st_size != size or hashlib.sha256(pending.read_bytes()).hexdigest() != sha256:
            raise ValueError('Wheel integrity rejected; failed bytes retained')
        os.link(pending, wheel)
    if wheel.is_symlink() or wheel.stat().st_size != size or hashlib.sha256(wheel.read_bytes()).hexdigest() != sha256:
        raise ValueError('Existing wheel integrity rejected')
    files = []
    expanded = 0
    seen = set()
    with zipfile.ZipFile(wheel) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            name = member.filename
            if (len(files) >= max_files or name in seen or not name or name.startswith('/') or '\\' in name or ':' in name
                    or any(p in ('', '.', '..') for p in name.split('/')) or member.file_size > 64 << 20):
                raise ValueError('Wheel member rejected')
            seen.add(name)
            expanded += member.file_size
            if expanded > 96 << 20:
                raise ValueError('Expanded wheel exceeds profile')
            files.append((name, archive.read(member)))
    if sum(len(data) for _, data in files) > 96 << 20:
        raise ValueError('Expanded wheel exceeds profile')
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            item.mode = 0o400
            archive.addfile(item, io.BytesIO(data))
    data = buffer.getvalue()
    runtime = root / 'runtime.tar'
    if runtime.exists():
        if runtime.is_symlink() or runtime.read_bytes() != data:
            raise ValueError('Existing runtime differs; preserved')
    else:
        with runtime.open('xb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    return {'version': version, 'wheel_sha256': sha256, 'runtime': str(runtime), 'sha256': hashlib.sha256(data).hexdigest(), 'executed': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--workspace', required=True)
    print(json.dumps(prepare(parser.parse_args().workspace)))
