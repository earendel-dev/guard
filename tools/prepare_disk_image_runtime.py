#!/usr/bin/env python3
"""Build the Linux amd64 disk-image runtime from the reviewed wheels."""

import argparse
import hashlib
import io
from pathlib import Path
import tarfile
from zipfile import ZipFile


WHEELS = (
    ("4ce0e2a59aacf4d072913b95aa652ea508efd72db64850c1e73ed97b184f438e",
     "pytsk3", "pytsk3-20261210"),
    ("b60c02f2953d11d959edafcd55269e0eb857df685a4aaf8fc84f793b00133864",
     "pyfsapfs", "libfsapfs_python-20261030"),
)


def prepare(wheel, apfs_wheel, destination):
    with tarfile.open(destination, "x:", format=tarfile.USTAR_FORMAT) as runtime:
        for file, (digest, module, distribution) in zip((wheel, apfs_wheel), WHEELS, strict=True):
            with file.open("rb") as handle:
                if hashlib.file_digest(handle, "sha256").hexdigest() != digest:
                    raise ValueError("wheel differs from the reviewed Linux amd64 CPython 3.12 release")
                handle.seek(0)
                with ZipFile(handle) as source:
                    metadata = distribution + ".dist-info/"
                    members = [module + ".cpython-312-x86_64-linux-gnu.so", metadata + "METADATA"]
                    members.extend(name for name in source.namelist()
                                   if name.startswith(metadata + "licenses/") and not name.endswith("/"))
                    for name in sorted(members):
                        data = source.read(name)
                        entry = tarfile.TarInfo(name)
                        entry.size, entry.mode = len(data), 0o600
                        runtime.addfile(entry, io.BytesIO(data))
    with destination.open("rb") as handle:
        print(hashlib.file_digest(handle, "sha256").hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("apfs_wheel", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    prepare(args.wheel, args.apfs_wheel, args.destination)
