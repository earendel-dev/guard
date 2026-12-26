"""Use the pinned MVT decryptor on a preserved backup inside Guard's sandbox."""

import base64
import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import sys
import tarfile


FILE_ID = re.compile(r"[0-9a-f]{40}")
CONTROL_FILES = ("Info.plist", "Manifest.plist", "Status.plist")
SUMMARY = "guard-unlock-coverage.json"


def unpack_runtime(target):
    # Only the reviewed, hash-pinned archive is mounted at this path.
    with tarfile.open("/work/runtime.tar", "r:") as archive:
        archive.extractall(target, filter="data")
    sys.path.insert(0, target)


def add(archive, path, name):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o600
    entry.size = path.stat().st_size
    with path.open("rb") as source:
        archive.addfile(entry, source)


def unlock(root, password, output):
    from mvt.ios.decrypt import MVTEncryptedBackup

    manifest_path = root / "Manifest.plist"
    if manifest_path.stat().st_size > 2 << 20:
        raise ValueError("backup plist exceeds metadata bounds")
    with manifest_path.open("rb") as source:
        manifest = plistlib.load(source)
    if manifest.get("IsEncrypted") is not True:
        raise ValueError("expected an encrypted backup")
    backup = MVTEncryptedBackup(backup_directory=str(root), passphrase=password)
    backup.test_decryption()
    del password

    # A single file uses the isolated scratch space at any given time.
    out = Path("/tmp/unlocked-member")
    coverage = {"decoded": 0, "missing": 0, "unreadable": []}
    with tarfile.open(fileobj=output, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name in CONTROL_FILES:
            path = root / name
            if path.is_file():
                add(archive, path, name)
        backup.save_manifest_file(str(out))
        add(archive, out, "Manifest.db")
        out.unlink()
        with backup.manifest_db_cursor() as cursor:
            cursor.execute("PRAGMA trusted_schema=OFF")
            cursor.execute("SELECT fileID, file FROM Files WHERE flags=1")
            seen = set()
            for file_id, metadata in cursor:
                if (len(seen) >= 32768 or not isinstance(file_id, str)
                        or not FILE_ID.fullmatch(file_id) or file_id in seen):
                    raise ValueError("invalid file identifier")
                seen.add(file_id)
                name = file_id[:2] + "/" + file_id
                if not (root / name).is_file():
                    coverage["missing"] += 1
                    continue
                try:
                    backup.extract_file_by_id(file_id=file_id, file_bplist=metadata, output_filename=str(out))
                except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
                    out.unlink(missing_ok=True)
                    coverage["unreadable"].append(name)
                    continue
                add(archive, out, name)
                out.unlink()
                coverage["decoded"] += 1
        raw = json.dumps(coverage, separators=(",", ":")).encode("ascii")
        record = tarfile.TarInfo(SUMMARY)
        record.size = len(raw)
        archive.addfile(record, io.BytesIO(raw))


def main():
    request = json.load(sys.stdin)
    root = Path("/work/acquisition")
    prefix = Path(request["root"])
    if prefix.is_absolute() or ".." in prefix.parts:
        raise ValueError("invalid backup root")
    output = sys.stdout.buffer
    # Third-party libraries may emit messages while decrypting malformed
    # evidence. Keep these off the binary stream and out of the case.
    with open(os.devnull, "w") as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
        unpack_runtime("/tmp/runtime")
        unlock(root / prefix, base64.b64decode(request.pop("password"), validate=True), output)


if __name__ == "__main__":
    main()
