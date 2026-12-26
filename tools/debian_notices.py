"""Collect notice texts from verified local SDK and dependency archives."""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit
import zipfile


NOTICE_NAMES = {
    "license", "license.txt", "license.md", "licence", "licence.txt",
    "copying", "copying.txt", "notice", "notice.txt", "copyright", "patents",
}
NOTICE_LIMIT = 1 << 20
NOTICE_TOTAL_LIMIT = 8 << 20
NOTICE_COUNT_LIMIT = 256
GO_ENV = {**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GONOPROXY": "none", "GOWORK": "off"}


def archive_notices(entries, prefix, open_entry):
    notices = {}
    total = 0
    for name, size, is_regular, member in entries:
        if not name.startswith(prefix):
            continue
        relative = name.removeprefix(prefix)
        parts = relative.split("/")
        filename = parts[-1].lower()
        if filename not in NOTICE_NAMES and not filename.startswith(("license-", "licence-")):
            continue
        if (not is_regular or not 0 < size <= NOTICE_LIMIT or relative in notices
                or len(relative) > 512 or "\\" in relative or any(part in ("", ".", "..") for part in parts)
                or any(ord(char) < 32 or ord(char) == 127 for char in relative)):
            raise ValueError(f"Invalid or duplicate dependency notice: {name!r}")
        total += size
        if total > NOTICE_TOTAL_LIMIT or len(notices) >= NOTICE_COUNT_LIMIT:
            raise ValueError("Dependency notice inventory exceeds its size or file-count limit")
        with open_entry(member) as source:
            data = source.read(NOTICE_LIMIT + 1)
        if len(data) != size:
            raise ValueError(f"Dependency notice length changed: {name}")
        notices[relative] = data
    return notices


def go_notices(scratch, dependency, sdk, pinned_sums):
    path, version = dependency["Path"], dependency["Version"]
    if path == "Go standard library":
        if sdk["GOVERSION"] != version:
            raise ValueError("Current Go SDK does not match the compiled standard library")
        root = Path(sdk["GOROOT"])
        return {file.name: file.read_bytes() for file in root.iterdir()
                if file.name.lower() in NOTICE_NAMES and file.is_file()}
    if (path, version, dependency["Sum"]) not in pinned_sums:
        raise ValueError(f"Linked module is missing from committed go.sum: {path}@{version}")
    module = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", f"{path}@{version}"],
        cwd=scratch, env=GO_ENV, timeout=30,
    ))
    if (module.get("Path"), module.get("Version"), module.get("Sum")) != (path, version, dependency["Sum"]):
        raise ValueError(f"Cached module does not match the compiled dependency: {path}@{version}")
    with zipfile.ZipFile(module["Zip"]) as archive:
        entries = (
            (item.filename, item.file_size,
             not item.is_dir() and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG), item)
            for item in archive.infolist()
        )
        return archive_notices(entries, f"{path}@{version}/", archive.open)


def npm_notices(scratch, cache, name, dependency):
    url = dependency["resolved"]
    source = urlsplit(url)
    if source.scheme != "https" or source.netloc != "registry.npmjs.org" or not source.path.endswith(".tgz"):
        raise ValueError(f"Unreviewed npm archive source for {name}")
    algorithm, _, integrity = dependency["integrity"].partition("-")
    if algorithm != "sha512":
        raise ValueError(f"Unreviewed npm integrity algorithm for {name}")
    expected = base64.b64decode(integrity, validate=True)
    if len(expected) != 64:
        raise ValueError(f"Invalid npm SHA-512 size for {name}")

    # Address cached bytes by the exact SRI digest. Verify them independently
    # below. If npm changes its cache layout, use its supported offline command.
    encoded = expected.hex()
    archive_path = cache / "_cacache/content-v2/sha512" / encoded[:2] / encoded[2:4] / encoded[4:]
    if not archive_path.is_file():
        pack = json.loads(subprocess.check_output(
            ["npm", "pack", "--offline", "--ignore-scripts", "--fetch-retries=0", "--json", url],
            cwd=scratch, timeout=60,
        ))
        filename = pack[0]["filename"]
        if Path(filename).name != filename or Path(filename).suffix != ".tgz":
            raise ValueError(f"Unexpected cached archive name for {name}")
        archive_path = scratch / filename
    if archive_path.is_symlink() or not 0 < archive_path.stat().st_size <= 128 << 20:
        raise ValueError(f"Invalid cached npm archive size for {name}")
    with archive_path.open("rb") as stream:
        if not hmac.compare_digest(hashlib.file_digest(stream, "sha512").digest(), expected):
            raise ValueError(f"Cached npm archive does not match the committed integrity hash: {name}")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            entries = ((item.name, item.size, item.isfile(), item) for item in archive)
            return archive_notices(entries, "package/", archive.extractfile)


def collect(repo, revision, go_dependencies, npm_dependencies):
    notices = bytearray()
    records = []

    def append(ref, name, version, files):
        if not any("/" not in filename for filename in files):
            raise ValueError(f"No top-level license or notice found for {name} {version}")
        hashes = {}
        for filename, data in sorted(files.items()):
            notices.extend(f"\n{name} {version} / {filename}\n\n".encode())
            notices.extend(data)
            notices.extend(b"\n")
            hashes[filename] = hashlib.sha256(data).hexdigest()
        records.append({"spdx_id": ref, "files": hashes})

    # A scratch directory on the checkout drive also works with Windows npm in WSL.
    scratch_parent = repo / "work"
    scratch_parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="debian-notices-", dir=scratch_parent) as temporary:
        scratch = Path(temporary)
        for filename in ("go.mod", "go.sum"):
            data = subprocess.check_output(["git", "-C", str(repo), "show", f"{revision}:{filename}"])
            (scratch / filename).write_bytes(data)
        pinned_sums = {tuple(line.split()) for line in (scratch / "go.sum").read_text(encoding="utf-8").splitlines()}
        subprocess.run(["go", "mod", "verify"], cwd=scratch, env=GO_ENV, check=True, timeout=60)
        sdk = json.loads(subprocess.check_output(
            ["go", "env", "-json", "GOVERSION", "GOROOT"], cwd=scratch, env=GO_ENV, timeout=30,
        ))
        for ref, dependency in go_dependencies:
            append(ref, dependency["Path"], dependency["Version"], go_notices(scratch, dependency, sdk, pinned_sums))
        if npm_dependencies:
            cache = Path(subprocess.check_output(
                ["npm", "config", "get", "cache"], cwd=scratch, text=True, timeout=60,
            ).strip())
            for ref, name, dependency in npm_dependencies:
                append(ref, name, dependency["version"], npm_notices(scratch, cache, name, dependency))
    return bytes(notices), records
