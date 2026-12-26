"""Replace one verified distribution in a deterministic private runtime archive."""

import hashlib
from pathlib import PurePosixPath
import tarfile


def archive_sha256(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 128 << 20:
        raise ValueError("invalid Python runtime archive")
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def replace_distribution(old, wheel, output, remove_prefixes, wheel_roots, expanded_limit):
    members = wheel.infolist()
    if len(members) > 512:
        raise ValueError("too many wheel members")
    replacements = {}
    seen = set()
    expanded = 0
    for entry in members:
        name = entry.filename.removesuffix("/")
        path = PurePosixPath(name)
        mode = (entry.external_attr >> 16) & 0o170000
        expanded += entry.file_size
        if (name in seen or expanded > expanded_limit or not path.parts or path.parts[0] not in wheel_roots
                or "\\" in name or ":" in name or any(part in ("", ".", "..") for part in name.split("/"))
                or mode not in (0, 0o040000 if entry.is_dir() else 0o100000)):
            raise ValueError("unexpected member in reviewed wheel")
        seen.add(name)
        if not entry.is_dir():
            replacements[name] = entry

    kept = {item.name: item for item in old.getmembers() if not item.name.startswith(remove_prefixes)}
    if kept.keys() & replacements.keys():
        raise ValueError("wheel member overlaps a retained dependency")
    with tarfile.open(output, "x:", format=tarfile.USTAR_FORMAT) as combined:
        for name in sorted(kept.keys() | replacements.keys()):
            if name in kept:
                member = kept[name]
                with old.extractfile(member) as data:
                    combined.addfile(member, data)
                continue
            entry = replacements[name]
            member = tarfile.TarInfo(name)
            member.size = entry.file_size
            member.mode = 0o600
            with wheel.open(entry) as data:
                combined.addfile(member, data)
