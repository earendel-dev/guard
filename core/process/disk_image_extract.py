"""Read allocated regular files with the pinned Sleuth Kit Python bindings."""

import io
import json
import re
import stat
import sys
import tarfile


class ImageFile:
    def __init__(self, file, size):
        self.file, self.size, self.offset = file, size, 0

    def read(self, length):
        size = min(length, self.size - self.offset)
        data = self.file.read_random(self.offset, size) if size else b""
        if len(data) != size:
            raise OSError("incomplete filesystem file")
        self.offset += size
        return data


def safe_component(raw):
    name = raw.decode("utf-8", errors="strict") if isinstance(raw, bytes) else raw
    if (not name or name in {".", ".."} or name.endswith((".", " "))
            or any(c in name for c in "/\\:")
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError("unsupported filename")
    return name


def admitted_path(directory, raw, seen, depth):
    path = directory + "/" + safe_component(raw)
    if len(path.encode()) > 240 or depth >= 29 or path.casefold() in seen:
        raise ValueError("ambiguous or unsupported file path")
    seen.add(path.casefold())
    return path


def write_member(archive, name, size, source, budget, coverage):
    member = tarfile.TarInfo(name)
    member.mode, member.size = 0o600, size
    archive.addfile(member, source)
    budget[0] -= 1
    coverage["files"] += 1


def walk(tsk, fs, region, archive, budget, coverage):
    root = fs.info.root_inum
    pending = [(root, region, 0)]
    visited = {root}
    seen = set()
    while pending:
        inode, directory, depth = pending.pop()
        for file in fs.open_dir(inode=inode):
            info = file.info
            if not info.name or not info.name.flags & tsk.TSK_FS_NAME_FLAG_ALLOC:
                continue
            if info.name.name in (b".", b".."):
                continue
            if not info.meta or not info.meta.flags & tsk.TSK_FS_META_FLAG_ALLOC:
                coverage["skipped"] += 1
                continue
            if info.meta.type == tsk.TSK_FS_META_TYPE_VIRT:
                continue
            if info.meta.type not in (tsk.TSK_FS_META_TYPE_REG, tsk.TSK_FS_META_TYPE_DIR):
                coverage["special"] += 1
                continue
            try:
                path = admitted_path(directory, info.name.name, seen, depth)
            except ValueError:
                coverage["skipped"] += 1
                continue
            if info.meta.type == tsk.TSK_FS_META_TYPE_DIR:
                if info.meta.addr in visited:
                    coverage["skipped"] += 1
                    continue
                visited.add(info.meta.addr)
                pending.append((info.meta.addr, path, depth + 1))
                continue
            if budget[0] == 0:
                coverage["status"] = "FILE_BUDGET"
                return
            size = info.meta.size
            if size < 0:
                coverage["skipped"] += 1
                continue
            write_member(archive, path, size, ImageFile(file, size), budget, coverage)


def walk_apfs(volume, prefix, archive, budget, coverage):
    root = volume.get_root_directory()
    if root is None:
        raise OSError("missing APFS root directory")
    pending = [(root, prefix, 0)]
    visited, seen = {root.identifier}, set()
    while pending:
        folder, directory, depth = pending.pop()
        for entry in folder.sub_file_entries:
            mode = entry.file_mode
            try:
                path = admitted_path(directory, entry.name, seen, depth)
            except (TypeError, ValueError):
                coverage["skipped"] += 1
                continue
            if stat.S_ISDIR(mode):
                if entry.identifier in visited:
                    coverage["skipped"] += 1
                    continue
                visited.add(entry.identifier)
                pending.append((entry, path, depth + 1))
            elif stat.S_ISREG(mode):
                if budget[0] == 0:
                    return False
                size = entry.size
                if size is None or size < 0:
                    coverage["skipped"] += 1
                    continue
                write_member(archive, path, size, entry, budget, coverage)
            else:
                coverage["special"] += 1
    return True


def read_apfs(region, archive, budget, coverage):
    try:
        import pyfsapfs
    except ImportError:
        return
    coverage["status"] = "UNREADABLE"
    container = pyfsapfs.container()
    try:
        container.open("/work/acquisition/" + region)
    except OSError:
        return
    try:
        if container.is_locked():
            coverage["status"] = "ENCRYPTED"
            return
        coverage["volumes"] = container.number_of_volumes
        for index in range(container.number_of_volumes):
            if budget[0] == 0:
                coverage["status"] = "FILE_BUDGET"
                return
            # Inspect each volume separately. A locked volume remains listed
            # in the counts without trying any password or key.
            try:
                volume = container.get_volume(index)
                locked = volume.is_locked()
            except OSError:
                coverage["unavailable_volumes"] += 1
                continue
            if locked:
                coverage["locked_volumes"] += 1
                continue
            coverage["status"] = "READABLE"
            coverage["opened_volumes"] += 1
            complete = walk_apfs(volume, f"{region}/volume-{index + 1:04d}", archive, budget, coverage)
            if not complete:
                coverage["status"] = "FILE_BUDGET"
                return
        if coverage["volumes"] and coverage["volumes"] == coverage["locked_volumes"]:
            coverage["status"] = "ENCRYPTED"
    finally:
        container.close()


def main():
    request = json.load(sys.stdin)
    with tarfile.open("/work/runtime.tar", "r:") as runtime:
        runtime.extractall("/tmp/runtime", filter="data")
    sys.path.insert(0, "/tmp/runtime")
    import pytsk3

    supported = {"EXT_FAMILY": pytsk3.TSK_FS_TYPE_EXT_DETECT, "FAT": pytsk3.TSK_FS_TYPE_FAT_DETECT}
    budget = [request["max_files"]]
    results = []
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        for region in request["regions"]:
            name = region["name"]
            if not re.fullmatch(r"region-[0-9]{4}", name):
                raise ValueError("invalid partition selector")
            coverage = {"region": name, "status": "UNSUPPORTED", "files": 0, "skipped": 0, "special": 0,
                        "volumes": 0, "opened_volumes": 0, "locked_volumes": 0, "unavailable_volumes": 0}
            results.append(coverage)
            if budget[0] == 0:
                coverage["status"] = "FILE_BUDGET"
                continue
            if region["signature"] == "APFS":
                read_apfs(name, archive, budget, coverage)
                continue
            fs_type = supported.get(region["signature"])
            if fs_type is None:
                continue
            try:
                img = pytsk3.Img_Info("/work/acquisition/" + name)
                fs = pytsk3.FS_Info(img, type=fs_type)
            except (OSError, RuntimeError):
                coverage["status"] = "UNREADABLE"
                continue
            if fs.info.flags & pytsk3.TSK_FS_INFO_FLAG_ENCRYPTED:
                coverage["status"] = "ENCRYPTED"
                continue
            coverage["status"] = "READABLE"
            walk(pytsk3, fs, name, archive, budget, coverage)
        raw = json.dumps({"regions": results}, separators=(",", ":")).encode("ascii")
        summary = tarfile.TarInfo("coverage.json")
        summary.size = len(raw)
        archive.addfile(summary, io.BytesIO(raw))


if __name__ == "__main__":
    main()
