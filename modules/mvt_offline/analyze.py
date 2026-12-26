"""Bounded offline MVT adapter. Evidence is data; no acquisition or external lookup exists."""
import contextlib
from bisect import bisect_left
import datetime
import hashlib
import io
import ipaddress
from importlib.metadata import version
import json
import logging
import math
import os
import pathlib
import plistlib
import re
import sqlite3
import sys
import tarfile
import time
import zipfile
import zoneinfo


PACKAGE_ID = re.compile(r"android|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
TIMELINE_WINDOW_MS = 120000
TIMELINE_LINK_LIMIT = 512


def adapt_package_list(text):
    """Use the installed application and the separate installer field from the same ADB row."""
    rows = {}
    unsupported = invalid_installers = 0
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        token = fields[0]
        name = token.removeprefix("package:")
        if name.startswith("/") and "=" in name:
            name = name.rsplit("=", 1)[1]
        if not token.startswith("package:") or len(name) > 255 or not PACKAGE_ID.fullmatch(name):
            unsupported += 1
            continue
        if name in rows:
            rows[name]["installer"] = None
            unsupported += 1
            continue
        claims = [field.removeprefix("installer=") for field in fields[1:] if field.startswith("installer=")]
        installer = None
        if len(claims) == 1 and len(claims[0]) <= 255 and PACKAGE_ID.fullmatch(claims[0]):
            installer = claims[0]
        elif claims and claims != ["null"]:
            invalid_installers += 1
        rows[name] = {"name": name, "installer": installer, "system": None, "files": []}
    packages = list(rows.values())
    coverage = {"packages": len(packages), "reported_installers": sum(row["installer"] is not None for row in packages),
                "invalid_installer_rows": invalid_installers}
    return packages, unsupported, coverage


def attach_apk_files(packages, files):
    """Bind exact captured digest records to adapted package claims transactionally."""
    if not isinstance(files, list) or len(files) > 4096:
        raise ValueError("invalid APK digest inventory")
    indexed = {row['name']: row for row in packages}
    seen = set()
    for file in files:
        if (not isinstance(file, dict) or set(file) - {'certificate'} != {'package', 'artifact', 'sha256'}
                or not isinstance(file['package'], str) or file['package'] not in indexed
                or not isinstance(file['artifact'], str)
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', file['artifact'])
                or file['artifact'] in seen or not isinstance(file['sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', file['sha256'])):
            raise ValueError("invalid or ambiguous APK digest record")
        if 'certificate' in file:
            cert = file['certificate']
            lengths = {'Md5': 32, 'Sha1': 40, 'Sha256': 64}
            if (not isinstance(cert, dict) or set(cert) != set(lengths)
                    or any(not isinstance(cert[k], str) or len(cert[k]) != size
                           or not re.fullmatch(r'[0-9a-f]+', cert[k]) for k, size in lengths.items())):
                raise ValueError("invalid APK signer fingerprints")
        seen.add(file['artifact'])
    for file in files:
        item = {'sha256': file['sha256']}
        if 'certificate' in file:
            item['certificate'] = file['certificate']
        indexed[file['package']]['files'].append(item)
    return len(files)


def verify_metadata_outputs(outputs, artifacts, packages):
    """Check actual parser records before accepting a metadata run with no alerts."""
    expected = {}
    if packages is not None:
        expected['aqf_packages.json'] = packages
    settings = []
    for namespace in ('global', 'secure', 'system'):
        key = 'settings-' + namespace
        if key in artifacts:
            for line in artifacts[key].splitlines():
                name, separator, value = line.strip().partition('=')
                if separator:
                    settings.append({'namespace': namespace, 'user': None, 'name': name, 'value': value})
    if any(key.startswith('settings-') for key in artifacts):
        expected['aqf_settings.json'] = settings
    if 'processes' in artifacts:
        processes = []
        lines = [line for line in artifacts['processes'].splitlines() if line.strip()]
        for line in lines[1:]:
            user, pid, ppid, command = line.split(None, 3)
            processes.append({'user': user, 'pid': int(pid), 'ppid': int(ppid), 'command': command.strip('[]')})
        expected['aqf_processes.json'] = processes
    for name, records in expected.items():
        actual = json.loads(outputs.get(name, '[]'))
        if (not isinstance(actual, list)
                or sorted(json.dumps(row, sort_keys=True) for row in actual)
                != sorted(json.dumps(row, sort_keys=True) for row in records)):
            raise ValueError('MVT metadata record coverage mismatch: ' + name)
    if 'properties' in artifacts:
        actual = json.loads(outputs.get('aqf_get_prop.json', '[]'))
        if not isinstance(actual, list):
            raise ValueError('MVT property record format mismatch')
        for name, value in re.findall(r'^\[([^]\r\n]+)\]: \[(.*)\]\r?$', artifacts['properties'], re.MULTILINE):
            if {'name': name, 'value': value} not in actual:
                raise ValueError('MVT property record coverage mismatch')


def androidqf_mounts(rows):
    records, skipped = [], 0
    for line in "\n".join(rows).splitlines():
        line = line.strip()
        if not line:
            continue
        device, on, target = line.partition(" on ")
        mount_point, kind, filesystem = target.partition(" type ")
        mount_options = ""
        if filesystem.endswith(")") and "(" in filesystem:
            filesystem, options = filesystem.split("(", 1)
            mount_options = options[:-1].strip()
        if not on or not kind or not all(value.strip() for value in (device, mount_point, filesystem)):
            skipped += 1
            continue
        device, mount_point, filesystem = device.strip(), mount_point.strip(), filesystem.strip()
        options = [value.strip() for value in mount_options.split(",") if value.strip()]
        records.append({
            'device': device, 'mount_point': mount_point, 'filesystem_type': filesystem,
            'mount_options': mount_options, 'options_list': options,
            'is_system_partition': mount_point.startswith(('/system', '/vendor', '/product')),
            'is_read_write': 'rw' in options,
        })
    return records, skipped


def inspect_androidqf(root, inputs, process_basename="ps.txt"):
    """Account for supported saved metadata without trusting exit zero or alerts."""
    summary = {'schema': 1, 'files': [], 'verified_records': 0, 'unverified_files': 0}
    expected, single = {}, set()
    fields = dict(zip('LABEL USER PID TID PPID VSZ RSS WCHAN ADDR S PRI NI RTPRIO SCH PCY TIME CMD NAME'.split(),
                      'label user pid tid ppid virtual_memory_size resident_set_size wchan address state priority nice realtime_priority scheduler policy cpu_time command command'.split()))
    integers = {'pid', 'tid', 'ppid', 'virtual_memory_size', 'resident_set_size', 'priority', 'nice'}
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate AndroidQF JSON field')
            value[key] = item
        return value
    def read_records(text):
        return json.loads(text, object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite AndroidQF JSON')))
    for name, artifact in sorted(inputs.items()):
        base = pathlib.PurePosixPath(name).name
        module = {'packages.json': 'aqf_packages', 'getprop.txt': 'aqf_get_prop', process_basename: 'aqf_processes',
                  'files.json': 'aqf_files', 'mounts.json': 'mounts', 'root_binaries.json': 'root_binaries'}.get(base)
        namespace = None
        if base.startswith('settings_') and base.endswith('.txt'):
            namespace = base[base.rfind('_') + 1:-4]
            if not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', namespace):
                raise ValueError('unsupported AQF settings namespace')
            module = 'aqf_settings'
        row = {'path': name, 'artifact': artifact, 'module': module or '',
               'status': 'UNVERIFIED', 'records': 0, 'unsupported_lines': 0}
        summary['files'].append(row)
        if module is None:
            summary['unverified_files'] += 1
            continue
        if base in single:
            raise ValueError('ambiguous AndroidQF parser input')
        single.add(base)
        text = root.joinpath(*pathlib.PurePosixPath(name).parts).read_bytes().decode('utf-8')
        records = []
        if module == 'aqf_packages':
            records = read_records(text)
            if (not isinstance(records, list) or len(records) > 4096
                    or any(not isinstance(p, dict) or not isinstance(p.get('name'), str)
                           or 'installer' not in p or 'system' not in p for p in records)):
                raise ValueError('unsupported AQF package records')
        elif module == 'aqf_get_prop':
            pattern = re.compile(r'^[ \t]*\[([^]]+)\]: \[(.*?)\][ \t\r]*$', re.MULTILINE | re.DOTALL)
            end = 0
            for match in pattern.finditer(text):
                row['unsupported_lines'] += sum(bool(line.strip()) for line in text[end:match.start()].splitlines())
                records.append({'name': match[1], 'value': match[2]})
                end = match.end()
            row['unsupported_lines'] += sum(bool(line.strip()) for line in text[end:].splitlines())
        elif module == 'aqf_settings':
            for line in text.splitlines():
                key, separator, value = line.strip().partition('=')
                if not separator:
                    row['unsupported_lines'] += bool(line.strip())
                    continue
                records.append({'namespace': namespace, 'user': None, 'name': key, 'value': value})
        elif module == 'aqf_files':
            try:
                records = read_records(text)
            except json.JSONDecodeError:
                records = [read_records(line) for line in text.splitlines() if line.strip()]
            if not isinstance(records, list) or any(
                    not isinstance(entry, dict) or not isinstance(entry.get('path'), str)
                    for entry in records):
                raise ValueError('invalid AndroidQF file inventory')
        elif module in ('mounts', 'root_binaries'):
            raw = read_records(text)
            if not isinstance(raw, list):
                raise ValueError('AndroidQF source must contain a list')
            if module == 'mounts':
                if any(not isinstance(line, str) for line in raw):
                    raise ValueError('invalid AndroidQF mount line')
                records, row['unsupported_lines'] = androidqf_mounts(raw)
            else:
                records = [{'path': item.strip(), 'binary_name': item.rsplit('/', 1)[-1].lower()}
                           for item in raw if isinstance(item, str) and item]
                row['unsupported_lines'] = len(raw) - len(records)
        else:
            lines = [line for line in text.splitlines() if line.strip()]
            headers = lines[0].split() if lines else []
            keys = [fields.get(header) for header in headers]
            if not headers or None in keys or len(set(keys)) != len(keys):
                row['unsupported_lines'] = len(lines)
            else:
                for line in lines[1:]:
                    values = line.split(None, len(headers) - 1)
                    try:
                        if len(values) != len(keys):
                            raise ValueError('incomplete process row')
                        records.append({key: int(value) if key in integers else value.strip('[]') if key == 'command' else value for key, value in zip(keys, values)})
                    except ValueError:
                        row['unsupported_lines'] += 1
        if len(records) > 10000:
            raise ValueError('AndroidQF parser record budget exceeded')
        expected.setdefault(module + '.json', []).extend(records)
        row['records'] = len(records)
        row['status'] = 'PARTIAL' if row['unsupported_lines'] else 'VERIFIED' if records else 'EMPTY'
        summary['verified_records'] += len(records)
    if not summary['verified_records']:
        raise ValueError('no independently accountable AndroidQF metadata records')
    if expected.get('aqf_files.json'):
        tz = next((prop['value'] for prop in expected.get('aqf_get_prop.json', [])
                   if prop['name'] == 'persist.sys.timezone'), None)
        source_zone = zoneinfo.ZoneInfo(tz or 'UTC')
        for entry in expected['aqf_files.json']:
            for field in ('access_time', 'changed_time', 'modified_time'):
                if field in entry:
                    seconds = entry[field]
                    if type(seconds) not in (int, float) or not math.isfinite(seconds):
                        raise ValueError('invalid AndroidQF file timestamp')
                    entry[field] = datetime.datetime.fromtimestamp(seconds, source_zone).strftime('%Y-%m-%d %H:%M:%S.%f')
    if len(json.dumps(summary).encode()) > 1024 * 1024:
        raise ValueError('AndroidQF coverage summary exceeds output budget')
    return summary, expected


def verify_androidqf_outputs(expected, outputs):
    for name, records in expected.items():
        actual = json.loads(outputs.get(name, '[]'))
        if name == 'root_binaries.json' and isinstance(actual, list):
            actual = [{key: item.get(key) for key in ('path', 'binary_name')} for item in actual]
        if (not isinstance(actual, list)
                or sorted(json.dumps(row, sort_keys=True) for row in actual)
                != sorted(json.dumps(row, sort_keys=True) for row in records)):
            raise ValueError('MVT AndroidQF record coverage mismatch: ' + name)


def inspect_bugreport(path, inputs, hashes, archive_sha256):
    """Verify all preserved ZIP members before handing the original to MVT."""
    with zipfile.ZipFile(path) as archive:
        files = [entry for entry in archive.infolist() if not entry.is_dir()]
        if not 1 <= len(files) <= 4096 or len({e.filename for e in files}) != len(files):
            raise ValueError("invalid bugreport file count or duplicate members")
        if {e.filename for e in files} != set(inputs):
            raise ValueError("original bugreport ZIP inventory mismatch")
        total = 0
        for entry in files:
            name = entry.filename
            if (entry.flag_bits & 1 or not 0 <= entry.file_size <= 32 * 1024 * 1024
                    or name.startswith('/') or '\\' in name or ':' in name
                    or any(p in ('', '.', '..') for p in name.split('/'))
                    or any(ord(c) < 32 or ord(c) == 127 for c in name)):
                raise ValueError("unsafe or unsupported bugreport ZIP member")
            total += entry.file_size
            if total > 128 * 1024 * 1024:
                raise ValueError("bugreport expansion exceeds profile")
            with archive.open(entry) as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != hashes[name]:
                    raise ValueError("original bugreport ZIP member digest mismatch")
        if 'main_entry.txt' in inputs:
            if archive.getinfo('main_entry.txt').file_size > 4096:
                raise ValueError("oversized bugreport entry pointer")
            primary = archive.read('main_entry.txt').decode('utf-8').strip()
            if primary not in inputs or primary == 'main_entry.txt':
                raise ValueError("bugreport entry pointer must name a preserved member")
        else:
            candidates = [name for name in inputs if re.fullmatch(r'dumpState_[^/]*\.log', name)]
            if not candidates:
                candidates = [name for name in inputs if name.endswith('/dumpsys.txt')]
            if len(candidates) != 1:
                raise ValueError("exactly one direct bugreport entry required; nested OEM ZIPs are unsupported")
            primary = candidates[0]
        if archive.getinfo(primary).file_size == 0:
            raise ValueError("empty primary bugreport")
    return {"primary_path": primary, "artifact": inputs[primary], "archive_sha256": archive_sha256,
            "timestamp_source": "ORIGINAL_ZIP_DEVICE_WALLCLOCK"}


def unpack_runtime(archive, destination):
    return unpack_archive(archive, destination, 4096, 96 * 1024 * 1024, 16 * 1024 * 1024)


def unpack_archive(archive, destination, max_files, max_total, max_member, androidqf=False):
    """Copy bounded regular members, with optional AndroidQF log times."""
    destination = pathlib.Path(destination)
    destination.mkdir(mode=0o700)
    count = total = 0
    seen = set()
    with tarfile.open(archive, mode="r:") as source:
        for member in source:
            count += 1
            name = pathlib.PurePosixPath(member.name)
            if (count > max_files or not member.isfile() or name.is_absolute()
                    or any(p in ("..", ".") for p in member.name.split("/"))
                    or any(ord(c) < 32 or ord(c) == 127 for c in member.name)
                    or "\\" in member.name or ":" in member.name or len(member.name) > 240
                    or member.name in seen or member.size < 0 or member.size > max_member):
                raise ValueError("invalid dependency archive member")
            seen.add(member.name)
            total += member.size
            if total > max_total:
                raise ValueError("dependency expansion budget exceeded")
            target = destination.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError("unreadable dependency member")
            remaining = member.size
            with target.open("xb") as output:
                while remaining:
                    chunk = stream.read(min(65536, remaining))
                    if not chunk:
                        raise ValueError("truncated dependency archive")
                    output.write(chunk)
                    remaining -= len(chunk)
            target.chmod(0o600)
            if androidqf and "/logs/" in "/" + member.name:
                recorded = member.pax_headers.get("mtime", str(member.mtime))
                if not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,9})?", recorded):
                    raise ValueError("unsupported AndroidQF log modification time")
                seconds, _, fraction = recorded.partition(".")
                stamp_ns = int(seconds) * 10**9 + int(fraction.ljust(9, "0"))
                if not 0 <= stamp_ns < 4_354_819_200 * 10**9:
                    raise ValueError("unsupported AndroidQF log modification time")
                os.utime(target, ns=(stamp_ns, stamp_ns), follow_symlinks=False)
    return count


class BoundedLog(io.TextIOBase):
    def __init__(self):
        self.parts = []
        self.remaining = 65536
        self.truncated = False

    def write(self, text):
        size = len(text)
        self.parts.append(text[:self.remaining])
        if size > self.remaining:
            self.truncated = True
        self.remaining = max(0, self.remaining - size)
        return size

    def value(self):
        return "".join(self.parts)


class MVTFailureObserver(logging.Handler):
    """Upstream can catch module errors and still return exit status zero."""
    def __init__(self, include_errors=True):
        super().__init__()
        self.failed = False
        self.include_errors = include_errors

    def emit(self, record):
        # MVT uses custom 45/55/65 levels for findings, not operational failures.
        if self.include_errors and record.levelno in (logging.ERROR, logging.CRITICAL) or record.exc_info:
            self.failed = True


def ios_mvt_decryption_receipt(root, backup, inputs, hashes, tree=False):
    """Bind an owner-selected MVT plaintext copy to its supplied --hashes receipt."""
    receipt = backup / "info.json"
    receipt_path = receipt.relative_to(root).as_posix()
    if receipt_path not in inputs or receipt.stat().st_size > (12 if tree else 2) * 1024 * 1024:
        raise ValueError("bounded MVT decryption receipt is required")

    def unique_object(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate MVT receipt field")
        return data

    def hash_inventory(records):
        if not isinstance(records, list) or not 0 < len(records) <= (24576 if tree else 4096):
            raise ValueError("invalid MVT decryption receipt inventory")
        names = {}
        for row in records:
            if not isinstance(row, dict) or row.keys() != {"file_path", "sha256"}:
                raise ValueError("invalid MVT decryption receipt row")
            path, digest = row["file_path"], row["sha256"]
            if (not isinstance(path, str) or len(path.encode()) > 4096 or not path
                    or any(ord(char) < 32 or ord(char) == 127 for char in path)
                    or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
                raise ValueError("invalid MVT decryption receipt path or digest")
            # Producer paths can be absolute or use Windows separators; they are never opened.
            portable = path.replace("\\", "/")
            if portable in names:
                raise ValueError("duplicate file in MVT decryption receipt")
            names[portable] = digest
        manifests = [name for name in names if name == "Manifest.db" or name.endswith("/Manifest.db")]
        if len(manifests) != 1:
            raise ValueError("ambiguous MVT decryption receipt root")
        prefix = manifests[0][:-len("Manifest.db")]
        relative = {}
        for name, digest in names.items():
            if not name.startswith(prefix):
                raise ValueError("MVT receipt contains multiple input roots")
            suffix = name[len(prefix):]
            if any(part in ("", ".", "..") for part in suffix.split("/")):
                raise ValueError("unusable relative file in MVT decryption receipt")
            relative[suffix] = digest
        return relative

    recorded = json.loads(receipt.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(recorded, dict) or recorded.keys() != {"encrypted", "decrypted"}:
        raise ValueError("invalid MVT decryption receipt")
    encrypted = hash_inventory(recorded["encrypted"])
    decrypted = hash_inventory(recorded["decrypted"])
    captured = {path.relative_to(backup).as_posix(): hashes[name]
                for name in inputs if name != receipt_path
                for path in [root / name] if path.is_relative_to(backup)}
    if len(captured) != len(inputs) - 1 or captured != decrypted:
        raise ValueError("MVT decryption receipt and preserved plaintext copy disagree")
    if (encrypted["Manifest.db"] == decrypted["Manifest.db"]
            or any(not encrypted.get(name) or encrypted[name] != decrypted.get(name)
                   for name in ("Info.plist", "Manifest.plist"))):
        raise ValueError("MVT decryption receipt does not describe distinct source and plaintext manifests")
    return inputs[receipt_path]


def inspect_ios_backup(root, inputs, hashes=None, use_decryption_receipt=False, tree=False):
    """Read inert modern backup metadata and account for every manifest file reference."""
    class UniqueDict(dict):
        def __setitem__(self, key, value):
            if key in self:
                raise ValueError("duplicate backup plist field")
            super().__setitem__(key, value)

    def read_plist(path):
        if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("missing or oversized backup plist")
        result = plistlib.loads(path.read_bytes(), dict_type=UniqueDict)
        if not isinstance(result, dict):
            raise ValueError("backup plist must be a dictionary")
        return result

    candidates = [p for p in root.rglob("Info.plist") if p.is_file() and (p.parent / "Manifest.plist").is_file()]
    if len(candidates) != 1:
        raise ValueError("select exactly one modern backup; ambiguous or absent control metadata")
    backup = candidates[0].parent
    info = read_plist(backup / "Info.plist")
    manifest = read_plist(backup / "Manifest.plist")
    encrypted = manifest.get("IsEncrypted")
    if not isinstance(encrypted, bool):
        raise ValueError("explicit backup encryption metadata required")
    status = read_plist(backup / "Status.plist") if (backup / "Status.plist").is_file() else {}
    snapshot = status.get("SnapshotState", "UNKNOWN")
    if not isinstance(snapshot, str) or len(snapshot) > 128:
        raise ValueError("invalid backup snapshot state")
    summary = {"schema": 1, "encrypted": encrypted, "manifest_assessed": False, "snapshot_state": snapshot,
               "device": {}, "manifest_records": [], "missing_files": 0,
               "status": "ENCRYPTED_NOT_ANALYZED" if encrypted else "PARTIAL",
               "control_artifacts": {}, "unlisted_artifacts": []}
    for name in ("Info.plist", "Manifest.plist", "Manifest.db", "Status.plist"):
        path = (backup / name).relative_to(root).as_posix()
        if path in inputs:
            summary["control_artifacts"][name] = inputs[path]
    for key in ("Product Type", "Product Version", "Build Version", "Device Name"):
        value = info.get(key)
        if value is not None:
            if not isinstance(value, str) or len(value.encode()) > 256:
                raise ValueError("invalid bounded device metadata")
            summary["device"][key] = value
    if use_decryption_receipt:
        if not encrypted:
            raise ValueError("the MVT plaintext copy must retain its original backup encryption declaration")
        summary["decryption_receipt"] = ios_mvt_decryption_receipt(root, backup, inputs, hashes, tree)
        summary["status"] = "PARTIAL"
    elif encrypted:
        summary["unlisted_artifacts"] = sorted(set(inputs.values()) - set(summary["control_artifacts"].values()))
        return backup, summary
    database = backup / "Manifest.db"
    if not database.is_file():
        raise ValueError("modern backup requires Manifest.db; no legacy or filesystem fallback")
    if any((backup / name).exists() for name in ("Manifest.db-wal", "Manifest.db-shm", "Manifest.db-journal")):
        raise ValueError("live SQLite sidecars require separately verified backup finalization; originals retained")
    seen = set()
    referenced = set(summary["control_artifacts"].values())
    if use_decryption_receipt:
        referenced.add(summary["decryption_receipt"])
    with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection:
        connection.execute("PRAGMA query_only=ON")
        # Read only a fixed ordinary table; evidence cannot supply SQL or extensions.
        schema = connection.execute("SELECT type, sql FROM sqlite_schema WHERE name='Files'").fetchall()
        if len(schema) != 1 or schema[0][0] != "table" or "VIRTUAL" in schema[0][1].upper():
            raise ValueError("backup Files table is absent or unsupported")
        steps = 0
        def progress():
            nonlocal steps
            steps += 1
            return int(steps > (90000 if tree else 10000))
        connection.set_progress_handler(progress, 100)
        cursor = connection.execute("SELECT fileID,domain,relativePath,flags FROM Files ORDER BY fileID")
        for index, (file_id, domain, relative, flags) in enumerate(cursor):
            if index >= (32768 if tree else 4096) or not isinstance(file_id, str) or not re.fullmatch(r"[0-9a-f]{40}", file_id) or file_id in seen:
                raise ValueError("backup manifest has oversized, duplicate or invalid file identities; no sampling")
            if not isinstance(domain, str) or len(domain.encode()) > 256 or not isinstance(relative, str) or len(relative.encode()) > 2048 or type(flags) is not int or flags not in (1, 2, 4):
                raise ValueError("unsupported backup manifest row")
            seen.add(file_id)
            row = {"file_id": file_id, "domain": domain, "relative_path": relative, "flags": flags, "status": "NOT_REGULAR_FILE"}
            if flags == 1:
                names = [(backup / file_id).relative_to(root).as_posix(), (backup / file_id[:2] / file_id).relative_to(root).as_posix()]
                matches = [name for name in names if name in inputs]
                if len(matches) > 1:
                    raise ValueError("ambiguous flat and partitioned backup file")
                row["status"] = "PRESENT" if matches else "MISSING"
                if matches:
                    row["artifact"] = inputs[matches[0]]
                    referenced.add(row["artifact"])
                else:
                    summary["missing_files"] += 1
            summary["manifest_records"].append(row)
    summary["manifest_assessed"] = True
    summary["unlisted_artifacts"] = sorted(set(inputs.values()) - referenced)
    if len(json.dumps(summary).encode()) > (10 if tree else 1) * 1024 * 1024:
        raise ValueError("complete backup coverage metadata exceeds output budget; no sampling")
    return backup, summary


# Fixed projections for comparing saved browser evidence with the indicator
# inputs emitted by the reviewed MVT modules. Only digests leave this reader.
IOS_BROWSER_PROJECTIONS = (
    ("chrome_history", "faf971ce92c3ac508c018dce1bef2a8b8e9838f1",
     "AppDomain-com.google.chrome.ios", "Library/Application Support/Google/Chrome/Default/History",
     ("visits", "urls"), "SELECT v.id, u.id, u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url"),
    ("chrome_favicon", "55680ab883d0fdcffd94f959b1632e5fbbb18c5b",
     "AppDomain-com.google.chrome.ios", "Library/Application Support/Google/Chrome/Default/Favicons",
     ("icon_mapping", "favicons", "favicon_bitmaps"),
     "SELECT m.page_url, i.url FROM icon_mapping m JOIN favicons i ON i.id = m.icon_id "
     "JOIN favicon_bitmaps b ON b.icon_id = i.id"),
    ("firefox_history", "2e57c396a35b0d1bcbc624725002d98bd61d142b",
     "AppDomainGroup-group.org.mozilla.ios.Firefox", "profile.profile/browser.db",
     ("visits", "history"), "SELECT v.id, h.url FROM visits v JOIN history h ON h.id = v.siteID"),
    ("firefox_favicon", "2e57c396a35b0d1bcbc624725002d98bd61d142b",
     "AppDomainGroup-group.org.mozilla.ios.Firefox", "profile.profile/browser.db",
     ("favicons", "favicon_sites", "history"),
     "SELECT f.id, h.id, f.url, h.url FROM favicon_sites s JOIN favicons f ON f.id = s.faviconID "
     "JOIN history h ON h.id = s.siteID"),
)


def browser_row_digest(values, types):
    digest = hashlib.sha256()
    for value, expected in zip(values, types, strict=True):
        if type(value) is not expected:
            raise ValueError("unsupported browser row value")
        if expected is int:
            digest.update(b"i" + value.to_bytes(8, "big", signed=True))
        else:
            encoded = value.encode("utf-8")
            if len(encoded) > 8192:
                raise ValueError("browser URL exceeds comparison bounds")
            digest.update(b"s" + len(encoded).to_bytes(4, "big") + encoded)
    return digest.hexdigest()


def read_browser_projection(database, tables, statement, project):
    steps = 0
    def progress():
        nonlocal steps
        steps += 1
        return int(steps > 5000)

    try:
        with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection:
            connection.set_progress_handler(progress, 100)
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            for table in tables:
                kind = connection.execute(
                    "SELECT type FROM pragma_table_list WHERE schema='main' AND name=?", (table,),
                ).fetchall()
                if kind != [("table",)]:
                    return "UNSUPPORTED_DATABASE", None

            def authorize(action, table, _column, schema, _origin):
                if action == sqlite3.SQLITE_SELECT or (action == sqlite3.SQLITE_READ and schema == "main" and table in tables):
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY

            connection.set_authorizer(authorize)
            keys = []
            for row in connection.execute(statement):
                if len(keys) == 2048:
                    return "COMPARISON_LIMIT", None
                keys.append(project(row))
            return "READ", keys
    except (sqlite3.Error, plistlib.InvalidFileException, ValueError, OverflowError, RecursionError, TypeError):
        return ("COMPARISON_LIMIT" if steps > 5000 else "UNSUPPORTED_DATABASE"), None


def inspect_ios_browser_originals(root, backup, inputs, hashes, summary):
    manifest = summary["manifest_records"]
    by_identity = {}
    for record in manifest:
        by_identity.setdefault((record["domain"], record["relative_path"]), []).append(record)
    field_types = {
        "chrome_history": (int, int, str, int), "chrome_favicon": (str, str),
        "firefox_history": (int, str), "firefox_favicon": (int, int, str, str),
    }
    originals = {}
    for module, file_id, domain, relative, tables, statement in IOS_BROWSER_PROJECTIONS:
        rows = by_identity.get((domain, relative), [])
        if len(rows) != 1 or rows[0]["file_id"] != file_id or rows[0]["status"] != "PRESENT":
            continue
        artifact = rows[0]["artifact"]
        names = [name for name in (backup / file_id, backup / file_id[:2] / file_id)
                 if inputs.get(name.relative_to(root).as_posix()) == artifact]
        if len(names) != 1:
            continue
        database = names[0]
        source = database.relative_to(root).as_posix()
        result = {"artifact": artifact, "sha256": hashes[source], "status": "SIDECAR_PRESENT"}
        if not any((domain, relative + suffix) in by_identity or database.with_name(database.name + suffix).exists()
                   for suffix in ("-wal", "-shm", "-journal")):
            result["status"], keys = read_browser_projection(
                database, tables, statement, lambda row: browser_row_digest(row, field_types[module]),
            )
            if keys is not None:
                result["keys"] = keys
        originals[module] = result
    return originals


def safari_source_time(seconds):
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 < seconds < 3124224000:
        raise ValueError("unsupported Safari source timestamp")
    observed = datetime.datetime.fromtimestamp(seconds + 978307200, datetime.timezone.utc)
    return observed.strftime("%Y-%m-%d %H:%M:%S.%f")


def safari_history_digest(row):
    visit_id, page_id, url, seconds = row
    return browser_row_digest((visit_id, page_id, url, safari_source_time(seconds)), (int, int, str, str))


def safari_state_digest(row):
    class UniqueSessionDict(dict):
        def __setitem__(self, key, value):
            if key in self:
                raise ValueError("duplicate Safari session key")
            super().__setitem__(key, value)

    address, seconds, blob = row
    addresses = []
    if blob is not None and blob != b"":
        if type(blob) is not bytes or not 4 < len(blob) <= 256 * 1024:
            raise ValueError("unsupported Safari session data size")
        session = plistlib.loads(blob[4:], dict_type=UniqueSessionDict)
        if not isinstance(session, dict):
            raise ValueError("invalid Safari session data")
        history = session.get("SessionHistory", {})
        if not isinstance(history, dict):
            raise ValueError("invalid Safari session history")
        entries = history.get("SessionHistoryEntries", [])
        if not isinstance(entries, list) or len(entries) > 64:
            raise ValueError("unsupported Safari session history")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("SessionHistoryEntryURL"), str):
                raise ValueError("invalid Safari session address")
            addresses.append(entry["SessionHistoryEntryURL"])
    fields = (address, safari_source_time(seconds), len(addresses), *addresses)
    return browser_row_digest(fields, (str, str, int) + (str,) * len(addresses))


SAFARI_PROJECTIONS = {
    "History.db": ("safari_history", ("history_visits", "history_items"), safari_history_digest,
                   "SELECT v.id, i.id, i.url, v.visit_time FROM history_visits v JOIN history_items i ON i.id = v.history_item"),
    "BrowserState.db": ("safari_browser_state", ("tabs", "tab_sessions"), safari_state_digest,
                        "SELECT t.url, t.last_viewed_time, s.session_data FROM tabs t JOIN tab_sessions s ON t.uuid = s.tab_uuid"),
}


def inspect_filesystem_safari(root, filesystem_root, inputs, hashes):
    base = root / filesystem_root
    projected = {}
    rows = 0
    for source, artifact in inputs.items():
        database = root / source
        if not database.is_relative_to(base):
            continue
        relative = database.relative_to(base).as_posix()
        if not re.fullmatch(r"private/var/mobile/Library/Safari/(?:Profiles/[^/]+/)?(?:History\.db|BrowserState\.db)", relative):
            continue
        module, tables, project, query = SAFARI_PROJECTIONS[database.name]
        result = {"artifact": artifact, "sha256": hashes[source], "status": "SIDECAR_PRESENT"}
        if not any(database.with_name(database.name + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
            result["status"], keys = read_browser_projection(database, tables, query, project)
            if keys is not None:
                rows += len(keys)
                result["keys"] = keys
        projected.setdefault(module, {})[artifact] = result
        if sum(map(len, projected.values())) > 32 or rows > 4096:
            return {"limit_reached": True, "sources": {}}
    return {"sources": projected}


def inspect_safari_originals(root, backup, inputs, hashes, summary):
    by_identity = {}
    for record in summary["manifest_records"]:
        by_identity.setdefault((record["domain"], record["relative_path"]), []).append(record)
    sources = []
    for (domain, relative), rows in by_identity.items():
        match = re.fullmatch(r"Library/Safari/(?:Profiles/([^/\\]+)/)?(History\.db|BrowserState\.db)", relative)
        if not match or match[1] in (".", "..") or len(rows) != 1 or rows[0]["status"] != "PRESENT":
            continue
        sources.append((domain, relative, rows[0], SAFARI_PROJECTIONS[match[2]]))
    if len(sources) > 32:
        return {"limit_reached": True, "sources": {}}
    row_count = 0
    projected = {}
    for domain, relative, record, (module, tables, project, query) in sources:
        file_id, artifact = record["file_id"], record["artifact"]
        database = backup / file_id[:2] / file_id
        source = database.relative_to(root).as_posix()
        if inputs.get(source) != artifact:
            continue
        result = {"artifact": artifact, "sha256": hashes[source], "status": "SIDECAR_PRESENT"}
        if not any((domain, relative + suffix) in by_identity or database.with_name(database.name + suffix).exists()
                   for suffix in ("-wal", "-shm", "-journal")):
            result["status"], keys = read_browser_projection(database, tables, query, project)
            if keys is not None:
                row_count += len(keys)
                if row_count > 4096:
                    return {"limit_reached": True, "sources": {}}
                result["keys"] = keys
        projected.setdefault(module, {})[artifact] = result
    return {"sources": projected}


def intrusion_ip(value):
    if not isinstance(value, str) or len(value) > 46 or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value.removeprefix("/")))
    except ValueError:
        return None


def intrusion_network_values(kind, raw):
    package = raw.get("package_name")
    if not isinstance(package, str) or len(package) > 255 or not PACKAGE_ID.fullmatch(package):
        return None
    if kind == "connect_event":
        ip = intrusion_ip(raw.get("ip_address"))
        return (package, ip) if ip is not None else None
    host, values = raw.get("hostname"), raw.get("ip_addresses")
    if (not isinstance(host, str) or not 0 < len(host) <= 253
            or not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?", host)
            or not isinstance(values, list) or not 0 < len(values) <= 16):
        return None
    ips = {intrusion_ip(value) for value in values}
    return (package, host, ips) if None not in ips else None


def correlate_intrusion_network(events):
    """Find uniquely eligible earlier DNS answers for connections in saved logs."""
    summary = {"window_ms": TIMELINE_WINDOW_MS, "dns_usable": 0, "dns_unusable": 0,
               "connection_unusable": 0, "connection_unmatched": 0, "connection_ambiguous": 0,
               "matched": 0, "links_omitted": 0, "links": []}
    buckets, connections = {}, []
    for kind, fields, ref in events:
        if kind == "dns_event":
            if fields is None:
                summary["dns_unusable"] += 1
                continue
            pkg, host, ips = fields
            summary["dns_usable"] += 1
            for ip in ips:
                buckets.setdefault((pkg, ip), []).append((ref["time_ms"], ref["artifact"], ref["line"], host))
        else:
            if fields is None:
                summary["connection_unusable"] += 1
                continue
            pkg, ip = fields
            connections.append((ref["time_ms"], ref["artifact"], ref["line"], pkg, ip))
    for entries in buckets.values():
        entries.sort()
    for time_ms, artifact, line, pkg, ip in sorted(connections):
        entries = buckets.get((pkg, ip), [])
        first = bisect_left(entries, (time_ms - TIMELINE_WINDOW_MS,))
        end = bisect_left(entries, (time_ms,))
        if first == end:
            summary["connection_unmatched"] += 1
            continue
        if end - first > 1:
            summary["connection_ambiguous"] += 1
            continue
        summary["matched"] += 1
        if len(summary["links"]) >= TIMELINE_LINK_LIMIT:
            summary["links_omitted"] += 1
            continue
        dns_time, dns_artifact, dns_line, host = entries[first]
        summary["links"].append({"package": pkg, "hostname": host, "ip": ip,
                                 "dns": {"artifact": dns_artifact, "line": dns_line, "time_ms": dns_time},
                                 "connection": {"artifact": artifact, "line": line, "time_ms": time_ms}})
    return summary


def inspect_intrusion_logs(root, inputs):
    """Account for all source files and events before upstream's permissive loader."""
    known = {"dns_event", "connect_event", "security_event"}
    summary = {"schema": 2, "files": [], "events": 0, "duplicates": 0,
               "unique_events": {}, "timestamp_source": "SOURCE_UNIX_MS_NETWORK_NS_SECURITY_UTC"}
    seen = {}
    network = []
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate intrusion JSON key")
            result[key] = value
        return result
    for name, artifact in sorted(inputs.items()):
        suffix = pathlib.PurePosixPath(name).suffix.lower()
        if suffix == ".zip":
            raise ValueError("nested intrusion ZIPs are unsupported; originals retained without expansion")
        row = {"path": name, "artifact": artifact, "status": "PARSED" if suffix == ".txt" else "UNPROCESSED",
               "lines": 0, "blank_lines": 0, "events": {}}
        summary["files"].append(row)
        if suffix != ".txt":
            continue
        # Strict UTF-8: upstream errors=ignore must not silently discard original bytes.
        with root.joinpath(*pathlib.PurePosixPath(name).parts).open(encoding="utf-8") as stream:
            for line in stream:
                row["lines"] += 1
                if len(line.encode()) > 512 * 1024:
                    raise ValueError("intrusion line exceeds profile; no sampling")
                if not line.strip():
                    row["blank_lines"] += 1
                    continue
                entry = json.loads(line, object_pairs_hook=unique, parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite intrusion number")))
                if not isinstance(entry, dict) or not entry:
                    raise ValueError("intrusion line must contain typed events")
                for kind, data in entry.items():
                    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", kind) or not isinstance(data, dict):
                        raise ValueError("invalid intrusion event envelope")
                    if kind in known and (type(data.get("event_time")) is not int or not 0 < data["event_time"] < (4102444800000000000 if kind == "security_event" else 4102444800000)):
                        raise ValueError("known intrusion event requires bounded Unix timestamp")
                    row["events"][kind] = row["events"].get(kind, 0) + 1
                    summary["events"] += 1
                    if summary["events"] > 10000:
                        raise ValueError("intrusion event budget exceeded; no sampling")
                    fingerprint = json.dumps(data, sort_keys=True)
                    if fingerprint in seen:
                        if seen[fingerprint] != kind:
                            raise ValueError("cross-type duplicate payload would be lost by upstream deduplication")
                        summary["duplicates"] += 1
                    else:
                        seen[fingerprint] = kind
                        summary["unique_events"][kind] = summary["unique_events"].get(kind, 0) + 1
                        if len(summary["unique_events"]) > 64:
                            raise ValueError("intrusion event type budget exceeded; no sampling")
                        if kind in ("dns_event", "connect_event"):
                            network.append((kind, intrusion_network_values(kind, data),
                                            {"artifact": artifact, "line": row["lines"], "time_ms": data["event_time"]}))
    if not sum(summary["unique_events"].get(k, 0) for k in known):
        raise ValueError("no supported intrusion events; originals retained, analysis not completed")
    summary["network_timeline"] = correlate_intrusion_network(network)
    return summary


def verify_intrusion_outputs(summary, outputs):
    for kind, filename in {"dns_event": "dns_event.json", "connect_event": "connect_event.json", "security_event": "security_event.json"}.items():
        rows = json.loads(outputs.get(filename, "[]"))
        if not isinstance(rows, list) or len(rows) != summary["unique_events"].get(kind, 0):
            raise ValueError("MVT intrusion event coverage mismatch: " + kind)
    return summary


# Fixes for GHSA-x4x2-5vgm-6p38. Check before opening any iOS input,
# including with a locally packaged, separately enrolled runtime.
IOS_MODULES = {
    "mvt/ios/modules/base.py": "d32590b15ff7ba49e7626a576eed12c9807740b94639613c567b93c0ab113b19",
    "mvt/ios/modules/mixed/safari_browserstate.py": "34b2181c35056745a186c94fbfe307ec4dca58d32d6a46222217c7e0caf66261",
    "mvt/ios/modules/mixed/safari_history.py": "ec36181cf45ce0412861b8b8e3a2ad2b9036bac6871d66619f000d5278d13b5a",
    "mvt/ios/modules/mixed/sms.py": "1781cbcdf95e0288863e7a8adc7f9b910216bdfa3598e6f69437d4d9cbb91595",
    "mvt/ios/modules/mixed/webkit_resource_load_statistics.py": "8afd8fe068d1a249d5b3775c99dae029e60b8d0ec3c70fd914a7ee97f1386a32",
}


def verify_ios_runtime(root):
    if version("mvt") != "2026.12.17":
        raise ValueError("iOS input requires the reviewed MVT security update")
    for name, digest in IOS_MODULES.items():
        with (root / name).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError("unreviewed MVT iOS module")


def analyze(request):
    if request.get("schema") != 1 or not isinstance(request.get("artifacts"), dict):
        raise ValueError("invalid MVT input schema")
    artifacts = request["artifacts"]
    ios_metadata = request.get("mode") == "ios-backup-metadata"
    ios = request.get("mode") == "ios-backup" or ios_metadata
    ios_filesystem = request.get("mode") == "ios-filesystem"
    bugreport = request.get("mode") == "bugreport"
    intrusion = request.get("mode") == "intrusion-logs"
    imported = request.get("mode") == "androidqf" or ios or ios_filesystem or bugreport or intrusion
    androidqf = request.get("mode") == "androidqf"
    if request.get("mode") not in (None, "", "androidqf", "ios-backup", "ios-backup-metadata", "ios-filesystem", "bugreport", "intrusion-logs"):
        raise ValueError("unsupported MVT input mode")
    if set(artifacts) - {"properties", "packages", "settings-global", "settings-secure", "settings-system", "processes"} or (not artifacts and not imported):
        raise ValueError("only captured properties and package metadata are supported")
    if any(not isinstance(v, str) or len(v.encode()) > 1024 * 1024 for v in artifacts.values()):
        raise ValueError("MVT metadata budget exceeded; no input sampling permitted")
    bundle = request.get("bundle")
    if ios_metadata and bundle is not None:
        raise ValueError("iOS metadata mode does not accept indicators")
    if not ios_metadata and (not isinstance(bundle, dict) or bundle.get("type") != "bundle"):
        raise ValueError("verified STIX bundle required")
    unpack_runtime("/work/runtime.tar", "/tmp/runtime")
    sys.path.insert(0, "/tmp/runtime")
    if ios or ios_filesystem:
        verify_ios_runtime(pathlib.Path("/tmp/runtime"))
    pathlib.Path("/tmp/home").mkdir(mode=0o700)
    os.environ.update(HOME="/tmp/home", XDG_DATA_HOME="/tmp/home/data",
                      XDG_CONFIG_HOME="/tmp/home/config", XDG_CACHE_HOME="/tmp/home/cache")
    if androidqf:
        os.environ["TZ"] = "UTC"
        time.tzset()
    tree = request.get("evidence_tree", False)
    if type(tree) is not bool or tree and not (ios or ios_filesystem):
        raise ValueError("invalid saved evidence tree mode")
    root = pathlib.Path("/work/acquisition" if tree else "/tmp/acquisition")
    inputs = {}
    ignored_lines = 0
    bugreport_summary = None
    androidqf_summary = None
    androidqf_process_basename = "ps.txt"
    if imported:
        inputs = request.get("inputs")
        hashes = request.get("artifact_hashes")
        if not isinstance(inputs, dict) or not inputs or not isinstance(hashes, dict) or set(hashes) != set(inputs):
            raise ValueError("complete imported-file mapping required")
        if tree:
            # The read-only view is built entirely from the verified inventory.
            # Guard verifies each encrypted artifact as MVT opens its file.
            if not root.is_dir() or len(inputs) > 24576:
                raise ValueError("missing authenticated saved evidence tree")
        else:
            with open("/work/acquisition.tar", "rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != request.get("archive_sha256"):
                    raise ValueError("acquisition snapshot digest mismatch")
            if bugreport:
                bugreport_summary = inspect_bugreport('/work/acquisition.tar', inputs, hashes, request['archive_sha256'])
            else:
                unpack_archive("/work/acquisition.tar", root, 4096, 128 * 1024 * 1024, 32 * 1024 * 1024, androidqf=androidqf)
                actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
                if actual != set(inputs):
                    raise ValueError("acquisition snapshot inventory mismatch")
                for name in sorted(inputs):
                    with root.joinpath(*pathlib.PurePosixPath(name).parts).open("rb") as source:
                        if hashlib.file_digest(source, "sha256").hexdigest() != hashes[name]:
                            raise ValueError("acquisition file digest mismatch")
                if androidqf:
                    if version("mvt") in ("2026.11.30", "2026.12.17") and any(pathlib.PurePosixPath(name).name == "processes.txt" for name in inputs):
                        androidqf_process_basename = "processes.txt"
                    androidqf_summary, androidqf_expected = inspect_androidqf(root, inputs, androidqf_process_basename)
    else:
        root.mkdir(mode=0o700)
    unsupported_setting_lines = 0
    package_coverage = None
    adapted_packages = None
    if not imported and "properties" in artifacts:
        (root / "getprop.txt").write_text(artifacts["properties"], encoding="utf-8")
        inputs["getprop.txt"] = "properties.txt"
    if not imported and "packages" in artifacts:
        packages, ignored_lines, package_coverage = adapt_package_list(artifacts["packages"])
        apk_files = request.get("apk_files", [])
        package_coverage["captured_apk_files"] = attach_apk_files(packages, apk_files)
        if apk_files:
            package_coverage['verified_certificates'] = sum('certificate' in item for item in apk_files)
            target = root / "guard/apk_metadata.json"
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            target.write_text(json.dumps(apk_files, ensure_ascii=True), encoding="utf-8")
            inputs["guard/apk_metadata.json"] = "apk.inventory.json"
        adapted_packages = json.dumps(packages, ensure_ascii=True)
        (root / "packages.json").write_text(adapted_packages, encoding="utf-8")
        inputs["packages.json"] = "packages.txt"
    if not imported:
        for name, relative in {"settings-global": "live/settings_global.txt",
                               "settings-secure": "live/settings_secure.txt",
                               "settings-system": "live/settings_system.txt",
                               "processes": "live/ps.txt"}.items():
            if name in artifacts:
                lines = [line for line in artifacts[name].splitlines() if line.strip()]
                if name == "processes":
                    if not lines or lines[0].split() != ["USER", "PID", "PPID", "NAME"]:
                        raise ValueError("unsupported process columns; no silent MVT input omission")
                    for line in lines[1:]:
                        fields = line.split(None, 3)
                        if len(fields) != 4 or not fields[1].isdigit() or not fields[2].isdigit():
                            raise ValueError("unsupported process row; no silent MVT input omission")
                else:
                    unsupported_setting_lines += sum("=" not in line for line in lines)
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target.write_text(artifacts[name] if name == "processes" else "\n".join(line for line in lines if "=" in line) + "\n", encoding="utf-8")
                inputs[relative] = name + ".txt"
    backup_summary = None
    filesystem_root = None
    browser_originals = None
    safari_originals = None
    if ios:
        use_decryption_receipt = request.get("ios_decryption_receipt", False)
        if type(use_decryption_receipt) is not bool:
            raise ValueError("invalid iOS plaintext copy request")
        backup_root, backup_summary = inspect_ios_backup(root, inputs, request.get("artifact_hashes"), use_decryption_receipt, tree)
        if ios_metadata:
            return {"schema": 1, "status": "PARTIAL", "version": version("mvt"),
                    "mode": "IOS_BACKUP_METADATA", "executed": False, "inputs": inputs,
                    "unsupported_package_lines": 0, "outputs": {}, "backup": backup_summary,
                    "log": "", "log_truncated": False, "findings": [], "limitations": []}
        if backup_summary["encrypted"] and not backup_summary.get("decryption_receipt"):
            return {"schema": 1, "status": "PARTIAL", "version": version("mvt"),
                    "mode": "IOS_BACKUP_IMPORT", "executed": False, "inputs": inputs,
                    "unsupported_package_lines": 0, "outputs": {"backup.metadata.json": json.dumps(backup_summary)},
                    "backup": backup_summary, "log": "", "log_truncated": False, "findings": [],
                    "limitations": ["All original encrypted backup bytes are retained. Decryption is not enrolled; MVT check-backup did not run. No password is requested or uploaded."]}
        browser_originals = inspect_ios_browser_originals(root, backup_root, inputs, request["artifact_hashes"], backup_summary)
        safari_originals = inspect_safari_originals(root, backup_root, inputs, request["artifact_hashes"], backup_summary)
    if ios_filesystem:
        roots = set()
        for name in inputs:
            parts = pathlib.PurePosixPath(name).parts
            if len(parts) >= 3 and parts[:2] == ("private", "var"):
                roots.add(".")
            elif len(parts) >= 4 and parts[1:3] == ("private", "var"):
                roots.add(parts[0])
        if len(roots) != 1:
            raise ValueError("iOS filesystem export requires one private/var root")
        filesystem_root, = roots
        safari_originals = inspect_filesystem_safari(root, filesystem_root, inputs, request["artifact_hashes"])
    iocs = pathlib.Path("/tmp/indicators.stix2")
    iocs.write_text(json.dumps(bundle), encoding="utf-8")
    intrusion_summary = inspect_intrusion_logs(root, inputs) if intrusion else None
    log = BoundedLog()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        if ios or ios_filesystem:
            from mvt.ios import main
        else:
            from mvt.android import main
        mvt_version = version("mvt")
        observer = MVTFailureObserver(include_errors=intrusion or ios_filesystem)
        mvt_logger = logging.getLogger("mvt")
        observe_modules = ios_filesystem or intrusion or androidqf or not imported
        if observe_modules:
            mvt_logger.addHandler(observer)
        try:
            sys.argv = (["mvt-android", "--disable-update-check", "--disable-indicator-update-check",
                         "check-intrusion-logs", "--iocs", str(iocs), "--output", "/tmp/results", str(root)] if intrusion else
                        ["mvt-android", "--disable-update-check", "--disable-indicator-update-check",
                         "check-bugreport", "--iocs", str(iocs), "--output", "/tmp/results", "/work/acquisition.tar"] if bugreport else
                        ["mvt-ios", "--disable-update-check", "--disable-indicator-update-check",
                         "check-fs", "--iocs", str(iocs), "--output", "/tmp/results", str(root / filesystem_root)] if ios_filesystem else
                        ["mvt-ios", "--disable-update-check", "--disable-indicator-update-check",
                         "check-backup", "--iocs", str(iocs), "--output", "/tmp/results", str(backup_root)] if ios else
                        ["mvt-android", "--disable-update-check", "--disable-indicator-update-check",
                         "check-androidqf", "--non-interactive", "--iocs", str(iocs), "--output", "/tmp/results", str(root)])
            main()
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise ValueError("MVT exited unsuccessfully") from exc
        finally:
            if observe_modules:
                mvt_logger.removeHandler(observer)
    if (intrusion or androidqf or not imported) and observer.failed:
        sys.stderr.write(log.value())
        raise ValueError("MVT reported an internal extraction, IOC or serialization failure")
    outputs = {}
    total = 0
    expanded_metadata = not imported and len(request.get("apk_files", [])) > 1024
    expanded_outputs = androidqf or ios_filesystem or expanded_metadata or tree
    max_file = (10 if tree else 8 if expanded_outputs else 1) * 1024 * 1024
    max_total = (12 if expanded_outputs else 2) * 1024 * 1024
    for path in sorted(pathlib.Path("/tmp/results").iterdir()):
        if not path.is_file() or path.is_symlink() or path.stat().st_size > max_file or len(outputs) >= 128:
            raise ValueError("MVT output inventory exceeded limits")
        data = path.read_text(encoding="utf-8")
        total += len(data.encode())
        if total > max_total:
            raise ValueError("MVT aggregate output exceeded limits")
        outputs[path.name] = data
    if "info.json" not in outputs:
        sys.stderr.write(log.value())
        raise ValueError("MVT did not produce its complete expected output inventory")
    if not imported:
        verify_metadata_outputs(outputs, artifacts, json.loads(adapted_packages) if adapted_packages is not None else None)
    if androidqf:
        verify_androidqf_outputs(androidqf_expected, outputs)
    if adapted_packages is not None:
        if (len(outputs) >= 128 or len(adapted_packages.encode()) > max_file
                or total + len(adapted_packages.encode()) > max_total
                or "guard.metadata.packages.json" in outputs):
            raise ValueError("adapter package record exceeded the output envelope")
        outputs["guard.metadata.packages.json"] = adapted_packages
    # Pinned metadata, iOS and bugreport commands can omit alerts.json for an empty alert store.
    # Preserve that absence; never synthesize an output artifact claiming an independent result.
    if intrusion:
        verify_intrusion_outputs(intrusion_summary, outputs)
    alerts = json.loads(outputs.get("alerts.json", "[]"))
    androidqf_sources = {}
    if androidqf_summary:
        for row in androidqf_summary["files"]:
            if row["records"] and row["module"]:
                androidqf_sources.setdefault(row["module"], []).append(row["artifact"])
    findings = []
    for alert in alerts:
        module = alert.get("module")
        artifact = {"aqf_packages": "packages.txt", "aqf_get_prop": "properties.txt", "aqf_processes": "processes.txt", "aqf_settings": "mvt.input-manifest.json"}.get(module)
        if not imported and module == "aqf_packages" and request.get("apk_files"):
            artifact = "mvt.input-manifest.json"
        if androidqf:
            matches = androidqf_sources.get(module, [])
            artifact = matches[0] if len(matches) == 1 else "androidqf.import.json"
        if intrusion:
            artifact = "intrusion.import.json"
        if ios:
            artifact = "ios.import.json"
        if ios_filesystem:
            artifact = "ios-filesystem.import.json"
        if bugreport:
            artifact = bugreport_summary['artifact']
        if imported or artifact == "mvt.input-manifest.json" and (any(k.startswith("settings-") for k in artifacts) or request.get("apk_files")) or artifact and artifact[:-4] in artifacts:
            findings.append({"id": "mvt-" + str(len(findings) + 1), "severity": "MEDIUM",
                             "title": "MVT intrusion-log observation" if intrusion else "MVT bugreport observation" if bugreport else "MVT filesystem observation" if ios_filesystem else "MVT backup observation" if ios else "MVT metadata observation", "detail": str(alert.get("message", ""))[:2048],
                             "artifact": artifact})
    if ios_filesystem:
        limitations = ["MVT checked the saved iOS filesystem layout with the input network and updates disabled.",
                       "The complete captured inventory was available to MVT. Module support and acquisition completeness remain separate.",
                       "Raw partition images, encrypted files and live device access are outside this input profile."]
        if observer.failed:
            limitations.append("At least one MVT module reported an operational error. Review the preserved output and log for coverage.")
        return {"schema": 1, "status": "PARTIAL", "version": mvt_version,
                "mode": "IOS_FILESYSTEM_IMPORT", "executed": True, "inputs": inputs,
                "filesystem_root": filesystem_root, "unsupported_package_lines": 0,
                "safari_originals": safari_originals,
                "outputs": outputs, "log": log.value(), "log_truncated": log.truncated,
                "findings": findings, "limitations": limitations}
    if ios:
        copy_scope = ("Owner-supplied plaintext MVT copy. Captured files match the supplied receipt; its source-side entries remain producer claims."
                      if use_decryption_receipt else "Saved modern unencrypted backup only.")
        return {"schema": 1, "status": "PARTIAL", "version": mvt_version,
                "mode": "IOS_BACKUP_IMPORT", "executed": True, "inputs": inputs,
                "unsupported_package_lines": 0, "outputs": outputs, "backup": backup_summary,
                "browser_originals": browser_originals, "safari_originals": safari_originals,
                "log": log.value(), "log_truncated": log.truncated, "findings": findings,
                "limitations": [copy_scope + " No iPhone/iPad access, pairing, jailbreak, full filesystem or current-device assurance.",
                                "Every captured file is preserved and submitted. Missing manifest files, unknown capture status and unsupported module formats remain explicit.",
                                "Network access and update checks are disabled. Indicator absence cannot exclude spyware.",
                                "The pinned iOS command omits alerts.json when no alerts are stored. The original generated inventory is retained without synthesizing that file."]}
    if intrusion:
        return {"schema": 1, "status": "PARTIAL", "version": mvt_version, "executed": True,
                "mode": "INTRUSION_LOGS_IMPORT", "inputs": inputs, "unsupported_package_lines": 0,
                "outputs": outputs, "log": log.value(), "log_truncated": log.truncated,
                "findings": findings, "intrusion": intrusion_summary, "limitations": [
                    "Only owner-saved intrusion logs were analyzed; logging was not enabled and no phone commands were issued.",
                    "Network DNS, connection and security-event timestamps are source claims, interpreted as Unix milliseconds/nanoseconds in UTC, not authenticated time.",
                    "Unknown event types and non-text files remain explicitly unassessed. Identical event payloads are deduplicated as in pinned MVT; nested ZIPs, malformed JSON and invalid UTF-8 fail this profile.",
                    "MVT check-intrusion-logs is an input profile of the same engine, not an independent detection engine. Missing logs and absent matches cannot exclude spyware.",
                    "Network, updates, custom modules, device acquisition and automatic AI are disabled. All original files and generated bounded outputs are retained."]}
    if bugreport:
        return {"schema": 1, "status": "PARTIAL", "version": mvt_version, "executed": True,
                "mode": "BUGREPORT_IMPORT", "inputs": inputs, "unsupported_package_lines": 0,
                "outputs": outputs, "log": log.value(), "log_truncated": log.truncated,
                "findings": findings, "bugreport": bugreport_summary, "limitations": [
                    "Only the saved bugreport ZIP was analyzed, with its original ZIP device-wall-clock timestamps; no phone operation was issued.",
                    "ZIP timestamps and timezone fields are source claims, not independently authenticated device times. Missing sections, unavailable modules and unsupported traces remain unassessed.",
                    "All generated bounded outputs and complete original bytes are retained. A parsed bugreport or absence of public IOC matches cannot exclude spyware.",
                    "Nested OEM wrapper ZIPs and plain-text-only reports are not supported by this profile. Network, updates, custom modules and VirusTotal are disabled."]}
    return {"schema": 1, "status": "PARTIAL", "version": mvt_version, "executed": True,
            "mode": "ANDROIDQF_IMPORT" if imported else "METADATA_ADAPTER",
            "inputs": inputs, "unsupported_package_lines": ignored_lines, "unsupported_setting_lines": unsupported_setting_lines,
            "package_coverage": package_coverage, "androidqf": androidqf_summary,
            "outputs": outputs, "log": log.value(), "log_truncated": log.truncated,
            "findings": findings, "limitations": ([
                "See the signed inventory for the files handed to MVT. The input does not establish that the original AndroidQF acquisition was complete.",
                "MVT support varies by artifact format. Unrecognized files remain in the complete encrypted case; no full-phone or clean-device conclusion is made.",
                "Guard compares supported package, property, settings, process, file inventory, mounts and root binary records with MVT output. Empty alerts.json may be absent; it is never synthesized.",
                "Network access, updates and VirusTotal are disabled. No device commands were issued."
            ] if imported else [
                "Captured package names, reported installers, properties, available settings/processes and provided APK digests were adapted. APK byte scanning and signer verification have separate coverage records.",
                "This is not a complete AndroidQF acquisition. Missing AndroidQF modules and inaccessible phone data remain unassessed.",
                "Network access, updates and VirusTotal are disabled. No device commands were issued."])}


if __name__ == "__main__":
    input_limit = 24 * 1024 * 1024
    request_bytes = sys.stdin.buffer.read(input_limit + 1)
    if len(request_bytes) > input_limit:
        raise SystemExit("MVT input limit exceeded")
    try:
        response = analyze(json.loads(request_bytes))
        sys.stdout.write(json.dumps(response, ensure_ascii=True))
    except Exception as exc:
        print(type(exc).__name__ + ": " + str(exc)[:512], file=sys.stderr)
        raise SystemExit(1) from None
