"""Isolated YARA-X API worker: no CLI, acquisition, network or child processes."""
import hashlib
import json
import pathlib
import re
import sys
import tarfile


def main():
    request = json.loads(sys.stdin.buffer.read(24 * 1024 * 1024 + 1))
    if request.get('schema') != 1 or not isinstance(request.get('rules'), str) or len(request['rules'].encode()) > 1024 * 1024:
        raise ValueError('invalid rules request')
    artifacts = request.get('artifacts')
    if not isinstance(artifacts, dict) or not 1 <= len(artifacts) <= 128:
        raise ValueError('invalid input inventory')
    target = pathlib.Path('/tmp/runtime')
    target.mkdir(mode=0o700)
    seen = set()
    total = 0
    with tarfile.open('/work/runtime.tar', 'r:') as archive:
        for member in archive:
            name = member.name
            if (not member.isfile() or len(seen) >= 64 or name in seen or
                    not re.fullmatch(r'[A-Za-z0-9_./-]{1,240}', name) or
                    any(p in ('', '.', '..') for p in name.split('/')) or
                    name.startswith('/') or not 0 <= member.size <= 64 * 1024 * 1024):
                raise ValueError('invalid runtime member')
            total += member.size
            if total > 96 * 1024 * 1024:
                raise ValueError('runtime expansion exceeded')
            seen.add(name)
            path = target / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open('xb') as output:
                stream = archive.extractfile(member)
                remaining = member.size
                while remaining:
                    chunk = stream.read(min(65536, remaining))
                    if not chunk:
                        raise ValueError('truncated runtime')
                    output.write(chunk)
                    remaining -= len(chunk)
    sys.path.insert(0, str(target))
    import yara_x
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    compiler.add_source(request['rules'])
    scanner = yara_x.Scanner(compiler.build())
    # YARA-X's internal timeout starts a thread. The unchanged outer profile
    # enforces CPU and wall-clock limits without granting thread creation.
    rows = []
    with open('/work/acquisition.tar', 'rb') as source:
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
        if digest != request.get('archive_sha256'):
            raise ValueError('input archive digest mismatch')
        if request.get('whole_apk') is True:
            if len(artifacts) != 1 or source.seek(0, 2) <= (128 << 20):
                raise ValueError('invalid sealed whole APK size or inventory')
            name, expected = next(iter(artifacts.items()))
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', name) or digest != expected:
                raise ValueError('whole APK input identity mismatch')
            matches = [rule.identifier for rule in scanner.scan_file('/work/acquisition.tar').matching_rules]
            print(json.dumps({'schema': 1, 'artifacts': [{'artifact': name, 'sha256': digest, 'status': 'COMPLETED', 'matches': matches}]}))
            return
    total = 0
    seen = set()
    maximum_file = 128 << 20 if request.get('large_apk') is True and len(artifacts) == 1 else 32 << 20
    with tarfile.open('/work/acquisition.tar', 'r:') as archive:
        for member in archive:
            name = member.name
            if (not member.isfile() or name in seen or name not in artifacts
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', name)
                    or not 0 <= member.size <= maximum_file):
                raise ValueError('invalid input member')
            seen.add(name)
            total += member.size
            if total > 128 * 1024 * 1024:
                raise ValueError('input budget exceeded')
            with archive.extractfile(member) as source:
                data = source.read(member.size + 1)
            digest = hashlib.sha256(data).hexdigest()
            if len(data) != member.size or digest != artifacts[name]:
                raise ValueError('input member digest or size mismatch')
            matches = [rule.identifier for rule in scanner.scan(data).matching_rules]
            rows.append({'artifact': name, 'sha256': digest, 'status': 'COMPLETED', 'matches': matches})
    if seen != set(artifacts):
        raise ValueError('incomplete input inventory')
    print(json.dumps({'schema': 1, 'artifacts': rows}))


if __name__ == '__main__':
    main()
