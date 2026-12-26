"""Match reviewed STIX2 indicators against text without network or code execution."""
import hashlib
import datetime
import json
import re
import sys
from urllib.parse import urlsplit

PATTERN = re.compile(r"^\[(domain-name:value|ipv4-addr:value|url:value|file:hashes\.(?:'SHA-256'|sha256)|android-app:package_name|app:id|app:cert\.sha256|app:cert\.sha1|app:cert\.md5|android-property:name|configuration-profile:id|process:name|file:path|file:name|email-addr:value)\s*=\s*'([^'\\\r\n]{1,2048})'\]$")
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
DOMAIN = re.compile(rf'(?:{LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,58}}[a-z0-9])', re.ASCII)
DOMAIN_TOKEN = re.compile(r'[\w.-]+')
URI_TOKEN = re.compile(r'''(?<![\w.+-])[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s<>"']+''')
PACKAGE = re.compile(r'android|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+', re.ASCII)
PROPERTY = re.compile(r'[A-Za-z0-9_.@-]{1,256}', re.ASCII)
APK_SOURCE = re.compile(r'/[A-Za-z0-9_./+=@~-]+\.apk', re.ASCII)
PROCESS = re.compile(r'[A-Za-z0-9_.:-]{1,255}', re.ASCII)
PID = re.compile(r'[0-9]{1,10}', re.ASCII)
FILE_COMPONENT = re.compile(r'[A-Za-z0-9_.-]{1,255}', re.ASCII)
MAILBOX = re.compile(r'[A-Za-z0-9_+.-]{1,64}', re.ASCII)
LOG_TOKEN = re.compile(r'\S+')
PROFILE_ID = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')
BUNDLE_ID = re.compile(r'[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)+', re.ASCII)
LOG_KINDS = ('configuration-profile:id', 'file:path', 'file:name', 'email-addr:value')
PROPERTY_LINE = re.compile(r'\[([A-Za-z0-9_.@-]{1,256})\]: \[.*\]', re.ASCII)
SHA256 = re.compile(r'[0-9a-f]{64}', re.ASCII)
CONTEXT_DELIMITERS = '/@%+\\'


def domain_name(value):
    """Normalize an ASCII DNS name with an optional absolute-name suffix."""
    if not value.isascii() or len(value) > 254:
        return None
    name = value.removesuffix('.').lower()
    return name if len(name) <= 253 and DOMAIN.fullmatch(name) else None


def ipv4_literal(value):
    """Require four decimal octets without ambiguous shorthand or leading zeros."""
    if not (7 <= len(value) <= 15 and value.isascii() and value.count('.') == 3):
        return None
    for octet in value.split('.'):
        if not octet.isdecimal() or len(octet) > 3 or len(octet) > 1 and octet[0] == '0' or int(octet) > 255:
            return None
    return value


def web_url(value):
    """Parse the authority without looking up the host or rewriting the URL."""
    if '\\' in value or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return None
        _ = parsed.port  # Validate port syntax and range.
        return parsed
    except ValueError:
        return None


def add_host_tokens(text, start, end, domains, addresses):
    """Accept complete standalone DNS and IPv4 tokens, excluding paths and email fragments."""
    for match in DOMAIN_TOKEN.finditer(text, start, end):
        before, after = match.span()
        if (before and text[before - 1] in CONTEXT_DELIMITERS
                or after < len(text) and text[after] in CONTEXT_DELIMITERS):
            continue
        name = domain_name(match[0])
        if name is not None:
            domains.add(name)
        elif (not before or text[before - 1] != ':') and ipv4_literal(match[0]):
            addresses.add(match[0])


def network_tokens(text):
    """Match HTTP(S) URL tokens and hostnames, never URL path or user-info fragments."""
    domains, urls, addresses = set(), set(), set()
    cursor = 0
    for match in URI_TOKEN.finditer(text):
        add_host_tokens(text, cursor, match.start(), domains, addresses)
        cursor = match.end()
        if cursor - match.start() > 2048:
            continue
        parsed = web_url(match[0])
        if parsed is None:
            continue
        urls.add(match[0])
        name = domain_name(parsed.hostname) if parsed.netloc.isascii() else None
        if name is not None:
            domains.add(name)
        elif parsed.netloc.isascii() and ipv4_literal(parsed.hostname):
            addresses.add(parsed.hostname)
    add_host_tokens(text, cursor, len(text), domains, addresses)
    return domains, urls, addresses


def installed_packages(text):
    """Read only the installed-package field from the captured ADB package listing."""
    packages = set()
    complete = True
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if not fields[0].startswith('package:'):
            complete = False
            continue
        record = fields[0].removeprefix('package:')
        if record.startswith('/') and '=' in record:
            record = record.rsplit('=', 1)[1]
        if PACKAGE.fullmatch(record):
            packages.add(record)
        else:
            complete = False
    return packages, complete and bool(packages)


# Only a complete, bounded boot history may span physical getprop rows.
# Neither an embedded field nor a truncated sequence supplies a new name.
BOOT_HISTORY = re.compile(r'\[((?:persist\.)?sys\.boot\.reason\.history(?:_core)?)\]: \[([a-zA-Z0-9_.:-]{1,64},[a-zA-Z0-9_.:-]{1,64},[0-9]{1,20})')
BOOT_NEXT = re.compile(r'[a-zA-Z0-9_.:-]{1,64},[a-zA-Z0-9_.:-]{1,64},[0-9]{1,20}\]?')


def property_rows(text):
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        first = BOOT_HISTORY.fullmatch(line)
        if first:
            for j in range(i, min(i + 15, len(lines))):
                if not BOOT_NEXT.fullmatch(lines[j]):
                    break
                if lines[j].endswith(']'):
                    line = line + ']'
                    i = j + 1
                    break
        yield line


def android_properties(text):
    """Only names from canonical getprop rows, never values or unrelated logs."""
    names = set()
    complete = True
    for line in property_rows(text):
        if not line.strip():
            continue
        row = PROPERTY_LINE.fullmatch(line)
        if not row or row[1] in names:
            complete = False
            continue
        names.add(row[1])
    return names, complete and bool(names)


def process_names(text):
    """Read only the NAME column from the Guard process snapshot."""
    lines = (line.strip() for line in text.splitlines() if line.strip())
    header = next(lines, '').split()
    if header not in (['USER', 'PID', 'PPID', 'NAME'], ['USER', 'PID', 'PPID', 'VSZ', 'RSS', 'WCHAN', 'ADDR', 'S', 'NAME']):
        return set(), False
    names, pids = set(), set()
    complete = True
    for line in lines:
        # Android ps may render a kernel thread as a bracketed label containing
        # spaces. Keep the label intact. Its individual words are not processes.
        row = line.split(maxsplit=len(header) - 1)
        if row and len(row[-1].split()) > 1 and (len(row[-1]) > 257 or not re.fullmatch(
                r'\[[A-Za-z0-9_./:+-]+(?: [A-Za-z0-9_./:+-]+)+\]', row[-1], re.ASCII)):
            complete = False
            continue
        if (len(row) != len(header) or not PID.fullmatch(row[1]) or not PID.fullmatch(row[2])
                or not 0 < int(row[1]) <= 4194304 or int(row[2]) > 4194304):
            complete = False
            continue
        pid = int(row[1])
        if pid in pids:
            complete = False
        pids.add(pid)
        names.add(row[-1])
    return names, complete and bool(names)


def reference_key(kind, value):
    """Accept simple standalone addresses and literal path components only."""
    if kind == 'configuration-profile:id':
        return value.lower() if PROFILE_ID.fullmatch(value) else None
    if kind == 'app:id':
        return value if len(value) <= 255 and '-' in value and '.' in value and BUNDLE_ID.fullmatch(value) else None
    if kind == 'email-addr:value':
        user, _, host = value.partition('@')
        if (len(value) <= 254 and MAILBOX.fullmatch(user) and not user.startswith('.')
                and not user.endswith('.') and '..' not in user and not host.endswith('.') and domain_name(host)):
            return user + '@' + host.lower()
    elif kind == 'file:name':
        if FILE_COMPONENT.fullmatch(value) and value not in ('.', '..'):
            return value
    elif kind == 'file:path' and value.startswith('/') and len(value) <= 2048:
        if all(reference_key('file:name', part) for part in value[1:].removesuffix('/').split('/')):
            return value
    return None


PACKAGE_PATH_FIELDS = frozenset((
    'codePath', 'resourcePath', 'dataDir', 'nativeLibraryDir', 'legacyNativeLibraryDir',
    'credentialProtectedDataDir', 'deviceProtectedDataDir',
))
LOG_FIELDS = {
    'email': ('email-addr:value',), 'from': ('email-addr:value',), 'to': ('email-addr:value',),
    'sender': ('email-addr:value',), 'recipient': ('email-addr:value',),
    'path': ('file:path', 'file:name'), 'file': ('file:path', 'file:name'), 'filename': ('file:name',),
    'profile_id': ('configuration-profile:id',), 'bundle_id': ('app:id',),
}


def package_file_references(artifacts, wanted, found):
    """Only explicit Android package paths can supply a reference here."""
    if not any(kind in ('file:path', 'file:name') for kind, _ in wanted):
        return
    # permissions contains the approved dumpsys package output. Other
    # fields, permissions and intent text cannot supply a file reference.
    for line in artifacts.get('permissions', '').splitlines():
        if len(line) > 2200:
            continue
        field, _, path = line.strip().partition('=')
        if field not in PACKAGE_PATH_FIELDS or not reference_key('file:path', path):
            continue
        for candidate in (('file:path', path), ('file:name', path.rsplit('/', 1)[1])):
            if candidate in wanted:
                found.setdefault(candidate, set()).add('permissions')
    for line in artifacts.get('packages', '').splitlines():
        fields = line.split(None, 1)
        if not fields or not fields[0].startswith('package:/'):
            continue
        path, _, package = fields[0][8:].rpartition('=')
        if (len(package) > 255 or not PACKAGE.fullmatch(package) or len(path) > 1024
                or not APK_SOURCE.fullmatch(path) or any(part in ('', '.', '..') for part in path[1:].split('/'))):
            continue
        for candidate in (('file:path', path), ('file:name', path.rsplit('/', 1)[1])):
            if candidate in wanted:
                found.setdefault(candidate, set()).add('packages')


def log_references(artifacts, wanted):
    """Index only requested tokens, never retain arbitrary log strings."""
    found = {}
    if not wanted:
        return found
    for name in ('logcat', 'logcat-crash'):
        for match in LOG_TOKEN.finditer(artifacts.get(name, '')):
            token = match[0]
            if len(token) > 2080:
                continue
            allowed = None
            if '=' in token:
                field, _, token = token.partition('=')
                allowed = LOG_FIELDS.get(field)
                if not allowed:
                    continue
            if token.startswith('<') and token.endswith('>') and '@' in token:
                token = token[1:-1]
            elif len(token) >= 2 and token[0] in ("'", '"') and token[-1] == token[0]:
                token = token[1:-1]
            if token.startswith('/'):
                key = reference_key('file:path', token)
                if not key:
                    continue
                candidates = [('file:path', key), ('file:name', key.rsplit('/', 1)[1])]
            elif '@' in token:
                candidates = [('email-addr:value', reference_key('email-addr:value', token))]
            else:
                candidates = [('file:name', token), ('configuration-profile:id', reference_key('configuration-profile:id', token)),
                              ('app:id', reference_key('app:id', token))]
            for candidate in candidates:
                if candidate in wanted and (allowed is None or candidate[0] in allowed):
                    found.setdefault(candidate, set()).add(name)
    return found


CERT_SIZES = {'app:cert.sha256': 64, 'app:cert.sha1': 40, 'app:cert.md5': 32}


def signer_index(request, files):
    """Index only current, cryptographically verified signer fingerprints from Core."""
    records = request.get('apk_signers', [])
    complete = request.get('apk_signers_complete', False)
    if not isinstance(records, list) or len(records) > 65536 or type(complete) is not bool:
        raise ValueError("Invalid signer inventory")
    index = {}
    available = set(CERT_SIZES) if records and complete else set()
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("Malformed signer")
        name = row.get('artifact')
        if not isinstance(name, str) or name not in files:
            raise ValueError("Unbound signer")
        for kind, length in CERT_SIZES.items():
            digest = row.get(kind.split('.')[1], '')
            if digest == '' and kind != 'app:cert.sha256':
                available.discard(kind)
                continue
            if not isinstance(digest, str) or len(digest) != length or not re.fullmatch('[0-9a-f]+', digest):
                raise ValueError("Invalid signer digest")
            index.setdefault(digest, set()).add(name)
    return index, available


def distinct_fields(items):
    record = {}
    for key, value in items:
        if key in record:
            raise ValueError('Ambiguous reference record')
        record[key] = value
    return record


def structured_log_references(text, wanted):
    """Only explicit string fields in complete, unambiguous JSON objects."""
    found = set()
    for line in text.splitlines():
        if len(line) > 16384:
            continue
        line = line.strip()
        if not (line.startswith('{') and line.endswith('}')):
            continue
        try:
            data = json.loads(line, object_pairs_hook=distinct_fields)
        except (ValueError, RecursionError):
            continue
        for field, token in data.items():
            if field not in LOG_FIELDS or not isinstance(token, str) or len(token) > 2048:
                continue
            for kind in LOG_FIELDS[field]:
                candidate = token
                if kind == 'file:name' and reference_key('file:path', token):
                    candidate = token.rsplit('/', 1)[1]
                key = (kind, reference_key(kind, candidate))
                if key in wanted:
                    found.add(key)
    return found


def inventory_references(artifacts, wanted):
    """Use explicit source fields only. Never follow or open a supplied path."""
    found = {}
    valid = rejected = 0
    for name, text in artifacts.items():
        if name.startswith(('aqf-log-', 'guard-log-')):
            ordinary = set(log_references({'logcat': text}, wanted))
            structured = structured_log_references(text, wanted)
            # The main scan already cites ordinary logcat tokens.
            extra = structured - ordinary if name.startswith('guard-log-') else structured | ordinary
            for key in extra:
                found.setdefault(key, set()).add(name)
            continue
        if name == 'apk-inventory':
            root = json.loads(text, object_pairs_hook=distinct_fields)
            if not isinstance(root, dict) or not isinstance(root.get('files'), list):
                raise ValueError('Invalid APK inventory')
            rows = (row for row in root['files'] if isinstance(row, dict) and not row.get('parent'))
            field = 'source'
        elif name.startswith('aqf-files-'):
            if text.lstrip().startswith('['):
                rows = json.loads(text, object_pairs_hook=distinct_fields)
            else:
                rows = (json.loads(line, object_pairs_hook=distinct_fields) for line in text.splitlines() if line.strip())
            field = 'path'
        else:
            raise ValueError('Unsupported reference input')
        for row in rows:
            if valid + rejected >= 200000:
                raise ValueError('Too many reference rows')
            value = row.get(field) if isinstance(row, dict) else None
            if (not isinstance(value, str) or len(value) > 2048 or not value.startswith('/')
                    or any(part in ('', '.', '..') for part in value[1:].split('/'))
                    or not re.fullmatch(r'/[A-Za-z0-9_./+=@~-]+', value)
                    or (field == 'source' and not APK_SOURCE.fullmatch(value))):
                rejected += 1
                continue
            valid += 1
            for key in (('file:path', value), ('file:name', value.rsplit('/', 1)[1])):
                if key in wanted:
                    found.setdefault(key, set()).add(name)
    return found, valid, rejected


def analyze(request):
    """Report supported matches, unsupported patterns and artifact coverage separately."""
    if not isinstance(request, dict) or request.get('schema') != 1:
        raise ValueError('Unsupported request')
    bundle = request.get('bundle', {})
    artifacts = request.get('artifacts', {})
    if not isinstance(bundle, dict) or not isinstance(bundle.get('objects'), list) or len(bundle['objects']) > 100000:
        raise ValueError('Invalid bounded STIX2 bundle')
    if not isinstance(artifacts, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in artifacts.items()):
        raise ValueError('Invalid artifact map')
    reference_mode = request.get('mode') == 'android-references'
    network = {} if reference_mode else {name: network_tokens(text) for name, text in artifacts.items() if name != 'packages' and text.strip()}
    packages, packages_complete = installed_packages(artifacts.get('packages', ''))
    properties, properties_complete = android_properties(artifacts.get('properties', ''))
    processes, processes_complete = process_names(artifacts.get('processes', ''))
    wanted = set()
    for item in bundle['objects']:
        pattern = item.get('pattern') if isinstance(item, dict) else None
        match = PATTERN.fullmatch(pattern) if isinstance(pattern, str) else None
        if match and (match[1] in LOG_KINDS or match[1] == 'app:id'):
            key = reference_key(*match.groups())
            if key:
                wanted.add((match[1], key))
    path_count = rejected = 0
    if reference_mode:
        references, path_count, rejected = inventory_references(artifacts, wanted)
    else:
        references = log_references(artifacts, wanted)
        package_file_references(artifacts, wanted, references)
    hashes = request.get('artifact_hashes', {})
    if not isinstance(hashes, dict) or any(not isinstance(value, str) or not SHA256.fullmatch(value) for value in hashes.values()):
        raise ValueError('Invalid original artifact hashes')
    files = request.get('file_hashes', {})
    if (not isinstance(files, dict) or len(files) > 8192
            or any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', name)
                   or not isinstance(digest, str) or not SHA256.fullmatch(digest)
                   or name in {key + '.txt' for key in artifacts}
                   for name, digest in files.items())):
        raise ValueError('Invalid captured file digest inventory')
    signers, complete_signers = signer_index(request, files)
    now = datetime.datetime.fromisoformat(request.get('now', datetime.datetime.now(datetime.timezone.utc).isoformat()).replace('Z', '+00:00'))
    if now.tzinfo is None:
        raise ValueError('UTC-aware assessment time required')
    findings = []
    package_matches = {}
    package_file_matches = {}
    certificate_matches = {}
    numeric_hosts = {}
    coverage = {}
    seen = set()
    supported = unsupported = inactive = unassessed = 0
    for indicator in bundle['objects']:
        if not isinstance(indicator, dict) or indicator.get('type') != 'indicator':
            continue
        if indicator.get('revoked') is True:
            inactive += 1
            continue
        try:
            valid_from = indicator.get('valid_from')
            valid_until = indicator.get('valid_until')
            start = datetime.datetime.fromisoformat(valid_from.replace('Z', '+00:00')) if valid_from is not None else None
            end = datetime.datetime.fromisoformat(valid_until.replace('Z', '+00:00')) if valid_until is not None else None
            if (start and start.tzinfo is None) or (end and end.tzinfo is None):
                raise ValueError('Timezone missing')
            if start and end and end <= start:
                raise ValueError('Invalid indicator validity interval')
            if (start and start > now) or (end and end <= now):
                inactive += 1
                continue
        except (ValueError, TypeError, AttributeError):
            unsupported += 1
            continue
        pattern = indicator.get('pattern', '')
        if not isinstance(pattern, str):
            unsupported += 1
            continue
        match = PATTERN.fullmatch(pattern)
        if not match or indicator.get('pattern_type', 'stix') != 'stix':
            unsupported += 1
            continue
        kind, value = match.groups()
        # Some published domain indicators contain IPv4 literals. Keep the
        # original type and citation, but match only validated address tokens.
        numeric_host = kind == 'domain-name:value' and ipv4_literal(value) is not None
        if reference_mode:
            if kind not in LOG_KINDS and not (kind == 'app:id' and '-' in value):
                continue
            if not any(name.startswith(('aqf-log-', 'guard-log-')) for name in artifacts) and kind not in ('file:path', 'file:name'):
                continue
            key = reference_key(kind, value)
            complete = False
            matches = sorted(references.get((kind, key), ()))
        elif kind == 'domain-name:value' and not numeric_host:
            key = domain_name(value)
            complete = bool(network)
            matches = (name for name, (domains, _, _) in network.items() if key in domains)
        elif kind == 'ipv4-addr:value' or numeric_host:
            key = ipv4_literal(value)
            complete = bool(network)
            matches = (name for name, (_, _, addresses) in network.items() if key in addresses)
        elif kind == 'url:value':
            key = value if web_url(value) is not None else None
            complete = bool(network)
            matches = (name for name, (_, urls, _) in network.items() if key in urls)
        elif kind == 'app:id' and '-' in value:
            # A bundle identifier in a log is not an Android package inventory record.
            key = reference_key(kind, value)
            complete = False
            matches = sorted(references.get((kind, key), ()))
        elif kind in ('android-app:package_name', 'app:id'):
            key = value if PACKAGE.fullmatch(value) else None
            complete = packages_complete
            matches = ('packages',) if key in packages else ()
        elif kind in CERT_SIZES:
            size = CERT_SIZES[kind]
            key = value.lower() if len(value) == size and re.fullmatch(r'[a-fA-F0-9]+', value) else None
            complete = kind in complete_signers
            matches = sorted(signers.get(key, ()))
        elif kind == 'android-property:name':
            key = value if PROPERTY.fullmatch(value) else None
            complete = properties_complete
            matches = ('properties',) if key in properties else ()
        elif kind == 'process:name':
            key = value if PROCESS.fullmatch(value) else None
            complete = processes_complete
            matches = ('processes',) if key in processes else ()
        elif kind in LOG_KINDS:
            key = reference_key(kind, value)
            # Bounded logs never constitute a mailbox or filesystem inventory.
            complete = False
            matches = sorted(references.get((kind, key), ()))
        else:
            key = value.lower() if value.isascii() and SHA256.fullmatch(value.lower()) else None
            complete = bool(artifacts or files) and set(hashes) == set(artifacts)
            matches = [name for name in artifacts if name in hashes and hashes[name] == key] + [name for name, digest in files.items() if digest == key]
        if key is None:
            unsupported += 1
            continue
        supported += 1
        group = 'file:hashes.sha256' if kind.startswith('file:hashes.') else kind
        totals = coverage.setdefault(group, {'supported': 0, 'incomplete': 0})
        totals['supported'] += 1
        totals['incomplete'] += int(not complete)
        if not complete:
            unassessed += 1
        for name in matches:
            identity = str(indicator.get('id', 'indicator'))[:200]
            citation = json.dumps([identity, kind, key, name], ensure_ascii=True).encode('ascii')
            finding_id = 'ioc-' + hashlib.sha256(citation).hexdigest()[:24]
            if finding_id in seen:
                continue
            seen.add(finding_id)
            title = 'Known indicator matched within available evidence'
            if numeric_host:
                numeric_hosts[finding_id] = key
                title = 'IPv4 address listed as a domain requires contextual review'
            if kind in CERT_SIZES:
                certificate_matches[finding_id] = key
                if kind == 'app:cert.sha256':
                    title = 'Verified APK signer fingerprint matches an indicator'
                else:
                    algorithm = 'SHA-1' if kind == 'app:cert.sha1' else 'MD5'
                    title = f'Legacy {algorithm} signer reference requires independent confirmation'
            if reference_mode:
                title = 'Metadata reference requires independent confirmation'
            elif name in ('packages', 'permissions') and kind in ('file:path', 'file:name'):
                package_file_matches[finding_id] = kind
                title = 'Package path reported by Android requires independent confirmation'
            elif kind in LOG_KINDS or (kind == 'app:id' and name != 'packages'):
                title = 'Log reference only. File presence or communication is unverified'
            findings.append({'id': finding_id, 'severity': 'REVIEW',
                             'title': title,
                             'detail': f'{identity}: {kind} = {value}. Corroborate context; this match alone does not prove infection.',
                             'artifact': name if name in files else name + '.txt'})
            if name == 'packages' and kind in ('android-app:package_name', 'app:id'):
                package_matches[finding_id] = key
            if len(findings) > 10000:
                raise ValueError('Finding limit exceeded')
    return {'schema': 1, 'status': 'PARTIAL' if unsupported or unassessed or not supported else 'COMPLETED', 'supported_patterns': supported,
            'reference_mode': reference_mode, 'reference_paths': path_count, 'reference_rejected': rejected,
            'unsupported_patterns': unsupported, 'unassessed_patterns': unassessed, 'artifact_count': len(artifacts) + len(files),
            'inactive_indicators': inactive, 'findings': findings, 'package_matches': package_matches,
            'numeric_hosts': numeric_hosts, 'package_file_matches': package_file_matches,
            'certificate_matches': certificate_matches, 'pattern_coverage': coverage,
            'limitations': ['Only simple equality patterns are supported.', 'Domain, IPv4 and URL matches are text observations, not proof of a connection.',
                            'Package matches use the installed-package field from the ADB listing.',
                            'Android property names and package IDs are case-sensitive. Only getprop keys are checked for property indicators.',
                            'Certificate checks use verified APK signing leaves including eligible API 26 JAR signatures. MD5 and SHA-1 provide weak contextual references.',
                            'Process names describe one snapshot only. Hidden, truncated or exited processes can be missed.',
                            'Logs and Android package paths provide references only. File, profile and email coverage remains partial.',
                            'No private application inventory is acquired from text evidence.',
                            'No match cannot exclude Pegasus or other spyware.']}


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(24 * 1024 * 1024 + 1)
        if len(raw) > 24 * 1024 * 1024:
            raise ValueError('Input too large')
        print(json.dumps(analyze(json.loads(raw)), ensure_ascii=True))
    except (ValueError, TypeError, AttributeError, RecursionError):
        print(json.dumps({'schema': 1, 'status': 'FAILED', 'reason': 'Invalid or excessive IOC input'}))
        sys.exit(2)
