"""Analyze rootless Android metadata supplied over bounded JSON IPC; no device access."""
import json
import datetime
import re
import sys

MAX_INPUT = 16 * 1024 * 1024
ACCESSIBILITY_COMPONENT = re.compile(
    r'(android|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)/'
    r'(\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)',
    re.ASCII,
)


def accessibility_setting(raw):
    """Parse Android's colon-separated flattened service names for the queried user."""
    if raw is None:
        return {'state': 'NOT_AVAILABLE'}
    value = raw.strip()
    if value == 'null':
        return {'state': 'UNSET'}
    if not value or len(value) > 65536 or '\n' in value or '\r' in value:
        return {'state': 'INCONCLUSIVE'}
    entries = value.split(':', 1024)
    if len(entries) > 1024:
        return {'state': 'INCONCLUSIVE'}
    components = set()
    invalid = 0
    for entry in entries:
        if not entry:
            continue
        match = ACCESSIBILITY_COMPONENT.fullmatch(entry)
        if match is None:
            invalid += 1
            continue
        package, service = match.groups()
        if service.startswith('.'):
            service = package + service
        components.add(f'{package}/{service}')
    state = 'PARTIAL' if invalid else 'REPORTED'
    if not components:
        state = 'INCONCLUSIVE'
    return {'state': state, 'components': sorted(components), 'unparsed_entries': invalid}


def usb_debugging_setting(raw):
    """Identify only the values returned by the existing global adb_enabled query."""
    if raw is None:
        return {'state': 'NOT_AVAILABLE'}
    return {'state': {'1': 'ENABLED', '0': 'DISABLED', 'null': 'UNSET'}.get(raw.strip(), 'INCONCLUSIVE')}


def settings_inventory(raw, namespace):
    """Parse a list without resolving duplicate keys or multiline values by guesswork."""
    coverage = {'namespace': namespace, 'state': 'NOT_AVAILABLE', 'parsed_entries': 0,
                'duplicate_keys': 0, 'unsupported_lines': 0, 'ambiguous_keys': 0}
    if raw is None:
        return {}, set(), coverage
    values, ambiguous = {}, set()
    previous = None
    for line in raw.splitlines():
        if not line.strip():
            if previous is not None:
                ambiguous.add(previous)
            continue
        key, separator, value = line.partition('=')
        if not separator or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,199}', key):
            coverage['unsupported_lines'] += 1
            if previous is not None:
                ambiguous.add(previous)
            continue
        coverage['parsed_entries'] += 1
        if key in values:
            coverage['duplicate_keys'] += 1
            ambiguous.add(key)
        values[key] = value
        if len(value) > 8192 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            ambiguous.add(key)
        previous = key
    coverage['ambiguous_keys'] = len(ambiguous)
    coverage['state'] = ('INCONCLUSIVE' if not values else
                         'PARTIAL' if ambiguous or coverage['unsupported_lines'] else 'COMPLETED')
    return values, ambiguous, coverage


def configuration_analysis(artifacts, properties):
    """Interpret a fixed reviewed setting subset; raw lists remain the evidence."""
    inventories = {ns: settings_inventory(artifacts.get('settings-' + ns), ns)
                   for ns in ('global', 'secure', 'system')}
    observations, findings = [], []

    def observe(namespace, key, kind, description, review=False, disabled_warning=False):
        values, ambiguous, _ = inventories[namespace]
        row = {'id': 'android-config-' + namespace + '-' + key, 'namespace': namespace,
               'key': key, 'state': 'NOT_AVAILABLE',
               'detail': description + ' This key was not available in the captured namespace.'}
        observations.append(row)
        if key not in values:
            return row
        value = values[key]
        if key in ambiguous:
            row.update(state='INCONCLUSIVE', detail=description + ' Duplicate, multiline or oversized data prevents interpretation.')
            return row
        if value in ('', 'null'):
            row.update(state='UNSET', detail=description + ' The captured key is empty or null; runtime state is not established.')
            return row
        valid = True
        components = []
        if kind == 'boolean':
            valid = value in ('0', '1')
            state = {'0': 'DISABLED', '1': 'ENABLED'}.get(value, 'INCONCLUSIVE')
        elif kind == 'components':
            parsed = accessibility_setting(value)
            valid = parsed['state'] == 'REPORTED'
            components = parsed.get('components', [])
            state = 'REPORTED'
        elif kind == 'component':
            parsed = accessibility_setting(value)
            components = parsed.get('components', [])
            valid = parsed['state'] == 'REPORTED' and len(components) == 1 and ':' not in value
            state = 'REPORTED'
        elif kind == 'package':
            valid = len(value) <= 255 and re.fullmatch(r'android|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+', value) is not None
            state = 'REPORTED'
        else:
            # Preserve an opaque network configuration claim, never parse/fetch its target.
            valid = len(value) <= 2048 and not any(c.isspace() for c in value)
            state = 'REPORTED'
        if not valid:
            row.update(state='INCONCLUSIVE', detail=description + ' The captured value is outside the supported format.')
            return row
        row.update(state=state, detail=description + ' Android reported this configuration; it is not proof of runtime enforcement or malicious use.')
        if components:
            row['components'] = components
        else:
            row['value'] = value
        if review or disabled_warning and value == '0':
            findings.append({'id': row['id'], 'severity': 'WARNING' if disabled_warning else 'REVIEW',
                             'title': description + ' requires review',
                             'detail': 'The preserved setting reports ' + repr(value[:256]) + '. Legitimate user choices, development or managed configurations can explain this. It does not establish spyware or current activity.',
                             'artifact': 'settings-' + namespace + '.txt'})
        return row

    observe('global', 'package_verifier_enable', 'boolean', 'Pre-install package verification', disabled_warning=True)
    observe('global', 'verifier_verify_adb_installs', 'boolean', 'Package verification for ADB installs', disabled_warning=True)
    observe('global', 'development_settings_enabled', 'boolean', 'Developer options')
    observe('secure', 'accessibility_enabled', 'boolean', 'Accessibility framework setting')
    observe('secure', 'enabled_notification_listeners', 'components', 'Notification listener access', review=True)
    observe('secure', 'default_input_method', 'component', 'Selected keyboard service')
    observe('secure', 'always_on_vpn_app', 'package', 'Configured always-on VPN provider', review=True)
    observe('secure', 'always_on_vpn_lockdown', 'boolean', 'Always-on VPN lockdown setting')
    for key in ('http_proxy', 'global_http_proxy_host', 'global_http_proxy_port', 'global_proxy_pac_url'):
        observe('global', key, 'opaque', 'Global proxy setting ' + key)
    # Since Android O this legacy flag cannot establish per-installer authorization.
    sdk = properties.get('ro.build.version.sdk', '')
    legacy = {'id': 'android-config-secure-install_non_market_apps', 'namespace': 'secure',
              'key': 'install_non_market_apps', 'state': 'INCONCLUSIVE',
              'detail': 'Android API level is unavailable; legacy installation authorization is not interpreted.'}
    if sdk.isascii() and sdk.isdigit() and 1 <= int(sdk) < 26:
        legacy = observe('secure', 'install_non_market_apps', 'boolean', 'Legacy installation from unknown sources')
        if legacy['state'] == 'ENABLED':
            findings.append({'id': legacy['id'], 'severity': 'REVIEW', 'title': 'Legacy unknown-source installation is enabled',
                             'detail': 'The pre-Android O user setting permits the system installer flow. Legitimate sideloading can explain it; this is not evidence of malware.',
                             'artifact': 'settings-secure.txt'})
    else:
        if sdk.isascii() and sdk.isdigit() and int(sdk) >= 26:
            legacy.update(state='NOT_APPLICABLE', detail='Android O and later use per-installer authorization; the legacy setting cannot establish it.')
        observations.append(legacy)
    return observations, [value[2] for value in inventories.values()], findings


def analyze(request):
    """Return observations with artifact citations and explicit scope limits."""
    if not isinstance(request, dict) or request.get('schema') != 1:
        raise ValueError('Unsupported IPC schema')
    artifacts = request.get('artifacts')
    if not isinstance(artifacts, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in artifacts.items()):
        raise ValueError('Artifacts must be a string map')
    findings = []
    properties, duplicate_properties = {}, set()
    for name, value in re.findall(r'^\[([^\]\r\n]{1,200})\]: \[([^\r\n]{0,2000})\]$', artifacts.get('properties', '').replace('\r\n', '\n'), re.MULTILINE):
        if name in properties:
            duplicate_properties.add(name)
        properties[name] = value
    for name in duplicate_properties:
        del properties[name]
    device = {key: properties.get(prop, 'UNKNOWN') for key, prop in {
        'manufacturer': 'ro.product.manufacturer', 'model': 'ro.product.model',
        'android': 'ro.build.version.release', 'security_patch': 'ro.build.version.security_patch',
        'verified_boot': 'ro.boot.verifiedbootstate', 'bootloader_locked': 'ro.boot.flash.locked',
        'build_fingerprint': 'ro.build.fingerprint',
    }.items()}
    for prop, expected, title in [
        ('ro.boot.verifiedbootstate', 'green', 'Verified Boot is not green'),
        ('ro.boot.flash.locked', '1', 'Bootloader is not reported locked'),
        ('ro.debuggable', '0', 'Build permits debugging'),
    ]:
        value = properties.get(prop)
        if value is not None and value != expected:
            findings.append({'id': prop, 'severity': 'WARNING', 'title': title,
                             'detail': f'Device reports {value!r}; this is a posture observation, not proof of spyware.',
                             'artifact': 'properties.txt'})
    accessibility = accessibility_setting(artifacts.get('accessibility'))
    settings = {'accessibility': accessibility, 'usb_debugging': usb_debugging_setting(artifacts.get('security'))}
    configuration, namespace_coverage, config_findings = configuration_analysis(artifacts, properties)
    if accessibility.get('components'):
        findings.append({'id': 'accessibility-review', 'severity': 'REVIEW', 'title': 'Enabled accessibility services require review',
                         'detail': 'The queried Android setting lists service identifiers. Accessibility can be legitimate or abused. Review the captured identities and their context.',
                         'artifact': 'accessibility.txt'})
    package_count = sum(line.startswith('package:') for line in artifacts.get('packages', '').splitlines())

    findings.extend(config_findings)

    patch = properties.get('ro.build.version.security_patch')
    if patch:
        try:
            patch_date = datetime.date.fromisoformat(patch)
            age = (datetime.datetime.now(datetime.timezone.utc).date() - patch_date).days
            if age > 180 or age < 0:
                findings.append({'id': 'security-patch-age', 'severity': 'WARNING',
                                 'title': 'Device security patch date requires review',
                                 'detail': f'Device reports {patch}; assessment policy flags dates older than 180 days or in the future. This is not proof of exploitation or vendor support status.',
                                 'artifact': 'properties.txt'})
        except ValueError:
            findings.append({'id': 'security-patch-invalid', 'severity': 'REVIEW',
                             'title': 'Device security patch date could not be parsed',
                             'detail': 'Device-supplied patch metadata is invalid; update status is unknown.',
                             'artifact': 'properties.txt'})
    return {'schema': 1, 'status': 'COMPLETED', 'device': device, 'package_count': package_count, 'settings': settings,
            'configuration': configuration, 'namespace_coverage': namespace_coverage, 'findings': findings,
            'limitations': ['Device-supplied metadata can be manipulated.', 'No firmware or baseband attestation.',
                            'Duplicate property names are excluded from interpretation: ' + str(len(duplicate_properties)) + '.',
                            'Only a fixed subset of captured settings is interpreted. Device administrators, permissions, certificates, active VPN traffic, all users and runtime enforcement are not established.',
                            'Settings list is not an escaped format. Continuations that resemble key=value records cannot be distinguished from actual settings; all observations require independent review.',
                            'No known-spyware detection is performed by this posture module.']}


def main():
    """Keep protocol errors separate from evidence and refuse oversized requests."""
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError('IPC input limit exceeded')
    response = analyze(json.loads(raw))
    sys.stdout.write(json.dumps(response, ensure_ascii=True))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, RecursionError):
        sys.stdout.write(json.dumps({'schema': 1, 'status': 'FAILED', 'reason': 'Invalid or oversized module input'}))
        sys.exit(2)
