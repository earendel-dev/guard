"""Validate public-reference provenance and traceability without claiming compliance or making network requests."""
import argparse
import datetime as dt
import json
from pathlib import Path, PurePosixPath
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / 'knowledge/references/standards.json'
HOSTS = frozenset(('csrc.nist.gov', 'nvlpubs.nist.gov', 'www.nist.gov', 'www.iso.org',
                   'committee.iso.org', 'asvs.owasp.org', 'owasp.org', 'mas.owasp.org',
                   'slsa.dev', 'theupdateframework.github.io', 'www.cisecurity.org',
                   'developer.android.com', 'source.android.com', 'support.apple.com',
                   'protect.gost.ru', 'www.cisa.gov', 'content.govdelivery.com'))
GITHUB_PROJECTS = frozenset(('theupdateframework/specification', 'OWASP/masvs', 'OWASP/ASVS'))
REQUIRED = frozenset(('nist-sp800-101r1', 'nist-sp800-86', 'nist-sp800-218', 'nist-sp800-193',
                      'iso27037', 'iso27041', 'iso27042', 'iso27043', 'owasp-asvs', 'owasp-masvs',
                      'slsa', 'tuf', 'cis-ubuntu24', 'android-security', 'android-adb', 'android-cdd16',
                      'android-cdd17', 'apple-platform-security', 'fips197', 'sp800-38d', 'fips180-4',
                      'fips186-5', 'fips140-3', 'gost-applicability', 'cisa-mobile-guidance', 'apple-threat-guidance'))
RECORD_FIELDS = frozenset(('id', 'title', 'version', 'official_sources', 'publication_date',
                          'publication_note', 'reviewed_on', 'review_level', 'applicability',
                          'project_status', 'certification_claim', 'applicable_topics',
                          'requirements', 'verification_method', 'evidence', 'known_deviations'))


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate registry field: ' + key)
        result[key] = value
    return result


def load(path=DEFAULT):
    with Path(path).open('rb') as stream:
        data = stream.read(256 * 1024 + 1)
    if len(data) > 256 * 1024:
        raise ValueError('Standards registry exceeds its 256 KiB inventory budget')
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique_object)


def valid_source(value):
    if not isinstance(value, str) or len(value) > 1024 or any(c.isspace() for c in value):
        return False
    try:
        url = urlsplit(value)
        if url.scheme != 'https' or url.username or url.password or url.port not in (None, 443):
            return False
        decoded_path = unquote(url.path)
        if '\\' in value or any(part in ('.', '..') for part in decoded_path.split('/')) or any(ord(c) < 32 or ord(c) == 127 for c in decoded_path):
            return False
        if url.hostname == 'github.com':
            return '/'.join(url.path.strip('/').split('/')[:2]) in GITHUB_PROJECTS
        if url.hostname == 'content.govdelivery.com':
            return url.path.startswith('/accounts/USDHSCISA/')
        return url.hostname in HOSTS
    except ValueError:
        return False


def nonempty_text(value, limit=4096):
    return isinstance(value, str) and 0 < len(value.strip()) <= limit and not any(ord(c) < 32 and c not in '\n\t' for c in value)


def validate(document, root=ROOT, today=None):
    """Return integrity/traceability defects; an empty list is never a compliance verdict."""
    today = today or dt.date.today()
    errors = []
    if not isinstance(document, dict):
        return ['Registry must be an object']
    if set(document) != {'schema', 'revision', 'reviewed_on', 'claim', 'certification_claim', 'limitations', 'records'}:
        errors.append('Unexpected or missing registry fields')
    if type(document.get('schema')) is not int or document['schema'] != 1 or document.get('claim') != 'RESEARCH_AND_TRACEABILITY_ONLY' or document.get('certification_claim') is not False:
        errors.append('Registry cannot assert certification/compliance')
    revision = document.get('revision')
    if not isinstance(revision, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}\.[1-9]\d*', revision):
        errors.append('Invalid versioned registry revision')

    def review_date(value, label):
        try:
            if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
                raise ValueError()
            date = dt.date.fromisoformat(value)
            if date > today:
                raise ValueError()
            return date
        except ValueError:
            errors.append(label + ': invalid or future review date')
            return None

    top_review = review_date(document.get('reviewed_on'), 'Registry')
    if isinstance(revision, str) and top_review and not revision.startswith(top_review.isoformat() + '.'):
        errors.append('Registry revision and review date disagree')
    notes = document.get('limitations')
    if not isinstance(notes, list) or not 1 <= len(notes) <= 16 or not all(nonempty_text(n) for n in notes):
        errors.append('Explicit registry limitations are required')
    records = document.get('records')
    if not isinstance(records, list) or not 1 <= len(records) <= 128:
        return errors + ['Bounded standards records required']
    seen = set()
    for index, row in enumerate(records):
        label = f'record {index}'
        if not isinstance(row, dict):
            errors.append(label + ': object required')
            continue
        identifier = row.get('id')
        if not isinstance(identifier, str) or not re.fullmatch(r'[a-z][a-z0-9-]{1,63}', identifier) or identifier in seen:
            errors.append(label + ': duplicate or invalid standard identity')
        else:
            seen.add(identifier)
            label = identifier
        if set(row) != RECORD_FIELDS:
            errors.append(label + ': missing/unknown record fields')
        if row.get('certification_claim') is not False or row.get('project_status') not in ('PARTIAL', 'PLANNED', 'NOT_IMPLEMENTED', 'NOT_APPLICABLE'):
            errors.append(label + ': unsupported certification or completed-project claim')
        if row.get('review_level') not in ('PUBLIC_SCOPE_REVIEW', 'CATALOG_ONLY', 'SOURCE_UNAVAILABLE'):
            errors.append(label + ': invalid source review level')
        if row.get('applicability') not in ('LIMITED', 'REFERENCE', 'DEPLOYMENT_DEPENDENT'):
            errors.append(label + ': explicit applicability boundary required')
        for field in ('title', 'version', 'publication_note', 'verification_method'):
            if not nonempty_text(row.get(field)):
                errors.append(label + ': missing bounded ' + field)
        reviewed = review_date(row.get('reviewed_on'), label)
        if top_review and reviewed and reviewed > top_review:
            errors.append(label + ': record review exceeds inventory review')
        published = row.get('publication_date')
        if published is not None:
            try:
                if not isinstance(published, str) or not re.fullmatch(r'\d{4}(?:-\d{2})?(?:-\d{2})?', published):
                    raise ValueError()
                parts = published.split('-')
                date = dt.date.fromisoformat('-'.join(parts + ['01'] * (3-len(parts))))
                if reviewed and date > reviewed:
                    raise ValueError()
            except ValueError:
                errors.append(label + ': invalid or post-review publication date')
        sources = row.get('official_sources')
        if not isinstance(sources, list) or not 1 <= len(sources) <= 8 or not all(valid_source(s) for s in sources):
            errors.append(label + ': primary HTTPS publisher source required')
        for field in ('applicable_topics', 'known_deviations'):
            items = row.get(field)
            if not isinstance(items, list) or not 1 <= len(items) <= 16 or not all(nonempty_text(item) for item in items):
                errors.append(label + ': complete bounded ' + field + ' required')
        requirements = row.get('requirements')
        if not isinstance(requirements, list) or not 1 <= len(requirements) <= 47 or any(not isinstance(item, str) or not re.fullmatch(r'R(?:0[1-9]|[1-3][0-9]|4[0-7])', item) for item in requirements) or len(set(requirements)) != len(requirements):
            errors.append(label + ': valid unique master requirement references required')
        evidence = row.get('evidence')
        if not isinstance(evidence, list) or not 1 <= len(evidence) <= 16:
            errors.append(label + ': verification references required')
            continue
        for reference in evidence:
            if not isinstance(reference, dict) or set(reference) != {'path', 'symbol'}:
                errors.append(label + ': malformed evidence reference')
                continue
            name, symbol = reference['path'], reference['symbol']
            if not isinstance(name, str) or len(name) > 240 or '\\' in name or ':' in name or PurePosixPath(name).is_absolute() or '..' in name.split('/') or not name.startswith(('core/', 'ui/e2e/', 'tests/', 'tools/', 'knowledge/', 'docs/')):
                errors.append(label + ': unsafe evidence path')
                continue
            path = (Path(root) / name).resolve()
            if not path.is_relative_to(Path(root).resolve()) or not path.is_file():
                errors.append(label + ': missing/outside evidence reference ' + name)
                continue
            if not isinstance(symbol, str) or len(symbol) > 160 or symbol and not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', symbol):
                errors.append(label + ': invalid evidence symbol')
            elif symbol:
                content = path.read_text(encoding='utf-8')
                if not re.search(r'\b(?:func|def)\s+' + re.escape(symbol) + r'\s*\(', content):
                    errors.append(label + ': missing verification function ' + symbol)
    if REQUIRED - seen:
        errors.append('Missing baseline references: ' + ', '.join(sorted(REQUIRED-seen)))
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', type=Path, default=DEFAULT)
    args = parser.parse_args()
    try:
        document = load(args.registry)
        errors = validate(document)
    except (ValueError, OSError) as error:
        print('FAIL: ' + str(error))
        return 1
    if errors:
        print('\n'.join(errors))
        return 1
    age = (dt.date.today() - dt.date.fromisoformat(document['reviewed_on'])).days
    if age > 180:
        print('REVIEW_DUE: public references exceed 180 days; CI never refreshes or trusts sources automatically')
    print(f"PASS: {len(document['records'])} public references structurally checked; NOT a compliance audit or test-run result")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
