"""Reject accidental credential, private-case and unsafe artifact publication."""
import pathlib
import json
import re
import subprocess
import sys
import check_standards

ROOT=pathlib.Path(__file__).resolve().parents[1]


def main():
    """Inspect tracked files rather than ignored local evidence and tool caches."""
    output=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT)
    names=[n.decode('utf-8') for n in output.split(b'\0') if n]
    forbidden=('github.txt','.key','.pem','.sealed','.exe','.iso','.img','.integrity-blocked')
    patterns=[re.compile(rb'gh[pousr]_[A-Za-z0-9]{20,}'),re.compile(rb'github_pat_[A-Za-z0-9_]{40,}'),re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')]
    errors=[]
    try:
        errors.extend(check_standards.validate(check_standards.load()))
    except (ValueError, OSError) as error:
        errors.append('Standards registry: '+str(error))
    version=(ROOT/'VERSION').read_text().strip()
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?',version):errors.append('VERSION: invalid release identifier')
    for name in ['ui/package.json','ui/package-lock.json']:
        if json.loads((ROOT/name).read_text())['version']!=version:errors.append(name+': inconsistent version')
    for name in ['en','zh','ru','fa']:
        if json.loads((ROOT/'ui/src/locales'/ (name+'.json')).read_text(encoding='utf-8'))['build']!='v'+version:errors.append(name+': inconsistent UI version')
    if 'const Version = "'+version+'"' not in (ROOT/'core/buildinfo/version.go').read_text():errors.append('core version differs from VERSION')
    for name in names:
        if name.startswith(('work/','data/','cases/','keys/','skills/')) or name.endswith(forbidden):
            errors.append(name+': prohibited tracked artifact')
            continue
        path=ROOT/name
        if not path.is_file():
            errors.append(name+': tracked file is missing from the working tree')
            continue
        data=path.read_bytes()
        if any(pattern.search(data) for pattern in patterns):
            errors.append(name+': credential-like material found')
        if not name.startswith(('ui/src/locales/', 'packaging/linux/locales/')):
            try:
                text=data.decode('utf-8')
                if re.search('[\u0400-\u04ff]',text):
                    errors.append(name+': Cyrillic text outside localization resources')
            except UnicodeDecodeError:
                pass
    if errors:
        print('\n'.join(errors))
        return 1
    print(f'PASS: {len(names)} tracked paths checked; no credential values printed')
    return 0


if __name__=='__main__':
    sys.exit(main())
