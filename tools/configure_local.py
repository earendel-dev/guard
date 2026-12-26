"""Initialize a local development configuration from an owner-verified portable bundle."""
import hashlib
import json
import os
import pathlib
import sys


def digest(path):
    """Hash a bounded regular runtime component without following an unreviewed symlink."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size>256*1024*1024:
        raise ValueError('Unsafe runtime component: '+path.name)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    """Pin first-launch identities once; later replacements require deliberate re-enrollment."""
    bundle=pathlib.Path(__file__).resolve().parents[1]
    destination=bundle/'guard.config.json'
    legacy=bundle/'pressguard.config.json'
    if legacy.exists() or legacy.is_symlink() or legacy.with_name(legacy.name+'.integrity-blocked').exists():
        raise ValueError('Legacy pinned configuration retained; select it explicitly or review migration before enrollment')
    if destination.exists():
        print('Using the existing pinned local configuration')
        return
    if destination.with_name(destination.name+'.integrity-blocked').exists():
        raise ValueError('Existing stop marker retained; configuration review required')
    manifest=json.loads((bundle/'trusted-components.json').read_text(encoding='utf-8'))
    for relative,expected in manifest['sha256'].items():
        candidate=(bundle/relative).resolve()
        if not candidate.is_relative_to(bundle) or digest(candidate)!=expected:
            raise ValueError('Portable component integrity mismatch')
    python=pathlib.Path(sys.executable).resolve()
    adb=bundle/'platform-tools/adb.exe'
    posture=bundle/'modules/android_posture/analyze.py'
    storage=pathlib.Path(os.environ['LOCALAPPDATA'])/'guard'
    old_storage=storage.with_name('PressGuard')
    if old_storage.exists() or old_storage.is_symlink():
        raise ValueError('Legacy owner storage retained; review migration before enrollment')
    config={'adb':str(adb),'adb_sha256':digest(adb),'python':str(python),'python_sha256':digest(python),'posture_script':str(posture),'posture_sha256':digest(posture),'evidence_root':str(storage/'cases'),'key_root':str(storage/'keys')}
    with destination.open('x',encoding='utf-8') as output:
        json.dump(config,output,indent=2)
    print('Local baseline initialized. This does not independently attest the host or Python installation.')


if __name__=='__main__':
    main()
