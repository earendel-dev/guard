"""Assemble only reviewed Windows runtime files, never local evidence or credentials."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import zipfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
VERSION=(ROOT/'VERSION').read_text().strip()


def main():
    """Use an explicit publication allowlist and verify official ADB provenance."""
    stage=pathlib.Path(tempfile.mkdtemp(prefix='windows-package-',dir=ROOT/'work'))
    for destination,source in {'guard.exe':'work/guard-final.exe','guard-cli.exe':'work/guard-cli.exe','Launch guard.cmd':'packaging/windows/Launch guard.cmd','tools/configure_local.py':'tools/configure_local.py','README.md':'README.md','LICENSE':'LICENSE','VALIDATION.md':'docs/VALIDATION.md'}.items():
        target=stage/destination;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/source,target)
    source=ROOT/'work/verified-sdk/platform-tools'
    for name in ['adb.exe','AdbWinApi.dll','AdbWinUsbApi.dll','NOTICE.txt','source.properties']:
        path=source/name
        if path.exists():
            target=stage/'platform-tools'/name;target.parent.mkdir(exist_ok=True);shutil.copyfile(path,target)
    adb_hash=hashlib.sha256((stage/'platform-tools/adb.exe').read_bytes()).hexdigest()
    provenance=json.loads((ROOT/'work/adb-provenance.json').read_text())
    if adb_hash!=provenance['adb_sha256']:
        raise SystemExit('Bundled ADB provenance mismatch')
    tracked=subprocess.check_output(['git','ls-files','-z','modules'],cwd=ROOT).split(b'\0')
    for name in tracked:
        if not name:continue
        source=ROOT/name.decode('utf-8')
        if source.is_file() and source.suffix in ('.py','.json'):
            target=stage/'modules'/source.relative_to(ROOT/'modules');target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target)
    notices=ROOT/'work/build-metadata/THIRD_PARTY_NOTICES.txt'
    if notices.exists():shutil.copyfile(notices,stage/'THIRD_PARTY_NOTICES.txt')
    integrity={path.relative_to(stage).as_posix():hashlib.sha256(path.read_bytes()).hexdigest() for path in stage.rglob('*') if path.is_file() and path.name!='trusted-components.json'}
    (stage/'trusted-components.json').write_text(json.dumps({'schema':1,'trust':'Owner must verify the outer signed bundle independently; first-launch pinning is not host attestation','sha256':integrity},indent=2))
    target=ROOT/('work/guard-Windows-amd64-'+VERSION+'.zip')
    with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED) as archive:
        for path in stage.rglob('*'):
            if path.is_file():archive.write(path,path.relative_to(stage))
    print('Created Windows portable development bundle; Python 3.12+ and WebView2 are required')


if __name__=='__main__':
    main()
