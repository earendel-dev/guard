"""Build a local, runnable development directory from explicit source assets only."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def command(args, *, cwd=ROOT, env=None):
    """Use fixed argument arrays, never a shell or evidence-derived commands."""
    subprocess.run(args, cwd=cwd, env=env, check=True)


def assemble(stage, system):
    """Copy a fixed publication allowlist; operational configuration stays elsewhere."""
    source = ROOT / 'packaging/development'
    launcher = 'Launch guard.cmd' if system == 'Windows' else 'launch.sh'
    shutil.copyfile(source / launcher, stage / launcher)
    if system == 'Linux':
        (stage / launcher).chmod(0o755)
    for relative, name in [('LICENSE', 'LICENSE'), ('docs/DEVELOPMENT_BUILD.md', 'README.md')]:
        shutil.copyfile(ROOT / relative, stage / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--install-ui', action='store_true', help='explicitly restore locked npm dependencies with lifecycle scripts disabled')
    args = parser.parse_args()
    system = platform.system()
    if system not in ('Windows', 'Linux'):
        raise SystemExit('Only native Windows and Linux development builds are supported')
    go, npm = shutil.which('go'), shutil.which('npm')
    if not go or not npm:
        raise SystemExit('Verified Go and Node/npm installations must be on PATH')
    if not (ROOT / 'ui/node_modules').is_dir() and not args.install_ui:
        raise SystemExit('UI dependencies missing; use --install-ui to restore package-lock.json')
    if args.install_ui:
        command([npm, 'ci', '--ignore-scripts'], cwd=ROOT / 'ui')
    command([npm, 'run', 'build'], cwd=ROOT / 'ui')
    env = os.environ.copy()
    # Build for the current machine only; a cross-compiled file is not launch evidence.
    for key in ('GOOS', 'GOARCH'):
        env.pop(key, None)
    command([go, 'mod', 'verify'], env=env)
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='development-' + system.lower() + '-', dir=work))
    windows = system == 'Windows'
    desktop = stage / ('guard.exe' if windows else 'guard')
    cli = stage / ('guard-cli.exe' if windows else 'guard-cli')
    tags = 'desktop,production' + ('' if windows else ',webkit2_41')
    build = [go, 'build', '-trimpath', '-tags', tags]
    if windows:
        build += ['-ldflags', '-H windowsgui']
    command(build + ['-o', str(desktop), '.'], env=env)
    command([go, 'build', '-trimpath', '-o', str(cli), './cmd/guard'], env=env)
    assemble(stage, system)
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir() if p.is_file()}
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT))
    receipt = {'schema': 1, 'kind': 'LOCAL_DEVELOPMENT_NOT_RELEASE',
               'created_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'version': (ROOT / 'VERSION').read_text().strip(), 'source_commit': commit,
               'source_tree_dirty': dirty, 'platform': system, 'machine': platform.machine(),
               'go': subprocess.check_output([go, 'version'], text=True).strip(),
               'sha256': files, 'limitations': ['Unsigned local build; not an independently attested release',
               'Includes reviewed research fingerprints. External engines, signed STIX store, ADB and Python installed separately.',
               'Host GUI/runtime dependencies must already be installed']}
    (stage / 'build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print('Local development build: ' + str(stage), flush=True)
    print('Launch with: ' + str(stage / ('Launch guard.cmd' if windows else 'launch.sh')))


if __name__ == '__main__':
    main()
