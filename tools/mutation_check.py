"""Run bounded security mutations in isolated disposable source copies, never the repository."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]


def main():
    """Require every compilable invariant mutation to be killed by the actual tests."""
    work=(ROOT/'work').resolve()
    work.mkdir(exist_ok=True)
    cases=[
        ('policy-unknown-operation','policy','return nil, errors.New("device operation blocked by immutable policy")','return []string{"-s", serial, "shell", "wipe"}, nil'),
        ('policy-serial-validation','policy','if !serialPattern.MatchString(serial) {','if false {'),
        ('update-signature','updates','!ed25519.Verify(key, metadata, signature)','false'),
        ('update-rollback','updates','m.Sequence <= previous','false'),
        ('update-expiry','updates','!m.Expires.After(now)','false'),
        ('update-component','updates','m.Component != component ||',''),
        ('update-payload-hash','updates','hex.EncodeToString(h[:]) != m.SHA256','hex.EncodeToString(h[:]) == ""'),
    ]
    results=[]
    for name,package,before,after in cases:
        with tempfile.TemporaryDirectory(prefix='mutation-',dir=work) as temporary:
            directory=pathlib.Path(temporary).resolve()
            if not directory.is_relative_to(work):
                raise RuntimeError('Mutation directory escaped work root')
            shutil.copyfile(ROOT/'go.mod',directory/'go.mod')
            shutil.copyfile(ROOT/'go.sum',directory/'go.sum')
            for dependency in [package]+(['integrity'] if package=='updates' else []):
                target=directory/'core'/dependency
                target.mkdir(parents=True,exist_ok=True)
                for path in (ROOT/'core'/dependency).glob('*.go'):
                    shutil.copyfile(path,target/path.name)
            source=directory/'core'/package/(package+'.go')
            text=source.read_text()
            if before not in text:
                raise RuntimeError(name+': mutation anchor changed; review required')
            source.write_text(text.replace(before,after,1))
            result=subprocess.run(['go','test','./core/'+package],cwd=directory,capture_output=True,text=True,timeout=45)
            output=result.stdout+result.stderr
            killed=result.returncode!=0 and '[build failed]' not in output and '--- FAIL:' in output
            results.append({'mutation':name,'status':'KILLED' if killed else 'SURVIVED_OR_INVALID'})
            if not killed:
                print(output[-1200:])
    (work/'mutation-summary.json').write_text(json.dumps(results,indent=2))
    print(json.dumps(results,indent=2))
    return int(any(row['status']!='KILLED' for row in results))


if __name__=='__main__':
    raise SystemExit(main())
