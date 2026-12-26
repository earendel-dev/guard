"""Exercise signed update installation across real CLI process restarts using inert data."""
import argparse
import base64
import datetime
import hashlib
import json
import pathlib
import subprocess
import tempfile
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    """Prove persistent rollback rejection without executing or downloading a payload."""
    parser=argparse.ArgumentParser()
    parser.add_argument('--cli',required=True,type=pathlib.Path)
    parser.add_argument('--work',required=True,type=pathlib.Path)
    args=parser.parse_args()
    args.work.mkdir(parents=True,exist_ok=True)
    root=pathlib.Path(tempfile.mkdtemp(prefix='offline-update-fixture-',dir=args.work))
    key=Ed25519PrivateKey.generate()
    public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    (root/'public.txt').write_bytes(base64.b64encode(public))
    common=[str(args.cli.resolve()),'-component','fixture-rules','-update-root',str(root/'store'),'-trust-key',str(root/'public.txt')]
    expires=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat().replace('+00:00','Z')
    commands=[]
    for sequence in [1,2]:
        payload=('INERT SYNTHETIC RULES '+str(sequence)).encode()
        metadata=json.dumps({'schema':1,'sequence':sequence,'expires':expires,'sha256':hashlib.sha256(payload).hexdigest(),'license':'CC0-1.0','component':'fixture-rules'},separators=(',',':')).encode()
        (root/f'{sequence}.bin').write_bytes(payload)
        (root/f'{sequence}.json').write_bytes(metadata)
        (root/f'{sequence}.sig').write_bytes(base64.b64encode(key.sign(metadata)))
        command=common+['-command','install-update','-input',str(root/f'{sequence}.bin'),'-metadata',str(root/f'{sequence}.json'),'-signature',str(root/f'{sequence}.sig')]
        response=subprocess.run(command,capture_output=True,text=True,timeout=15)
        assert response.returncode==0,response.stderr
        assert json.loads(response.stdout)['executed'] is False
        commands.append(command)
    replay=subprocess.run(commands[0],capture_output=True,text=True,timeout=15)
    assert replay.returncode!=0 and 'rollback' in replay.stderr.lower()
    status=subprocess.run(common+['-command','update-status'],capture_output=True,text=True,timeout=15)
    assert status.returncode==0 and json.loads(status.stdout)['sequence']==2
    summary={'signed_installs':2,'process_restart_rollback':'PASSED','previous_blobs_preserved':len(list((root/'store').glob('blob-*.bin')))==2,'payload_executed':False}
    (args.work/'offline-update-cli-summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))


if __name__=='__main__':
    main()
