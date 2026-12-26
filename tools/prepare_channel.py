"""Assemble a closed list of release artifacts. Never walk a profile or build tree."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from guard_channel import FILES, ARCHIVE, INDEX, KEY, digest, unpack, verify_index
from prepare_application_update import prepare
from prepare_mobile_hashes import render
from prepare_reviewed_ioc import encode,package

def seal(args):
    output=args.output
    output.mkdir(mode=0o700)
    tools=Path(__file__).resolve().parent
    key=Ed25519PrivateKey.from_private_bytes(args.signer.read_bytes())
    if key.public_key().public_bytes_raw()!=base64.b64decode(KEY):
        raise ValueError("wrong release publisher")
    review=json.loads(args.review.read_bytes())
    catalog=encode(package(review,args.inputs))
    if catalog!=(args.data/"ioc/package.json").read_bytes():
        raise ValueError("unexpected mobile indicator package")
    hashes=render(review,args.inputs)
    body=encode(dict(component="guard-mobile-clamav-sha256",sequence=review["sequence"],expires=review["expires"],
                     catalog=hashlib.sha256(catalog).hexdigest(),files={k:hashlib.sha256(v).hexdigest() for k,v in hashes.items()}))
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        root=Path(scratch)
        (root/"proof").write_bytes(body)
        sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",args.reviewer,"-in",root/"proof"])
        pub=subprocess.check_output(["openssl","pkey","-in",args.reviewer,"-pubout","-outform","DER"])[-32:]
        if hashlib.sha256(pub).hexdigest()!="f1e05df4f85b378e5318b9e0c6cb912fb51767cd2a64fc5c20aec2a6e8e66ebe":
            raise ValueError("wrong data reviewer")
        hashes["hashes.json"]=encode({k:base64.b64encode(v).decode() for k,v in dict(Key=pub,Body=body,Signature=sig).items()})
        manifest=prepare(args.build,root/"application",args.signer,args.sequence,args.expires)
        with zipfile.ZipFile(output/ARCHIVE,"x",compression=zipfile.ZIP_DEFLATED) as z:
            for group,names in FILES.items():
                for name in names:
                    if group=="hashes":
                        contents=hashes[name]
                    elif group=="maintenance":
                        source={"mobile-review.json":args.review,"apk-signatures.py":tools.parent/"modules/apk_signatures/analyze.py"}.get(name,tools/name)
                        contents=source.read_bytes()
                    else:
                        contents=((root if group=="application" else args.data)/group/name).read_bytes()
                    z.writestr(group+"/"+name,contents)
        header=encode(dict(component="guard-update-linux-amd64",version=manifest["version"],sequence=args.sequence,
                           manifest=digest(root/"application/application.json"),expires=args.expires,sha256=digest(output/ARCHIVE)))
        (output/INDEX).write_bytes(header)
        (output/(INDEX+".sig")).write_bytes(key.sign(header))
        verify_index(output)
        (output/"verification.der").unlink()
        (root/"check").mkdir()
        unpack(output/ARCHIVE,root/"check")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("build","output","signer","reviewer","inputs","review","data"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--expires",required=True)
    parser.add_argument("--sequence",type=int,required=True)
    seal(parser.parse_args())
