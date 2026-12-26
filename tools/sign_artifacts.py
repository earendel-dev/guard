"""Sign a complete development artifact inventory; private keys never enter the artifact set."""
import argparse
import base64
import csv
import hashlib
import hmac
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


MANIFEST = "artifacts.json"
SIGNATURE = "artifacts.sig"
PUBLIC_KEY = "release.pub"
CHECKSUMS = "SHA256SUMS"
METADATA = {MANIFEST, SIGNATURE, PUBLIC_KEY, CHECKSUMS}
QUALIFICATION = "INCOMPLETE ENGINEERING SNAPSHOT; NOT FOR PRODUCTION"
MAX_MANIFEST = 128 << 10
ARTIFACT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9. _-]{0,159}")
ARTIFACT_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def protect(directory):
    """Restrict the private signing directory to its owner and OS maintenance identity."""
    directory.mkdir(parents=True,exist_ok=True,mode=0o700)
    if os.name=='nt':
        user=subprocess.check_output(['whoami','/user','/fo','csv','/nh'],text=True)
        sid=next(csv.reader([user.strip()]))[1]
        subprocess.run(['icacls',str(directory),'/inheritance:r','/grant:r','*'+sid+':(OI)(CI)F','*S-1-5-18:(OI)(CI)F'],check=True,stdout=subprocess.DEVNULL)
    else:
        directory.chmod(0o700)


def canonical(value):
    """Use a stable byte representation for the signed inventory."""
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


@contextmanager
def open_regular(path):
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode):
        raise ValueError("Artifact and metadata files must be regular files")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        actual = os.fstat(source.fileno())
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(initial, actual):
            raise ValueError("Artifact or metadata file changed before it could be verified")
        yield source


def read_bounded(path, limit):
    with open_regular(path) as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Artifact metadata exceeds the verification limit")
    return data


def file_hash(path):
    """Stream large ISO artifacts without allocating their complete contents."""
    with open_regular(path) as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate artifact manifest field")
        result[key] = value
    return result


def checked_inventory(manifest):
    if (not isinstance(manifest, dict) or set(manifest) != {"schema", "version", "qualification", "sha256"}
            or type(manifest["schema"]) is not int or manifest["schema"] != 1
            or manifest["qualification"] != QUALIFICATION or not isinstance(manifest["version"], str)
            or not ARTIFACT_VERSION.fullmatch(manifest["version"])):
        raise ValueError("Unsupported engineering artifact manifest")
    inventory = manifest["sha256"]
    if not isinstance(inventory, dict) or not 1 <= len(inventory) <= 256:
        raise ValueError("Artifact inventory is empty or exceeds the file limit")
    names = {name.casefold() for name in METADATA}
    for name, digest in inventory.items():
        if (not ARTIFACT_NAME.fullmatch(name) or name.endswith((".", " ")) or name.casefold() in names
                or not isinstance(digest, str) or not SHA256.fullmatch(digest)):
            raise ValueError("Invalid artifact name or SHA-256 entry")
        names.add(name.casefold())
    return inventory


def verify_artifacts(directory, expected_fingerprint=None):
    raw_manifest = read_bounded(directory / MANIFEST, MAX_MANIFEST)
    manifest = json.loads(raw_manifest, object_pairs_hook=unique_json_fields)
    inventory = checked_inventory(manifest)
    raw_public = read_bounded(directory / PUBLIC_KEY, 4096)
    public_bytes = base64.b64decode(raw_public.strip(), validate=True)
    public = Ed25519PublicKey.from_public_bytes(public_bytes)
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    if expected_fingerprint is not None:
        if not SHA256.fullmatch(expected_fingerprint) or not hmac.compare_digest(fingerprint, expected_fingerprint):
            raise ValueError("Artifact publisher key differs from the trusted fingerprint")
    raw_signature = read_bounded(directory / SIGNATURE, 4096)
    signature = base64.b64decode(raw_signature.strip(), validate=True)
    try:
        public.verify(signature, canonical(manifest))
    except InvalidSignature as err:
        raise ValueError("Artifact manifest signature is invalid") from err
    if {path.name for path in directory.iterdir()} != set(inventory) | METADATA:
        raise ValueError("Missing or unmanifested artifact")
    for name, expected in inventory.items():
        if file_hash(directory / name) != expected:
            raise ValueError(f"Artifact integrity mismatch for {name}")
    checksums = read_bounded(directory / CHECKSUMS, MAX_MANIFEST).decode("ascii").splitlines()
    expected_checksums = {f"{digest}  {name}" for name, digest in inventory.items()}
    metadata = {MANIFEST: raw_manifest, SIGNATURE: raw_signature, PUBLIC_KEY: raw_public}
    expected_checksums.update(f"{hashlib.sha256(data).hexdigest()}  {name}" for name, data in metadata.items())
    if len(checksums) != len(expected_checksums) or set(checksums) != expected_checksums:
        raise ValueError("SHA256SUMS differs from the verified artifact inventory")
    return fingerprint


def write_metadata(path, data):
    output = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    staged = pathlib.Path(output.name)
    try:
        with output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def main():
    """Support owner-controlled signing and explicit consistency verification."""
    parser=argparse.ArgumentParser()
    parser.add_argument('directory', type=pathlib.Path)
    parser.add_argument('--key-directory', type=pathlib.Path)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument('--verify', action='store_true', help="verify with an independently trusted publisher fingerprint")
    checks.add_argument('--check-consistency', action='store_true', help="check only signature and file consistency")
    parser.add_argument('--trusted-fingerprint', help="independently obtained SHA-256 of the publisher's raw public key")
    args = parser.parse_args()
    directory = args.directory.resolve()
    manifest_path = directory / MANIFEST
    public_path = directory / PUBLIC_KEY
    signature_path = directory / SIGNATURE
    if args.verify and not args.trusted_fingerprint:
        parser.error("--verify requires an independently trusted --trusted-fingerprint")
    if args.trusted_fingerprint and not args.verify:
        parser.error("--trusted-fingerprint requires --verify")
    if args.verify or args.check_consistency:
        try:
            fingerprint = verify_artifacts(directory, args.trusted_fingerprint.lower() if args.verify else None)
        except (OSError, ValueError) as err:
            raise SystemExit(str(err)) from None
        if args.verify:
            print(f"PASS: artifact inventory verified against publisher fingerprint {fingerprint}")
        else:
            print(f"PASS: artifact consistency checked using the bundled key {fingerprint}")
        return
    if args.key_directory is None:
        parser.error('--key-directory is required for signing')
    key_directory = args.key_directory.resolve()
    if key_directory.is_relative_to(directory):
        raise SystemExit('Signing key directory must be outside artifacts')
    inventory = {path.name: file_hash(path) for path in sorted(directory.iterdir()) if path.name not in METADATA}
    version = (pathlib.Path(__file__).resolve().parents[1] / 'VERSION').read_text().strip()
    manifest = {'schema': 1, 'version': version, 'qualification': QUALIFICATION, 'sha256': inventory}
    checked_inventory(manifest)
    for name in METADATA:
        path = directory / name
        if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
            raise SystemExit("Metadata output must be a regular file")
    protect(key_directory)
    key_path = key_directory / 'release.key'
    if os.path.lexists(key_path):
        key = Ed25519PrivateKey.from_private_bytes(read_bounded(key_path, 32))
    else:
        key = Ed25519PrivateKey.generate()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(key_path, flags, 0o600), "wb") as output:
            output.write(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
            output.flush()
            os.fsync(output.fileno())
    write_metadata(manifest_path, (json.dumps(manifest, indent=2) + "\n").encode())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    write_metadata(public_path, base64.b64encode(public) + b"\n")
    write_metadata(signature_path, base64.b64encode(key.sign(canonical(manifest))) + b"\n")
    checksums = ''.join(f"{file_hash(path)}  {path.name}\n" for path in sorted(directory.iterdir()) if path.name != CHECKSUMS)
    write_metadata(directory / CHECKSUMS, checksums.encode("ascii"))
    print('Public signing-key SHA-256 fingerprint:',hashlib.sha256(public).hexdigest())
    print('Signed',len(inventory),'development artifacts; no acceptance certification implied')


if __name__=='__main__':
    main()
