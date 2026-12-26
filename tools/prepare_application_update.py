"""Create an offline update package from an already reviewed clean Guard build."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sign_artifacts import open_regular, read_bounded, unique_json_fields


def copy_artifact(source, destination, expected, limit):
    digest = hashlib.sha256()
    size = 0
    with open_regular(source) as input_file, destination.open("xb") as output:
        while block := input_file.read(1 << 20):
            size += len(block)
            if size > limit:
                raise ValueError("application artifact exceeds its size limit")
            output.write(block)
            digest.update(block)
        output.flush()
        os.fsync(output.fileno())
    if not size or digest.hexdigest() != expected:
        raise ValueError(f"application artifact differs from the reviewed build receipt: {source.name}")
    return {"sha256": expected, "size": size}


def expiry_time(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() != timezone.utc.utcoffset(None) or timestamp <= datetime.now(timezone.utc):
        raise ValueError("application update expiry must be a future UTC time")
    return timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")


def prepare(build, destination, key_path, sequence, expires):
    build = build.resolve(strict=True)
    destination = destination.absolute()
    parent = destination.parent.resolve(strict=True)
    destination = parent / destination.name
    if os.path.lexists(destination) or destination.is_relative_to(build) or build.is_relative_to(destination):
        raise ValueError("update package requires a new directory outside the build")
    if not 0 < sequence < 1 << 64:
        raise ValueError("application update sequence is invalid")
    expiry = expiry_time(expires)
    raw = read_bounded(build / "build-receipt.json", 128 << 10)
    receipt = json.loads(raw, object_pairs_hook=unique_json_fields)
    if receipt["schema"] != 1 or receipt["source_tree_dirty"] is not False or not re.fullmatch(r"[a-f0-9]{40}", receipt["source_commit"]):
        raise ValueError("a clean reviewed build receipt is required")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", receipt["version"]):
        raise ValueError("invalid build version")
    target = {"Linux": "linux", "Windows": "windows"}[receipt["platform"]]
    architecture = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[receipt["machine"].lower()]
    suffix = ".exe" if target == "windows" else ""
    names = {"guard" + suffix: 128 << 20, "guard-cli" + suffix: 128 << 20, "LICENSE": 1 << 20}
    key_file = key_path.absolute()
    if key_file.resolve(strict=True) != key_file or key_file.is_relative_to(build):
        raise ValueError("application signing key must be an independent regular file outside the build")
    key = Ed25519PrivateKey.from_private_bytes(read_bounded(key_file, 32))
    with tempfile.TemporaryDirectory(prefix=".guard-update-package-", dir=parent) as scratch:
        staged = Path(scratch) / "package"
        staged.mkdir(mode=0o700)
        files = {name: copy_artifact(build / name, staged / name, receipt["sha256"][name], names[name]) for name in sorted(names)}
        manifest = {"schema": 1, "version": receipt["version"], "platform": f"{target}/{architecture}",
                    "source_commit": receipt["source_commit"], "files": files}
        payload = json.dumps(manifest, separators=(",", ":")).encode("ascii")
        metadata = json.dumps({"schema": 1, "sequence": sequence, "expires": expiry,
                               "sha256": hashlib.sha256(payload).hexdigest(), "license": "AGPL-3.0-only",
                               "component": "guard-application"}, separators=(",", ":")).encode("ascii")
        (staged / "application.json").write_bytes(payload)
        (staged / "metadata.json").write_bytes(metadata)
        (staged / "metadata.sig").write_bytes(base64.b64encode(key.sign(metadata)) + b"\n")
        staged.rename(destination)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--signing-key", type=Path, required=True, help="independently held raw 32-byte Ed25519 private key")
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--expires", required=True, help="signed expiry in UTC RFC3339 format")
    options = parser.parse_args()
    try:
        package = prepare(options.build, options.destination, options.signing_key, options.sequence, options.expires)
    except (KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print(f"Prepared signed {package['platform']} engineering update {package['version']} at sequence {options.sequence}.")
