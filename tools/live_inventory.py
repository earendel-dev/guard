"""Verify a local Guard Live ISO and inventory the packages it carries."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile


PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?")
PACKAGE_VERSION = re.compile(r"[A-Za-z0-9.+:~_-]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
BINARIES = ("guard", "guard-cli")


def digest(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"{path.name}: expected a bounded regular file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory_packages(data):
    if len(data) > 4 << 20:
        raise ValueError("Live package manifest exceeds inventory limit")
    rows = {}
    for line in data.decode("ascii").splitlines():
        fields = line.split()
        if len(fields) != 2:
            raise ValueError("invalid Live package manifest record")
        name, version = fields
        if not PACKAGE_NAME.fullmatch(name) or not PACKAGE_VERSION.fullmatch(version) or name in rows:
            raise ValueError("invalid or duplicate Live package record")
        rows[name] = version
    if not rows:
        raise ValueError("Live package manifest is empty")
    return rows


def package(name, version, ref, **data):
    return {
        "name": name, "versionInfo": version, "SPDXID": ref,
        "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION", **data,
    }


def generate(iso, expected_sha, receipt):
    if not SHA256.fullmatch(expected_sha) or digest(iso, 8 << 30) != expected_sha:
        raise ValueError("Live ISO does not match the expected SHA-256")
    if not isinstance(receipt, dict):
        raise ValueError("invalid build receipt object")
    commit, version = receipt.get("source_commit"), receipt.get("version")
    if (receipt.get("schema") != 1 or receipt.get("platform") != "Linux"
            or receipt.get("machine") != "x86_64" or receipt.get("source_tree_dirty") is not False
            or not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)
            or not isinstance(version, str) or not PACKAGE_VERSION.fullmatch(version)):
        raise ValueError("expected a clean Linux amd64 Guard build receipt")
    hashes = receipt.get("sha256")
    if not isinstance(hashes, dict) or not all(
        isinstance(hashes.get(name), str) and SHA256.fullmatch(hashes[name]) for name in BINARIES
    ):
        raise ValueError("desktop and CLI hashes are required in the build receipt")
    with tempfile.TemporaryDirectory(prefix="guard-live-inventory-") as scratch:
        root = Path(scratch)
        manifest = root / "filesystem.manifest"
        filesystem = root / "filesystem.squashfs"
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(iso),
                        "-extract_single", "/casper/filesystem.manifest", str(manifest),
                        "-extract_single", "/casper/filesystem.squashfs", str(filesystem)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180)
        manifest_sha = digest(manifest, 4 << 20)
        distribution = inventory_packages(manifest.read_bytes())
        filesystem_sha = digest(filesystem, 8 << 30)
        binary_records = {}
        for name in BINARIES:
            target = root / name
            relative = f"opt/guard/{name}"
            with target.open("xb") as output:
                subprocess.run(["unsquashfs", "-cat", str(filesystem), relative],
                               check=True, stdout=output, stderr=subprocess.PIPE, timeout=60)
            actual = digest(target, 128 << 20)
            if actual != hashes[name]:
                raise ValueError(f"Live {name} does not match the build receipt")
            binary_records["/" + relative] = actual
    if digest(iso, 8 << 30) != expected_sha:
        raise ValueError("Live ISO changed during inventory")

    image = package("Guard Live ISO", version, "SPDXRef-ISO",
                    checksums=[{"algorithm": "SHA256", "checksumValue": expected_sha}],
                    primaryPackagePurpose="OPERATING_SYSTEM")
    guard = package("guard", version, "SPDXRef-guard", licenseDeclared="AGPL-3.0-only")
    dependencies = [
        package(name, distribution[name], f"SPDXRef-deb-{index}")
        for index, name in enumerate(sorted(distribution), start=1)
    ]
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": image["SPDXID"]},
    ]
    relationships.extend(
        {"spdxElementId": image["SPDXID"], "relationshipType": "CONTAINS", "relatedSpdxElement": entry["SPDXID"]}
        for entry in [guard, *dependencies]
    )
    sbom = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Guard Live ISO installed package inventory",
        "documentNamespace": f"https://github.com/earendel-dev/guard/spdx/live/{expected_sha}",
        "creationInfo": {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Tool: guard live_inventory.py"]},
        "packages": [image, guard, *dependencies], "relationships": relationships,
    }
    provenance = {
        "schema": 1, "type": "LOCAL_LIVE_IMAGE_VERIFICATION", "iso_sha256": expected_sha,
        "embedded_package_manifest_sha256": manifest_sha, "embedded_squashfs_sha256": filesystem_sha,
        "distribution_packages": len(distribution), "embedded_guard_binary_sha256": binary_records,
        "guard_source_commit_from_receipt": commit,
        "limitations": [
            "The supplied development receipt is local and unsigned.",
            "Ubuntu package names and versions are from the embedded image manifest.",
            "Dependency relationships, nested library contents and license conclusions are not independently inventoried.",
            "The source dependency inventory is generated separately by build_inventory.py.",
        ],
    }
    return sbom, provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--build-receipt", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="a new output directory")
    args = parser.parse_args()
    try:
        with args.build_receipt.open("rb") as receipt_file:
            receipt_data = receipt_file.read((1 << 20) + 1)
        if not receipt_data or len(receipt_data) > 1 << 20:
            raise ValueError("build receipt exceeds inventory limit or is empty")
        sbom, provenance = generate(args.iso.absolute(), args.sha256, json.loads(receipt_data))
        provenance["build_receipt_sha256"] = hashlib.sha256(receipt_data).hexdigest()
        args.output.mkdir()
        for name, data in [("LIVE-SBOM.spdx.json", sbom), ("LIVE-PROVENANCE.json", provenance)]:
            with (args.output / name).open("x", encoding="utf-8") as output:
                output.write(json.dumps(data, indent=2) + "\n")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Live inventory rejected: {error}\n")
    print(f"Verified the Live ISO and both Guard binaries. Distribution packages: {provenance['distribution_packages']}")


if __name__ == "__main__":
    main()
