"""Inventory the binaries and declared dependencies of a staged Guard Debian package."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from debian_notices import collect
from live_inventory import PACKAGE_NAME, digest, package


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def checksum(value):
    return [{"algorithm": "SHA256", "checksumValue": value}]


def binary_info(path, entry_point, revision):
    info = json.loads(subprocess.check_output(
        ["go", "version", "-m", "-json", str(path)],
        env={**os.environ, "GOTOOLCHAIN": "local"},
        timeout=30,
    ))
    settings = {setting["Key"]: setting["Value"] for setting in info["Settings"]}
    expected = {"GOOS": "linux", "GOARCH": "amd64", "vcs.revision": revision, "vcs.modified": "false"}
    if info["Path"] != entry_point or any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError(f"{path.name}: embedded build metadata does not match the selected revision and platform")
    for dependency in info.get("Deps") or []:
        if dependency.get("Replace") or not dependency.get("Version") or not dependency.get("Sum"):
            raise ValueError(f"{path.name}: unaccounted Go module {dependency['Path']}")
    return info


def generate(root, revision, timestamp, lock_bytes):
    doc = root / "usr/share/doc/guard"
    receipt_bytes = (doc / "build-receipt.json").read_bytes()
    receipt = json.loads(receipt_bytes)
    control_bytes = (root / "DEBIAN/control").read_bytes()
    control = dict(line.split(": ", 1) for line in control_bytes.decode("utf-8").splitlines()
                   if line and not line[0].isspace())
    guard = package("guard", control["Version"], "SPDXRef-Guard", licenseDeclared="AGPL-3.0-only")
    packages = [guard]
    relationships = []

    def relate(source, kind, target):
        relationships.append({"spdxElementId": source, "relationshipType": kind, "relatedSpdxElement": target})

    relate("SPDXRef-DOCUMENT", "DESCRIBES", guard["SPDXID"])
    binaries = {}
    go_packages = {}
    go_notices = []
    npm_notices = []
    module = "github.com/earendel-dev/guard"
    for name, entry_point in (("guard", module), ("guard-cli", module + "/cmd/guard")):
        relative = f"opt/guard/{name}"
        binary_hash = digest(root / relative, 128 << 20)
        if binary_hash != receipt["sha256"][name]:
            raise ValueError(f"{name}: staged binary does not match the build receipt")
        info = binary_info(root / relative, entry_point, revision)
        binaries[relative] = {"sha256": binary_hash, "go_version": info["GoVersion"]}
        binary_ref = "SPDXRef-Binary-" + name
        packages.append(package(name, receipt["version"], binary_ref, checksums=checksum(binary_hash)))
        relate(guard["SPDXID"], "CONTAINS", binary_ref)

        standard_library = {"Path": "Go standard library", "Version": info["GoVersion"]}
        for dependency in [standard_library, *(info.get("Deps") or [])]:
            key = dependency["Path"], dependency["Version"]
            if key not in go_packages:
                ref = f"SPDXRef-Go-{len(go_packages) + 1}"
                go_packages[key] = ref
                metadata = {"comment": f"Go module sum {dependency['Sum']}"} if "Sum" in dependency else {}
                packages.append(package(*key, ref, **metadata))
                go_notices.append((ref, dependency))
            relate(binary_ref, "CONTAINS", go_packages[key])

    lock = json.loads(lock_bytes)
    for index, (path, dependency) in enumerate(sorted(lock["packages"].items()), start=1):
        if not path or dependency.get("dev"):
            continue
        if not path.startswith("node_modules/") or not dependency.get("version") or dependency.get("link"):
            raise ValueError(f"Unaccounted UI production dependency: {path}")
        ref = f"SPDXRef-Npm-{index}"
        name = path.removeprefix("node_modules/")
        packages.append(package(name, dependency["version"], ref,
                                licenseDeclared=dependency.get("license", "NOASSERTION"),
                                downloadLocation=dependency.get("resolved", "NOASSERTION"),
                                comment="Production dependency from the committed UI lockfile"))
        relate("SPDXRef-Binary-guard", "DEPENDS_ON", ref)
        npm_notices.append((ref, name, dependency))

    debian_packages = {}
    for field in ("Depends", "Recommends"):
        names = control[field].split(", ") if field in control else ()
        for name in names:
            if not PACKAGE_NAME.fullmatch(name):
                raise ValueError(f"Unsupported Debian dependency declaration: {name}")
            if name not in debian_packages:
                ref = f"SPDXRef-Debian-{len(debian_packages) + 1}"
                debian_packages[name] = ref
                entry = package(name, None, ref, comment="Package version resolved during installation")
                del entry["versionInfo"]
                packages.append(entry)
            ref = debian_packages[name]
            if field == "Depends":
                relate(guard["SPDXID"], "DEPENDS_ON", ref)
            else:
                relate(ref, "OPTIONAL_DEPENDENCY_OF", guard["SPDXID"])

    receipt_hash = sha256(receipt_bytes)
    sbom = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Guard Debian package inventory",
        "creationInfo": {"created": datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Tool: guard-debian-inventory"]},
        "packages": packages, "relationships": relationships,
    }
    document_id = sha256(json.dumps(sbom, sort_keys=True).encode() + receipt_bytes)
    sbom["documentNamespace"] = f"https://github.com/earendel-dev/guard/spdx/debian/{revision}/{document_id}"
    sbom_bytes = (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode()
    notice_bytes, notice_sources = collect(Path(__file__).resolve().parents[1], revision, go_notices, npm_notices)
    provenance = {
        "schema": 1, "type": "LOCAL_DEBIAN_PACKAGE_INVENTORY",
        "source_commit": revision, "debian_version": control["Version"], "binaries": binaries,
        "build_receipt_sha256": receipt_hash, "ui_lockfile_sha256": sha256(lock_bytes),
        "debian_control_sha256": sha256(control_bytes), "sbom_sha256": sha256(sbom_bytes),
        "third_party_notices_sha256": sha256(notice_bytes), "notice_sources": notice_sources,
        "limitations": [
            "Local unsigned assembly record.",
            "UI dependencies are taken from the committed production lockfile entries.",
            "Notices cover top-level Go SDK texts and selected notice filenames at any depth in locked Go and UI production archives.",
            "Distribution versions resolve on installation. Full license review is pending.",
        ],
    }
    (doc / "SBOM.spdx.json").write_bytes(sbom_bytes)
    (doc / "THIRD_PARTY_NOTICES.txt").write_bytes(notice_bytes)
    (doc / "package-provenance.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.stdin.buffer.read())
