"""Build an offline signed IOC package from locally reviewed, pinned STIX bundles."""

import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def utc_time(text):
    result = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if result.utcoffset() != datetime.timedelta(0):
        raise ValueError("IOC timestamps must carry a UTC offset")
    return result


def package(review, inputs):
    if not 1 <= len(review["collections"]) <= 32:
        raise ValueError("invalid collection count")
    collections, objects = [], {}
    for index, collection in enumerate(review["collections"]):
        with (inputs / f"{index:02}.stix2").open("rb") as source:
            data = source.read((5 << 20) + 1)
        if len(data) > 5 << 20 or sha256(data) != collection["sha256"]:
            raise ValueError(f"source hash mismatch for {collection['campaign']}")
        document = json.loads(data)
        if document["type"] != "bundle" or not isinstance(document["objects"], list):
            raise ValueError("expected a STIX bundle")
        modified = []
        for record in document["objects"]:
            identity = record["id"]
            if record != objects.setdefault(identity, record):
                raise ValueError("conflicting STIX object revisions")
            if record["type"] == "indicator":
                modified.append(utc_time(record["modified"]))
        if not modified or max(modified) != utc_time(collection["last_indicator_update"]):
            raise ValueError("indicator modification date disagrees with the review")
        collections.append({**collection, "indicators": len(modified)})
    bundle = {
        "type": "bundle",
        "id": "bundle--" + str(uuid.uuid5(uuid.NAMESPACE_URL, sha256(encode(list(objects.values()))))),
        "objects": list(objects.values()),
    }
    bundle_bytes = encode(bundle)
    if len(objects) > 100_000 or len(bundle_bytes) > 16 << 20:
        raise ValueError("bundle exceeds reviewed MVT handoff bounds")
    # The oldest source remains visible in the overall health state.
    oldest = min(utc_time(row["last_indicator_update"]) for row in collections)
    return {
        "schema": 1,
        "source": {
            "id": review["component"], "publisher": review["publisher"], "version": review["version"],
            "license": review["license"], "updated": oldest.isoformat(), "sha256": sha256(bundle_bytes),
        },
        "bundle": bundle,
        "review_provenance": {"collections": collections, "catalog_reviewed": review["reviewed"]},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True, help="Independent Ed25519 PEM signing key")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    review = json.loads(args.review.read_bytes())
    now = datetime.datetime.now(datetime.timezone.utc)
    if utc_time(review["reviewed"]) > now or utc_time(review["expires"]) <= now or review["sequence"] <= 0:
        raise ValueError("invalid review date, expiry or sequence")
    payload = encode(package(review, args.inputs))
    if len(payload) > 16 << 20:
        raise ValueError("package exceeds signed source storage bounds")
    metadata = encode({
        "schema": 1, "sequence": review["sequence"], "expires": review["expires"],
        "sha256": sha256(payload), "license": review["license"], "component": review["component"],
    })
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    header_path = args.output / "metadata.json"
    header_path.write_bytes(metadata)
    signature = subprocess.check_output(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", args.key, "-in", header_path],
        timeout=15,
    )
    if len(signature) != 64:
        raise ValueError("signing key did not produce an Ed25519 signature")
    (args.output / "metadata.sig").write_bytes(base64.b64encode(signature))
    (args.output / "package.json").write_bytes(payload)


if __name__ == "__main__":
    main()
