"""Derive data-only ClamAV SHA-256 rules from the pinned mobile STIX review."""

import argparse
import hashlib
import json
from pathlib import Path
import re

if __package__:
    from .prepare_reviewed_ioc import package, utc_time
else:
    from prepare_reviewed_ioc import package, utc_time

SOURCES = {
    "AmnestyTech/investigations": "Amnesty",
    "mvt-project/mvt-indicators": "MVT",
    "AssoEchap/stalkerware-indicators": "Echap",
}
HASH = re.compile(r"\[file:hashes\.(?:sha256|'SHA-256')\s*=\s*'([a-fA-F0-9]{64})'\]")


def render(review, inputs):
    """Keep original source membership, without arbitrary signature text."""
    verified = package(review, inputs)
    objects = {obj["id"]: obj for obj in verified["bundle"]["objects"]}
    groups = {}
    seen = set()
    for index, collection in enumerate(review["collections"]):
        label = SOURCES[collection["repository"]]
        data = (inputs / f"{index:02}.stix2").read_bytes()
        if hashlib.sha256(data).hexdigest() != collection["sha256"]:
            raise ValueError("reviewed input changed")
        for item in json.loads(data)["objects"]:
            obj = objects[item["id"]]
            if obj["type"] != "indicator":
                continue
            match = HASH.fullmatch(obj["pattern"])
            if not match:
                continue
            if obj.get("revoked") or obj.get("valid_until") or utc_time(obj["valid_from"]) > utc_time(review["reviewed"]):
                raise ValueError("review indicator lifetime before exporting hashes")
            digest = match[1].lower()
            if digest not in seen:
                groups.setdefault(label, []).append(digest)
                seen.add(digest)
    return {
        f"mobile-{label.lower()}.hsb": "".join(
            f"{h}:*:Guard.Mobile.{label}.{h[:16]}:73\n" for h in sorted(hashes)
        ).encode("ascii") for label, hashes in sorted(groups.items())
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    files = render(json.loads(args.review.read_bytes()), args.inputs)
    args.output.mkdir(mode=0o700)
    for name, data in files.items():
        (args.output / name).write_bytes(data)
        print(name, len(data.splitlines()), hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
