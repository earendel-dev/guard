"""Fetch the fixed public mobile sources and stage unsigned data for publisher review."""
import argparse
import json
import os
from pathlib import Path
import tempfile

if __package__:
    from . import check_mobile_catalog as catalog, prepare_mobile_yara as yara, prepare_mobile_hashes as hashes
    from .prepare_reviewed_ioc import encode, package, sha256, utc_time
else:
    import check_mobile_catalog as catalog, prepare_mobile_yara as yara, prepare_mobile_hashes as hashes
    from prepare_reviewed_ioc import encode, package, sha256, utc_time

NOVISPY_PATH = "2024-12-16_serbia_novispy/novispy.yara"


def collect(destination, read=catalog.fetch):
    """Never publish, sign, enroll, extend validity or store private profile data."""
    data = catalog.REVIEW.read_bytes().replace(b"\r\n", b"\n")
    if sha256(data) != catalog.REVIEW_HASH:
        raise ValueError("review pin mismatch")
    review = json.loads(data)
    blobs = {}

    def remember(url, limit):
        value = read(url, limit)
        if url.startswith("https://raw.githubusercontent.com/"):
            blobs[url] = value
        return value

    report = catalog.compare(remember)
    checked = utc_time(report["checked_utc"])
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as private:
        stage = Path(private) / "candidate"
        stage.mkdir(mode=0o700)
        inputs = stage / "inputs"
        inputs.mkdir(parents=True)
        for i, row in enumerate(review["collections"]):
            revision = report["heads"][row["repository"]]
            content = blobs[f'https://raw.githubusercontent.com/{row["repository"]}/{revision}/{row["path"]}']
            objects = json.loads(content)["objects"]
            dates = [utc_time(o["modified"]) for o in objects if o["type"] == "indicator"]
            if not dates or max(dates) > checked or max(dates) < utc_time(row["last_indicator_update"]):
                raise ValueError("missing, future or regressed indicator dates")
            row.update(revision=revision, sha256=sha256(content), bytes=len(content), objects=len(objects),
                       indicators=len(dates), last_indicator_update=max(dates).isoformat(),
                       revision_authentication="UNREVIEWED_CANDIDATE")
            (inputs / f"{i:02}.stix2").write_bytes(content)
        rev = report["heads"]["AmnestyTech/investigations"]
        source = read(f"https://raw.githubusercontent.com/AmnestyTech/investigations/{rev}/{NOVISPY_PATH}", 1 << 20)
        # A draft cannot be passed to the signing commands, even if the source hasn't changed.
        review.update(sequence=0, reviewed=checked.isoformat(), expires=checked.isoformat(),
                      version="Unsigned candidate " + checked.date().isoformat())
        payload = encode(package(review, inputs))
        if len(payload) > 16 << 20:
            raise ValueError("IOC storage limit exceeded")
        exports = {"package.json": payload, "rules.yar": yara.render(review, inputs, source),
                   "novispy.yara": source, **hashes.render(review, inputs)}
        for name, content in exports.items():
            (stage / name).write_bytes(content)
        report.update(status="AWAITING_REVIEW", digests={n: sha256(v) for n, v in exports.items()},
                      previous_expiry=json.loads(data)["expires"])
        (stage / "review-draft.json").write_bytes(encode(review))
        (stage / "report.json").write_bytes(encode(report))
        stage.rename(destination)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(collect(args.output), indent=2))
