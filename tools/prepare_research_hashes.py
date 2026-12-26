"""Prepare data-only candidates for review. Never activate or sign network data."""
import argparse
import hashlib
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SOURCES = {
    "zimperium": ("Zimperium/IOC", r"20[0-9]{2}-[01]\d-[\w.-]+/(?:[\w-]+-)?apks\.csv"),
    "talos": ("Cisco-Talos/IOCs", r"20[0-9]{2}/[01]\d/[\w., -]+\.txt"),
}
MAX_FILE = 16 << 20
OTP = "2024-07-OTP-Stealer/apks.csv"
HEX = re.compile(r"[0-9a-fA-F]{64}")
# Suppress well-known empty and placeholder values.
SKIP = {hashlib.sha256(b"").digest(), bytes(32), b"\xff" * 32}


def read_hashes(source, name, data):
    """Accept complete file hashes, never package names, links or certificate claims."""
    lines = data.decode("utf-8-sig").splitlines()
    if source == "zimperium" and name == OTP:
        if not lines or lines[0] != "md5\tsha256\tpkgname":
            raise ValueError("unexpected OTP header")
        lines = [row.split("\t")[1] if row.count("\t") == 2 else "" for row in lines[1:]]
    result = set()
    for line in lines:
        field = line.strip()
        if HEX.fullmatch(field):
            value = bytes.fromhex(field)
            if value not in SKIP:
                result.add(value)
    return sorted(result)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, limit):
    with urllib.request.build_opener(NoRedirect).open(url, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("research input too large")
    return data


def snapshot(source, revision, destination, reviewed, get=fetch):
    repo, pattern = SOURCES[source]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid revision")
    base = "https://api.github.com/repos/" + repo
    meta = json.loads(get(base + "/commits/" + revision, 2 << 20))
    tree_id = meta["commit"]["tree"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", tree_id):
        raise ValueError("invalid tree id")
    tree = json.loads(get(base + "/git/trees/" + tree_id + "?recursive=1", 4 << 20))
    if (meta["sha"] != revision or tree["truncated"] or
            tree["sha"] != meta["commit"]["tree"]["sha"]):
        raise ValueError("unverified or incomplete research tree")
    paths = sorted((entry for entry in tree["tree"] if re.fullmatch(pattern, entry["path"], re.ASCII)),
                   key=lambda x: x["path"])
    if not 1 <= len(paths) <= 512 or sum(x["size"] for x in paths) > 40 << 20:
        raise ValueError("unexpected research tree size")
    hits, inputs = {}, []
    for i, entry in enumerate(paths):
        name = entry["path"]
        if (entry["type"] != "blob" or entry["mode"] not in ("100644", "100755") or
                not 0 <= entry["size"] <= MAX_FILE or len(name) > 200 or
                (i and name == paths[i - 1]["path"])):
            raise ValueError("invalid research file")
        url = f"https://raw.githubusercontent.com/{repo}/{revision}/" + urllib.parse.quote(name)
        data = get(url, entry["size"])
        if (len(data) != entry["size"] or hashlib.sha1(
                f"blob {len(data)}\0".encode() + data).hexdigest() != entry["sha"]):
            raise ValueError("research blob differs from the reviewed tree")
        records = read_hashes(source, name, data)
        for digest in records:
            hits.setdefault(digest, i)
        inputs.append(dict(path=name, sha256=hashlib.sha256(data).hexdigest(), hashes=len(records)))
    if not 1 <= len(hits) <= 300000:
        raise ValueError("unexpected research record count")
    packed = b"".join(h + hits[h].to_bytes(2, "big") for h in sorted(hits))
    (destination / (source + ".dat")).write_bytes(packed)
    return dict(id=source, repository=repo, revision=revision,
                published=meta["commit"]["committer"]["date"], checked=reviewed,
                sha256=hashlib.sha256(packed).hexdigest(), count=len(hits), inputs=inputs)


def prepare(output, references, checked=None):
    checked = checked or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    output.mkdir(mode=0o700, exist_ok=False)
    catalogs = [snapshot(name, references[name + "_rules"], output, checked) for name in SOURCES]
    (output / "sources.json").write_text(json.dumps(catalogs, indent=2) + "\n", encoding="utf8")
    return {row["id"]: row["count"] for row in catalogs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    for name in SOURCES:
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    print(prepare(args.output, {k + "_rules": getattr(args, k) for k in SOURCES}))


def queue_updates(root, official, baselines):
    """Cache untrusted candidates separately from both release inputs and active rules."""
    import tempfile
    changes = {}
    for name in SOURCES:
        key = name + "_rules"
        result = official.get(key, {})
        revision = result.get("latest", "")
        if result.get("status") != "CHECKED" or not re.fullmatch("[a-f0-9]{40}", revision):
            changes[key] = {"status": "SOURCE_UNAVAILABLE"}
            continue
        if baselines.get(key) == revision:
            changes[key] = {"status": "REFERENCE_UNCHANGED"}
            continue
        try:
            folder = root / ("review-" + name + "-" + revision)
            if not folder.exists():
                if len(list(root.glob("review-*"))) >= 16:
                    raise ValueError("research candidate queue full")
                with tempfile.TemporaryDirectory(dir=root) as directory:
                    stage = Path(directory) / "draft"
                    stage.mkdir(mode=0o700)
                    item = snapshot(name, revision, stage, datetime.now(timezone.utc).strftime("%Y-%m-%d"))
                    (stage / "source.json").write_text(json.dumps(item, indent=2) + "\n")
                    stage.rename(folder)
            manifest = folder / "source.json"
            packed = folder / (name + ".dat")
            for path, limit in [(manifest, 1 << 20), (packed, 300000 * 34)]:
                if path.resolve() != path or not path.is_file() or path.stat().st_size > limit:
                    raise ValueError("unsafe research candidate")
            item = json.loads(manifest.read_bytes())
            if (item["id"] != name or item["revision"] != revision or
                    item["sha256"] != hashlib.sha256(packed.read_bytes()).hexdigest()):
                raise ValueError("candidate changed")
            changes[key] = {"status": "REVIEW_REQUIRED", "revision": revision,
                            "count": item["count"], "sha256": item["sha256"]}
        except (OSError, KeyError, ValueError, TypeError, IndexError):
            changes[key] = {"status": "UPDATE_FAILED"}
    return changes
