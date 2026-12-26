"""Explicit maintainer-only comparison. Never install files or contact a device."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import urllib.request
import urllib.error
from http.client import HTTPException
import time

REVIEW = Path(__file__).resolve().parents[1] / "knowledge/references/mobile-ioc-review-2026-12-14.json"
if Path(__file__).with_name("mobile-review.json").is_file():
    REVIEW = Path(__file__).with_name("mobile-review.json")
REVIEW_HASH = "ac44bbe9717368912fd8420b9fbd6772084f41ee8bff792df9909b9ca8befee0"
INDEX_HASH = "53e20e3fb6fa43339c7ae887ad9d5747640315ed9dee57594baf756e248d4c5a"
INDEX_REPO = "mvt-project/mvt-indicators"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def fetch(url, limit):
    for attempt in range(3):
        try:
            with urllib.request.build_opener(NoRedirect()).open(url, timeout=25) as response:
                data = response.read(limit + 1)
            break
        except urllib.error.HTTPError as error:
            if error.code not in (502, 503, 504) or attempt == 2:
                raise
        except (OSError, HTTPException):
            if attempt == 2:
                raise
        time.sleep(1 << attempt)
    if not data or len(data) > limit:
        raise ValueError("invalid upstream response size")
    return data


def collection_digest(rows):
    """Bind a source comparison to the same collections as the signed package."""
    records = sorted(f"{row['repository']} {row['revision']} {row['sha256']}\n" for row in rows)
    return hashlib.sha256("".join(records).encode("ascii")).hexdigest()


def compare(read=fetch, *, files_only=False):
    # Only the public paths in this specific tracked review can enter a URL.
    data = REVIEW.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != REVIEW_HASH:
        raise ValueError("review pin mismatch")
    review = json.loads(data)
    rows = review["collections"]
    heads = {}
    for repo in sorted({r["repository"] for r in rows}):
        if files_only:
            heads[repo] = "main" if repo == INDEX_REPO else "master"
            continue
        body = read(f"https://api.github.com/repos/{repo}/commits/HEAD", 2 << 20)
        revision = json.loads(body)["sha"]
        if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("invalid upstream commit")
        heads[repo] = revision

    def matches(repo, path, expected):
        url = f"https://raw.githubusercontent.com/{repo}/{heads[repo]}/{path}"
        return hashlib.sha256(read(url, 5 << 20)).hexdigest() == expected

    index_ok = matches(INDEX_REPO, "indicators.yaml", INDEX_HASH)
    changed = []
    for row in rows:
        if not matches(row["repository"], row["path"], row["sha256"]):
            changed.append(row["path"])
    moved = None if files_only else sorted({r["repository"] for r in rows if heads[r["repository"]] != r["revision"]})
    return {"checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "sequence": review["sequence"], "heads": heads, "moved": moved,
            "collection_sha256": collection_digest(rows),
            "index_matches": index_ok, "checked_collections": len(rows),
            "changed": changed, "status": "REVIEW_REQUIRED" if moved or changed or not index_ok
            else "FILES_MATCH_ONLY" if files_only else "MATCHES_REVIEW"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files-only", action="store_true",
                        help="Compare branch contents without querying commit identity")
    args = parser.parse_args()
    try:
        result = compare(files_only=args.files_only)
    except urllib.error.HTTPError as error:
        result = {"status": "CHECK_FAILED", "http_status": error.code}
    except (OSError, HTTPException, ValueError, KeyError, TypeError) as error:
        result = {"status": "CHECK_FAILED", "error": type(error).__name__}
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] in ("MATCHES_REVIEW", "FILES_MATCH_ONLY") else 1)
