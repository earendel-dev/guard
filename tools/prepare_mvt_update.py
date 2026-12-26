"""Assemble the reviewed MVT update from the official wheel and exact dependency archive."""

from email import policy
from email.parser import BytesParser
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile

from rebuild_python_runtime import archive_sha256, replace_distribution


BASE_VERSION = "2026.11.30"
BASE_SHA256 = "b86c7535c34b8ed9bb26f2c808a1bca042b45297650f6d9e00eb8d3a675854d2"
BASELINES = {BASE_SHA256: BASE_VERSION, "dd6a537fab87a3b59ed6db3262e39f9590c0a58fdaf308230279873f84a466d6": "2026.11.23"}
VERSION = "2026.12.17"
WHEEL = "mvt-2026.12.17-py3-none-any.whl"
WHEEL_SIZE = 282941
WHEEL_SHA256 = "787c78a70c1e8e4ee37fb1cafec0bb8349e6cc4d0ce34aeb9f77ad1511a08758"
RUNTIME_SHA256 = "0f0fb63ec3cce57ac096c42b2591637dadfe706bda97240dbc312756a04e21a3"
WHEEL_URL = (
    "https://files.pythonhosted.org/packages/b2/ca/"
    "5623e669db621cb71292b1d8ea257b19028fe30ecbbdf2b177d04f3f737f/" + WHEEL
)


def dist(version):
    return f"mvt-{version}.dist-info"


def assemble(base, wheel, output):
    previous = BASELINES.get(archive_sha256(base))
    if not previous:
        raise ValueError("MVT dependency archive is not the reviewed baseline")
    if len(wheel) != WHEEL_SIZE or hashlib.sha256(wheel).hexdigest() != WHEEL_SHA256:
        raise ValueError("MVT wheel differs from the reviewed PyPI artifact")
    with tarfile.open(base, "r:") as old, zipfile.ZipFile(io.BytesIO(wheel)) as new:
        old_meta = BytesParser(policy=policy.default).parsebytes(old.extractfile(dist(previous) + "/METADATA").read())
        new_meta = BytesParser(policy=policy.default).parsebytes(new.read(dist(VERSION) + "/METADATA"))
        if (new_meta["Name"] != "mvt" or new_meta["Version"] != VERSION or
                old_meta.get_all("Requires-Dist") != new_meta.get_all("Requires-Dist") or
                old.extractfile(dist(previous) + "/licenses/LICENSE").read() != new.read(dist(VERSION) + "/licenses/LICENSE")):
            raise ValueError("MVT dependency or license compatibility must be reviewed")
        # Preserve dependency bytes and deterministic archive ordering. The
        # Guard adapter imports MVT modules and does not run wheel entry points.
        replace_distribution(old, new, output, ("mvt/", dist(previous) + "/", "bin/mvt"), ("mvt", dist(VERSION)), 8 << 20)
    if archive_sha256(output) != RUNTIME_SHA256:
        raise ValueError("MVT candidate archive mismatch")
    return RUNTIME_SHA256


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 4:
        raise SystemExit("usage: prepare_mvt_update.py BASE_TAR VERIFIED_WHEEL NEW_TAR")
    base, wheel, output = map(Path, sys.argv[1:])
    if wheel.stat().st_size != WHEEL_SIZE:
        raise SystemExit("invalid wheel size")
    print(assemble(base, wheel.read_bytes(), output))
