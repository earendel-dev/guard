"""Prepare the reviewed cryptography update for the isolated APK verifier."""

import base64
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile

from rebuild_python_runtime import archive_sha256, replace_distribution


BASE_VERSION = "50.0.0"
VERSION = "51.0.1"


@dataclass(frozen=True)
class Transition:
    version: str
    wheel_path: str
    wheel_size: int
    wheel_sha256: str
    added_requirements: tuple[str, ...] = ()

    @property
    def wheel_url(self):
        return (f"https://files.pythonhosted.org/packages/{self.wheel_path}/"
                f"cryptography-{self.version}-cp311-abi3-manylinux_2_34_x86_64.whl")


TRANSITIONS = {
    (BASE_VERSION, "318c2977a6a4570dfe5df1dde4e542abb1f8fe7013206af2499940c2158a158a"): Transition(
        "51.0.0", "5c/4b/c5001a83e1dcf75edf9f964a64ef7c64c398054a7f31f275051fdbfc17a9",
        4923465, "f757462a434cacd8ce84f669b6ff375bf4dcf15588bbba66fa8fd0ddb8b6483d",
        # This addition applies to CPython 3.15 and later. The enrolled
        # CPython 3.12 closure already carries cffi 2.1.1.
        ("cffi>=2.1.1 ; python_full_version >= '3.15' and platform_python_implementation != 'PyPy'",),
    ),
    ("51.0.0", "6dcecf31c45b7f11371e132cc8b0f9a833b884bfd489c352dabb9cd3026311e7"): Transition(
        VERSION, "fa/c2/26ca25185c0c1c42b6fbb1ec514c6fdf139be1d791c9071fd36d88987503",
        4922676, "17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54",
    ),
}
FIXTURE_ROOT = (
    "https://android.googlesource.com/platform/tools/apksig/+/184702d9d18877edf9e5296c4e191cf0aa2b5fbb/"
    "src/test/resources/com/android/apksig/"
)
FIXTURES = {
    "rotation.apk": ("v31-rsa-2048_2-tgt-34-1-tgt-28.apk", 16791,
                     "5d6554386a76c453499b6bb6e3a4b183eb5098f89058fedbec101c39588edc6b"),
    "preview.apk": ("v31-rsa-2048_2-tgt-33-1-tgt-28.apk", 16791,
                    "a40f823ac90d7ff366157923c689fc0eb14956354af647644b3148fc1ca3fe70"),
    "stamp.apk": ("stamp-lineage-valid.apk", 16854,
                  "c8994015f29817823e13063bc96f22c50d38e3bdc4df7e039f37bf31ec551603"),
    "dsa.apk": ("v2-only-with-dsa-sha256-2048.apk", 4852,
                "76ef80372b2533d606d509e0930a107eb1ca6a69ba045aa422af5549a00af229"),
}


def assemble(base, wheel, output, base_version):
    transition = TRANSITIONS.get((base_version, archive_sha256(base)))
    if transition is None:
        raise ValueError("APK dependency archive is not a reviewed baseline")
    if len(wheel) != transition.wheel_size or hashlib.sha256(wheel).hexdigest() != transition.wheel_sha256:
        raise ValueError("APK cryptography wheel differs from the reviewed PyPI artifact")
    old_dist = f"cryptography-{base_version}.dist-info"
    new_dist = f"cryptography-{transition.version}.dist-info"
    parser = BytesParser(policy=policy.default)
    with tarfile.open(base, "r:") as old, zipfile.ZipFile(io.BytesIO(wheel)) as new:
        metadata = parser.parsebytes(new.read(new_dist + "/METADATA"))
        requirements = set(metadata.get_all("Requires-Dist", []))
        previous = parser.parsebytes(old.extractfile(old_dist + "/METADATA").read())
        expected = set(previous.get_all("Requires-Dist", [])).union(transition.added_requirements)
        if metadata["Name"] != "cryptography" or metadata["Version"] != transition.version or requirements != expected:
            raise ValueError("APK cryptography wheel dependency declarations require review")
        replace_distribution(old, new, output, ("cryptography/", old_dist + "/"), ("cryptography", new_dist), 16 << 20)
    return archive_sha256(output)


def write_fixture(encoded, output):
    _, size, digest = FIXTURES[output.name]
    data = base64.b64decode(encoded.strip(), validate=True)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("APK probe differs from the reviewed AOSP test artifact")
    with output.open("xb") as file:
        file.write(data)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--base-version", choices=(BASE_VERSION, "51.0.0"), default=BASE_VERSION)
    args = parser.parse_args()
    transition = TRANSITIONS.get((args.base_version, archive_sha256(args.base)))
    if transition is None:
        raise SystemExit("APK dependency archive is not a reviewed baseline")
    if args.wheel.stat().st_size != transition.wheel_size:
        raise SystemExit("invalid wheel size")
    print(assemble(args.base, args.wheel.read_bytes(), args.output, args.base_version))
