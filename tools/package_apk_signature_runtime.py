"""Package the hash-locked local wheels for the APK signature worker."""
import argparse
from pathlib import Path

from package_mvt_runtime import package_runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_packages", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--cryptography-version", choices=("50.0.0", "51.0.0", "51.0.1"), default="51.0.1")
    args = parser.parse_args()
    required = [f"cryptography-{args.cryptography_version}.dist-info/RECORD", "cffi-2.1.1.dist-info/RECORD",
                "pycparser-3.12.dist-info/RECORD"]
    count, digest = package_runtime(args.site_packages, args.output, required,
                                    "Reviewed APK signature dependencies missing")
    print("Packaged APK signature runtime:", count, "files; SHA256", digest)


if __name__ == "__main__":
    main()
