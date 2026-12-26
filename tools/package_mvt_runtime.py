"""Package an already reviewed local MVT environment; never download or bundle it implicitly."""
import argparse
import hashlib
import pathlib
import tarfile


def package_runtime(site_packages, output, required_files, missing_message):
    root = site_packages.resolve()
    paths = []
    total = 0
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root)
        if "__pycache__" in name.parts or path.suffix == ".pyc":
            continue
        if path.is_symlink():
            raise SystemExit("Dependency symlink rejected")
        if not path.is_file():
            continue
        total += path.stat().st_size
        if path.stat().st_size > 16 * 1024 * 1024 or total > 96 * 1024 * 1024 or len(paths) >= 4096 or len(name.as_posix()) > 240:
            raise SystemExit("Dependency runtime exceeds profile")
        paths.append((path, name.as_posix()))
    if not all((root / required).is_file() for required in required_files):
        raise SystemExit(missing_message)
    with tarfile.open(output, "x:", format=tarfile.USTAR_FORMAT) as archive:
        for path, name in paths:
            info = archive.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            info.mode = 0o600
            with path.open("rb") as source:
                archive.addfile(info, source)
    if output.stat().st_size > 128 * 1024 * 1024:
        raise SystemExit("Dependency archive exceeds profile")
    with output.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return len(paths), digest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("site_packages", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    count, digest = package_runtime(args.site_packages, args.output, ["mvt/android/__init__.py"],
                                    "Reviewed MVT installation missing")
    print("Packaged local optional MVT runtime:", count, "files; SHA256", digest)
    print("MVT License 1.1 applies; packaging does not convert MVT to an OSI license or authenticate its publisher.")


if __name__ == "__main__":
    main()
