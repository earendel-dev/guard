#!/usr/bin/env python3
"""Export reviewed public engine bytes and enrolled indicator data for a release."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import tarfile


CLAMAV_FILES = ("clamscan", "libclamav.so.12", "libclammspack.so.0",
                "libclamunrar.so.12", "libclamunrar_iface.so.12")
PROFILE_FIELDS = ("androidqf", "apk_signatures", "ioc", "mvt", "native_engines", "sources")
HEX = re.compile(r"[0-9a-f]{64}")
COMPONENT = re.compile(r"[a-z][a-z0-9-]{0,63}")


def prepare(configuration, archive):
    root = configuration.parent.resolve(strict=True)
    if not configuration.is_file() or configuration.stat().st_size > 128 << 10:
        raise ValueError("expected a reviewed local configuration")
    config = json.loads(configuration.read_bytes())
    files = {}

    def add(value, group, digest=None):
        source = Path(value)
        if (not source.is_absolute() or not source.is_relative_to(root / group)
                or source.resolve(strict=True) != source or not stat.S_ISREG(source.lstat().st_mode)):
            raise ValueError("component must be a regular file in its reviewed public component directory")
        if digest:
            with source.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    raise ValueError("component digest differs from the reviewed configuration")
        relative = "components/" + source.relative_to(root).as_posix()
        files[relative] = source
        return relative

    profile = {field: config[field] for field in PROFILE_FIELDS}
    if config.get("yara_rules_update"):
        enrollment=config["yara_rules_update"]
        source=enrollment["source"]
        if set(source)-{"component","public_key","allowed_licenses"}:
            raise ValueError("distribution accepts only the public offline rule identity")
        profile["yara_rules_update"]=enrollment
    if config.get("apk_signer_root"):
        runtime = Path(config["apk_signer_root"])
        pins = Path(__file__).resolve().parents[1] / "core/process/apksigner.sha256"
        for line in pins.read_text(encoding="ascii").splitlines():
            digest, source, _ = line.split()
            add(runtime / source, "components", digest)
        profile["apk_signer_root"] = "components/" + runtime.relative_to(root).as_posix()
    if config.get("disk_image_runtime"):
        disk = dict(config["disk_image_runtime"])
        disk["archive"] = add(disk["archive"], "components", disk["sha256"])
        profile["disk_image_runtime"] = disk
    cert = config["clamav_refresh"]["vendor_cert_sha256"]
    if not HEX.fullmatch(cert):
        raise ValueError("expected a reviewed ClamAV certificate digest")
    profile["clamav_refresh"] = {"vendor_cert_sha256": cert}
    profile["androidqf"] = add(profile["androidqf"], "components")
    for name, directory in (("mvt", "mvt-updates"), ("apk_signatures", "apk-signature-updates")):
        setting = profile[name]
        setting["script"] = add(setting["script"], directory, setting["sha256"])
        runtime = setting["runtime"]
        runtime["archive"] = add(runtime["archive"], directory, runtime["sha256"])
    engines = profile["native_engines"]
    if sorted(engine["kind"] for engine in engines) != ["clamav", "yara", "yara-x"]:
        raise ValueError("expected ClamAV, YARA and YARA-X in the reviewed profile")
    for engine in engines:
        kind = engine["kind"]
        group = "clamav-updates" if kind == "clamav" else "components"
        path = engine["rules_path"]
        if kind == "clamav" and Path(path).name == "main.cvd":
            group = "components/clamav-official"
        engine["rules_path"] = add(path, group, engine["rules_sha256"])
        if kind == "clamav":
            runtime = Path(engine["clamav_runtime"])
            for filename in CLAMAV_FILES:
                add(runtime / filename, "clamav-engine-updates",
                    engine["executable_sha256"] if filename == "clamscan" else None)
            engine["clamav_runtime"] = "components/" + runtime.relative_to(root).as_posix()
            for rules in engine["additional_rules"]:
                rules["path"] = add(rules["path"], "clamav-updates", rules["sha256"])
        elif kind == "yara":
            engine["yara_executable"] = add(engine["yara_executable"], "yara-updates", engine["executable_sha256"])
        else:
            engine.pop("python", None)
            engine.pop("executable_sha256", None)
            engine["script"] = add(engine["script"], "yara-x-updates", engine["script_sha256"])
            runtime = engine["runtime"]
            runtime["archive"] = add(runtime["archive"], "components", runtime["sha256"])

    ioc = profile["ioc"]
    ioc["script"] = add(ioc["script"], "ioc-worker-updates", ioc["sha256"])
    stores = {}
    for source in profile["sources"]:
        source.pop("remote", None)
        registry = source["registry"]
        component = registry["component"]
        if not COMPONENT.fullmatch(component) or component in stores:
            raise ValueError("invalid or repeated IOC component")
        store = Path(registry["store_root"])
        state_path = store / "state.json"
        relative = add(state_path, "intelligence")
        state = json.loads(state_path.read_bytes())
        digest = state["components"][component]["sha256"]
        if not HEX.fullmatch(digest):
            raise ValueError("invalid IOC snapshot digest")
        add(store / ("blob-" + digest + ".bin"), "intelligence", digest)
        stores[component] = registry["store_root"] = str(Path(relative).parent)
    ioc["database"]["store_root"] = stores[ioc["database"]["component"]]

    payload = json.dumps(profile, sort_keys=True, indent=2).encode()
    with tarfile.open(archive, "x:", format=tarfile.USTAR_FORMAT) as bundle:
        index = tarfile.TarInfo("profile.json")
        index.size = len(payload)
        index.mode = 0o600
        bundle.addfile(index, io.BytesIO(payload))
        for name, source in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size = source.stat().st_size
            entry.mode = 0o700 if source.name in {"clamscan", "androidqf"} or "/yara-updates/" in name else 0o600
            with source.open("rb") as stream:
                bundle.addfile(entry, stream)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    prepare(args.configuration, args.archive)
