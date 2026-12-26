#!/usr/bin/env python3
"""Verify a Guard release and resolve or install its Ubuntu package."""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

APT = "/usr/bin/apt-get"
DPKG_DEB = "/usr/bin/dpkg-deb"
OPENSSL = "/usr/bin/openssl"
DPKG = "/usr/bin/dpkg"
DPKG_QUERY = "/usr/bin/dpkg-query"
GUARD_CLI = "/opt/guard/guard-cli"
PORTABLE_ADB = None
ADB_HASH = "7c8042370cb04ad0f6ead179174d8cc52f119ffbcafdefe6db9a4db49b731f95"


def google_adb(path):
    import io
    import urllib.request
    import zipfile
    url = "https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip"
    import time
    import http.client
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url,timeout=15) as response:
                data = response.read(9571025)
            break
        except (OSError, http.client.HTTPException):
            if attempt==2:
                raise ValueError("Google Platform Tools unavailable. Retry later or use the offline kit.") from None
            time.sleep(1<<attempt)
    if hashlib.sha256(data).hexdigest()!="214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1":
        raise ValueError("Google Platform Tools package mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        executable=z.read("platform-tools/adb")
    if hashlib.sha256(executable).hexdigest()!=ADB_HASH:
        raise ValueError("Google Platform Tools client mismatch")
    with path.open("xb") as stream:
        stream.write(executable)
    path.chmod(0o700)

MAX_METADATA = 128 << 10
MAX_ARTIFACT = 128 << 20
MAX_OFFLINE_ARCHIVE = 1536 << 20
OFFLINE_PACKAGES = "ubuntu-24.04-amd64-dependencies.tar"
ENGINE_PROFILE = "guard-engine-profile.tar"
PROFILES = {OFFLINE_PACKAGES, ENGINE_PROFILE}
METADATA = {"artifacts.json", "artifacts.sig", "release.pub", "SHA256SUMS"}
HEX = re.compile(r"[a-f0-9]{64}")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,159}")
PACKAGE = re.compile(r"guard_[0-9][A-Za-z0-9.+-]*_amd64\.deb")
DEPENDENCY = re.compile(r"[a-z0-9][a-z0-9+.-]*_[A-Za-z0-9.+~:%-]+_(?:amd64|all)\.deb")
COMPONENT_PATH = re.compile(r"components(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

MESSAGES = {
    "en": ("Signature verified. Checking system dependencies.",
           "Dependencies can be installed. Use --install to install Guard.",
           "Guard is installed.",
           "The package or publisher signature could not be verified.",
           "System dependencies could not be resolved. Review the package manager output.",
           "This installer requires an amd64 Ubuntu environment with APT, dpkg and OpenSSL."),
    "fa": ("امضا تأیید شد. وابستگی‌های سیستم در حال بررسی است.",
           "وابستگی‌ها قابل نصب‌اند. برای نصب Guard از --install استفاده کنید.",
           "Guard نصب شد.",
           "تأیید بسته یا امضای ناشر ممکن نبود.",
           "حل وابستگی‌های سیستم ممکن نبود. خروجی مدیر بسته را بررسی کنید.",
           "نصب‌کننده به Ubuntu amd64 همراه APT، dpkg و OpenSSL نیاز دارد."),
    "zh": ("签名已验证，正在检查系统依赖。",
           "系统依赖可安装。使用 --install 安装 Guard。",
           "Guard 已安装。",
           "无法验证安装包或发布者签名。",
           "无法解析系统依赖，请查看包管理器的输出。",
           "安装程序需要配有 APT、dpkg 和 OpenSSL 的 amd64 Ubuntu 环境。"),
}


def unique(pairs):
    record = {}
    for name, value in pairs:
        if name in record:
            raise ValueError("duplicate release metadata field")
        record[name] = value
    return record


def open_regular(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(descriptor, "rb")
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        stream.close()
        raise ValueError("release input must be a regular file")
    return stream


def small(path, limit=MAX_METADATA):
    with open_regular(path) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("release metadata exceeds supported size")
    return data


def verify(source, fingerprint, scratch):
    raw = small(source / "artifacts.json")
    signed = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(signed, dict):
        raise ValueError("invalid manifest structure")
    inventory = signed.get("sha256")
    if (signed.get("schema") != 1 or not isinstance(inventory, dict) or not 1 <= len(inventory) <= 16
            or any(not FILE.fullmatch(name) or name in METADATA or not isinstance(digest, str)
                   or not HEX.fullmatch(digest) for name, digest in inventory.items())):
        raise ValueError("invalid signed release inventory")
    names = [name for name in inventory if PACKAGE.fullmatch(name)]
    if len(names) != 1 or {path.name for path in source.iterdir()} != set(inventory) | METADATA:
        raise ValueError("expected one Guard Debian package and its complete signed inventory")
    package = names[0]
    if signed.get("version") != package.removeprefix("guard_").removesuffix("_amd64.deb"):
        raise ValueError("signed version does not match the Debian package name")

    public = base64.b64decode(small(source / "release.pub").strip(), validate=True)
    signature = base64.b64decode(small(source / "artifacts.sig").strip(), validate=True)
    if len(public) != 32 or len(signature) != 64 or not hmac.compare_digest(hashlib.sha256(public).hexdigest(), fingerprint):
        raise ValueError("unexpected signing key or signature")
    keyfile, sigfile, manifest = (scratch / name for name in ("publisher.der", "manifest.sig", "manifest.json"))
    keyfile.write_bytes(ED25519_SPKI_PREFIX + public)
    sigfile.write_bytes(signature)
    manifest.write_bytes(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode())
    subprocess.run(
        [OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", keyfile,
         "-keyform", "DER", "-sigfile", sigfile, "-in", manifest],
        timeout=15, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for name, expected in inventory.items():
        with open_regular(source / name) as stream:
            size = os.fstat(stream.fileno()).st_size
            limit = MAX_OFFLINE_ARCHIVE if name in PROFILES else MAX_ARTIFACT
            if not 0 < size <= limit:
                raise ValueError("release artifact exceeds installer bounds")
            digest = hashlib.sha256()
            copy = (scratch / name).open("xb") if name == package or name in PROFILES else None
            try:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    size -= len(block)
                    if size < 0:
                        raise ValueError("release artifact changed while being verified")
                    digest.update(block)
                    if copy is not None:
                        copy.write(block)
                if size:
                    raise ValueError("release artifact changed while being verified")
                if copy is not None:
                    copy.flush()
                    os.fsync(copy.fileno())
            finally:
                if copy is not None:
                    copy.close()
            if not hmac.compare_digest(digest.hexdigest(), expected):
                raise ValueError(f"release file integrity failed: {name}")
    return scratch / package


def offline_packages(archive, scratch):
    packages = []
    with tarfile.open(archive, "r:") as bundle:
        for member in bundle:
            if (len(packages) >= 512 or not member.isfile() or member.issparse()
                    or not DEPENDENCY.fullmatch(member.name) or PACKAGE.fullmatch(member.name)
                    or not 0 < member.size <= MAX_ARTIFACT):
                raise ValueError("invalid bundled Ubuntu dependency")
            path = scratch / member.name
            with bundle.extractfile(member) as source, path.open("xb") as target:
                while block := source.read(1 << 20):
                    target.write(block)
            path.chmod(0o444)
            packages.append(path)
    if not packages:
        raise ValueError("offline dependency archive is empty")
    return packages


def offline_apt_options(archive, scratch):
    repository = scratch / "ubuntu-packages"
    repository.mkdir()
    repository.chmod(0o755)
    packages = offline_packages(archive, repository)
    package_index = repository / "Packages"
    with package_index.open("x", encoding="utf8") as index:
        for package in packages:
            control = subprocess.check_output([DPKG_DEB, "-f", package], text=True, timeout=10)
            with package.open("rb") as data:
                digest = hashlib.file_digest(data, "sha256").hexdigest()
            index.write(f"{control.rstrip()}\nFilename: ./{package.name}\n"
                        f"Size: {package.stat().st_size}\nSHA256: {digest}\n\n")
    package_index.chmod(0o444)
    sources = scratch / "offline.list"
    sources.write_text(f"deb [trusted=yes] file:{repository} ./\n", encoding="ascii")
    lists, empty = scratch / "apt-lists", scratch / "apt-empty"
    lists.mkdir()
    lists.chmod(0o755)
    empty.mkdir()
    options = ["-o", f"Dir::Etc::sourcelist={sources}", "-o", f"Dir::Etc::sourceparts={empty}",
               "-o", f"Dir::State::lists={lists}"]
    subprocess.run([APT, *options, "-o", "APT::Update::Error-Mode=any", "update"], check=True, timeout=120)
    return [*options, "--no-install-recommends"]


def unpack_engine_profile(archive, stage):
    with tarfile.open(archive, "r:") as bundle:
        for index, member in enumerate(bundle):
            is_index = member.name == "profile.json"
            if (index >= 256 or not member.isfile() or member.issparse()
                    or (not is_index and not COMPONENT_PATH.fullmatch(member.name))
                    or not 0 < member.size <= (MAX_METADATA if is_index else 256 << 20)):
                raise ValueError("invalid bundled engine component")
            path = stage / member.name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with bundle.extractfile(member) as source, path.open("xb") as target:
                while block := source.read(1 << 20):
                    target.write(block)
            path.chmod(0o700 if member.mode & 0o100 else 0o600)
    profile = json.loads(small(stage / "profile.json"), object_pairs_hook=unique)
    if set(profile) - {"disk_image_runtime", "apk_signer_root", "yara_rules_update"} != {"androidqf", "apk_signatures", "clamav_refresh", "ioc", "mvt", "native_engines", "sources"}:
        raise ValueError("invalid engine profile fields")
    if "apk_signer_root" in profile:
        root = profile["apk_signer_root"]
        if (not isinstance(root, str) or not root.startswith("components/components/")
                or not COMPONENT_PATH.fullmatch(root) or not (stage / root).is_dir()):
            raise ValueError("invalid APK verifier root")
    return profile


def rebase_engine_profile(value, stage):
    if isinstance(value, str) and value.startswith("components/"):
        if not COMPONENT_PATH.fullmatch(value) or not (stage / value).exists():
            raise ValueError("engine profile references a missing component")
        return str(stage / value)
    if isinstance(value, dict):
        return {key: rebase_engine_profile(child, stage) for key, child in value.items()}
    if isinstance(value, list):
        return [rebase_engine_profile(child, stage) for child in value]
    return value


def system_tool(name):
    path = (Path("/usr/bin") / name).resolve(strict=True)
    info = path.stat()
    if (not path.is_relative_to("/usr") or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or not os.access(path, os.X_OK)):
        raise ValueError(f"untrusted system tool: {name}")
    return path


def workspace():
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    base = data / "guard"
    if (not data.is_absolute() or any(p.is_symlink() for p in (base, *base.parents))
            or os.path.lexists(data / "pressguard")):
        raise ValueError("Guard workspace path must be absolute and contain no links")
    return base, data / "guard-release-profiles"


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Guard installation directories must be private")


@contextlib.contextmanager
def hold_configuration(base):
    private_directory(base)
    fd = os.open(base / "config.json.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("invalid Guard configuration lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("a Guard check or settings update is active. Close Guard and try again") from None
        yield


def precedes(left, right):
    result = subprocess.run([DPKG, "--compare-versions", left, "lt", right], check=False, timeout=10)
    if result.returncode not in (0, 1):
        raise ValueError("invalid version in the release or the existing workspace")
    return result.returncode == 0


def installed_version():
    result = subprocess.run([DPKG_QUERY, "-W", "-f=${db:Status-Status} ${Version}", "guard"],
                            text=True, capture_output=True, timeout=10)
    if result.returncode == 0:
        status, _, version = result.stdout.partition(" ")
        if status == "installed":
            return version
    return ""


def digest(path):
    with open_regular(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def existing_release(base, repository, release):
    path = base / "config.json"
    if not os.path.lexists(path):
        if any(item.name != "config.json.lock" for item in base.iterdir()):
            raise ValueError("existing Guard files have no configuration")
        return None
    current = json.loads(small(path, 1 << 20), object_pairs_hook=unique)
    active = current.get("distribution_release")
    if active is None:
        # The previous installer published a hard link to its reviewed profile.
        data = Path(current.get("data_root", ""))
        prior = data.parent.parent / "config.json"
        if (not prior.is_relative_to(repository) or not prior.is_file()
                or not path.samefile(prior) or not (data.parent.name == "components" and data.name == "intelligence")):
            raise ValueError("this workspace has a custom profile. Its existing enrollment was kept")
    elif (active["publisher"] != release["publisher"] or precedes(release["version"], active["version"])
          or (active["version"] == release["version"] and active["profile_sha256"] != release["profile_sha256"])):
        raise ValueError("publisher, version or same-version engine inventory differs from the installed release")
    if current.get("evidence_root") != str(base / "cases") or current.get("key_root") != str(base / "keys"):
        raise ValueError("existing case or key storage differs from this distributor's profile")
    return current


def merge_ioc_updates(stage, incoming, current):
    old_sources = {source["registry"]["component"]: source for source in current["sources"]}
    for source in incoming["sources"]:
        registry = source["registry"]
        component = registry["component"]
        old_source = old_sources.get(component)
        if old_source is None:
            raise ValueError("a new indicator publisher requires review in Guard")
        previous = old_source["registry"]
        if any(previous[key] != registry[key] for key in ("public_key", "publisher")):
            raise ValueError("indicator publisher changed. Review the transition in Guard")
        old_root, new_root = Path(previous["store_root"]), Path(registry["store_root"])
        before = json.loads(small(old_root / "state.json", 8 << 20), object_pairs_hook=unique)["components"][component]
        after = json.loads(small(new_root / "state.json", 8 << 20), object_pairs_hook=unique)["components"][component]
        if type(before["sequence"]) is not int or type(after["sequence"]) is not int or not HEX.fullmatch(after["sha256"]):
            raise ValueError("invalid indicator activation record")
        if after["sequence"] == before["sequence"] and after["sha256"] != before["sha256"]:
            raise ValueError("indicator sequence refers to different content")
        if after["sequence"] <= before["sequence"]:
            continue
        # Activate through the existing signed store. Its rollback history and
        # previous indicator snapshots stay in the same workspace.
        with tempfile.TemporaryDirectory(dir=stage, prefix="indicator-") as directory:
            manifest, signature, trust = (Path(directory) / name for name in ("metadata", "signature", "trust"))
            metadata = base64.b64decode(after["metadata"], validate=True)
            if json.loads(metadata, object_pairs_hook=unique)["license"] not in old_source["licenses"]:
                raise ValueError("updated indicators require review of a new license")
            manifest.write_bytes(metadata)
            signature.write_text(after["signature"], encoding="ascii")
            trust.write_text(previous["public_key"], encoding="ascii")
            subprocess.run([GUARD_CLI, "-command", "install-update", "-update-root", old_root,
                            "-component", component, "-trust-key", trust, "-metadata", manifest,
                            "-signature", signature, "-input", new_root / ("blob-" + after["sha256"] + ".bin")],
                           stdout=subprocess.DEVNULL, check=True, timeout=120)


def keep_newer_engine_configs(candidate, current):
    for name, key in (("mvt", "version"), ("apk_signatures", "cryptography_version")):
        if precedes(candidate[name][key], current[name][key]):
            candidate[name] = current[name]
    installed = {e["kind"]: e for e in current["native_engines"]}
    for index, engine in enumerate(candidate["native_engines"]):
        old = installed[engine["kind"]]
        # ClamAV records the engine version and all three database revisions.
        # Keep the coherent installed set whenever the kit would regress one.
        if engine["kind"] == "clamav":
            pattern = r"([0-9.]+); main (\d+), daily (\d+), bytecode (\d+)(?:, mobile SHA256 (?:2026-12-14|[0-9]{10,20}))?"
            new_clam, old_clam = (re.fullmatch(pattern, item["version"]) for item in (engine, old))
            if not new_clam or not old_clam:
                raise ValueError("could not compare ClamAV database revisions")
            older_database = any(int(a) < int(b) for a, b in zip(new_clam.groups()[1:], old_clam.groups()[1:]))
        else:
            older_database = bool(old.get("rules_sequence")) or engine["expires"] < old["expires"]
        if older_database or precedes(engine["version"].split(";")[0], old["version"].split(";")[0]):
            candidate["native_engines"][index] = old


def write_private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf8") as output:
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())


def check_pending_profile(pending, stage, allow_refresh):
    def inspect():
        raw = subprocess.check_output(
            [GUARD_CLI, "-command", "protected-readiness", "-config", pending], timeout=120)
        snapshot = json.loads(raw, object_pairs_hook=unique)
        if (snapshot["schema"] != 1 or snapshot["executed"] is not False
                or snapshot["integrity_blocked"] is not False):
            raise ValueError("Guard integrity or readiness check failed")
        return snapshot

    snapshot = inspect()
    if snapshot["protected_profile"]["status"] == "BLOCKED":
        blocked = [row for row in snapshot["engines"] if row["state"] == "BLOCKED"]
        if (len(blocked) != 1 or blocked[0]["id"] != "clamav" or blocked[0]["reason"] != "EXPIRED"
                or not blocked[0]["files"] or any(f["status"] != "VERIFIED" for f in blocked[0]["files"])):
            raise ValueError("engine profile is blocked. Check the kit and system dependencies")
        if not allow_refresh:
            raise ValueError("ClamAV database expired. Use a newer offline kit or reconnect and "
                             "run the installer with --refresh-clamav")
        print("ClamAV database expired. Checking for a verified vendor update.", flush=True)
        # Refresh only the unpublished release. Failed downloads, locks and new
        # database files stay inside the disposable stage, outside the workspace.
        candidate = stage / "refresh.json"
        write_private_json(candidate, json.loads(small(pending, 1 << 20), object_pairs_hook=unique))
        try:
            result = subprocess.check_output(
                [GUARD_CLI, "-command", "refresh-clamav", "-config", candidate], timeout=270)
        except subprocess.SubprocessError as error:
            raise ValueError("ClamAV refresh failed. Retry later or use a newer kit") from error
        if json.loads(result)["status"] != "UPDATED":
            raise ValueError("ClamAV database is still expired. Use a newer kit")
        Path(str(candidate) + ".lock").unlink(missing_ok=True)
        os.replace(candidate, pending)
        # Verify again beside the real ledger, including the refreshed paths.
        snapshot = inspect()
    if snapshot["protected_profile"]["status"] not in {"FILES_VERIFIED", "PARTIAL"}:
        raise ValueError("Guard readiness failed after checking the profile and ClamAV database")
    return json.loads(small(pending, 1 << 20), object_pairs_hook=unique)


def install_engine_profile(archive, base, repository, release, previous, *, allow_refresh=False):
    private_directory(repository)
    with tempfile.TemporaryDirectory(dir=repository, prefix="release-") as directory:
        stage = Path(directory)
        profile = rebase_engine_profile(unpack_engine_profile(archive, stage), stage)
        adb, python = PORTABLE_ADB or system_tool("adb"), system_tool("python3")
        posture = stage / "reviewed-posture.py"
        with open_regular(Path(GUARD_CLI).parent / "modules/android_posture/analyze.py") as source, posture.open("xb") as target:
            shutil.copyfileobj(source, target)
        posture.chmod(0o600)

        profile.update(adb=str(adb), adb_sha256=digest(adb), python=str(python), python_sha256=digest(python),
                       posture_script=str(posture), posture_sha256=digest(posture), evidence_root=str(base / "cases"),
                       key_root=str(base / "keys"), data_root=str(stage / "components/intelligence"),
                       python_sandbox={"bubblewrap_sha256": digest(system_tool("bwrap")),
                                       "prlimit_sha256": digest(system_tool("prlimit"))},
                       distribution_release=release)
        profile["clamav_refresh"].update(freshclam_sha256=digest(system_tool("freshclam")),
                                         sigtool_sha256=digest(system_tool("sigtool")))
        for engine in profile["native_engines"]:
            if engine["kind"] == "yara-x":
                engine.update(python=str(python), executable_sha256=profile["python_sha256"])

        if previous is not None:
            keep_newer_engine_configs(profile, previous)
            merge_ioc_updates(stage, profile, previous)
            if previous.get("yara_rules_update"):
                profile["yara_rules_update"]=previous["yara_rules_update"]
            profile["sources"] = previous["sources"]
            profile["data_root"] = previous["data_root"]
            profile["ioc"]["database"] = previous["ioc"]["database"]
            profile = {**previous, **profile}
        # Signed rules use the workspace ledger. Verify the pending configuration
        # from its final directory so upgrades can still see the accepted ledger.
        pending = base / ("pending-" + stage.name + ".json")
        write_private_json(pending, profile)
        try:
            profile = check_pending_profile(pending, stage, allow_refresh)
        finally:
            pending.unlink(missing_ok=True)
            Path(str(pending)+".lock").unlink(missing_ok=True)

        # Publish the finished profile as a unit. The config uses its final path.
        final = stage.with_name(stage.name + "-verified")
        configured = rebase_release_root(profile, stage, final)
        write_private_json(stage / "config.json", configured)
        stage.rename(final)
        active = base / "config.json"
        if previous is None:
            os.link(final / "config.json", active, follow_symlinks=False)
        else:
            with tempfile.TemporaryDirectory(dir=base, prefix=".release-") as directory:
                next_config = Path(directory) / "config.json"
                os.link(final / "config.json", next_config, follow_symlinks=False)
                os.replace(next_config, active)
        for path in (final, repository, base):
            fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def rebase_release_root(value, before, after):
    if isinstance(value, str) and value.startswith(str(before) + "/"):
        return str(after / Path(value).relative_to(before))
    if isinstance(value, dict):
        return {key: rebase_release_root(child, before, after) for key, child in value.items()}
    if isinstance(value, list):
        return [rebase_release_root(child, before, after) for child in value]
    return value


PORTABLE_MARKER = b"guard-private-installation-v1\n"


def enable_user_timer(name):
    # WSLg can export XDG_RUNTIME_DIR without a running systemd user manager.
    if not os.environ.get("XDG_RUNTIME_DIR") or not Path("/usr/bin/systemctl").is_file():
        return False
    for command in (["daemon-reload"], ["enable", "--now", name]):
        try:
            result = subprocess.run(["/usr/bin/systemctl", "--user", *command], check=False,
                                    capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        if result.returncode:
            return False
    return True


def portable_install(package, engines, scratch, dependencies, version, fingerprint, *, allow_refresh=False):
    global GUARD_CLI, PORTABLE_ADB
    if os.getuid()==0 or not engines.is_file():
        raise ValueError("Run the complete installer as your Ubuntu desktop user")
    home=Path.home().resolve(strict=True)
    root=home/"Guard"
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+",str(home)):
        raise ValueError("Unsupported home directory for desktop shortcuts")
    marker=root/".guard-portable"
    if os.path.lexists(root):
        if root.is_symlink() or not marker.is_file() or marker.is_symlink() or marker.read_bytes()!=PORTABLE_MARKER:
            raise ValueError("An unrelated Guard folder exists. It was preserved.")
    required=["libgtk-3-0t64","libwebkit2gtk-4.1-0","python3","adb","bubblewrap","fuse3","util-linux",
              "clamav","clamav-freshclam","libjansson4","libmagic1t64","openssl"]
    if not dependencies.is_file() or (root/"platform-tools-37.0.3/adb").is_file():
        required.remove("adb")
    missing=[name for name in required if subprocess.run([DPKG_QUERY,"-W","-f=${db:Status-Status}",name],
             capture_output=True,text=True).stdout!="installed"]
    if missing:
        print("Ubuntu requires additional system packages / @setup_1@ Ubuntu:",", ".join(missing),flush=True)
        if not os.isatty(0) or input("Install with sudo? / @setup_2@ sudo? [y/N] ").strip().lower() not in ("y","yes","@setup_3@","@setup_4@"):
            raise ValueError("System packages unchanged")
        opts=offline_apt_options(dependencies,scratch) if dependencies.exists() else []
        actions=[*opts,"--no-install-recommends","--no-remove","--assume-yes","install",*missing]
        subprocess.run([APT,"--simulate",*actions],check=True,timeout=180)
        subprocess.run(["/usr/bin/sudo",APT,*actions],check=True)
    private_directory(root)
    if not marker.exists():
        with marker.open("xb") as stream:
            stream.write(PORTABLE_MARKER)
    base,repository=root/"workspace",root/"profiles"
    private_directory(base)
    if not dependencies.exists() or (root/"platform-tools-37.0.3/adb").is_file():
        PORTABLE_ADB=root/"platform-tools-37.0.3"/"adb"
        private_directory(PORTABLE_ADB.parent)
        if not os.path.lexists(PORTABLE_ADB):
            google_adb(PORTABLE_ADB)
        if PORTABLE_ADB.is_symlink() or digest(PORTABLE_ADB)!=ADB_HASH:
            raise ValueError("Unverified ADB executable")
    target=root/"program"
    release={"version":version,"publisher":fingerprint,"profile_sha256":digest(engines)}
    with contextlib.ExitStack() as guard:
        if (base/"config.json").exists():
            for name in (".channel.lock", ".guard-maintenance.lock"):
                fd=os.open(base/name,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
                guard.callback(os.close,fd)
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        guard.enter_context(hold_configuration(base))
        temp=guard.enter_context(tempfile.TemporaryDirectory(dir=root,prefix=".install-"))
        previous=existing_release(base,repository,release)
        if previous and subprocess.run(["/usr/bin/pgrep","-u",str(os.getuid()),"-x","guard"],stdout=subprocess.DEVNULL).returncode!=1:
            raise ValueError("Close Guard before upgrading")
        new=Path(temp)/"program"
        subprocess.run([DPKG_DEB,"--extract",package,new],check=True,timeout=120)
        GUARD_CLI=str(new/"opt/guard/guard-cli")
        install_engine_profile(engines,base,repository,release,previous,allow_refresh=allow_refresh)
        if target.exists():
            target.rename(Path(temp)/"old")
        try:
            new.rename(target)
        except OSError:
            if (Path(temp)/"old").exists():
                (Path(temp)/"old").rename(target)
            raise
        launcher=Path(temp)/"Guard"
        shutil.copyfile(target/"opt/guard/portable.sh",launcher)
        launcher.chmod(0o700)
        launcher.replace(root/"Guard")
    (base/"managed-updates").write_bytes(b"guard-managed-v1\n")
    links={}
    for filename,title,option in [("guard-portable.desktop","Guard",""),("guard-remove.desktop","Remove Guard / @setup_5@ Guard"," --remove")]:
        item=root/filename
        item.write_text(f"[Desktop Entry]\nType=Application\nName={title}\nExec={root}/Guard{option}\nTerminal={'true' if option else 'false'}\nCategories=System;Security;\n")
        links[home/".local/share/applications"/filename]=item
    removal=root/"Remove Guard"
    removal.write_text('#!/bin/bash\nexec "$HOME/Guard/Guard" --remove\n')
    removal.chmod(0o700)
    units=home/".config/systemd/user"
    (root/"guard-portable.service").write_text(f"[Unit]\nDescription=Guard update\n[Service]\nType=oneshot\nExecStart={root}/Guard --maintenance\nTimeoutStartSec=40min\nStandardOutput=null\n")
    shutil.copyfile(target/"usr/lib/systemd/user/guard-maintenance.timer",root/"guard-portable.timer")
    for ext in ("service","timer"):
        links[units/("guard-portable."+ext)]=root/("guard-portable."+ext)
    for link,dest in links.items():
        link.parent.mkdir(parents=True,exist_ok=True)
        if not os.path.lexists(link):
            link.symlink_to(dest)
        elif not link.is_symlink() or link.readlink()!=dest:
            raise ValueError("Unrelated desktop shortcut or timer was preserved")
    if not enable_user_timer("guard-portable.timer"):
        print("Daily timer unavailable. Guard will check for updates after normal exit.")
    print("Guard installed in",root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path, help="directory containing the signed Debian release")
    parser.add_argument("--publisher-fingerprint", required=True, help="independently trusted SHA-256 of the Ed25519 public key")
    parser.add_argument("--install", action="store_true", help="install with APT after verification and dependency simulation")
    parser.add_argument("--portable",action="store_true")
    parser.add_argument("--refresh-clamav", action="store_true",
                        help="allow the offline kit to fetch verified ClamAV data if its snapshot expired")
    parser.add_argument("--language", choices=(*MESSAGES, "ru"))
    args = parser.parse_args()
    locale = (os.getenv("LC_ALL") or os.getenv("LC_MESSAGES") or os.getenv("LANG") or "en")[:2]
    message = MESSAGES.get(args.language or locale, MESSAGES["en"])
    if not all(Path(path).is_file() for path in (APT, DPKG_DEB, OPENSSL, DPKG, DPKG_QUERY)):
        raise SystemExit(message[5])
    system = subprocess.check_output([DPKG, "--print-architecture"], text=True, timeout=10).strip()
    if system != "amd64":
        raise SystemExit(message[5])
    fingerprint = args.publisher_fingerprint.lower()
    if not HEX.fullmatch(fingerprint):
        raise SystemExit(message[3])
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="guard-verified-install-") as directory:
        try:
            scratch = Path(directory)
            package = verify(args.release.resolve(strict=True), fingerprint, scratch)
            query = subprocess.check_output([DPKG_DEB, "--show", "--showformat=${Package} ${Architecture} ${Version}", package],
                                            text=True, timeout=10)
            version = package.name.removeprefix("guard_").removesuffix("_amd64.deb").replace("-", "~", 1)
            if query != "guard amd64 " + version:
                raise ValueError("unexpected package name, architecture or version")
            # Let APT's sandbox traverse to the verified package without listing staging.
            package.chmod(0o444)
            scratch.chmod(0o711)
            dependencies = scratch / OFFLINE_PACKAGES
            engines = scratch / ENGINE_PROFILE
            allow_refresh = args.refresh_clamav or not dependencies.exists()
            if args.portable:
                if not args.install:
                    raise ValueError("portable requires --install")
                try:
                    portable_install(package,engines,scratch,dependencies,version,fingerprint,
                                     allow_refresh=allow_refresh)
                except PermissionError:
                    raise SystemExit("Guard cannot write to the installation folder. Check access to ~/Guard.") from None
                except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
                    raise SystemExit(f"Guard installation stopped. {error}") from None
                return
            packages = [package]
            options = []
            if dependencies.exists():
                options = offline_apt_options(dependencies, scratch)
            if engines.exists():
                packages.extend(["clamav", "clamav-freshclam", "libjansson4", "libmagic1t64"])
        except (KeyError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
            raise SystemExit(message[3]) from None
        print(message[0], flush=True)
        # A local engineering build can share a version with the installed package.
        install = [*options, "--assume-yes", "--no-remove", "--reinstall", "install", *packages]
        try:
            managed = args.install and engines.exists()
            base, repository = workspace() if managed else (None, None)
            with hold_configuration(base) if managed else contextlib.nullcontext():
                previous = None
                if managed:
                    release = {"version": version, "publisher": fingerprint, "profile_sha256": digest(engines)}
                    previous = existing_release(base, repository, release)
                installed = installed_version()
                if installed and precedes(version, installed):
                    raise ValueError("this release is older than the installed Guard version")
                subprocess.run([APT, "--simulate", *install], check=True, timeout=180)
                if args.install:
                    sudo = "/usr/bin/sudo"
                    if os.geteuid() != 0 and not Path(sudo).is_file():
                        raise SystemExit(message[5])
                    subprocess.run(([sudo] if os.geteuid() != 0 else []) + [APT, *install], check=True)
                    if managed:
                        install_engine_profile(engines, base, repository, release, previous,
                                               allow_refresh=allow_refresh)
        except (OSError, subprocess.SubprocessError):
            raise SystemExit(message[4]) from None
        except (KeyError, TypeError, ValueError, tarfile.TarError) as error:
            raise SystemExit(f"Could not enroll the bundled checking tools. {error}") from None
        if managed and os.getuid()!=0:
            marker=base/"managed-updates"
            if not os.path.lexists(marker):
                with marker.open("xb") as stream:
                    stream.write(b"guard-managed-v1\n")
            if not enable_user_timer("guard-maintenance.timer"):
                print("Daily timer unavailable. Guard will check for updates on launch.")
        print(message[2] if args.install else message[1])


if __name__ == "__main__":
    main()
