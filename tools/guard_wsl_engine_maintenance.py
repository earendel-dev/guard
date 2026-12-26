"""Apply reviewed engine updates and check official release sources."""

import argparse
import concurrent.futures
import contextlib
from datetime import datetime, timezone
import fcntl
from functools import partial
import hashlib
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import prepare_adb_update as adb
import prepare_apk_signature_update as apk
import prepare_clamav_update as clamav
import prepare_mvt_update as mvt
import prepare_yara_update as yara
import prepare_yarax as yarax


RELEASES = {
    "mvt": "mvt-project/mvt",
    "androidqf": "mvt-project/androidqf",
    "yara": "VirusTotal/yara",
    "yara-x": "VirusTotal/yara-x",
    "clamav": "Cisco-Talos/clamav",
}
RULES = "2024-12-16_serbia_novispy/novispy.yara"
RULE_PUBLISHERS = {
    "zimperium_rules": "Zimperium/IOC",
    "talos_rules": "Cisco-Talos/IOCs",
    "eset_rules": "eset/malware-ioc",
    "reversinglabs_rules": "reversinglabs/reversinglabs-yara-rules",
}
PLATFORM_TOOLS = "https://dl.google.com/android/repository/repository2-3.xml"
STAMP = "%Y-%m-%dT%H:%M:%SZ"
RELEASE_ENGINES = {"mvt": "mvt", "yara": "yara", "yara-x": "yara-x", "clamav": "clamav",
                   "adb": "adb", "apk_cryptography": "apk-signatures", "androidqf": "androidqf-live"}
ANDROIDQF_VERSION = "1.8.3"
ANDROIDQF_BYTES = 11_144_276
ANDROIDQF_SHA256 = "59e6071fd41c4cee71f31f9a179ac3ebf9e783cece8422d89a73452335369ebe"
ANDROIDQF_URL = ("https://github.com/mvt-project/androidqf/releases/download/"
                 f"v{ANDROIDQF_VERSION}/androidqf_linux_amd64_{ANDROIDQF_VERSION}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def get(url, limit=2 << 20):
    request = urllib.request.Request(url, headers={"User-Agent": "Guard-maintenance/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    deadline = time.monotonic() + 25
    data = bytearray()
    with opener.open(request, timeout=15) as response:
        while time.monotonic() < deadline:
            block = response.read1(min(64 << 10, limit + 1 - len(data)))
            if len(data) + len(block) > limit:
                raise ValueError("response limit")
            if not block and time.monotonic() < deadline:
                return bytes(data)
            data.extend(block)
    raise TimeoutError("response transfer time limit")


def platform_tools():
    tree = ET.fromstring(get(PLATFORM_TOOLS))
    stable_ids = {channel.get("id") for channel in tree.findall("channel") if channel.text == "stable"}
    versions = []
    for package in tree.findall(".//remotePackage[@path='platform-tools']"):
        channel = package.find("channelRef")
        if channel is not None and channel.get("ref") in stable_ids:
            revision = package.find("revision")
            versions.append(tuple(int(revision.findtext(part, "0")) for part in ("major", "minor", "micro")))
    if not versions:
        raise ValueError("stable Platform-Tools revision unavailable")
    return ".".join(map(str, max(versions)))


def github_tag(repository):
    url = f"https://api.github.com/repos/{repository}/releases/latest"
    tag = json.loads(get(url))["tag_name"]
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tag):
        raise ValueError("unexpected release tag")
    return tag


def rule_repository_revision(repository, path=None):
    query = f"path={path}&" if path else ""
    url = f"https://api.github.com/repos/{repository}/commits?{query}per_page=1"
    revision = json.loads(get(url))[0]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("unexpected rule revision")
    return revision


def cryptography_version():
    info = json.loads(get("https://pypi.org/pypi/cryptography/json", 8 << 20))["info"]
    version = info["version"]
    if info["name"] != "cryptography" or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", version):
        raise ValueError("unexpected cryptography release version")
    return version


def official_versions():
    def check(item):
        name, fn = item
        try:
            return name, {"latest": retry_release_check(fn), "status": "CHECKED"}
        except urllib.error.HTTPError as e:
            return name, {"status": "SOURCE_UNAVAILABLE", "http": e.code}
        except (OSError, IncompleteRead, ValueError, KeyError, IndexError, AttributeError, TypeError, ET.ParseError):
            return name, {"status": "SOURCE_UNAVAILABLE"}

    jobs = {name: partial(github_tag, repo) for name, repo in RELEASES.items()}
    jobs.update(adb=platform_tools, apk_cryptography=cryptography_version,
                novispy_rules=partial(rule_repository_revision, "AmnestyTech/investigations", RULES),
                yara_forge_rules=partial(github_tag, "YARAHQ/yara-forge"))
    jobs.update({name: partial(rule_repository_revision, repo) for name, repo in RULE_PUBLISHERS.items()})
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(check, jobs.items()))


def retry_release_check(check):
    try:
        return check()
    except urllib.error.HTTPError as error:
        if error.code not in (408, 500, 502, 503, 504):
            raise
    except (urllib.error.URLError, TimeoutError, ConnectionError, IncompleteRead):
        pass
    return check()


# Reference revisions record observations, never authorize executable rules.
RULE_BASELINES = {
    "zimperium_rules": "679fba958fbdd1ffb40dd3fd4d5865f77abff4b4",
    "talos_rules": "2d8f2e0b47c399c882ef6a94cd38154deba607e3",
    "novispy_rules": "3d8f248a0d015f183724ae7d096a5c46a8bb5fc7",
    "eset_rules": "b32ec0c4fba9c45421d72749fe09ae8b703d318f",
    "reversinglabs_rules": "e0a0be54aa1e11ccfd6854e4f19e9476f328fd84",
    "yara_forge_rules": "20261213",
}


def compare_installed_versions(official, readiness):
    # A profile-level block controls analysis. Individual file checks remain
    # useful for deciding which installed engine actually needs maintenance.
    for key, reference in RULE_BASELINES.items():
        if key in official:
            row = official[key]
            row["reference"] = reference
            row["version_status"] = ("SOURCE_UNAVAILABLE" if row["status"] != "CHECKED" else
                                     "REFERENCE_UNCHANGED" if row["latest"] == reference else "REVIEW_REQUIRED")
    engines = {row["id"]: row for row in readiness.get("engines", [])}
    for name, engine in RELEASE_ENGINES.items():
        observed = official[name]
        installed = engines.get(engine, {})
        version = installed.get("release_version", "")
        state = installed.get("state")
        reason = installed.get("reason")
        verified = state == "FILES_VERIFIED" or (engine == "mvt" and (
            (state == "PARTIAL" and reason == "DATABASE_AGED") or
            (state == "BLOCKED" and reason in ("DATABASE_UNVERIFIED", "DATABASE_EXPIRED"))
        )) or (engine == "androidqf-live" and state == "PARTIAL" and reason == "ANDROIDQF_READ_ONLY_METADATA")
        if verified and version:
            observed["installed"] = version
        if observed["status"] != "CHECKED":
            observed["version_status"] = "SOURCE_UNAVAILABLE"
        elif readiness.get("status") == "DEFERRED_DESKTOP_OPEN":
            observed["version_status"] = "DEFERRED_DESKTOP_OPEN"
        elif "installed" not in observed:
            observed["version_status"] = "INSTALLED_VERSION_UNVERIFIED"
        else:
            release = observed["latest"].removeprefix("clamav-").removeprefix("v")
            observed["version_status"] = "MATCHES_OFFICIAL" if version == release else "REVIEW_REQUIRED"


@contextlib.contextmanager
def under_lock(profile):
    lock = os.open(profile / ".guard-maintenance.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "rb") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


def run_update(cli, configuration, command, timeout, candidate=None, *, inactive_statuses=(), update_root=None):
    arguments = [str(cli), "-command", command, "-config", str(configuration)]
    if candidate is not None:
        arguments += ["-input", str(candidate)]
    if update_root is not None:
        arguments += ["-update-root", str(update_root)]
    response = subprocess.run(arguments, capture_output=True, timeout=timeout, check=False, text=True)
    if response.returncode != 0:
        return {"status": "UPDATE_FAILED", "detail": response.stderr.strip()[:4000]}
    receipt = json.loads(response.stdout)
    if receipt["status"] not in ("UPDATED", "UP_TO_DATE", *inactive_statuses):
        raise ValueError("unexpected maintenance result")
    return receipt


def check_profile(cli, configuration):
    result = subprocess.run([str(cli), "-command", "protected-readiness", "-config", str(configuration)],
                            capture_output=True, timeout=30, check=False, text=True)
    if result.returncode != 0:
        return {"status": "READINESS_FAILED", "detail": result.stderr.strip()[:1000]}
    snapshot = json.loads(result.stdout)
    profile = snapshot["protected_profile"]
    if snapshot["schema"] != 1 or snapshot["executed"] or profile["status"] not in ("FILES_VERIFIED", "PARTIAL", "BLOCKED"):
        raise ValueError("unexpected protected readiness result")
    return {**profile, "checked_at": snapshot["checked_at"], "engines": snapshot["engines"],
            "integrity_blocked": snapshot["integrity_blocked"]}


def download_androidqf():
    try:
        data = get(ANDROIDQF_URL, ANDROIDQF_BYTES)
    except urllib.error.HTTPError as error:
        try:
            target = urlsplit(error.headers.get("Location", "") if error.headers else "")
            if (error.code != 302 or target.scheme != "https" or
                    target.netloc != "release-assets.githubusercontent.com" or not target.path or target.fragment):
                raise ValueError("unexpected AndroidQF release redirect") from error
        finally:
            error.close()
        data = get(target.geturl(), ANDROIDQF_BYTES)
    if len(data) != ANDROIDQF_BYTES or hashlib.sha256(data).hexdigest() != ANDROIDQF_SHA256:
        raise ValueError("AndroidQF release bytes do not match the reviewed pin")
    return data


def refresh_androidqf(profile, configuration, cli):
    original_config = configuration.read_bytes()
    enrolled = json.loads(original_config).get("androidqf")
    if not enrolled:
        return {"status": "NOT_ENROLLED"}
    destination = profile / "components" / f"androidqf-{ANDROIDQF_VERSION}" / "androidqf"
    if enrolled != str(destination):
        target=Path(enrolled)
        if (target.is_absolute() and target.resolve(strict=True)==target and target.stat().st_size==ANDROIDQF_BYTES
                and hashlib.sha256(target.read_bytes()).hexdigest()==ANDROIDQF_SHA256):
            return {"status":"UP_TO_DATE","version":ANDROIDQF_VERSION,"sha256":ANDROIDQF_SHA256}
        return {"status": "NO_REVIEWED_TRANSITION"}
    parent = destination.parent
    if parent.resolve(strict=True) != parent:
        raise ValueError("AndroidQF installation path is not canonical")
    for directory in (parent, parent.parent):
        info = directory.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("AndroidQF installation directory is not owner controlled")
    receipt = {"version": ANDROIDQF_VERSION, "sha256": ANDROIDQF_SHA256}
    try:
        fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        pass
    else:
        with os.fdopen(fd, "rb") as binary:
            info = os.fstat(binary.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                    info.st_size != ANDROIDQF_BYTES or info.st_mode & 0o022 or
                    hashlib.file_digest(binary, "sha256").hexdigest() != ANDROIDQF_SHA256):
                raise ValueError("enrolled AndroidQF differs from the reviewed release")
        return {**receipt, "status": "UP_TO_DATE"}
    readiness = check_profile(cli, configuration)
    if readiness["status"] not in ("FILES_VERIFIED", "PARTIAL") or readiness.get("integrity_blocked") is not False:
        raise ValueError("Guard profile rejected AndroidQF restoration")
    data = download_androidqf()
    if configuration.read_bytes() != original_config:
        raise ValueError("Guard configuration changed during AndroidQF restoration")
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".androidqf-", delete=False) as staged:
        path = Path(staged.name)
        try:
            staged.write(data)
            staged.flush()
            os.fchmod(staged.fileno(), 0o500)
            os.fsync(staged.fileno())
            # Atomic, no-replace activation. A concurrently restored file is
            # left in place and will be verified at the next attempt.
            os.link(path, destination, follow_symlinks=False)
        finally:
            path.unlink(missing_ok=True)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {**receipt, "status": "UPDATED"}


def refresh_mvt(profile, configuration, cli):
    active = json.loads(configuration.read_bytes()).get("mvt")
    if not active:
        return {"status": "NOT_ENROLLED"}
    if active["version"] == mvt.VERSION:
        return run_update(cli, configuration, "refresh-mvt", 130)
    previous = Path(active["runtime"]["archive"])
    digest = active["runtime"]["sha256"]
    if (digest not in mvt.BASELINES or active["version"] != mvt.BASELINES[digest] or
            mvt.archive_sha256(previous) != digest):
        return {"status": "NO_REVIEWED_TRANSITION"}
    with tempfile.TemporaryDirectory(prefix=".mvt-candidate-", dir=profile) as scratch:
        candidate = Path(scratch) / "runtime.tar"
        mvt.assemble(previous, get(mvt.WHEEL_URL, mvt.WHEEL_SIZE), candidate)
        return run_update(cli, configuration, "refresh-mvt", 130, candidate)


def refresh_clamav_engine(profile, configuration, cli):
    active = next((row for row in json.loads(configuration.read_bytes()).get("native_engines", [])
                   if row["kind"] == "clamav"), None)
    if not active:
        return {"status": "NOT_ENROLLED"}
    if active.get("clamav_runtime"):
        return run_update(cli, configuration, "refresh-clamav-engine", 190)
    if active["version"].split(";", 1)[0] != "1.5.4":
        return {"status": "NO_REVIEWED_TRANSITION"}
    root = profile / "clamav-vendor-staging"
    root.mkdir(mode=0o700, exist_ok=True)
    candidate = clamav.prepare(root)
    return run_update(cli, configuration, "refresh-clamav-engine", 190, candidate)


def refresh_yara(profile, configuration, cli):
    active = next((row for row in json.loads(configuration.read_bytes()).get("native_engines", [])
                   if row["kind"] == "yara"), None)
    if not active:
        return {"status": "NOT_ENROLLED"}
    if active.get("yara_executable"):
        return run_update(cli, configuration, "refresh-yara", 130)
    if active["version"] != "4.5.0":
        return {"status": "NO_REVIEWED_TRANSITION"}
    candidate = yara.prepare(profile / "yara-vendor-staging")
    return run_update(cli, configuration, "refresh-yara", 130, candidate["candidate"])


def refresh_yara_x(profile, configuration, cli):
    active = next((row for row in json.loads(configuration.read_bytes()).get("native_engines", [])
                   if row["kind"] == "yara-x"), None)
    if not active:
        return {"status": "NOT_ENROLLED"}
    command = "refresh-yara-x"
    if active["version"] != yarax.BASE_VERSION or active["runtime"]["sha256"] != yarax.BASE_RUNTIME_SHA256:
        return run_update(cli, configuration, command, 130, inactive_statuses=("NO_REVIEWED_TRANSITION",))
    with tempfile.TemporaryDirectory(prefix=".yara-x-candidate-", dir=profile) as scratch:
        candidate = yarax.prepare(scratch, fetch=get)
        return run_update(cli, configuration, command, 130, candidate["runtime"])


def apk_signature_worker():
    # build-deb and prepare_channel rename the tracked analyzer in the bundle.
    # A missing packaged worker must never resolve to an adjacent source tree.
    directory = Path(__file__).resolve().parent
    if directory.name == "tools" and (directory.parent / "go.mod").is_file():
        return directory.parent / "modules/apk_signatures/analyze.py"
    return directory / "apk-signatures.py"


def refresh_apk_signatures(profile, configuration, cli):
    active = json.loads(configuration.read_bytes()).get("apk_signatures")
    if not active:
        return {"status": "NOT_ENROLLED"}
    version = active.get("cryptography_version", apk.BASE_VERSION)
    command = "refresh-apk-signature-runtime"
    worker = apk_signature_worker()
    if version == apk.VERSION and hashlib.sha256(worker.read_bytes()).hexdigest() == active["sha256"]:
        return run_update(cli, configuration, command, 130)
    transition = apk.TRANSITIONS.get((version, active["runtime"]["sha256"]))
    if transition is None and version != apk.VERSION:
        return {"status": "NO_REVIEWED_TRANSITION"}
    with tempfile.TemporaryDirectory(prefix=".apk-signature-candidate-", dir=profile) as scratch:
        candidate = Path(scratch)
        if transition is not None:
            archive = Path(active["runtime"]["archive"])
            apk.assemble(archive, get(transition.wheel_url, transition.wheel_size), candidate / "runtime.tar", version)
        for name, (source, size, _) in apk.FIXTURES.items():
            encoded = retry_release_check(partial(get, apk.FIXTURE_ROOT + source + "?format=TEXT", (size + 2) // 3 * 4 + 2))
            apk.write_fixture(encoded, candidate / name)
        shutil.copyfile(worker, candidate / "apk-signatures.py")
        return run_update(cli, configuration, command, 130, candidate)


def refresh_adb(profile, configuration, cli, update_root):
    active = json.loads(configuration.read_bytes()).get("adb_sha256")
    inactive = ("NO_REVIEWED_TRANSITION", "NOT_ENROLLED")
    if update_root is None or not isinstance(active, str) or active.lower() != adb.BASE_EXE_SHA256:
        return run_update(cli, configuration, "refresh-adb", 75, inactive_statuses=inactive)
    with tempfile.TemporaryDirectory(prefix=".adb-candidate-", dir=profile) as scratch:
        candidate = Path(scratch)
        adb.prepare(get(adb.URL, adb.SIZE), candidate)
        return run_update(cli, configuration, "refresh-adb", 75, candidate,
                          inactive_statuses=inactive, update_root=update_root)


def refresh_ioc_worker(configuration, cli):
    if json.loads(configuration.read_bytes()).get("ioc") is None:
        return {"status": "NOT_ENROLLED"}
    return run_update(cli, configuration, "refresh-ioc-worker", 70)


def attempt(update, failure="UPDATE_FAILED"):
    try:
        return update()
    except (OSError, IncompleteRead, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
        return {"status": failure, "detail": str(e)[:200]}


def refresh(profile, configuration, cli, expected_sha256, refresh_active_ioc, adb_update_root):
    def all_status(status):
        return {name: {"status": status} for name in (
            "clamav_engine", "clamav_data", "mvt_engine", "yara_engine", "yara_x_engine", "apk_signature_runtime",
            "adb_engine", "androidqf_engine", "ioc_worker", "ioc_data", "mobile_hashes", "yara_family_rules", "profile_readiness",
        )}

    with cli.open("rb") as binary:
        observed = hashlib.file_digest(binary, "sha256").hexdigest()
    if observed != expected_sha256 or cli.is_symlink():
        return all_status("MAINTENANCE_IDENTITY_FAILED")
    with under_lock(profile) as available:
        if not available:
            return all_status("DEFERRED_DESKTOP_OPEN")
        desktop = subprocess.run(
            ["/usr/bin/pgrep", "-u", str(os.getuid()), "-x", "guard"],
            stdout=subprocess.DEVNULL, check=False, timeout=5,
        )
        if desktop.returncode == 0:
            return all_status("DEFERRED_DESKTOP_OPEN")
        if desktop.returncode != 1:
            return all_status("PROCESS_CHECK_FAILED")

        def refresh_ioc():
            if not refresh_active_ioc:
                return {"status": "DISABLED_BY_SCHEDULE"}
            return run_update(cli, configuration, "refresh-active-ioc", 130,
                              inactive_statuses=("NOT_ENROLLED", "NO_APPROVED_REMOTE"))

        return {
            "clamav_engine": attempt(lambda: refresh_clamav_engine(profile, configuration, cli)),
            "clamav_data": attempt(lambda: run_update(cli, configuration, "refresh-clamav", 260)),
            "mvt_engine": attempt(lambda: refresh_mvt(profile, configuration, cli)),
            "yara_engine": attempt(lambda: refresh_yara(profile, configuration, cli)),
            "yara_x_engine": attempt(lambda: refresh_yara_x(profile, configuration, cli)),
            "apk_signature_runtime": attempt(lambda: refresh_apk_signatures(profile, configuration, cli)),
            "adb_engine": attempt(lambda: refresh_adb(profile, configuration, cli, adb_update_root)),
            "androidqf_engine": attempt(lambda: refresh_androidqf(profile, configuration, cli)),
            "ioc_worker": attempt(lambda: refresh_ioc_worker(configuration, cli)),
            "ioc_data": attempt(refresh_ioc),
            "mobile_hashes": attempt(lambda: run_update(cli,configuration,"refresh-mobile-hashes",160,
                                                       inactive_statuses=("NOT_ENROLLED","NO_APPROVED_REMOTE"))),
            "yara_family_rules": attempt(lambda: run_update(cli, configuration, "refresh-yara-rules", 130,
                                                             inactive_statuses=("NOT_ENROLLED", "NO_APPROVED_REMOTE"))),
            "profile_readiness": attempt(lambda: check_profile(cli, configuration), "READINESS_FAILED"),
        }


def publish(path, payload):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        json.dump(payload, out, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def compare_catalog():
    import check_mobile_catalog
    result = check_mobile_catalog.compare()
    matched = (result["status"] == "MATCHES_REVIEW" and result["index_matches"] is True
               and result["changed"] == [] and result["moved"] == [])
    return {"status": "UP_TO_DATE" if matched else "REVIEW_REQUIRED",
            "checked_collections": result["checked_collections"], "sequence": result["sequence"],
            "checked_utc": result["checked_utc"], "collection_sha256": result["collection_sha256"]}


def maintenance_report(checked, receipts, official):
    compare_installed_versions(official, receipts["profile_readiness"])
    # The mobile catalog comparison is independent of the installed IOC package.
    states = {name: row.get("version_status") for name, row in official.items()}
    states.update({name: row["status"] for name, row in receipts.items()})
    return {"checked_at": checked, **receipts, "official_release_checks": official,
            "pending_review": sorted(name for name, state in states.items() if state == "REVIEW_REQUIRED"),
            "sources_unavailable": sorted(name for name, state in states.items() if state == "SOURCE_UNAVAILABLE")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--github",action="store_true")
    parser.add_argument("--channel-result")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--cli-sha256", required=True)
    parser.add_argument("--refresh-active-ioc", action="store_true",
                        help="check the already approved HTTPS source selected in this profile")
    parser.add_argument("--adb-update-root", type=Path, help="reviewed Windows directory for side-by-side ADB upgrades")
    args = parser.parse_args()
    os.umask(0o077)
    profile = args.profile.resolve(strict=True)
    if (os.getuid() == 0 or profile.stat().st_uid != os.getuid() or profile.stat().st_mode & 0o077
            or args.config.resolve(strict=True).parent != profile or (profile not in args.cli.parents and args.cli not in (Path("/opt/guard/guard-cli"),Path.home()/"Guard/program/opt/guard/guard-cli"))
            or args.cli.resolve(strict=True) != args.cli):
        raise SystemExit("expected the private, unprivileged Guard profile")
    if args.github:
        import guard_channel
        return guard_channel.run(profile,args.config,args.cli,args.cli_sha256,args.adb_update_root)
    checked = datetime.now(timezone.utc).strftime(STAMP)
    receipts = refresh(profile, args.config, args.cli, args.cli_sha256, args.refresh_active_ioc, args.adb_update_root)
    if args.channel_result:
        receipts["guard_application"]=json.loads(args.channel_result)
        receipts["mobile_catalog"] = attempt(compare_catalog, "SOURCE_UNAVAILABLE")
    if receipts["clamav_data"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "engine-maintenance-last-success.json", receipts["clamav_data"])
    if receipts["mvt_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "mvt-maintenance-last-success.json", receipts["mvt_engine"])
    if receipts["clamav_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "clamav-engine-maintenance-last-success.json", receipts["clamav_engine"])
    if receipts["yara_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "yara-maintenance-last-success.json", receipts["yara_engine"])
    if receipts["yara_x_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "yara-x-maintenance-last-success.json", receipts["yara_x_engine"])
    if receipts["apk_signature_runtime"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "apk-signature-maintenance-last-success.json", receipts["apk_signature_runtime"])
    if receipts["adb_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "adb-maintenance-last-success.json", receipts["adb_engine"])
    if receipts["androidqf_engine"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "androidqf-maintenance-last-success.json", receipts["androidqf_engine"])
    if receipts["ioc_worker"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "ioc-worker-maintenance-last-success.json", receipts["ioc_worker"])
    if receipts["yara_family_rules"]["status"] in ("UPDATED", "UP_TO_DATE"):
        publish(profile / "yara-rules-maintenance-last-success.json", receipts["yara_family_rules"])
    report = maintenance_report(checked, receipts, official_versions())
    publish(profile / "engine-maintenance-last.json", report)
    print(json.dumps(report, indent=2))
    if receipts["profile_readiness"]["status"] == "DEFERRED_DESKTOP_OPEN":
        return os.EX_TEMPFAIL
    accepted = {"UPDATED", "UP_TO_DATE", "NOT_ENROLLED", "NO_REVIEWED_TRANSITION", "FILES_VERIFIED",
                "PARTIAL", "DISABLED_BY_SCHEDULE", "NO_APPROVED_REMOTE", "REVIEW_REQUIRED", "SOURCE_UNAVAILABLE"}
    return int(any(receipt["status"] not in accepted for receipt in receipts.values()))


if __name__ == "__main__":
    sys.exit(main())
