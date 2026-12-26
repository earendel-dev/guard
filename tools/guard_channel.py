"""Fixed, read-only GitHub Releases channel. The pinned publisher authenticates every archive."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
import zipfile
from http.client import HTTPException
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "earendel-dev/guard"
KEY = "p6lffivsn8iIOBrUZdrMg5+fqSKd49mMYwbt8bbb6Io="
ARCHIVE = "guard-update-linux-amd64.zip"
INDEX = "guard-update.json"
WORKERS = ("guard_wsl_engine_maintenance.py", "prepare_adb_update.py", "prepare_apk_signature_update.py",
           "prepare_clamav_update.py", "prepare_mvt_update.py", "prepare_yara_update.py", "prepare_yarax.py",
           "rebuild_python_runtime.py", "apk-signatures.py", "check_mobile_catalog.py", "mobile-review.json")
FILES = {
    "application": ("guard", "guard-cli", "application.json", "metadata.json", "metadata.sig", "LICENSE"),
    "ioc": ("package.json", "metadata.json", "metadata.sig"),
    "yara": ("rules.yar", "metadata.json", "metadata.sig"),
    "hashes": ("hashes.json", "mobile-amnesty.hsb", "mobile-echap.hsb", "mobile-mvt.hsb"),
    "maintenance": WORKERS,
}
LIMITS = {"guard": 128<<20, "guard-cli": 128<<20, "package.json": 16<<20,
          "mobile-echap.hsb": 8<<20, "mobile-mvt.hsb": 8<<20, "mobile-amnesty.hsb": 8<<20}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        location = urlsplit(newurl)
        if (location.scheme != "https" or location.netloc != "release-assets.githubusercontent.com"
                or not req.full_url.startswith(f"https://api.github.com/repos/{REPO}/releases/assets/")):
            raise ValueError("unexpected release redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def github(endpoint, target, limit):
    # No account, credentials or local profile data are needed for public releases.
    if not re.fullmatch(r"releases(?:\?per_page=20|/assets/[0-9]+)", endpoint):
        raise ValueError("unexpected release endpoint")
    accept = "application/octet-stream" if "/assets/" in endpoint else "application/vnd.github+json"
    request = Request(f"https://api.github.com/repos/{REPO}/{endpoint}",
                      headers={"Accept": accept, "User-Agent": "Guard-Update"})
    deadline = monotonic() + 180
    with build_opener(ReleaseRedirect()).open(request, timeout=30) as response:
        if response.status != 200:
            raise RuntimeError("release unavailable")
        size = 0
        with target.open("xb") as stream:
            while block := response.read(1 << 16):
                size += len(block)
                if size > limit or monotonic() > deadline:
                    raise ValueError("GitHub download exceeds limit")
                stream.write(block)
        if not size:
            raise RuntimeError("empty release download")


def unpack(archive, stage):
    expected = {group+"/"+name for group, names in FILES.items() for name in names}
    with zipfile.ZipFile(archive) as package:
        if len(package.infolist()) != len(expected) or set(package.namelist()) != expected:
            raise ValueError("unexpected channel archive contents")
        for record in package.infolist():
            path = stage / record.filename
            if record.file_size > LIMITS.get(path.name,1<<20) or not record.file_size:
                raise ValueError("channel member exceeds limit")
            path.parent.mkdir(mode=0o700,exist_ok=True)
            with package.open(record) as source, path.open("xb") as dest:
                shutil.copyfileobj(source, dest, 1<<16)
            if path.stat().st_size != record.file_size:
                raise ValueError("incomplete channel member")


def verify_index(stage):
    index = stage / INDEX
    key = stage / "verification.der"
    key.write_bytes(bytes.fromhex("302a300506032b6570032100")+base64.b64decode(KEY))
    subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",key,
                    "-rawin","-in",index,"-sigfile",stage/(INDEX+".sig")],check=True,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    header = json.loads(index.read_bytes())
    if (not isinstance(header,dict) or header["component"]!="guard-update-linux-amd64" or type(header["sequence"]) is not int
            or not 2026122601 <= header["sequence"] < 1<<64 or not re.fullmatch("[0-9a-f]{64}",header["sha256"])
            or datetime.fromisoformat(header["expires"]) <= datetime.now(timezone.utc)):
        raise ValueError("expired or invalid Guard release")
    return header


def receive(stage, profile):
    github("releases?per_page=20",stage/"list.json",2<<20)
    release = next(r for r in json.loads((stage/"list.json").read_bytes()) if not r["draft"]
                   and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-alpha\.[0-9]+)?",r["tag_name"])
                   and any(a["name"]==INDEX for a in r["assets"]))
    def download(name,limit):
        asset, = [a for a in release["assets"] if a["name"]==name]
        if type(asset["id"]) is not int or not 0<asset["size"]<=limit or asset["state"]!="uploaded":
            raise ValueError("unavailable asset")
        github("releases/assets/"+str(asset["id"]),stage/name,limit)
        if (stage/name).stat().st_size!=asset["size"]:
            raise ValueError("truncated asset")
    download(INDEX,16384)
    download(INDEX+".sig",64)
    header=verify_index(stage)
    archive=stage/ARCHIVE
    cache=profile/".guard-channel.zip"
    if cache.is_file() and not cache.is_symlink() and cache.stat().st_size<=180<<20 and digest(cache)==header["sha256"]:
        shutil.copyfile(cache,archive)
    else:
        download(ARCHIVE,180<<20)
    if digest(archive)!=header["sha256"]:
        raise ValueError("channel archive digest mismatch")
    unpack(archive,stage)
    return header


def apply(profile,cli,stage,header):
    root=profile/"signed-application-updates"
    root.mkdir(mode=0o700,exist_ok=True)
    key=stage/"ed25519.pub"
    key.write_text(KEY+"\n",encoding="ascii")
    def invoke(command,*flags):
        return json.loads(subprocess.check_output([cli,"-command",command,"-trust-key",key,"-update-root",root,
                          "-installed-sequence","1",*flags],timeout=150,stderr=subprocess.DEVNULL))
    app=stage/"application"
    manifest=json.loads((app/"application.json").read_bytes())
    if digest(app/"application.json")!=header["manifest"] or manifest["version"]!=header["version"]:
        raise ValueError("unexpected Guard manifest")
    info=invoke("stage-application-update","-input",app)
    if info["sequence"]!=header["sequence"] or info["manifest_sha256"]!=header["manifest"]:
        raise ValueError("release sequence mismatch")
    # A package is selected only by its independently signed exact sequence and manifest digest.
    result=invoke("select-application-update","-application-sequence",str(info["sequence"]),
                  "-application-manifest-sha256",header["manifest"])
    if result["status"] not in ("SELECTED","ALREADY_SELECTED"):
        raise ValueError("selection failed")
    selected=Path(result["directory"])/"guard-cli"
    if digest(selected)!=manifest["files"]["guard-cli"]["sha256"]:
        raise ValueError("selected CLI changed")
    os.replace(stage/ARCHIVE,profile/".guard-channel.zip")
    inbox=profile/"incoming"
    inbox.mkdir(mode=0o700,exist_ok=True)
    if inbox.resolve(strict=True)!=inbox:
        raise ValueError("unsafe inbox")
    for group in ("ioc","hashes","yara"):
        target=inbox/group
        target.mkdir(mode=0o700,exist_ok=True)
        if target.resolve(strict=True)!=target:
            raise ValueError("unsafe update destination")
        # Publish the header last. A partial set cannot pass the component verifier.
        for name in sorted(FILES[group],key=lambda x:x in ("metadata.json","hashes.json")):
            os.replace(stage/group/name,target/name)
    return selected,{"status":"UPDATED" if result["status"]=="SELECTED" else "UP_TO_DATE",
                     "sequence":info["sequence"],"version":info["version"]}


def run(profile, configuration, cli, expected, adb_root=None):
    """Use the new signed maintenance adapters only after the existing launcher verifies the application."""
    import guard_wsl_engine_maintenance as local
    if cli.resolve(strict=True)!=cli or digest(cli)!=expected:
        raise ValueError("maintenance CLI identity changed")
    with tempfile.TemporaryDirectory(dir=profile,prefix=".channel-") as directory:
        stage=Path(directory)
        try:
            header=receive(stage,profile)
            with local.under_lock(profile) as available:
                if not available:
                    return os.EX_TEMPFAIL
                readiness=local.check_profile(cli,configuration)
                if readiness.get("integrity_blocked",True):
                    raise ValueError("integrity stop")
                selected,receipt=apply(profile,cli,stage,header)
            workers=stage/"maintenance"
            fingerprint=digest(selected)
        except (OSError,HTTPException,ValueError,RuntimeError,KeyError,TypeError,IndexError,StopIteration,subprocess.SubprocessError,zipfile.BadZipFile):
            # No network or invalid update. Use only the original pinned maintenance workers.
            workers=Path(__file__).resolve().parent
            selected,fingerprint=cli,expected
            receipt={"status":"UPDATE_FAILED"}
        code="import sys;sys.path.insert(0,sys.argv.pop(1));import guard_wsl_engine_maintenance as task;sys.exit(task.main())"
        command=["/usr/bin/python3","-I","-B","-c",code,workers,"--profile",profile,"--config",configuration,
                 "--cli",selected,"--cli-sha256",fingerprint,"--refresh-active-ioc","--channel-result",json.dumps(receipt)]
        if adb_root:
            command.extend(["--adb-update-root",adb_root])
        return subprocess.run(command,stdin=subprocess.DEVNULL,timeout=1900).returncode
