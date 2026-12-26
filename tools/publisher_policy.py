"""Publisher-side admission checks. No key access, uploads or execution of candidates."""
import datetime
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import subprocess
import tempfile

if __package__:
    from . import check_mobile_catalog as catalog
    from .prepare_reviewed_ioc import utc_time
else:
    import check_mobile_catalog as catalog
    from prepare_reviewed_ioc import utc_time

HASH_ONLY = re.compile(r"\[file:hashes\.(?:sha256|'SHA-256')\s*=\s*'[0-9a-fA-F]{64}'\]")


def additive_hashes(old, new, checked):
    """Only add exact, active file fingerprints. Never relax an existing indicator."""
    before, after = old["objects"], new["objects"]
    if any(old.get(k) != new.get(k) for k in set(old) | set(new) if k not in ("objects", "id")):
        return False
    if not 1 <= len(after)-len(before) <= min(200, max(1,len(before)//20)):
        return False
    objects = {obj["id"]:obj for obj in after}
    if len(objects) != len(after) or len({obj["id"] for obj in before}) != len(before):
        return False
    for obj in before:
        if objects.pop(obj["id"], None) != obj:
            return False
    for obj in objects.values():
        if (obj["type"] != "indicator" or obj.get("pattern_type","stix") != "stix"
                or obj.get("revoked") or "valid_until" in obj or "extensions" in obj
                or not re.fullmatch(r"indicator--[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", obj["id"])
                or not HASH_ONLY.fullmatch(obj["pattern"])
                or not checked-datetime.timedelta(days=31) <= utc_time(obj["modified"]) <= checked
                or utc_time(obj["valid_from"]) > checked):
            return False
    return True


def mobile_decision(output, status, read=catalog.fetch):
    raw = catalog.REVIEW.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha256(raw).hexdigest() != catalog.REVIEW_HASH or not status["index_matches"]:
        return "REVIEW_REQUIRED"
    review = json.loads(raw)
    checked = utc_time(status["checked_utc"])
    if checked >= utc_time(review["expires"]):
        return "REVIEW_REQUIRED"
    changed = False
    verified = set()
    for i,row in enumerate(review["collections"]):
        content = (output/"inputs"/f"{i:02}.stix2").read_bytes()
        if hashlib.sha256(content).hexdigest() == row["sha256"]:
            continue
        repo = row["repository"]
        head = status["heads"][repo]
        if not re.fullmatch("[0-9a-f]{40}",head):
            return "REVIEW_REQUIRED"
        if repo not in verified:
            commit = json.loads(read(f"https://api.github.com/repos/{repo}/commits/{head}",2<<20))
            proof = commit["commit"]["verification"]
            if commit["sha"] != head or proof["verified"] is not True or proof["reason"] != "valid":
                return "REVIEW_REQUIRED"
            comparison = json.loads(read(f"https://api.github.com/repos/{repo}/compare/{row['revision']}...{head}",4<<20))
            if comparison["status"] != "ahead" or comparison["merge_base_commit"]["sha"] != row["revision"]:
                return "REVIEW_REQUIRED"
            verified.add(repo)
        original = read(f"https://raw.githubusercontent.com/{repo}/{row['revision']}/{row['path']}",5<<20)
        if hashlib.sha256(original).hexdigest() != row["sha256"] or not additive_hashes(json.loads(original),json.loads(content),checked):
            return "REVIEW_REQUIRED"
        changed = True
    return "APPROVED_ADDITIONS" if changed else "PINNED_CONTENT"


def rule_changes(baselines, official):
    """A failed source check provides no evidence that a revision changed."""
    changed, unavailable = [], []
    for name, reference in baselines.items():
        row = official.get(name, {})
        if row.get("status") != "CHECKED" or not row.get("latest"):
            unavailable.append(name)
        elif row["latest"] != reference:
            changed.append(name)
    return {"rules_changed": changed, "rules_unavailable": unavailable}


def signed_yara(version, yara):
    """Authenticate the publisher commit and its bound version before preparing a build."""
    if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",version):
        raise ValueError("invalid stable version")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        env = dict(HOME=tmp, GNUPGHOME=str(stage/"gpg"), PATH="/usr/bin:/bin",
                   LANG="C", TZ="UTC", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                   GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")
        (stage/"gpg").mkdir(mode=0o700)
        commit = yara.fetch_source(stage, env, version=version, checkout=False)
        source = yara.run(["/usr/bin/git","-C",stage/"source","show",commit+":configure.ac"],env,stage,10)
        if not re.search(r"AC_INIT\(\s*\[?yara\]?\s*,\s*\[?"+re.escape(version)+r"\]?\s*[,)]",source,re.I):
            raise ValueError("signed source version mismatch")
        return commit


def engine_decisions(maint, official):
    versions = dict(mvt=maint.mvt.VERSION, yara=maint.yara.VERSION, clamav=maint.clamav.VERSION,
                    apk_cryptography=maint.apk.VERSION, adb=maint.adb.VERSION, androidqf=maint.ANDROIDQF_VERSION,
                    **{"yara-x":maint.yarax.VERSION})
    decisions = {}
    for name, base in versions.items():
        info=official[name]
        row=decisions[name]={"baseline":base,"status":"REVIEW_REQUIRED"}
        if info.get("status") != "CHECKED":
            row["status"]="SOURCE_UNAVAILABLE"
            continue
        version=info["latest"].removeprefix("clamav-").removeprefix("v")
        if not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3}",version):
            continue
        row["version"]=version
        if version == base:
            row["status"]="PINNED_RELEASE"
        elif name in ("yara","clamav") and version.split(".")[:2]==base.split(".")[:2] and int(version.split(".")[2]) > int(base.split(".")[2]):
            try:
                if name=="yara":
                    row["commit"]=signed_yara(version, maint.yara)
                else:
                    row["sha256"]=maint.clamav.authenticate_candidate(version)
                row["status"]="APPROVED_FOR_COMPATIBILITY_TEST"
            except (OSError, ValueError, RuntimeError, HTTPException, subprocess.SubprocessError):
                row["status"]="SIGNATURE_OR_SOURCE_FAILED"
    return decisions
