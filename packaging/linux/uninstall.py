"""Purge the managed installation and this user's Guard workspace after an explicit confirmation."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


def is_config_backup(item):
    """Accept content-addressed backups and old pending copies of those same bytes."""
    if not re.fullmatch(r"\.guard-config-(?:[0-9a-f]{64}\.json|backup-pending-[0-9]{1,10})", item.name):
        return False
    info = item.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or not 0 < info.st_size <= 1 << 20:
        return False
    digest = hashlib.sha256(item.read_bytes()).hexdigest()
    published = item.with_name(f".guard-config-{digest}.json")
    if item == published:
        return True
    return (item.name.startswith(".guard-config-backup-pending-") and not published.is_symlink()
            and published.is_file() and published.samefile(item))


def targets(home, data):
    if not data.is_absolute() or not data.is_relative_to(home):
        raise ValueError("Only a local, user-owned installation can be removed")
    base, profiles = data/"guard", data/"guard-release-profiles"
    for folder in (base, profiles):
        info = folder.lstat()
        if (folder.resolve(strict=True)!=folder or not stat.S_ISDIR(info.st_mode)
                or info.st_uid!=os.getuid() or info.st_mode & 0o077 or os.path.ismount(folder)):
            raise ValueError("Unexpected or shared installation directory")
    marker=base/"managed-updates"
    cfg=base/"config.json"
    if marker.is_symlink() or marker.read_bytes()!=b"guard-managed-v1\n" or cfg.is_symlink():
        raise ValueError("Unrecognized Guard installation")
    c=json.loads(cfg.read_bytes())
    if (not c.get("distribution_release") or c.get("key_root")!=str(base/"keys")
            or c.get("evidence_root")!=str(base/"cases")
            or not Path(c["data_root"]).resolve(strict=True).is_relative_to(profiles)):
        raise ValueError("Custom Guard configuration preserved")
    # Never remove another project/profile under a shared Guard parent.
    names={"managed-updates","config.json","config.json.lock","cases","keys","incoming","signed-application-updates",
           ".guard-channel.zip",".guard-maintenance.lock",".channel.lock",".maintenance-success","engine-maintenance-last.json",
           "clamav-updates","mobile-hashes-updates","yara-updates","yara-x-updates","mvt-updates",
           "apk-signature-updates","ioc-worker-updates","signed-yara-rules-updates","clamav-engine-updates",
           "clamav-vendor-staging","yara-vendor-staging","config.json.integrity-blocked"}
    for item in base.iterdir():
        if (item.name not in names and not item.name.endswith("-maintenance-last-success.json")
                and not item.name.startswith("config.json.") and not is_config_backup(item)):
            raise ValueError("Unknown file or another profile found in "+str(base)+". Nothing removed.")
    for item in profiles.iterdir():
        if not item.name.endswith("-verified") or not (item/"config.json").is_file():
            raise ValueError("Unrecognized release profile")
    for directory in (base,profiles):
        for root, dirs, files in os.walk(directory,followlinks=False):
            if os.path.ismount(root):
                raise ValueError("Mounted data cannot be removed")
    return base,profiles


def remove_portable(home):
    root=home/"Guard"
    marker=root/".guard-portable"
    if (root.resolve(strict=True)!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077
            or not marker.is_file() or marker.is_symlink() or marker.read_bytes()!=b"guard-private-installation-v1\n"
            or not shutil.rmtree.avoids_symlink_attacks):
        raise ValueError("Unrecognized installation. Nothing removed.")
    supported={".guard-portable","program","profiles","workspace","platform-tools-37.0.3","Guard","Remove Guard",
               "settings","cache","data","guard-portable.desktop","guard-remove.desktop",
               "guard-portable.timer","guard-portable.service"}
    if any(item.name not in supported for item in root.iterdir()):
        raise ValueError("Extra files found in the application directory. Nothing removed.")
    if any(os.path.ismount(path) for path,_,_ in os.walk(root,followlinks=False)):
        raise ValueError("Mounted data preserved")
    prompt=f"@setup_5@ Guard, @setup_6@ {root}? @setup_7@.\nDelete Guard, all its local cases and keys in {root}?"
    if not os.isatty(0) and Path("/usr/bin/zenity").exists() and (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        if subprocess.run(["/usr/bin/zenity","--question","--default-cancel","--title=Guard","--text="+prompt,
                           "--ok-label=@setup_5@ / Delete","--cancel-label=@setup_8@ / Cancel"]).returncode:
            return
    elif input(prompt+"\n[@setup_4@/@setup_9@, yes/no] ").strip().casefold() not in ("@setup_4@","yes"):
        return
    base=root/"workspace"
    if base.resolve(strict=True)!=base:
        raise ValueError("Unsafe workspace")
    locks=[]
    for name in (".channel.lock",".guard-maintenance.lock","config.json.lock"):
        fd=os.open(base/name,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        locks.append(fd)
    if subprocess.run(["/usr/bin/pgrep","-u",str(os.getuid()),"-x","guard"],stdout=subprocess.DEVNULL).returncode!=1:
        raise SystemExit("Close Guard first. @setup_10@ Guard @setup_11@.")
    unit=home/".config/systemd/user"
    ctl=Path("/usr/bin/systemctl").is_file() and os.environ.get("XDG_RUNTIME_DIR")
    if ctl and (unit/"guard-portable.timer").is_symlink() and (unit/"guard-portable.timer").readlink()==root/"guard-portable.timer":
        subprocess.run(["/usr/bin/systemctl","--user","stop","guard-portable.timer"],check=False)
    apps=home/".local/share/applications"
    for link in (unit/"timers.target.wants/guard-portable.timer",unit/"guard-portable.timer",
                 unit/"guard-portable.service",apps/"guard-portable.desktop",apps/"guard-remove.desktop"):
        if link.is_symlink() and link.resolve()==root/link.name:
            link.unlink()
    if ctl:
        subprocess.run(["/usr/bin/systemctl","--user","daemon-reload"],check=False)
    shutil.rmtree(root)
    print("Guard @setup_12@. Guard removed.")


def main():
    if os.getuid()==0 or (not os.isatty(0) and not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY"))):
        raise SystemExit("Start Remove Guard as the account that installed it.")
    home=Path.home().resolve(strict=True)
    if sys.argv[1:]==["--portable"]:
        return remove_portable(home)
    data=Path(os.environ.get("XDG_DATA_HOME") or home/".local/share")
    base,profiles=targets(home,data)
    print("@setup_5@ Guard @setup_13@, @setup_14@, @setup_15@?\n"
          "This permanently deletes Guard, this user's local cases, databases and keys.\n",base,"\n",profiles)
    if input("@setup_16@ DELETE @setup_17@ / Type DELETE to confirm: ")!="DELETE":
        return
    locks=[]
    for name in (".channel.lock",".guard-maintenance.lock","config.json.lock"):
        fd=os.open(base/name,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        locks.append(fd)
    if subprocess.run(["/usr/bin/pgrep","-x","guard"]).returncode!=1:
        raise SystemExit("Close Guard first.")
    targets(home,data)
    subprocess.run(["/usr/bin/sudo","/usr/bin/dpkg","--purge","guard"],check=True)
    if Path("/usr/bin/systemctl").exists():
        subprocess.run(["/usr/bin/systemctl","--user","disable","--now","guard-maintenance.timer"],check=False)
        subprocess.run(["/usr/bin/systemctl","--user","daemon-reload"],check=False)
    for path in (profiles,base):
        shutil.rmtree(path)
    print("Guard @setup_12@. Guard removed.")


if __name__=="__main__":
    main()
