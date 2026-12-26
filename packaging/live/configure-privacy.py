"""Configure only a dedicated, unmounted Live build tree; never configure the host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


FILES = {
    "etc/systemd/journald.conf.d/99-guard-live.conf": "[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\nForwardToSyslog=no\nForwardToKMsg=no\nForwardToConsole=no\nForwardToWall=no\n",
    "etc/systemd/coredump.conf.d/99-guard-live.conf": "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
    "etc/systemd/system.conf.d/99-guard-live.conf": "[Manager]\nDefaultLimitCORE=0\n",
    "etc/systemd/sleep.conf.d/99-guard-live.conf": "[Sleep]\nAllowSuspend=no\nAllowHibernation=no\nAllowHybridSleep=no\nAllowSuspendThenHibernate=no\n",
    "etc/security/limits.d/99-guard-live.conf": "* soft core 0\n* hard core 0\nroot soft core 0\nroot hard core 0\n",
    "etc/sysctl.d/99-guard-live.conf": "fs.suid_dumpable=0\nkernel.core_pattern=|/bin/false\n",
    "etc/initramfs-tools/conf.d/resume": "RESUME=none\n",
    "etc/tmpfiles.d/guard-live.conf": "d /run/guard 0700 guard guard -\n",
    "etc/guard/live-session": "GUARD_LIVE_VOLATILE_V1\n",
    "etc/udev/rules.d/39-usbmuxd.rules": 'SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{PRODUCT}=="5ac/12[9a][0-9a-f]/*", OWNER="usbmux", MODE="0660"\n',
    "etc/systemd/system/usbmuxd.service.d/40-guard-live.conf": "[Service]\nExecStart=\nExecStart=/usr/sbin/usbmuxd --user usbmux --systemd --no-preflight\n",
}
MASKS = (
    "swap.target", "sleep.target", "suspend.target", "hibernate.target",
    "hybrid-sleep.target", "suspend-then-hibernate.target",
    "systemd-hibernate-resume.service", "systemd-hibernate-resume@.service",
    "systemd-journal-flush.service", "systemd-journald@.service",
    "systemd-pstore.service", "rsyslog.service", "apport.service",
    "whoopsie.service", "kdump-tools.service",
)


def configure(rootfs):
    root = Path(os.path.abspath(rootfs))
    # Keep privileged construction inside the same narrow boundary as build-live.sh.
    if (root.name != "rootfs" or root.parent.parent != Path("/var/tmp")
            or not root.parent.name.startswith("guard-live-")
            or root.resolve(strict=True) != root or not root.is_dir()
            or root.stat().st_uid != os.geteuid()):
        raise ValueError("an owned /var/tmp/guard-live-*/rootfs build tree is required")
    if not (root / "etc/debian_version").is_file() or (root / "proc/1").exists():
        raise ValueError("reviewed Debian/Ubuntu rootfs without a mounted proc is required")
    targets = list(FILES) + ["opt/guard/live_workspace.py", "etc/guard/live-privacy.json"]
    mask_targets = {"etc/systemd/system/" + name for name in MASKS}
    targets += sorted(mask_targets)
    # Preflight every output before changing anything. Never follow a rootfs link.
    for relative in targets:
        target = root / relative
        for parent in target.parents:
            if parent == root:
                break
            if parent.is_symlink() or parent.exists() and not parent.is_dir():
                raise ValueError("unsafe rootfs output ancestor")
        if target.is_symlink():
            if relative in mask_targets and os.readlink(target) == "/dev/null":
                continue
            raise ValueError("unsafe linked rootfs output")
        if target.exists():
            info = target.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or relative in mask_targets:
                raise ValueError("unexpected rootfs output identity")
    written = {}
    content = dict(FILES)
    content["opt/guard/live_workspace.py"] = Path(__file__).with_name("live_workspace.py").read_text(encoding="utf-8")
    for relative, text in content.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(0o644)
        written[relative] = hashlib.sha256(target.read_bytes()).hexdigest()
    # The desktop runs unprivileged and needs to read the public Live marker
    # and traverse its installation directory after a private-umask build.
    for directory in ("etc/guard", "opt/guard"):
        (root / directory).chmod(0o755)
    for name in MASKS:
        target = root / "etc/systemd/system" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.is_symlink():
            target.symlink_to("/dev/null")
    receipt = {"schema": 1, "profile": "LIVE_VOLATILE_V1", "files": written, "masked_units": list(MASKS),
               "qualification": "BUILD_CONFIGURATION_ONLY_NOT_BOOT_OR_DISK_WRITE_ATTESTATION"}
    (root / "etc/guard/live-privacy.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs")
    args = parser.parse_args()
    configure(args.rootfs)
    print("Live privacy build profile configured; host settings unchanged")
