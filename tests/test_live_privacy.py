"""Live build policy and real Linux launcher boundaries, without changing the host."""
import configparser
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "packaging/live" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


POLICY = load("live_policy", "configure-privacy.py")
WORKSPACE = load("live_workspace", "live_workspace.py")


class LiveIdentityTests(unittest.TestCase):
    def test_current_and_legacy_markers_keep_ram_policy_and_reject_ambiguity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            etc, run = root / "etc", root / "run"
            current, legacy = etc / "guard/live-session", etc / "pressguard/live-session"
            with self.assertRaisesRegex(ValueError, "missing"):
                WORKSPACE.live_runtime(etc, run)
            legacy.parent.mkdir(parents=True)
            legacy.write_text("PRESSGUARD_LIVE_VOLATILE_V1\n", encoding="ascii")
            self.assertEqual(WORKSPACE.live_runtime(etc, run), run / "pressguard")
            current.parent.mkdir(parents=True)
            current.write_text("GUARD_LIVE_VOLATILE_V1\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                WORKSPACE.live_runtime(etc, run)
            legacy.unlink()
            self.assertEqual(WORKSPACE.live_runtime(etc, run), run / "guard")
            current.write_text("unknown", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                WORKSPACE.live_runtime(etc, run)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux build and tmpfs policy")
class LivePrivacyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="guard-live-test-", dir="/var/tmp")
        self.addCleanup(self.directory.cleanup)
        self.build = Path(self.directory.name)
        self.rootfs = self.build / "rootfs"
        (self.rootfs / "etc").mkdir(parents=True)
        (self.rootfs / "etc/debian_version").write_text("synthetic")

    def test_build_configuration_is_idempotent_and_systemd_reads_it(self):
        prior_umask = os.umask(0o077)
        try:
            receipt = POLICY.configure(self.rootfs)
        finally:
            os.umask(prior_umask)
        for directory in ("etc/guard", "opt/guard"):
            self.assertEqual((self.rootfs / directory).stat().st_mode & 0o777, 0o755)
        self.assertEqual(POLICY.configure(self.rootfs), receipt)
        for path, digest in receipt["files"].items():
            self.assertEqual(hashlib.sha256((self.rootfs / path).read_bytes()).hexdigest(), digest)
        self.assertEqual(json.loads((self.rootfs / "etc/guard/live-privacy.json").read_text()), receipt)
        usb_rule = (self.rootfs / "etc/udev/rules.d/39-usbmuxd.rules").read_text()
        for directive in ("SYSTEMD_WANTS", "RUN", "ATTR"):
            self.assertNotIn(directive, usb_rule)
        muxd = (self.rootfs / "etc/systemd/system/usbmuxd.service.d/40-guard-live.conf").read_text()
        self.assertIn("ExecStart=/usr/sbin/usbmuxd --user usbmux --systemd --no-preflight", muxd)
        if not shutil.which("systemd-analyze"):
            self.fail("systemd-analyze required for Linux policy checks")
        for name, section, expected in (
            ("journald", "Journal", {"Storage": "volatile", "ForwardToSyslog": "no"}),
            ("coredump", "Coredump", {"Storage": "none", "ProcessSizeMax": "0"}),
            ("sleep", "Sleep", {"AllowHibernation": "no", "AllowSuspend": "no"}),
            ("system", "Manager", {"DefaultLimitCORE": "0"}),
        ):
            with self.subTest(config=name):
                result = subprocess.run(["systemd-analyze", "--root", str(self.rootfs), "cat-config", "systemd/" + name + ".conf"], capture_output=True, text=True, check=True)
                parsed = configparser.ConfigParser(strict=False)
                parsed.read_string(result.stdout)
                for key, value in expected.items():
                    self.assertEqual(parsed[section][key], value)
        result = subprocess.run(["systemctl", "--root", str(self.rootfs), "is-enabled", *POLICY.MASKS], capture_output=True, text=True)
        self.assertEqual(result.stdout.splitlines(), ["masked"] * len(POLICY.MASKS), result.stderr)
        # Casper creates this user before systemd starts; no PAM runtime is needed.
        (self.rootfs / "etc/passwd").write_text(f"guard:x:{os.getuid()}:{os.getgid()}::/home/guard:/bin/sh\n")
        (self.rootfs / "etc/group").write_text(f"guard:x:{os.getgid()}:\n")
        subprocess.run(["systemd-tmpfiles", "--root", str(self.rootfs), "--create", "--prefix=/run/guard"], capture_output=True, text=True, check=True)
        runtime = self.rootfs / "run/guard"
        self.assertEqual(runtime.stat().st_uid, os.getuid())
        self.assertEqual(runtime.stat().st_mode & 0o777, 0o700)

    def test_unsafe_root_and_links_rejected_before_any_output(self):
        with self.assertRaises(ValueError):
            POLICY.configure(Path("/"))
        outside = self.build / "outside"
        outside.mkdir()
        (self.rootfs / "etc/systemd").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ancestor"):
            POLICY.configure(self.rootfs)
        self.assertFalse((self.rootfs / "etc/guard").exists())
        self.assertEqual(list(outside.iterdir()), [])

    def test_hardlinked_output_and_mounted_proc_rejected(self):
        target = self.rootfs / "etc/initramfs-tools/conf.d/resume"
        target.parent.mkdir(parents=True)
        original = self.build / "keep"
        original.write_text("preserve")
        os.link(original, target)
        with self.assertRaises(ValueError):
            POLICY.configure(self.rootfs)
        self.assertEqual(original.read_text(), "preserve")
        target.unlink()
        (self.rootfs / "proc/1").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "mounted proc"):
            POLICY.configure(self.rootfs)

    def test_swap_unknown_active_and_oversized_tables_fail(self):
        table = self.build / "swaps"
        for text in ("", "invalid", "Filename Type Size Used Priority\n/dev/test partition 100 0 -2\n", "x" * 65537):
            table.write_text(text)
            with self.assertRaises(ValueError):
                WORKSPACE.require_no_swap(table)
        table.write_text("Filename Type Size Used Priority\n")
        WORKSPACE.require_no_swap(table)

    def test_real_tmpfs_owner_and_link_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="guard-test-", dir="/dev/shm") as directory:
            runtime = Path(directory)
            runtime.chmod(0o700)
            # WSL/test hosts may have swap: only the mount/ownership boundary is
            # exercised here; launcher fixtures below provide a controlled table.
            with mock.patch.object(WORKSPACE, "require_no_swap"):
                base = WORKSPACE.prepare_workspace(runtime)
                self.assertEqual(base.stat().st_mode & 0o777, 0o700)
                self.assertEqual(WORKSPACE.prepare_workspace(runtime), base)
                base.rmdir()
                base.symlink_to(self.build, target_is_directory=True)
                with self.assertRaises(OSError):
                    WORKSPACE.prepare_workspace(runtime)
                base.unlink()
                runtime.chmod(0o755)
                with self.assertRaisesRegex(ValueError, "0700"):
                    WORKSPACE.prepare_workspace(runtime)
        with mock.patch.object(WORKSPACE, "require_no_swap"):
            self.build.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "not tmpfs"):
                WORKSPACE.prepare_workspace(self.build)
        self.assertFalse((self.build / "workspace").exists())

    def test_isolated_launcher_ignores_disk_xdg_and_blocks_swap(self):
        if not shutil.which("bwrap"):
            if os.environ.get("GUARD_REQUIRE_LIVE_PRIVACY") == "1":
                self.fail("required bubblewrap launcher test unavailable")
            self.skipTest("optional bubblewrap required; mandatory in Linux isolation CI")
        marker = self.build / "marker"
        marker.write_text("GUARD_LIVE_VOLATILE_V1\n")
        swaps = self.build / "swaps"
        # Root inside a user namespace cannot traverse an unmapped runner's
        # private checkout ancestors. Stage the exact trusted inputs as this uid.
        helper = self.build / "live_workspace.py"
        launcher = self.build / "guard-launch"
        helper.write_bytes((ROOT / "packaging/live/live_workspace.py").read_bytes())
        launcher.write_bytes((ROOT / "packaging/linux/guard-launch").read_bytes())
        # Only known test scripts are executed. No phone tool or application runs.
        fake = self.build / "desktop"
        fake.write_text("#!/usr/bin/python3\nimport json,os,resource\nfrom pathlib import Path\np=Path(os.environ['GUARD_CONFIG'])\nassert p.is_file()\nconfig=json.loads(p.read_text())\nassert config['python_sandbox']\nassert config['adb']=='/usr/bin/adb'\nassert config['python']=='/usr/bin/python3'\nassert resource.getrlimit(resource.RLIMIT_CORE)==(0,0)\nassert all(os.environ.get(k)=='1' for k in ('LIBGL_ALWAYS_SOFTWARE','WEBKIT_DISABLE_DMABUF_RENDERER','WEBKIT_DISABLE_COMPOSITING_MODE'))\nassert str(p).startswith('/run/guard/')\nassert os.environ['XDG_CACHE_HOME'].startswith('/run/guard/')\nprint('LIVE_WORKSPACE_OK')\n")
        fake.chmod(0o755)
        fake_adb = self.build / "adb"
        fake_adb.write_text("#!/bin/sh\nexit 99\n")
        fake_adb.chmod(0o755)
        posture = self.build / "posture.py"
        posture.write_text("raise RuntimeError('EVIDENCE_MUST_NEVER_RUN')\n")
        disk = self.build / "persistent"
        disk.mkdir()
        system_tools = ["--tmpfs", "/usr/bin"]
        for name in ("bash", "python3", "readlink", "mkdir", "bwrap", "prlimit"):
            executable = Path("/usr/bin", name).resolve(strict=True)
            system_tools.extend(("--ro-bind", str(executable), f"/usr/bin/{name}"))
        system_tools.extend(("--ro-bind", str(fake_adb), "/usr/bin/adb"))
        args = ["bwrap", "--die-with-parent", "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                *system_tools,
                "--tmpfs", "/etc", "--dir", "/etc/guard", "--ro-bind", str(marker), "/etc/guard/live-session",
                "--ro-bind", str(swaps), "/proc/swaps", "--tmpfs", "/run", "--dir", "/run/guard",
                "--chmod", "0700", "/run/guard", "--tmpfs", "/opt", "--dir", "/opt/guard", "--dir", "/opt/guard/modules",
                "--dir", "/opt/guard/modules/android_posture", "--ro-bind", str(posture), "/opt/guard/modules/android_posture/analyze.py",
                "--ro-bind", str(helper), "/opt/guard/live_workspace.py", "--ro-bind", str(fake), "/opt/guard/guard",
                "--ro-bind", str(fake_adb), "/opt/guard/adb", "--bind", str(disk), "/opt/persistent",
                "--setenv", "HOME", "/opt/persistent", "--setenv", "XDG_DATA_HOME", "/opt/persistent/data",
                "--setenv", "PATH", "/opt/guard:/usr/bin:/bin", "--", "/bin/bash", str(launcher)]
        swaps.write_text("Filename Type Size Used Priority\n")
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if os.geteuid() == 0:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("LIVE_WORKSPACE_OK", result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("adb is not a system-owned executable", result.stderr)
        self.assertEqual(list(disk.iterdir()), [])
        swaps.write_text("Filename Type Size Used Priority\n/dev/test partition 100 0 -2\n")
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no active swap", result.stderr)
        self.assertEqual(list(disk.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
