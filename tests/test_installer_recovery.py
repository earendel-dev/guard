import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


def load_script(name):
    source = Path(__file__).resolve().parents[1] / "packaging/linux" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, source)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    return script


@unittest.skipUnless(sys.platform == "linux", "Ubuntu installer")
class InstallerRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.installer = load_script("install-guard")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name)
        self.pending = self.stage / "pending.json"
        self.installer.write_private_json(self.pending, {"version": "old"})
        self.expired = {
            "schema": 1, "executed": False, "integrity_blocked": False,
            "protected_profile": {"status": "BLOCKED"},
            "engines": [{"id": "clamav", "state": "BLOCKED", "reason": "EXPIRED",
                         "files": [{"status": "VERIFIED"}]}],
        }
        self.ready = copy.deepcopy(self.expired)
        self.ready["protected_profile"]["status"] = "PARTIAL"
        self.ready["engines"][0].update(state="FILES_VERIFIED", reason="FILES_ONLY")

    def check(self, online=True):
        return self.installer.check_pending_profile(self.pending, self.stage, online)

    def test_wslg_runtime_does_not_imply_a_running_user_timer(self):
        with patch.dict(self.installer.os.environ, XDG_RUNTIME_DIR="/run/user/1000"), \
                patch.object(Path, "is_file", return_value=True), patch.object(subprocess, "run") as run:
            run.return_value.returncode = 1
            self.assertFalse(self.installer.enable_user_timer("guard-portable.timer"))
            run.assert_called_once()
            run.reset_mock()
            run.return_value.returncode = 0
            self.assertTrue(self.installer.enable_user_timer("guard-portable.timer"))
            self.assertEqual(run.call_args.args[0][-3:], ["enable", "--now", "guard-portable.timer"])

    def test_expired_online_refreshes_staged_config_and_checks_it_again(self):
        calls = []

        def cli(argv, **kwargs):
            calls.append(argv[2])
            path = Path(argv[-1])
            if argv[2] == "refresh-clamav":
                self.assertNotEqual(path, self.pending)
                self.assertEqual(json.loads(path.read_bytes()), {"version": "old"})
                path.write_text('{"version":"refreshed"}')
                return b'{"status":"UPDATED"}'
            self.assertEqual(path, self.pending)
            return json.dumps(self.expired if len(calls) == 1 else self.ready).encode()

        with patch.object(subprocess, "check_output", side_effect=cli):
            self.assertEqual(self.check(), {"version": "refreshed"})
        self.assertEqual(calls, ["protected-readiness", "refresh-clamav", "protected-readiness"])

    def test_offline_never_fetches_and_current_online_never_refreshes(self):
        with patch.object(subprocess, "check_output", return_value=json.dumps(self.expired)) as cli:
            with self.assertRaisesRegex(ValueError, "ClamAV.*expired"):
                self.check(False)
            cli.assert_called_once()
        with patch.object(subprocess, "check_output", return_value=json.dumps(self.ready)) as cli:
            self.assertEqual(self.check(), {"version": "old"})
            cli.assert_called_once()

    def test_no_refresh_for_other_failures_or_changed_files(self):
        for problem in ("integrity_blocked", "executed", "other", "tamper", "schema"):
            result = copy.deepcopy(self.expired)
            if problem == "other":
                result["engines"].append({"id": "yara", "state": "BLOCKED"})
            elif problem == "tamper":
                result["engines"][0]["files"][0]["status"] = "MISMATCH"
            else:
                result[problem] = 2
            with self.subTest(problem=problem), patch.object(
                    subprocess, "check_output", return_value=json.dumps(result)) as cli:
                with self.assertRaises(ValueError):
                    self.check()
                cli.assert_called_once()

    def test_failed_or_ineffective_refresh_cannot_publish(self):
        for response in (b'{"status":"UP_TO_DATE"}', b'{"status":"UPDATED"}',
                         subprocess.CalledProcessError(1, ["guard-cli"])):
            with self.subTest(response=response), tempfile.TemporaryDirectory(dir=self.stage) as stage, \
                    patch.object(subprocess, "check_output",
                    side_effect=[json.dumps(self.expired), response, json.dumps(self.expired)]):
                with self.assertRaisesRegex(ValueError, "ClamAV"):
                    self.installer.check_pending_profile(self.pending, Path(stage), True)

    def test_system_removal_recognizes_success_marker_but_preserves_foreign_files(self):
        removal = load_script("uninstall")
        base, profiles = self.stage / "guard", self.stage / "guard-release-profiles"
        base.mkdir(mode=0o700)
        profiles.mkdir(mode=0o700)
        (base / "managed-updates").write_bytes(b"guard-managed-v1\n")
        (base / "config.json").write_text(json.dumps({
            "distribution_release": {"version": "test"}, "key_root": str(base / "keys"),
            "evidence_root": str(base / "cases"), "data_root": str(profiles)}))
        (base / ".maintenance-success").touch()
        self.assertEqual(removal.targets(self.stage, self.stage), (base, profiles))
        # Linux builds up to Alpha 13 left a temporary hard link after publishing.
        previous = (base / "config.json").read_bytes()
        backup = base / (".guard-config-" + hashlib.sha256(previous).hexdigest() + ".json")
        backup.write_bytes(previous)
        pending = base / ".guard-config-backup-pending-123456"
        pending.hardlink_to(backup)
        self.assertEqual(removal.targets(self.stage, self.stage), (base, profiles))
        pending.unlink()
        pending.write_text("unrelated data")
        with self.assertRaises(ValueError):
            removal.targets(self.stage, self.stage)
        pending.unlink()
        backup.write_text("changed")
        with self.assertRaises(ValueError):
            removal.targets(self.stage, self.stage)
        backup.unlink()
        (base / "unrelated").touch()
        with self.assertRaises(ValueError):
            removal.targets(self.stage, self.stage)
