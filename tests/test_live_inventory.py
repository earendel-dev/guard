import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import live_inventory


class LiveInventoryTests(unittest.TestCase):
    def test_package_manifest_rejects_duplicate_or_invalid_records(self):
        self.assertEqual(live_inventory.inventory_packages(b"usbmuxd 1:1.2-3~ubuntu1\n"),
                         {"usbmuxd": "1:1.2-3~ubuntu1"})
        for data in (b"", b"bad/path 1\n", b"a 1 missing\n", b"a 1\na 2\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                live_inventory.inventory_packages(data)

    @unittest.skipUnless(sys.platform == "linux" and all(shutil.which(exe) for exe in
                         ("xorriso", "mksquashfs", "unsquashfs")), "Live image tools require Linux")
    def test_inventory_comes_from_the_iso_and_rejects_another_desktop(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            image_tree = root / "image"
            casper = image_tree / "casper"
            casper.mkdir(parents=True)
            (casper / "filesystem.manifest").write_bytes(b"usbmuxd 1.2\nmtp-tools 1.3\n")
            filesystem = root / "filesystem"
            binaries = filesystem / "opt/guard"
            binaries.mkdir(parents=True)
            hashes = {}
            for name in live_inventory.BINARIES:
                data = name.encode("ascii")
                (binaries / name).write_bytes(data)
                hashes[name] = hashlib.sha256(data).hexdigest()
            options = {"check": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "timeout": 30}
            subprocess.run(["mksquashfs", str(filesystem), str(casper / "filesystem.squashfs"),
                            "-processors", "1", "-noappend"], **options)
            iso = root / "test.iso"
            subprocess.run(["xorriso", "-as", "mkisofs", "-R", "-o", str(iso), str(image_tree)], **options)
            sha = hashlib.sha256(iso.read_bytes()).hexdigest()
            receipt = {"schema": 1, "platform": "Linux", "machine": "x86_64", "source_tree_dirty": False,
                       "source_commit": "a" * 40, "version": "0.1.0", "sha256": hashes}
            sbom, provenance = live_inventory.generate(iso, sha, receipt)
            self.assertEqual(sbom["packages"][0]["primaryPackagePurpose"], "OPERATING_SYSTEM")
            self.assertEqual(provenance["embedded_guard_binary_sha256"],
                             {f"/opt/guard/{name}": value for name, value in hashes.items()})
            self.assertEqual(provenance["distribution_packages"], 2)
            self.assertEqual({row["name"] for row in sbom["packages"]},
                             {"Guard Live ISO", "guard", "usbmuxd", "mtp-tools"})

            receipt_file = root / "receipt.json"
            output = root / "output"
            command = [sys.executable, "-B", str(Path(live_inventory.__file__).resolve()),
                       "--iso", str(iso), "--sha256", sha, "--build-receipt", str(receipt_file),
                       "--output", str(output)]
            wrong = dict(receipt, sha256=dict(hashes, guard="0" * 64))
            receipt_file.write_text(json.dumps(wrong), encoding="utf-8")
            result = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Live guard does not match the build receipt", result.stderr)
            self.assertFalse(output.exists())

            receipt_file.write_text(json.dumps(receipt), encoding="utf-8")
            command[command.index("--sha256") + 1] = "0" * 64
            result = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Live ISO does not match the expected SHA-256", result.stderr)
            self.assertFalse(output.exists())
