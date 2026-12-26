"""Check engineering artifact verification with disposable publisher keys."""

import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest


TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools/sign_artifacts.py"


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "artifact signing tool needs cryptography")
class ArtifactSignatureTests(unittest.TestCase):
    def invoke(self, directory, *args):
        return subprocess.run([sys.executable, str(TOOL), str(directory), *args], capture_output=True, text=True, timeout=30)

    def signed_set(self, root, name):
        directory = root / name
        directory.mkdir()
        (directory / "Launch guard.cmd").write_bytes(b"inert launch fixture")
        (directory / "guard.zip").write_bytes(b"inert artifact fixture")
        result = self.invoke(directory, "--key-directory", str(root / f"keys-{name}"))
        self.assertEqual(result.returncode, 0, result.stderr)
        fingerprint = result.stdout.splitlines()[0].rsplit(" ", 1)[-1]
        return directory, fingerprint

    def test_rejects_fully_resigned_inventory_from_other_key(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            original, trusted = self.signed_set(root, "publisher")
            replacement, other = self.signed_set(root, "replacement")
            self.assertNotEqual(trusted, other)
            genuine = self.invoke(original, "--verify", "--trusted-fingerprint", trusted.upper())
            self.assertEqual(genuine.returncode, 0, genuine.stderr)
            unnamed = self.invoke(original, "--verify")
            self.assertNotEqual(unnamed.returncode, 0)
            consistent = self.invoke(replacement, "--check-consistency")
            self.assertEqual(consistent.returncode, 0, consistent.stderr)
            substituted = self.invoke(replacement, "--verify", "--trusted-fingerprint", trusted)
            self.assertNotEqual(substituted.returncode, 0)
            self.assertIn("trusted fingerprint", substituted.stderr)

    def test_rejects_tampering_and_ambiguous_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            directory, fingerprint = self.signed_set(pathlib.Path(folder), "fixtures")
            verify = ("--verify", "--trusted-fingerprint", fingerprint)
            artifact = directory / "guard.zip"
            original = artifact.read_bytes()
            artifact.write_bytes(original + b"changed")
            self.assertIn("integrity mismatch", self.invoke(directory, *verify).stderr)
            artifact.write_bytes(original)
            sha_file = directory / "SHA256SUMS"
            sums = sha_file.read_bytes()
            sha_file.write_bytes(sums + f"{hashlib.sha256(original).hexdigest()}  guard.zip\n".encode())
            self.assertIn("SHA256SUMS differs", self.invoke(directory, *verify).stderr)
            sha_file.write_bytes(sums)
            manifest = directory / "artifacts.json"
            raw = manifest.read_bytes()
            manifest.write_bytes(raw.replace(b"{", b'{"schema":1,', 1))
            self.assertIn("Duplicate artifact manifest field", self.invoke(directory, *verify).stderr)
            manifest.write_bytes(raw)
            (directory / "other.zip").write_bytes(b"unexpected")
            self.assertIn("unmanifested", self.invoke(directory, *verify).stderr)
