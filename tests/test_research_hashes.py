import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, 'path', [str(ROOT/'tools'), *sys.path]):
    import prepare_research_hashes as feeds


class ResearchTests(unittest.TestCase):
    def test_scope(self):
        digest = hashlib.sha256(b"inert").hexdigest()
        lines = (digest + "\n" + digest + "\n" + digest[:32] + "\n" + digest + " comment\n" + "0"*64).encode()
        expected = [bytes.fromhex(digest)]
        self.assertEqual(feeds.read_hashes("talos", "file.txt", lines), expected)
        fields = ("md5\tsha256\tpkgname\n" + "1"*32 + "\t" + digest + "\tcom.example").encode()
        self.assertEqual(feeds.read_hashes("zimperium", feeds.OTP, fields), expected)
        with self.assertRaises(ValueError):
            feeds.read_hashes("zimperium", feeds.OTP, lines)

    def test_source_pins_and_indexes(self):
        root = ROOT/"core/investigation/research"
        sources = json.loads((root/"sources.json").read_bytes())
        adapter = (ROOT/"tools/guard_wsl_engine_maintenance.py").read_text()
        for row in sources:
            identifier = row["id"]
            self.assertEqual(feeds.SOURCES[identifier][0], row["repository"])
            data = (root/(identifier+".dat")).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), row['sha256'])
            self.assertEqual(len(data), 34 * row['count'])
            for key in ("revision","repository"):
                self.assertIn(f'"{identifier}_rules": "{row[key]}"', adapter)

    def test_queue_never_activates_or_trusts_a_modified_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Windows runners can use an 8.3 alias for the temporary directory.
            root = Path(tmp).resolve(strict=True)
            rev = "a"*40
            official = {"talos_rules": {"latest":rev,"status":"CHECKED"}}
            def make(name, revision, stage, date):
                (stage/"talos.dat").write_bytes(b"test")
                return dict(id=name,revision=revision,count=1,sha256=hashlib.sha256(b"test").hexdigest())
            with patch.object(feeds, 'snapshot', side_effect=make) as mocked:
                unchanged = feeds.queue_updates(root, official, {"talos_rules": rev})
                self.assertEqual(unchanged["talos_rules"]["status"],"REFERENCE_UNCHANGED")
                mocked.assert_not_called()
                report = feeds.queue_updates(root, official, {})
                self.assertEqual(report["talos_rules"]["status"],"REVIEW_REQUIRED")
                self.assertEqual(report["zimperium_rules"]["status"],"SOURCE_UNAVAILABLE")
                self.assertEqual(len(list(root.iterdir())),1)
                (root/("review-talos-"+rev)/"talos.dat").write_bytes(b"tamper")
                self.assertEqual(feeds.queue_updates(root,official,{})["talos_rules"]["status"],"UPDATE_FAILED")
                mocked.assert_called_once()
