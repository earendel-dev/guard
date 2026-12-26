import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.prepare_mobile_hashes import render


class MobileHashTests(unittest.TestCase):
    def fixture(self, root, **flags):
        now = "2026-12-13T00:00:00Z"
        example = dict(id="example", type="indicator", modified=now, valid_from=now,
                       pattern="[file:hashes.sha256 = '" + "AB"*32 + "']")
        example.update(flags)
        data = json.dumps(dict(type="bundle", objects=[
            example, dict(example, id="other", pattern="[app:cert.sha256 = '" + "cd"*32 + "']"),
            dict(example, id="duplicate"),
        ])).encode()
        (root / "00.stix2").write_bytes(data)
        collection = dict(repository="AssoEchap/stalkerware-indicators", campaign="fixture",
                          sha256=hashlib.sha256(data).hexdigest(), last_indicator_update=now)
        return dict(component="test", publisher="test", version="1", license="test",
                    reviewed=now, collections=[collection])

    def test_only_exact_file_hashes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            review = self.fixture(root)
            self.assertEqual(render(review, root), {
                "mobile-echap.hsb": b"ab"*32 + b":*:Guard.Mobile.Echap." + b"ab"*8 + b":73\n",
            })
            (root / "00.stix2").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                render(review, root)

    def test_reject_changed_lifetime(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for flags in [dict(revoked=True), dict(valid_from="2026-12-13T01:00:00Z"),
                          dict(valid_until="2026-12-13T01:00:00Z")]:
                with self.assertRaises(ValueError):
                    render(self.fixture(root, **flags), root)
