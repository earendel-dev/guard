import json
import unittest
from tools import check_mobile_catalog as audit


class CatalogComparison(unittest.TestCase):
    def test_source_identity_is_stable_and_bound_to_review(self):
        row = dict(repository="repo/x", revision="a"*40, sha256="b"*64)
        changed = dict(row, revision="c"*40)
        self.assertEqual(audit.collection_digest([row]), "8dbf3eb2109c226661f7e350c3c8038beb53b8c87dc36a295327bb2b5753fa9d")
        self.assertNotEqual(audit.collection_digest([row]), audit.collection_digest([changed]))
        self.assertEqual(audit.collection_digest([changed, row]), audit.collection_digest([row, changed]))

    def test_missing_or_invalid_commit_stops_before_blob_fetch(self):
        for value in [b"{}", b'{"sha":"../redirect"}', b"broken"]:
            with self.assertRaises((ValueError, KeyError)):
                audit.compare(lambda url, limit: value)

    def test_changed_index_and_bundles_need_review(self):
        seen = []
        def read(url, limit):
            seen.append(url)
            if url.startswith("https://api.github.com/"):
                return json.dumps({"sha": "1"*40}).encode()
            self.assertTrue(url.startswith("https://raw.githubusercontent.com/"))
            return b"untrusted data"
        result = audit.compare(read)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertFalse(result["index_matches"])
        self.assertEqual(len(result["changed"]), 20)
        self.assertEqual(len(result["moved"]), 3)
        self.assertEqual(len(seen), 24)

    def test_transient_disconnect_retries_but_oversize_fails(self):
        from unittest.mock import patch
        from http.client import RemoteDisconnected
        from io import BytesIO

        with patch.object(audit.urllib.request, "build_opener") as opener, patch.object(audit.time, "sleep"):
            call = opener.return_value.open
            call.side_effect = [RemoteDisconnected(), BytesIO(b"ok"), BytesIO(b"large")]
            self.assertEqual(audit.fetch("unused", 2), b"ok")
            with self.assertRaises(ValueError):
                audit.fetch("unused", 2)
            self.assertEqual(call.call_count, 3)

    def test_file_comparison_never_claims_commit_identity(self):
        from unittest.mock import patch
        import hashlib
        digest = hashlib.sha256(b"fixture").hexdigest()
        data = json.dumps({"sequence": 1, "collections": [
            {"repository": audit.INDEX_REPO, "path": "sample.stix2", "sha256": digest,
             "revision": "2"*40}]}).encode()

        def read(url, limit):
            self.assertTrue(url.startswith("https://raw.githubusercontent.com/"))
            return b"fixture"

        with patch.object(audit, "REVIEW") as review, \
                patch.object(audit, "REVIEW_HASH", hashlib.sha256(data).hexdigest()), \
                patch.object(audit, "INDEX_HASH", digest):
            review.read_bytes.return_value = data
            result = audit.compare(read, files_only=True)
        self.assertEqual(result["status"], "FILES_MATCH_ONLY")
        self.assertIsNone(result["moved"])

    def test_candidate_rejects_corrupt_public_inputs_without_installing(self):
        from tools import prepare_mobile_candidate as prep
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "draft"
            def read(url, limit):
                return json.dumps({"sha":"a"*40}).encode() if "api.github.com" in url else b"broken"
            with self.assertRaises(ValueError):
                prep.collect(output, read)
            self.assertFalse(output.exists())
