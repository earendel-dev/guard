import io
import unittest

from tools.debian_notices import NOTICE_LIMIT, archive_notices


class DebianNoticeTests(unittest.TestCase):
    def test_selects_exact_text_from_root_and_nested_paths(self):
        entries = [
            ("package/LICENSE", 4, True, b"root"),
            ("package/vendor/NOTICE.txt", 6, True, b"nested"),
            ("package/vendor/LICENSE-MIT", 3, True, b"mit"),
            ("package/vendor/example.py", 4, True, b"skip"),
            ("another/package/LICENSE", 4, True, b"skip"),
        ]
        self.assertEqual(
            archive_notices(entries, "package/", io.BytesIO),
            {"LICENSE": b"root", "vendor/NOTICE.txt": b"nested", "vendor/LICENSE-MIT": b"mit"},
        )

    def test_rejects_invalid_nested_notice_entries(self):
        valid = ("package/vendor/LICENSE", 2, True, b"ok")
        for entries in (
            [valid, valid],
            [("package/vendor/../LICENSE", 2, True, b"no")],
            [("package/vendor//LICENSE", 2, True, b"no")],
            [("package/vendor/NOTICE", 2, False, b"no")],
            [("package/vendor/NOTICE", NOTICE_LIMIT + 1, True, b"")],
            [("package/vendor/NOTICE", 1, True, b"no")],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                archive_notices(entries, "package/", io.BytesIO)
