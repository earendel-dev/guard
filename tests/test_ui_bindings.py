"""Detect UI calls with no exported Desktop method; behavior needs browser tests."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def called_methods(text):
    return set(re.findall(r"\bapi\s*!?\s*(?:\?\.|\.)\s*([A-Za-z]\w*)\s*(?:\?\.)?\s*\(", text)) | set(re.findall(r"\bDesktop\s*\.\s*([A-Za-z]\w*)\s*\(", text))


class UIBindingTests(unittest.TestCase):
    def test_direct_optional_and_nonnull_calls_are_checked(self):
        self.assertEqual(called_methods("api!.Start(); api?.Cancel(); api.ClearLogs?.(); window.go?.main.Desktop.Export();"), {"Start", "Cancel", "ClearLogs", "Export"})

    def test_current_ui_calls_have_exported_native_methods(self):
        native = set()
        for source in ROOT.glob("*.go"):
            if not source.name.endswith("_test.go"):
                native.update(re.findall(r"func \(\w+ \*Desktop\) ([A-Z]\w*)\(", source.read_text(encoding="utf-8")))
        all_calls = set()
        for file in (ROOT / "ui/src").glob("*.tsx"):
            calls = called_methods(file.read_text(encoding="utf-8"))
            with self.subTest(file=file.name):
                self.assertFalse(calls - native, "UI calls missing native methods: " + str(sorted(calls - native)))
            all_calls.update(calls)
        self.assertTrue({"Start", "Cancel", "Export", "OpenSavedCase", "ReplayCase",
                         "ApplePhonePresent", "StartPhoneBackup", "InstallPhoneBackup"}.issubset(all_calls),
                        "Core case bindings were omitted from extraction")


if __name__ == "__main__":
    unittest.main()
