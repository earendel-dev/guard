"""Passive independent HTML rendering must not activate evidence instructions."""
import importlib.util
import pathlib
import unittest

SPEC=importlib.util.spec_from_file_location('reporting',pathlib.Path(__file__).resolve().parents[1]/'modules/reporting/analyze.py')
REPORT=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


class ReportTests(unittest.TestCase):
    """Check escaped evidence and complete missing-check rows."""

    def test_untrusted_evidence(self):
        """HTML and instructions are literal evidence text."""
        output=REPORT.render({'schema':1,'case_id':'fixture','checks':[{'id':'<script>','status':'NOT_AVAILABLE','reason':'missing'}]})
        self.assertIn('&lt;script&gt;',output)
        self.assertNotIn('<script>',output)
        self.assertIn('NOT_AVAILABLE',output)
