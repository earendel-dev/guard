"""Prevent unsupported compliance claims, broken traceability and invented source identity."""
import copy
import datetime as dt
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('guard_standard_check', Path(__file__).parents[1] / 'tools/check_standards.py')
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class StandardsTests(unittest.TestCase):
    def setUp(self):
        self.document = CHECK.load()
        self.today = dt.date(2026, 11, 27)

    def test_reviewed_registry_has_complete_existing_project_references(self):
        self.assertEqual(CHECK.validate(self.document, today=self.today), [])
        unavailable = next(r for r in self.document['records'] if r['id'] == 'apple-platform-security')
        self.assertEqual(unavailable['review_level'], 'SOURCE_UNAVAILABLE')
        self.assertIsNone(unavailable['publication_date'])

    def test_false_certification_and_passed_project_claims_are_rejected(self):
        for field, value in [('certification_claim', True), ('project_status', 'COMPLIANT'), ('project_status', 'PASSED')]:
            document = copy.deepcopy(self.document)
            document['records'][0][field] = value
            self.assertTrue(CHECK.validate(document, today=self.today))
        self.document['certification_claim'] = True
        self.assertTrue(CHECK.validate(self.document, today=self.today))

    def test_source_impersonation_and_non_primary_hosts_are_rejected(self):
        for source in ['https://csrc.nist.gov.attacker.example/path', 'http://csrc.nist.gov/', 'https://user:pass@csrc.nist.gov/', 'https://github.com/unknown/specification', 'https://github.com/theupdateframework/specification/../../attacker', 'https://github.com/theupdateframework/specification/%2e%2e/attacker', 'javascript:alert(1)', 'https://content.govdelivery.com/accounts/UNKNOWN/bulletins/x']:
            self.assertFalse(CHECK.valid_source(source), source)

    def test_missing_standard_unknown_dates_and_omitted_limits_are_rejected(self):
        for mutate in [lambda d: d['records'].pop(), lambda d: d['records'].append(copy.deepcopy(d['records'][0])), lambda d: d['records'][0].update(reviewed_on='2099-01-01'), lambda d: d['records'][0].update(publication_date='2025-02-30'), lambda d: d['records'][0].update(known_deviations=[]), lambda d: d['records'][0].update(requirements=['R99'])]:
            document = copy.deepcopy(self.document)
            mutate(document)
            self.assertTrue(CHECK.validate(document, today=self.today))

    def test_fabricated_evidence_functions_and_outside_paths_are_rejected(self):
        for reference in [{'path': '../outside', 'symbol': ''}, {'path': 'D:/private/key', 'symbol': ''}, {'path': 'core/vault/vault_test.go', 'symbol': 'TestNotActuallyImplemented'}, {'path': 'core/not-present.go', 'symbol': ''}]:
            document = copy.deepcopy(self.document)
            document['records'][0]['evidence'] = [reference]
            self.assertTrue(CHECK.validate(document, today=self.today))

    def test_duplicate_json_keys_are_never_interpreted_as_a_trustworthy_registry(self):
        import json
        with self.assertRaises(ValueError):
            json.loads('{"certification_claim":true,"certification_claim":false}', object_pairs_hook=CHECK.unique_object)
