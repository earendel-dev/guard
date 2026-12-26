"""Known-indicator matching must be precise, bounded and transparent about coverage."""
import importlib.util
import pathlib
import unittest

SPEC=importlib.util.spec_from_file_location('ioc',pathlib.Path(__file__).resolve().parents[1]/'modules/ioc/analyze.py')
IOC=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IOC)


class IOCTests(unittest.TestCase):
    """Use only synthetic domains reserved for testing."""

    def test_exact_domain_and_unsupported(self):
        """Substrings and unsupported STIX expressions cannot silently appear complete."""
        bundle={'objects':[{'type':'indicator','id':'fixture','pattern':"[domain-name:value = 'spy.example']"},{'type':'indicator','pattern':"[file:name LIKE 'evil%']"}]}
        result=IOC.analyze({'schema':1,'bundle':bundle,'artifacts':{'log':'https://spy.example/a'}})
        self.assertEqual(result['status'],'PARTIAL')
        self.assertEqual(len(result['findings']),1)
        self.assertEqual(result['unsupported_patterns'],1)
        result=IOC.analyze({'schema':1,'bundle':bundle,'artifacts':{'log':'notspy.example'}})
        self.assertEqual(result['findings'],[])

    def test_malicious_pattern(self):
        """STIX content is never evaluated as code or a command."""
        result=IOC.analyze({'schema':1,'bundle':{'objects':[{'type':'indicator','pattern':'__import__("os").system("whoami")'}]},'artifacts':{}})
        self.assertEqual(result['unsupported_patterns'],1)

    def test_mvt_public_sha256_path_matches_only_preserved_bytes(self):
        digest = 'a1' * 32
        bundle = {'objects': [
            {'type': 'indicator', 'id': 'fixture-exact', 'pattern': f"[file:hashes.sha256 = '{digest.upper()}']"},
            {'type': 'indicator', 'id': 'fixture-invalid', 'pattern': f"[file:hashes.sha256 = '{digest[:-1]}']"},
            {'type': 'indicator', 'id': 'fixture-substring', 'pattern': f"[file:hashes.sha256 LIKE '{digest}']"},
        ]}
        result = IOC.analyze({'schema': 1, 'bundle': bundle, 'artifacts': {'log': digest},
                              'file_hashes': {'fixture.apk': digest, 'different.apk': 'b2' * 32}})
        self.assertEqual(result['supported_patterns'], 1)
        self.assertEqual(result['unsupported_patterns'], 2)
        self.assertEqual([row['artifact'] for row in result['findings']], ['fixture.apk'])
