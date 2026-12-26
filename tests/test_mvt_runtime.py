"""Hostile runtime archives must fail before any dependency code is imported."""
import importlib.util
import io
import pathlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch

PATH=pathlib.Path(__file__).resolve().parents[1]/"modules/mvt_offline/analyze.py"
spec=importlib.util.spec_from_file_location("mvt_adapter",PATH)
adapter=importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class MVTRuntimeTests(unittest.TestCase):
    def test_ios_security_update_requires_version_and_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            with patch.object(adapter, "version", return_value="2026.11.30"):
                with self.assertRaisesRegex(ValueError, "security update"):
                    adapter.verify_ios_runtime(root)
            first = root / next(iter(adapter.IOS_MODULES))
            first.parent.mkdir(parents=True)
            first.write_bytes(b"unexpected content")
            with patch.object(adapter, "version", return_value="2026.12.17"):
                with self.assertRaisesRegex(ValueError, "unreviewed"):
                    adapter.verify_ios_runtime(root)

    def test_androidqf_coverage_rejects_lost_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / 'packages.json').write_text('[{"name":"com.example","installer":null,"system":false,"files":[]}]', encoding='utf-8')
            (root / 'opaque.bin').write_bytes(b'\x00\xff')
            summary, expected = adapter.inspect_androidqf(root, {'packages.json': 'original-json', 'opaque.bin': 'original-binary'})
            self.assertEqual(summary['verified_records'], 1)
            self.assertEqual(summary['unverified_files'], 1)
            import json
            adapter.verify_androidqf_outputs(expected, {'aqf_packages.json': json.dumps(expected['aqf_packages.json'])})
            for outputs in ({}, {'aqf_packages.json': '[]'}, {'aqf_packages.json': 'null'}):
                with self.assertRaises(ValueError):
                    adapter.verify_androidqf_outputs(expected, outputs)
            (root / 'packages.json').write_text('[{"name":"com.example","name":"ambiguous","installer":null,"system":false}]', encoding='utf-8')
            with self.assertRaises(ValueError):
                adapter.inspect_androidqf(root, {'packages.json': 'original-json'})

    def archive(self, root, names, link=False):
        path=pathlib.Path(root)/"runtime.tar"
        with tarfile.open(path,"w:") as archive:
            for name in names:
                entry=tarfile.TarInfo(name)
                entry.size=1
                if link:
                    entry.type=tarfile.SYMTYPE
                    entry.linkname="/etc/passwd"
                    entry.size=0
                archive.addfile(entry,io.BytesIO(b"x"))
        return path

    def test_regular_snapshot(self):
        with tempfile.TemporaryDirectory() as root:
            path=self.archive(root,["package/module.py","package/data.txt"])
            target=pathlib.Path(root)/"out"
            self.assertEqual(adapter.unpack_runtime(path,target),2)
            self.assertEqual((target/"package/module.py").read_bytes(),b"x")

    def test_traversal_links_and_duplicates(self):
        for names,link in [(["../escape"],False),(["/absolute"],False),(["a/./b"],False),(["a\\b"],False),(["a:b"],False),(["a\nb"],False),(["a","a"],False),(["module.py"],True)]:
            with self.subTest(names=names,link=link), tempfile.TemporaryDirectory() as root:
                path=self.archive(root,names,link)
                with self.assertRaises(ValueError):
                    adapter.unpack_runtime(path,pathlib.Path(root)/"out")

    def test_log_is_bounded(self):
        log=adapter.BoundedLog()
        log.write("x"*100000)
        self.assertEqual(len(log.value()),65536)
        self.assertTrue(log.truncated)

    def test_captured_apk_digest_metadata(self):
        packages, _, _ = adapter.adapt_package_list('package:com.example\n')
        files = [{'package': 'com.example', 'artifact': 'apk.0001.apk', 'sha256': 'a' * 64}]
        self.assertEqual(adapter.attach_apk_files(packages, files), 1)
        self.assertEqual(packages[0]['files'], [{'sha256': 'a' * 64}])
        cert = {'Sha256': 'a'*64, 'Sha1': 'b'*40, 'Md5': 'c'*32}
        signed, _, _ = adapter.adapt_package_list('package:com.example\n')
        self.assertEqual(adapter.attach_apk_files(signed, [{**files[0], 'certificate': cert}]), 1)
        self.assertEqual(signed[0]['files'][0]['certificate'], cert)
        for invalid in ([{**files[0], 'certificate': 'unverified'}],
                        [{**files[0], 'certificate': {**cert, 'Sha1': 'a'*39}}],
                        [{**files[0], 'certificate': {**cert, 'claim': 'unverified'}}],
                        [{**files[0], 'package': 'com.unknown'}],
                        [{**files[0], 'artifact': '../escape'}],
                        [{**files[0], 'sha256': 'invalid'}], [files[0], files[0]]):
            fresh, _, _ = adapter.adapt_package_list('package:com.example\n')
            with self.assertRaises(ValueError):
                adapter.attach_apk_files(fresh, invalid)
            self.assertEqual(fresh[0]['files'], [])

    def test_metadata_outputs_require_actual_records(self):
        packages, _, _ = adapter.adapt_package_list('package:com.example\n')
        outputs = {'aqf_packages.json': '[{"name":"com.example","installer":null,"system":null,"files":[]}]'}
        adapter.verify_metadata_outputs(outputs, {'packages': 'package:com.example\n'}, packages)
        self.assertNotIn('alerts.json', outputs)
        with self.assertRaises(ValueError):
            adapter.verify_metadata_outputs({}, {'packages': 'package:com.example\n'}, packages)
        with self.assertRaises(ValueError):
            adapter.verify_metadata_outputs({'aqf_packages.json': '[]'}, {'packages': 'package:com.example\n'}, packages)
