"""Reject incomplete or hostile bugreport ZIPs before original MVT is invoked."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

SPEC=importlib.util.spec_from_file_location('bugreport_adapter',Path(__file__).parents[1]/'modules/mvt_offline/analyze.py')
ADAPTER=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class BugreportTests(unittest.TestCase):
    def inspect(self, entries, *, wrong_hash=False, omitted=False):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'original.zip'
            with warnings.catch_warnings(), zipfile.ZipFile(path,'w') as archive:
                warnings.simplefilter('ignore',UserWarning)
                for name,data in entries: archive.writestr(name,data)
            inputs={name:'source-'+str(i) for i,(name,_) in enumerate(entries)}
            hashes={name:hashlib.sha256(data).hexdigest() for name,data in entries}
            if wrong_hash: hashes[entries[-1][0]]='0'*64
            if omitted: inputs.pop(entries[-1][0])
            return ADAPTER.inspect_bugreport(path,inputs,hashes,'a'*64)

    def test_original_pointer_and_direct_fallback_have_explicit_scope(self):
        r=self.inspect([('main_entry.txt',b'bugreport.txt\n'),('bugreport.txt',b'inert source')])
        self.assertEqual(r['primary_path'],'bugreport.txt')
        self.assertEqual(r['timestamp_source'],'ORIGINAL_ZIP_DEVICE_WALLCLOCK')
        self.assertEqual(self.inspect([('dumpState_synthetic.log',b'inert')])['primary_path'],'dumpState_synthetic.log')

    def test_ambiguous_missing_nested_traversal_and_incomplete_sources_fail(self):
        cases=[ [('main_entry.txt',b'../../outside'),('bugreport.txt',b'x')],
                [('main_entry.txt',b'missing')], [('main_entry.txt',b'main_entry.txt')],
                [('main_entry.txt',b'empty'),('empty',b'')], [('nested.zip',b'inert')],
                [('dumpState_a.log',b'a'),('dumpState_b.log',b'b')],
                [('dumpState_a.log',b'a'),('../outside',b'inert')],
                [('dumpState_a.log',b'a'),('dumpState_a.log',b'b')]]
        for entries in cases:
            with self.subTest(names=[n for n,_ in entries]),self.assertRaises(ValueError): self.inspect(entries)
        for kw in ({'wrong_hash':True},{'omitted':True}):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                self.inspect([('main_entry.txt',b'bugreport.txt'),('bugreport.txt',b'x')],**kw)
