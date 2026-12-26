"""Synthetic backup coverage and hostile-format checks; no device or real private data."""
import importlib.util
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import plistlib
import sqlite3
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('guard_mvt_ios_test', Path(__file__).parents[1] / 'modules/mvt_offline/analyze.py')
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class IOSBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.present, self.missing = 'a' * 40, 'b' * 40
        self.write_plist('Info.plist', {'Product Type': 'iPhone15,2', 'Product Version': '18.0'})
        self.write_plist('Manifest.plist', {'IsEncrypted': False})
        self.write_plist('Status.plist', {'SnapshotState': 'finished'})
        (self.root / 'aa').mkdir()
        (self.root / 'aa' / self.present).write_bytes(b'inert original bytes')
        (self.root / 'do-not-execute.py').write_text('raise RuntimeError("EVIDENCE_EXECUTED")')
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('CREATE TABLE Files(fileID TEXT,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)')
            connection.executemany('INSERT INTO Files VALUES(?,?,?,?,NULL)', [(self.present, 'HomeDomain', 'Library/example.dat', 1), (self.missing, 'HomeDomain', 'Library/missing.dat', 1), ('c' * 40, 'HomeDomain', 'Library', 2)])

    def write_plist(self, name, value, fmt=plistlib.FMT_BINARY):
        (self.root / name).write_bytes(plistlib.dumps(value, fmt=fmt))

    def inspect(self):
        inputs = {p.relative_to(self.root).as_posix(): f'fixture.{i:04}.bin' for i, p in enumerate(sorted(self.root.rglob('*'))) if p.is_file()}
        backup, result = ADAPTER.inspect_ios_backup(self.root, inputs)
        return backup, result, inputs

    def test_all_references_missing_files_and_inert_extra_are_accounted(self):
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            self.write_plist('Info.plist', {'Product Type': 'iPad13,1', 'Product Version': '18.0'}, fmt)
            backup, summary, inputs = self.inspect()
            self.assertEqual(backup, self.root)
            self.assertTrue(summary['manifest_assessed'])
            self.assertEqual(summary['missing_files'], 1)
            self.assertEqual(len(summary['manifest_records']), 3)
            present = next(row for row in summary['manifest_records'] if row['file_id'] == self.present)
            self.assertEqual(present['artifact'], inputs['aa/' + self.present])
            self.assertIn(inputs['do-not-execute.py'], summary['unlisted_artifacts'])
            self.assertEqual(summary['device']['Product Type'], 'iPad13,1')

    def test_encrypted_manifest_remains_unassessed(self):
        self.write_plist('Manifest.plist', {'IsEncrypted': True})
        (self.root / 'Manifest.db').write_bytes(b'encrypted, not SQLite and never guessed')
        _, summary, _ = self.inspect()
        self.assertEqual(summary['status'], 'ENCRYPTED_NOT_ANALYZED')
        self.assertFalse(summary['manifest_assessed'])
        self.assertEqual(summary['manifest_records'], [])

    def test_browser_projection_uses_only_ordinary_tables_and_accounts_for_sidecars(self):
        module, file_id, domain, relative, *_ = ADAPTER.IOS_BROWSER_PROJECTIONS[0]
        shard = self.root / file_id[:2]
        shard.mkdir()
        database = shard / file_id
        with contextlib.closing(sqlite3.connect(database)) as connection, connection:
            connection.execute('CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)')
            connection.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)')
            connection.execute("INSERT INTO urls VALUES (1,'https://fixture.invalid/page')")
            connection.execute('INSERT INTO visits VALUES (2,1,13253932800500000)')
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('INSERT INTO Files VALUES(?,?,?,?,NULL)', (file_id, domain, relative, 1))

        def project():
            backup, manifest, inputs = self.inspect()
            hashes = {name: hashlib.sha256((self.root / name).read_bytes()).hexdigest() for name in inputs}
            return ADAPTER.inspect_ios_browser_originals(self.root, backup, inputs, hashes, manifest)[module]

        self.assertEqual(project()['keys'], [ADAPTER.browser_row_digest(
            (2, 1, 'https://fixture.invalid/page', 13253932800500000), (int, int, str, int),
        )])
        companion_id = '1' * 40
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('INSERT INTO Files VALUES(?,?,?,?,NULL)', (companion_id, domain, relative + '-wal', 1))
        sidecar = project()
        self.assertEqual(sidecar['status'], 'SIDECAR_PRESENT')
        self.assertNotIn('keys', sidecar)
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('DELETE FROM Files WHERE fileID=?', (companion_id,))
        with contextlib.closing(sqlite3.connect(database)) as connection, connection:
            connection.execute('DROP TABLE urls')
            connection.execute("CREATE VIEW urls AS SELECT 1 AS id, 'https://fixture.invalid/page' AS url")
        unsupported = project()
        self.assertEqual(unsupported['status'], 'UNSUPPORTED_DATABASE')
        self.assertNotIn('keys', unsupported)

    def test_mvt_plaintext_copy_binds_all_selected_bytes(self):
        self.write_plist('Manifest.plist', {'IsEncrypted': True})
        files = {p.relative_to(self.root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in self.root.rglob('*') if p.is_file()}
        receipt = {
            'encrypted': [{'file_path': '/owner/original/' + name, 'sha256': 'a' * 64 if name == 'Manifest.db' else digest}
                          for name, digest in files.items()],
            'decrypted': [{'file_path': 'C:\\owner\\copy\\' + name.replace('/', '\\'), 'sha256': digest}
                          for name, digest in files.items()],
        }
        inputs = {name: f'file.{index:04}.bin' for index, name in enumerate(files)}
        inputs['info.json'] = 'receipt.bin'
        path = self.root / 'info.json'
        path.write_text(json.dumps(receipt), encoding='utf-8')
        _, ordinary = ADAPTER.inspect_ios_backup(self.root, inputs)
        self.assertEqual(ordinary['status'], 'ENCRYPTED_NOT_ANALYZED')
        _, annotated = ADAPTER.inspect_ios_backup(self.root, inputs, files, True)
        self.assertTrue(annotated['encrypted'])
        self.assertTrue(annotated['manifest_assessed'])
        self.assertEqual(annotated['decryption_receipt'], 'receipt.bin')
        self.assertNotIn('receipt.bin', annotated['unlisted_artifacts'])

        def change_path(record):
            record['decrypted'][0]['file_path'] = 'C:\\owner\\copy\\..\\outside'

        def change_manifest(record):
            record['encrypted'] = copy.deepcopy(record['decrypted'])

        for change in (
            lambda record: record['decrypted'].pop(),
            lambda record: record['decrypted'].append(record['decrypted'][0]),
            lambda record: record['decrypted'][0].update(sha256='0' * 64),
            lambda record: record['encrypted'][0].update(sha256=''),
            change_path,
            change_manifest,
        ):
            with self.subTest(change=change):
                bad = copy.deepcopy(receipt)
                change(bad)
                path.write_text(json.dumps(bad), encoding='utf-8')
                with self.assertRaises(ValueError):
                    ADAPTER.inspect_ios_backup(self.root, inputs, files, True)
        path.write_text('{"encrypted":[],"decrypted":[],"decrypted":[]}', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            ADAPTER.inspect_ios_backup(self.root, inputs, files, True)
        path.unlink()
        inputs.pop('info.json')
        with self.assertRaisesRegex(ValueError, 'receipt is required'):
            ADAPTER.inspect_ios_backup(self.root, inputs, files, True)

    def test_ambiguous_backup_and_live_sidecars_are_rejected(self):
        (self.root / 'Manifest.db-wal').write_bytes(b'uncommitted state')
        with self.assertRaises(ValueError):
            self.inspect()
        # Retain the sidecar; the second rejection must occur before opening a database.
        duplicate = self.root / 'second-backup'
        duplicate.mkdir()
        for name in ('Info.plist', 'Manifest.plist'):
            (duplicate / name).write_bytes((self.root / name).read_bytes())
        with self.assertRaisesRegex(ValueError, 'exactly one'):
            self.inspect()

    def test_duplicate_manifest_identity_and_ambiguous_blob_are_rejected(self):
        (self.root / self.present).write_bytes(b'ambiguous duplicate')
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.inspect()
        (self.root / self.present).unlink()
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('INSERT INTO Files VALUES(?,?,?,?,NULL)', (self.missing, 'HomeDomain', 'another', 1))
        with self.assertRaises(ValueError):
            self.inspect()

    def test_duplicate_plist_and_unknown_encryption_are_rejected(self):
        (self.root / 'Manifest.plist').write_bytes(b'<plist version="1.0"><dict><key>IsEncrypted</key><false/><key>IsEncrypted</key><true/></dict></plist>')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.inspect()
        self.write_plist('Manifest.plist', {})
        with self.assertRaisesRegex(ValueError, 'encryption'):
            self.inspect()

    def test_manifest_limit_fails_without_sampling(self):
        with contextlib.closing(sqlite3.connect(self.root / 'Manifest.db')) as connection, connection:
            connection.execute('DELETE FROM Files')
            connection.executemany('INSERT INTO Files VALUES(?,?,?,?,NULL)', [(f'{index:040x}', 'HomeDomain', f'path-{index}', 1) for index in range(4097)])
        with self.assertRaisesRegex(ValueError, 'no sampling'):
            self.inspect()
