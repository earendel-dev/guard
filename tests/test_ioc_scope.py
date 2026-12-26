"""Verify evidence boundaries, indicator validity and original-byte hash semantics."""
import datetime
import hashlib
import unittest
from test_ioc import IOC


class IOCScopeTests(unittest.TestCase):
    """Use reserved synthetic values; never exercise real infrastructure."""

    def run_indicator(self, pattern, artifacts, **options):
        """Build one minimal synthetic indicator request."""
        indicator={'type':'indicator','id':'synthetic','pattern':pattern}
        indicator.update(options.pop('indicator',{}))
        return IOC.analyze({'schema':1,'bundle':{'objects':[indicator]},'artifacts':artifacts,**options})

    def test_url_and_package_boundaries(self):
        """A malicious suffix cannot turn a different URL/package into an exact match."""
        result=self.run_indicator("[url:value = 'https://spy.example']",{'log':'https://spy.example.evil.invalid'})
        self.assertEqual(result['findings'],[])
        result=self.run_indicator("[android-app:package_name = 'com.spy']",{'packages':'package:com.spyware'})
        self.assertEqual(result['findings'],[])
        result=self.run_indicator("[android-app:package_name = 'com.spy']",{'packages':'package:/data/app/com.spy-1/base.apk=com.spy installer=com.store uid:10001'})
        self.assertEqual(len(result['findings']),1)
        self.assertEqual(result['package_matches'], {result['findings'][0]['id']: 'com.spy'})

    def test_package_requires_installed_identity(self):
        """References in paths, installer fields and other artifacts remain unclassified."""
        pattern = "[android-app:package_name = 'com.spy']"
        unrelated = 'package:/data/app/com.spy-1/base.apk=com.reader installer=com.spy uid:10001'
        result = self.run_indicator(pattern, {'packages': unrelated, 'permissions': 'package:com.spy'})
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertEqual(result['findings'], [])
        self.assertEqual(result['package_matches'], {})
        result = self.run_indicator(pattern, {'permissions': 'package:com.spy'})
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertEqual(result['unassessed_patterns'], 1)
        self.assertEqual(result['findings'], [])
        result = self.run_indicator(pattern, {'packages': 'package:android\nunknown listing row\npackage:com.spy'})
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertEqual(result['unassessed_patterns'], 1)
        self.assertEqual([f['artifact'] for f in result['findings']], ['packages.txt'])
        result = self.run_indicator(pattern, {'packages': 'package:android\npackage:com.spy'})
        self.assertEqual(result['status'], 'COMPLETED')

    def test_mvt_android_identity_patterns(self):
        """Use typed metadata and keep absent or malformed inputs partial."""
        for pattern, field, good, other in [
            ("[app:id='com.example.Reader']", "packages", "package:com.example.Reader",
             "package:com.example.ReaderPlus installer=com.example.Reader"),
            ("[android-property:name='sys.example.key']", "properties", "[sys.example.key]: [yes]",
             "[sys.example.key2]: [sys.example.key]"),
        ]:
            with self.subTest(pattern=pattern):
                result = self.run_indicator(pattern, {field: good})
                self.assertEqual(result["status"], "COMPLETED")
                self.assertEqual([f["artifact"] for f in result["findings"]], [field + ".txt"])
                self.assertEqual(list(result["package_matches"].values()),
                                 ["com.example.Reader"] if field == "packages" else [])
                result = self.run_indicator(pattern, {field: other, "log": good})
                self.assertEqual(result["status"], "COMPLETED")
                self.assertEqual(result["findings"], [])
                for fields in [{"log": good}, {field: ""}, {field: "invalid row"}]:
                    result = self.run_indicator(pattern, fields)
                    self.assertEqual(result["unassessed_patterns"], 1)
                    self.assertEqual(result["findings"], [])
                partial = self.run_indicator(pattern, {field: good + "\ninvalid row"})
                self.assertEqual(partial["status"], "PARTIAL")
                self.assertEqual(len(partial["findings"]), 1)

    def test_boot_history_and_service_property_names(self):
        pattern = "[android-property:name='init.svc.test@1.0-service']"
        first = "[persist.sys.boot.reason.history]: [reboot,userrequested,1234567890"
        last = "reboot,userrequested,1234567889]"
        service = "[init.svc.test@1.0-service]: [running]"
        good = "\r\n".join([first, last, service])
        result = self.run_indicator(pattern, {"properties": good})
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(len(result["findings"]), 1)
        for text in [first, first + "\n" + service, service + "\n" + service,
                     first + "\ninvalid]", first + "\n" + "reboot,ok,123\n" * 16 + last]:
            self.assertEqual(self.run_indicator(pattern, {"properties": text})["status"], "PARTIAL")

    def test_no_complete_hash_or_network_claim_on_missing_inputs(self):
        digest = "aa" * 32
        result = self.run_indicator("[file:hashes.sha256='" + digest + "']", {"log": "text"},
                                    file_hashes={"a.apk": digest})
        self.assertEqual(result["unassessed_patterns"], 1)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(self.run_indicator("[domain-name:value='a.example']", {"log": "  "})["status"], "PARTIAL")

    def test_numeric_host_in_domain_field(self):
        pattern = "[domain-name:value='192.0.2.4']"
        found = self.run_indicator(pattern, {'log': 'https://192.0.2.4:443/'})
        self.assertEqual(found['pattern_coverage']['domain-name:value']['supported'], 1)
        self.assertIn('IPv4 address listed as a domain', found['findings'][0]['title'])
        for text in ['192.0.2.40', '192.0.2.4.example', 'https://safe.example/192.0.2.4',
                     '192.0.2.4/24', 'https://192.0.2.4@safe.example/']:
            self.assertFalse(self.run_indicator(pattern, {'log': text})['findings'])
        for value in ['192.0.2.04', '192.0.2.400', '192.0.2.4/24']:
            self.assertEqual(self.run_indicator(f"[domain-name:value='{value}']", {})['unsupported_patterns'], 1)

    def test_ipv4_literals_only(self):
        pattern = "[ipv4-addr:value='192.0.2.4']"
        for text in ["address 192.0.2.4:443", "https://192.0.2.4:443/path", "192.0.2.4"]:
            self.assertEqual(len(self.run_indicator(pattern, {"log": text})["findings"]), 1)
        for text in ["192.0.2.40", "192.0.2.4.example", "192.0.2.4/24", "file/192.0.2.4",
                     "https://192.0.2.4@safe.example/", "https://safe.example/page?ip=192.0.2.4",
                     "https://safe.example/192.0.2.4", "::ffff:192.0.2.4", "192.0.2.04"]:
            with self.subTest(text=text):
                self.assertEqual(self.run_indicator(pattern, {"log": text})["findings"], [])
        for value in ["192.0.2.256", "192.0.2.04", "192.0.2", "192.0.2.4/24", "192.0.2.٤"]:
            result = self.run_indicator(f"[ipv4-addr:value='{value}']", {"log": value})
            self.assertEqual(result["unsupported_patterns"], 1)
            self.assertEqual(result["findings"], [])
        self.assertEqual(self.run_indicator(pattern, {})["unassessed_patterns"], 1)

    def test_domain_requires_a_whole_name(self):
        """Different hosts, paths, URL credentials and email addresses are negative fixtures."""
        pattern = "[domain-name:value = 'spy.example']"
        for text in ['sub.spy.example.invalid', '_spy.example', 'üspy.example',
                     'person@spy.example', '/private/spy.example',
                     'https://safe.example/spy.example?q=spy.example',
                     'https://spy.example@safe.example/',
                     'ftp://safe.example/?domain=spy.example']:
            with self.subTest(text=text):
                self.assertEqual(self.run_indicator(pattern, {'log': text})['findings'], [])
        for text in ['server SPY.Example.', 'HTTPS://Spy.Example:443/evidence']:
            with self.subTest(text=text):
                self.assertEqual(len(self.run_indicator(pattern, {'log': text})['findings']), 1)
        self.assertEqual(self.run_indicator(pattern, {'packages': 'package:spy.example'})['unassessed_patterns'], 1)

    def test_invalid_indicator_and_duplicate_result(self):
        """Reject invalid ports and keep stable distinct citations for repeated records."""
        invalid = self.run_indicator("[url:value = 'https://spy.example:bad/']", {'log': 'https://spy.example:bad/'})
        self.assertEqual(invalid['unsupported_patterns'], 1)
        self.assertEqual(invalid['findings'], [])
        domain = {'type': 'indicator', 'id': 'same', 'pattern': "[domain-name:value = 'spy.example']"}
        other = dict(domain, pattern="[domain-name:value = 'other.example']")
        result = IOC.analyze({'schema': 1, 'bundle': {'objects': [domain, domain, other]},
                              'artifacts': {'log': 'spy.example other.example'}})
        self.assertEqual(len(result['findings']), 2)
        self.assertEqual(len({finding['id'] for finding in result['findings']}), 2)

    def test_original_binary_hash(self):
        """Matching uses Core's original-byte digest, not lossy JSON text re-encoding."""
        original=hashlib.sha256(b'\xff\x00original').hexdigest()
        pattern="[file:hashes.'SHA-256' = '"+original+"']"
        result=self.run_indicator(pattern,{'log':'replacement decoded text'},artifact_hashes={'log':original})
        self.assertEqual(len(result['findings']),1)
        result=self.run_indicator(pattern,{'log':'replacement decoded text'})
        self.assertEqual(result['status'],'PARTIAL')
        self.assertEqual(result['unassessed_patterns'], 1)

    def test_indicator_validity(self):
        """Revoked, expired and not-yet-valid indicators are explicitly counted as inactive."""
        pattern="[domain-name:value = 'spy.example']"
        for indicator in [{'revoked':True},{'valid_until':'2020-01-01T00:00:00Z'},{'valid_from':'2100-01-01T00:00:00Z'}]:
            result=self.run_indicator(pattern,{'log':'spy.example'},indicator=indicator,now='2026-11-27T00:00:00Z')
            self.assertEqual(result['findings'],[])
            self.assertEqual(result['inactive_indicators'],1)
            self.assertEqual(result['status'], 'PARTIAL')
        invalid = self.run_indicator(pattern, {'log': 'spy.example'}, indicator={'valid_from': False})
        self.assertEqual(invalid['unsupported_patterns'], 1)
        self.assertEqual(invalid['findings'], [])

    def test_distinct_artifact_citations(self):
        """One IOC in two artifacts produces distinct finding identities with both citations."""
        result=self.run_indicator("[domain-name:value = 'spy.example']",{'one':'spy.example','two':'spy.example'})
        self.assertEqual(len({f['id'] for f in result['findings']}),2)

    def test_binary_digest_citations(self):
        digest = hashlib.sha256(b"synthetic APK bytes").hexdigest()
        result = self.run_indicator("[file:hashes.'SHA-256' = '" + digest + "']", {}, file_hashes={"apk.0001.apk": digest})
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertEqual(result['artifact_count'], 1)
        self.assertEqual([f['artifact'] for f in result['findings']], ['apk.0001.apk'])
        for files in ({"../escape": digest}, {"apk.0001.apk": "bad"}, {"log.txt": digest}):
            with self.assertRaises(ValueError):
                self.run_indicator("[file:hashes.'SHA-256' = '" + digest + "']", {'log': 'text'}, file_hashes=files)

    def test_process_column_and_partial_snapshot(self):
        """Unexpected headers cannot supply names. Broken rows retain valid siblings."""
        pattern = "[process:name = 'fixture']"
        header = "USER PID PPID NAME\n"
        row = "system 20 1 fixture\n"
        valid = self.run_indicator(pattern, {'processes': header + row})
        self.assertEqual(valid["status"], "COMPLETED")
        self.assertEqual([f["artifact"] for f in valid["findings"]], ["processes.txt"])
        for malformed in ("", row, header, "NAME PID PPID USER\n" + row, header + "user -2 1 fixture"):
            result = self.run_indicator(pattern, {'processes': malformed, 'logcat': header + row})
            self.assertEqual((result["findings"], result["unassessed_patterns"]), ([], 1))
        for broken in (row, 'other 0 1 fixture', 'other 1 2 bad name', 'x 3 ３ fixture'):
            result = self.run_indicator(pattern, {'processes': header + row + broken})
            self.assertEqual((len(result["findings"]), result["unassessed_patterns"]), (1, 1))
        for other in ('fixture 31 1 Fixture', 'fixture 31 1 fixture.bin'):
            self.assertFalse(self.run_indicator(pattern, {'processes': header + other})['findings'])

    def test_bracketed_process_label_is_one_name(self):
        pattern = "[process:name = 'fixture']"
        for header, prefix in (('USER PID PPID NAME', 'system 7 1 '),
                               ('USER PID PPID VSZ RSS WCHAN ADDR S NAME', 'root 7 1 0 0 x 0 S ')):
            for label, missing in (('[worker/queue-1 fixture]', 0), ('[worker fixture', 1),
                                   ('[a] fixture', 1), ('other fixture', 1),
                                   ('[a fixture] extra', 1), ('[a\tfixture]', 1),
                                   ('[a ' + 'x' * 256 + ']', 1)):
                result = self.run_indicator(pattern, {'processes': header + '\n' + prefix + label})
                self.assertEqual((result['unassessed_patterns'], result['findings']), (missing, []))

    def test_apk_paths_are_partial_context_only(self):
        path = '/system/priv-app/Example/Example.apk'
        listing = f'package:{path}=org.example.app installer=null uid:1234'
        for kind, value in (('file:name', 'Example.apk'), ('file:path', path)):
            pattern = f"[{kind} = '{value}']"
            result = self.run_indicator(pattern, {'packages': listing, 'logcat': path})
            self.assertEqual([f['artifact'] for f in result['findings']], ['logcat.txt', 'packages.txt'])
            self.assertEqual(result['package_matches'], {})
            self.assertEqual(result['unassessed_patterns'], 1)
            self.assertIn('Package path', result['findings'][1]['title'])
            self.assertEqual(result['package_file_matches'], {result['findings'][1]['id']: kind})
            for malformed in (f'package:org.example.app installer={path}', f'package:{path}=???',
                              f'package:/../{path}=org.app', f'package:{path}.tmp=org.app',
                              f'package:{path}/base.apk=org.app', f'{path}=org.app'):
                self.assertFalse(self.run_indicator(pattern, {'packages': malformed})['findings'])

    def test_base_name_with_android_encoded_parent_directories(self):
        listing = 'package:/data/app/~~Q-==/org.app-Y=+/base.apk=org.app'
        result = self.run_indicator("[file:name = 'base.apk']", {'packages': listing})
        self.assertEqual(list(result['package_file_matches'].values()), ['file:name'])
        identity = self.run_indicator("[app:id = 'org.app']", {'packages': listing})
        self.assertEqual(identity['package_file_matches'], {})
        self.assertEqual(list(identity['package_matches'].values()), ['org.app'])

    def test_android_package_detail_path_is_an_observation(self):
        pattern = "[file:path = '/data/user/0/org.example']"
        for field in ('codePath', 'dataDir', 'deviceProtectedDataDir'):
            result = self.run_indicator(pattern, {'permissions': f'    {field}=/data/user/0/org.example'})
            self.assertEqual(result['findings'][0]['artifact'], 'permissions.txt')
            self.assertEqual(list(result['package_file_matches'].values()), ['file:path'])
            self.assertEqual((result['status'], result['unassessed_patterns']), ('PARTIAL', 1))
        for line in ('other=/data/user/0/org.example', 'dataDir=/data/user/0/org.example debug=true',
                     'prefix dataDir=/data/user/0/org.example', 'dataDir=/data/user/0/../0/org.example'):
            self.assertFalse(self.run_indicator(pattern, {'permissions': line})['findings'])

    def test_typed_log_fields_are_restricted_to_the_right_kind(self):
        for kind, value, token in (
            ('email-addr:value', 'sample@demo.example', 'from=<sample@DEMO.EXAMPLE>'),
            ('email-addr:value', 'sample@demo.example', 'recipient="sample@demo.example"'),
            ('file:name', 'test.bin', 'file=/fixture/test.bin'),
            ('file:path', '/fixture/item', 'path="/fixture/item"'),
            ('configuration-profile:id', '00000000-abcd-1234-5678-000000000000', 'profile_id=00000000-ABCD-1234-5678-000000000000'),
            ('app:id', 'org.example-test', 'bundle_id=org.example-test'),
        ):
            pattern = f"[{kind} = '{value}']"
            result = self.run_indicator(pattern, {'logcat': token, 'logcat-crash': token})
            self.assertEqual(len(result['findings']), 2)
            self.assertEqual(result['unassessed_patterns'], 1)
            for invalid in ('x=' + token, 'https://example.test/?' + token, token + '.more',
                            ('filename=' if kind == 'email-addr:value' else 'email=') + value):
                self.assertFalse(self.run_indicator(pattern, {'logcat': invalid})['findings'])

    def test_log_references_are_never_inventory(self):
        """Only standalone references in opted-in log inputs are contextual observations."""
        for kind, value, token in (('file:name', 'test.bin', '/test/test.bin'),
                                    ('file:path', '/test/folder/', '/test/folder/'),
                                    ('file:path', '/test/test.bin', '"/test/test.bin"'),
                                    ('email-addr:value', 'user@test.example', 'user@TEST.EXAMPLE')):
            pattern = f"[{kind} = '{value}']"
            result = self.run_indicator(pattern, {'logcat': token, 'logcat-crash': token})
            self.assertEqual([f['artifact'] for f in result['findings']], ['logcat.txt', 'logcat-crash.txt'])
            self.assertEqual(result['status'], 'PARTIAL')
            self.assertEqual(result['unassessed_patterns'], 1)
            for other in ('', 'x=' + token, token + '.other', 'https://test.example/' + token,
                          '/test/../test.bin', 'User@test.example', 'test.bin?x'):
                result = self.run_indicator(pattern, {'logcat': other, 'properties': token})
                self.assertEqual((result['findings'], result['unassessed_patterns']), ([], 1))
        for pattern in ("[file:path = '/a/../b']", "[file:name = '../b']", "[email-addr:value = 'a..b@test.example']"):
            self.assertEqual(self.run_indicator(pattern, {})['unsupported_patterns'], 1)

    def test_legacy_signer_scope(self):
        pattern = "[app:cert.sha1 = '" + 'ef'*20 + "']"
        signer = dict(artifact='one.apk', sha256='ab'*32, sha1='ef'*20)
        old = dict(artifact='two.apk', sha256='bc'*32)
        opts = dict(file_hashes={'one.apk': 'ab'*32, 'two.apk': 'cd'*32},
                    apk_signers=[signer, old], apk_signers_complete=True)
        result = self.run_indicator(pattern, {}, **opts)
        self.assertEqual(result['unassessed_patterns'], 1)
        self.assertEqual(len(result['findings']), 1)
        self.assertIn('Legacy SHA-1', result['findings'][0]['title'])
        old['sha1'] = 'ab'*16
        with self.assertRaises(ValueError):
            self.run_indicator(pattern, {}, **opts)

    def test_bound_certificate_indicators(self):
        for kind, value in [('app:cert.sha256', 'ab'*32), ('app:cert.sha1', 'ef'*20), ('app:cert.md5', 'cd'*16)]:
            pattern = f"[{kind} = '{value.upper()}']"
            row = dict(artifact='original.apk', sha256='ab'*32, sha1='ef'*20, md5='cd'*16)
            options = dict(file_hashes={'original.apk': 'ef'*32}, apk_signers=[row])
            found = self.run_indicator(pattern, {}, apk_signers_complete=True, **options)
            self.assertEqual(found['status'], 'COMPLETED')
            self.assertEqual([f['artifact'] for f in found['findings']], ['original.apk'])
            self.assertEqual(list(found['certificate_matches'].values()), [value])
            self.assertEqual(found['pattern_coverage'][kind], {'supported': 1, 'incomplete': 0})
            self.assertEqual(self.run_indicator(pattern, {}, **options)['status'], 'PARTIAL')
            missing = self.run_indicator(pattern, {'logcat': value}, file_hashes={'original.apk':'ab'*32})
            self.assertEqual((missing['findings'], missing['unassessed_patterns']), ([], 1))
            with self.assertRaises(ValueError):
                self.run_indicator(pattern, {}, apk_signers=[row])
        self.assertEqual(self.run_indicator("[app:certXsha256 = '" + 'a'*64 + "']", {})['unsupported_patterns'], 1)

    def test_profile_and_bundle_log_references_remain_context_only(self):
        for kind, value in [('configuration-profile:id', '12345678-1111-2222-3333-444444444444'),
                            ('app:id', 'com.example.test-bundle')]:
            pat = f"[{kind} = '{value}']"
            result = self.run_indicator(pat, {'logcat': value})
            self.assertEqual(result['unassessed_patterns'], 1)
            self.assertEqual(result['findings'][0]['artifact'], 'logcat.txt')
            self.assertEqual(result['package_matches'], {})
            self.assertFalse(self.run_indicator(pat, {'logcat':value+'abc'})['findings'])

    def test_reference_inventory_uses_only_explicit_paths(self):
        for key, text in [
            ('apk-inventory', '{"files":[{"source":"/app/test.apk"},{"parent":"a","source":"/app/other.apk"}]}'),
            ('aqf-files-00', '[{"path":"/app/test.apk","other":"/app/other.apk"}]'),
            ('aqf-files-01', '{"path":"/app/test.apk"}\n{"path":"/app/../other.apk"}')]:
            opts = {'mode': 'android-references'}
            row = self.run_indicator("[file:name = 'test.apk']", {key: text}, **opts)
            self.assertEqual((row['reference_paths'], row['unassessed_patterns'], len(row['findings'])), (1, 1, 1))
            self.assertEqual(row['findings'][0]['artifact'], key+'.txt')
            for pattern in ("[file:name = 'other.apk']", "[domain-name:value = 'test.apk']"):
                self.assertFalse(self.run_indicator(pattern, {key: text}, **opts)['findings'])
        with self.assertRaises(ValueError):
            self.run_indicator("[file:name = 'test.apk']", {'aqf-files-00':'[{"path":"/test.apk","path":"/other.apk"}]'}, mode='android-references')

    def test_reference_log_fields_do_not_double_count_or_grant_coverage(self):
        for typ, key, value in [('app:id', 'bundle_id', 'org.example-app'),
                                ('email-addr:value', 'recipient', 'a@demo.example'),
                                ('configuration-profile:id','profile_id','00000000-abcd-1234-5678-000000000000')]:
            def match(text, name='guard-log-logcat'):
                return self.run_indicator(f"[{typ} = '{value}']", {name:text}, mode='android-references')
            log='{"'+key+'":"'+value+'"}'
            row=match(log)
            self.assertEqual((row['unassessed_patterns'],len(row['findings'])), (1,1))
            self.assertFalse(match(log.replace(key,'unknown'))['findings'])
            self.assertFalse(match(log+'\n'+value)['findings'])
            self.assertTrue(match(value,'aqf-log-00')['findings'])
            self.assertFalse(match(log[:-1]+',"'+key+'":"x"}')['findings'])

    def test_androidqf_full_process_header(self):
        text = 'USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 33 1 25 9 0 0 S fixture'
        result = self.run_indicator("[process:name = 'fixture']", {'processes':text})
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertEqual(result['findings'][0]['artifact'], 'processes.txt')
