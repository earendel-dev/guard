import datetime
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from tools import publisher_policy as policy


class AdmissionTests(unittest.TestCase):
    def test_yara_patch_uses_verified_commit_and_matching_source_version(self):
        yara = Mock(VERSION="4.6.0")
        yara.fetch_source.return_value = "a" * 40
        yara.run.return_value = "AC_INIT([yara], [4.6.1], [test@example.invalid])"
        other = SimpleNamespace(VERSION="1.0.0")
        maint = SimpleNamespace(yara=yara, mvt=other, clamav=other, apk=other,
                                adb=other, yarax=other, ANDROIDQF_VERSION="1.0.0")
        observed = {name: {"status": "SOURCE_UNAVAILABLE"}
                    for name in ("mvt", "clamav", "apk_cryptography", "adb", "yara-x", "androidqf")}
        observed["yara"] = {"status": "CHECKED", "latest": "v4.6.1"}
        row = policy.engine_decisions(maint, observed)["yara"]
        self.assertEqual(row["status"], "APPROVED_FOR_COMPATIBILITY_TEST")
        self.assertEqual(row["commit"], "a" * 40)
        self.assertEqual(yara.fetch_source.call_args.kwargs, {"version": "4.6.1", "checkout": False})
        self.assertEqual(yara.run.call_args.args[0][-1], row["commit"] + ":configure.ac")

        yara.run.return_value = "AC_INIT([yara], [4.6.0])"
        self.assertEqual(policy.engine_decisions(maint, observed)["yara"]["status"],
                         "SIGNATURE_OR_SOURCE_FAILED")
        yara.fetch_source.side_effect = ValueError("unverified commit")
        self.assertEqual(policy.engine_decisions(maint, observed)["yara"]["status"],
                         "SIGNATURE_OR_SOURCE_FAILED")

    def test_unavailable_rules_do_not_count_as_new_revisions(self):
        baselines = {"same": "1", "changed": "1", "offline": "1", "missing": "1"}
        observed = {"same": {"status": "CHECKED", "latest": "1"},
                    "changed": {"status": "CHECKED", "latest": "2"},
                    "offline": {"status": "SOURCE_UNAVAILABLE"}}
        self.assertEqual(policy.rule_changes(baselines, observed),
                         {"rules_changed": ["changed"], "rules_unavailable": ["offline", "missing"]})

    def test_only_active_hash_additions(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        item = {"type":"indicator","id":"indicator--01234567-1234-1234-1234-012345678901",
                "pattern":"[file:hashes.sha256 = '"+"ab"*32+"']",
                "valid_from":now.isoformat(),"modified":now.isoformat()}
        orig = {"type":"bundle","objects":[{"id":"a","name":"preserved"}]}
        def check(record):
            return policy.additive_hashes(orig,{"type":"bundle","objects":[*orig["objects"],record]},now)
        self.assertTrue(check(item))
        for changes in [dict(revoked=True),dict(pattern="[domain-name:value = 'example.test']"),
                        dict(id="a"),dict(valid_until=now.isoformat()),
                        dict(modified=(now+datetime.timedelta(hours=1)).isoformat())]:
            self.assertFalse(check({**item,**changes}))
        self.assertFalse(policy.additive_hashes(orig,{"type":"bundle","objects":[{"id":"a"},item]},now))
