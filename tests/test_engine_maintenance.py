import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


@unittest.skipUnless(sys.platform == "linux", "WSL maintenance requires Linux flock")
class EngineMaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tools = Path(__file__).resolve().parents[1] / "tools"
        with patch.object(sys, "path", [str(tools), *sys.path]):
            import guard_wsl_engine_maintenance
        cls.maintenance = guard_wsl_engine_maintenance

    def test_adb_version_uses_stable_channel(self):
        data = b'''<repository>
            <channel id="stable-id">stable</channel><channel id="dev-id">dev</channel>
            <remotePackage path="platform-tools"><revision><major>37</major><micro>4</micro></revision>
                <channelRef ref="dev-id"/></remotePackage>
            <remotePackage path="platform-tools"><revision><major>37</major><micro>3</micro></revision>
                <channelRef ref="stable-id"/></remotePackage>
        </repository>'''
        with patch.object(self.maintenance, "get", return_value=data):
            self.assertEqual(self.maintenance.platform_tools(), "37.0.3")

    def test_source_analyzer_and_packaged_worker_are_separate(self):
        source = Path(__file__).resolve().parents[1] / "modules/apk_signatures/analyze.py"
        self.assertEqual(self.maintenance.apk_signature_worker(), source)
        self.assertTrue(source.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "go.mod").touch()
            packaged = root / "maintenance/guard_wsl_engine_maintenance.py"
            with patch.object(self.maintenance, "__file__", str(packaged)):
                self.assertEqual(self.maintenance.apk_signature_worker(), packaged.with_name("apk-signatures.py"))

    def test_source_match_receipt_only_for_an_exact_comparison(self):
        from tools import check_mobile_catalog
        result = dict(status="MATCHES_REVIEW", changed=[], moved=[], index_matches=True,
                      checked_collections=3, sequence=123, checked_utc="2026-12-15T12:00:00Z",
                      collection_sha256="a"*64)
        for diff in ({}, {"changed": ["x"]}, {"moved": ["x"]}, {"index_matches": False},
                     {"status": "FILES_MATCH_ONLY"}, {"moved": None}):
            with self.subTest(diff=diff), patch.dict(sys.modules, check_mobile_catalog=check_mobile_catalog), \
                    patch.object(check_mobile_catalog, "compare", return_value={**result, **diff}):
                receipt = self.maintenance.compare_catalog()
                self.assertEqual(receipt["status"], "REVIEW_REQUIRED" if diff else "UP_TO_DATE")
                self.assertEqual(receipt["collection_sha256"], "a"*64)
                self.assertEqual(receipt["checked_utc"], result["checked_utc"])

    def test_expired_ioc_does_not_hide_verified_engine_versions(self):
        maint = self.maintenance
        official = {name: {"status": "CHECKED", "latest": "1.2.3"} for name in [*maint.RELEASE_ENGINES, "androidqf"]}
        engines = [
            {"id": "yara", "state": "FILES_VERIFIED", "release_version": "1.2.3"},
            {"id": "mvt", "state": "BLOCKED", "reason": "DATABASE_EXPIRED", "release_version": "1.2.3"},
            {"id": "yara-x", "state": "BLOCKED", "reason": "REVIEW_FILES", "release_version": "1.2.3"},
        ]
        maint.compare_installed_versions(official, {"status": "BLOCKED", "engines": engines})
        self.assertEqual(official["mvt"]["version_status"], "MATCHES_OFFICIAL")
        self.assertEqual(official["yara"]["version_status"], "MATCHES_OFFICIAL")
        self.assertEqual(official["yara-x"]["version_status"], "INSTALLED_VERSION_UNVERIFIED")
        self.assertNotIn("installed", official["yara-x"])

    def test_summary_separates_source_checks_from_installed_content(self):
        maint = self.maintenance
        for catalog in ("UP_TO_DATE", "REVIEW_REQUIRED", "SOURCE_UNAVAILABLE"):
            with self.subTest(catalog=catalog):
                official = {name: {"status": "CHECKED", "latest": "1.2.3"}
                            for name in maint.RELEASE_ENGINES}
                official.update(mvt={"status": "SOURCE_UNAVAILABLE"},
                                eset_rules={"status": "CHECKED", "latest": "a"*40},
                                talos_rules={"status": "SOURCE_UNAVAILABLE"})
                receipts = {
                    "profile_readiness": {"status": "PARTIAL", "engines": [
                        {"id": "yara", "state": "FILES_VERIFIED", "release_version": "1.2.2"}]},
                    "yara_engine": {"status": "UP_TO_DATE"},
                    "ioc_data": {"status": "UP_TO_DATE"},
                    "mobile_catalog": {"status": catalog},
                }
                report = maint.maintenance_report("2026-12-25T10:00:00Z", receipts, official)
                reviews = ["eset_rules", "yara"]
                missing = ["mvt", "talos_rules"]
                if catalog == "REVIEW_REQUIRED":
                    reviews.append("mobile_catalog")
                if catalog == "SOURCE_UNAVAILABLE":
                    missing.append("mobile_catalog")
                self.assertEqual(report["pending_review"], sorted(reviews))
                self.assertEqual(report["sources_unavailable"], sorted(missing))
                self.assertEqual(report["ioc_data"]["status"], "UP_TO_DATE")
                self.assertEqual(report["yara_engine"]["status"], "UP_TO_DATE")
                self.assertEqual(report["official_release_checks"]["yara"]["version_status"], "REVIEW_REQUIRED")

    def test_ioc_worker_refresh_is_separate_from_database_updates(self):
        maint = self.maintenance
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, cli = root / "profile.json", root / "guard-cli"
            config.write_text("{}", encoding="utf-8")
            with patch.object(maint, "run_update", return_value={"status": "UPDATED"}) as run:
                self.assertEqual(maint.refresh_ioc_worker(config, cli)["status"], "NOT_ENROLLED")
                run.assert_not_called()
                config.write_text('{"ioc":{"database":{"store_root":"fixture"}}}', encoding="utf-8")
                self.assertEqual(maint.refresh_ioc_worker(config, cli)["status"], "UPDATED")
                run.assert_called_once_with(cli, config, "refresh-ioc-worker", 70)

    def test_androidqf_compares_verified_partial_profile_with_release(self):
        maint = self.maintenance
        engines = [{"id": "androidqf-live", "state": "PARTIAL", "reason": "ANDROIDQF_READ_ONLY_METADATA",
                    "release_version": "1.8.3"}]
        for latest, want in (("v1.8.3", "MATCHES_OFFICIAL"), ("v1.9.0", "REVIEW_REQUIRED")):
            official = {name: {"status": "CHECKED", "latest": latest} for name in maint.RELEASE_ENGINES}
            maint.compare_installed_versions(official, {"engines": engines})
            self.assertEqual(official["androidqf"]["version_status"], want)

    def test_androidqf_restores_only_missing_pinned_file(self):
        maint = self.maintenance
        payload = b"synthetic AndroidQF release fixture"
        pin = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "components" / f"androidqf-{maint.ANDROIDQF_VERSION}" / "androidqf"
            target.parent.mkdir(mode=0o700, parents=True)
            config = root / "profile.json"
            config.write_text(json.dumps({"androidqf": str(target)}))
            cli = root / "guard-cli"
            with patch.object(maint, "ANDROIDQF_SHA256", pin), patch.object(maint, "ANDROIDQF_BYTES", len(payload)), \
                 patch.object(maint, "get", return_value=payload) as download, \
                 patch.object(maint, "check_profile", return_value={"status": "PARTIAL", "integrity_blocked": False}):
                self.assertEqual(maint.refresh_androidqf(root, config, cli)["status"], "UPDATED")
                self.assertEqual(maint.refresh_androidqf(root, config, cli)["status"], "UP_TO_DATE")
                self.assertEqual(target.read_bytes(), payload)
                self.assertEqual(target.stat().st_mode & 0o777, 0o500)
                target.chmod(0o700)
                target.write_bytes(b"unexpected binary")
                with self.assertRaises(ValueError):
                    maint.refresh_androidqf(root, config, cli)
                self.assertEqual(target.read_bytes(), b"unexpected binary")
                self.assertEqual(download.call_count, 1)

    def test_androidqf_release_redirects_and_bytes_are_pinned(self):
        maint = self.maintenance
        payload = b"synthetic deterministic bytes"
        allowed = "https://release-assets.githubusercontent.com/object?token=fixture"
        with patch.object(maint, "ANDROIDQF_SHA256", hashlib.sha256(payload).hexdigest()), \
             patch.object(maint, "ANDROIDQF_BYTES", len(payload)):
            redirect = HTTPError(maint.ANDROIDQF_URL, 302, "redirect", {"Location": allowed}, None)
            with patch.object(maint, "get", side_effect=(redirect, payload)) as download:
                self.assertEqual(maint.download_androidqf(), payload)
                self.assertEqual(download.call_args.args, (allowed, len(payload)))
            with patch.object(maint, "get", return_value=payload[:-1] + b"x"):
                with self.assertRaises(ValueError):
                    maint.download_androidqf()
            redirect = HTTPError(maint.ANDROIDQF_URL, 302, "redirect",
                                 {"Location": "https://release-assets.githubusercontent.com@other.invalid/object"}, None)
            with patch.object(maint, "get", side_effect=redirect) as download:
                with self.assertRaises(ValueError):
                    maint.download_androidqf()
                self.assertEqual(download.call_count, 1)

    @unittest.skipIf(getattr(os, "getuid", lambda: 0)() == 0, "requires unprivileged owner")
    def test_desktop_lock_records_deferral_and_requests_retry(self):
        maint = self.maintenance
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "profile.json"
            config.write_text("{}", encoding="utf-8")
            cli = root / "guard-cli"
            cli.write_bytes(b"this file must never execute")
            expected = hashlib.sha256(cli.read_bytes()).hexdigest()
            args = ["maintenance", "--profile", str(root), "--config", str(config),
                    "--cli", str(cli), "--cli-sha256", expected]
            official = {name: {"status": "SOURCE_UNAVAILABLE"} for name in [*maint.RELEASE_ENGINES, "androidqf"]}
            with maint.under_lock(root) as locked:
                self.assertTrue(locked)
                with patch.object(sys, "argv", args), patch.object(maint, "official_versions", return_value=official), \
                     patch.object(maint.subprocess, "run", side_effect=AssertionError("subprocess started while locked")), \
                     contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(maint.main(), os.EX_TEMPFAIL)
            receipt = json.loads((root / "engine-maintenance-last.json").read_text())
            self.assertEqual(receipt["profile_readiness"]["status"], "DEFERRED_DESKTOP_OPEN")
            self.assertEqual(config.read_text(encoding="utf-8"), "{}")

    def test_rule_revisions_are_not_engine_versions_or_trust_decisions(self):
        maint = self.maintenance
        rows = {name: {"status": "SOURCE_UNAVAILABLE"} for name in maint.RELEASE_ENGINES}
        rows.update(eset_rules={"status":"CHECKED", "latest":"a"*40},
                    novispy_rules={"status":"CHECKED", "latest":maint.RULE_BASELINES["novispy_rules"]},
                    yara_forge_rules={"status":"SOURCE_UNAVAILABLE"})
        maint.compare_installed_versions(rows, {})
        self.assertEqual(rows["eset_rules"]["version_status"], "REVIEW_REQUIRED")
        self.assertEqual(rows["novispy_rules"]["version_status"], "REFERENCE_UNCHANGED")
        self.assertEqual(rows["yara_forge_rules"]["version_status"], "SOURCE_UNAVAILABLE")


class PublicReleaseTests(unittest.TestCase):
    def test_asset_redirect_only_to_github_https(self):
        from tools.guard_channel import REPO, ReleaseRedirect, Request
        req = Request(f"https://api.github.com/repos/{REPO}/releases/assets/123")
        redirect = ReleaseRedirect().redirect_request
        allowed = "https://release-assets.githubusercontent.com/path?signature=test"
        self.assertEqual(redirect(req, None, 302, "", {}, allowed).full_url, allowed)
        for url in ("http://release-assets.githubusercontent.com/path",
                    "https://release-assets.githubusercontent.com.example.org/",
                    "https://example.org/"):
            with self.assertRaises(ValueError):
                redirect(req, None, 302, "", {}, url)
        with self.assertRaises(ValueError):
            redirect(Request(allowed), None, 302, "", {}, allowed)

    def test_public_download_does_not_send_credentials_and_is_bounded(self):
        from tools import guard_channel
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard_channel, "build_opener") as opener:
            dest = Path(tmp) / "asset"
            download = opener.return_value.open
            def response():
                stream = io.BytesIO(b"payload")
                stream.status = 200
                return stream
            download.side_effect = lambda *args, **kwargs: response()
            guard_channel.github("releases/assets/34", dest, 7)
            req = download.call_args.args[0]
            self.assertFalse(req.has_header("Authorization"))
            self.assertEqual(req.full_url, "https://api.github.com/repos/earendel-dev/guard/releases/assets/34")
            self.assertEqual(dest.read_bytes(), b"payload")
            with self.assertRaises(FileExistsError):
                guard_channel.github("releases/assets/34", dest, 7)
            with self.assertRaises(ValueError):
                guard_channel.github("releases/assets/35", dest.with_name("large"), 6)
            with self.assertRaises(ValueError):
                guard_channel.github("releases/assets/../x", dest, 7)
