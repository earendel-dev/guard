"""Targeted AOSP key-rotation proof tests using the locked crypto library."""
import hashlib
import io
import os
import pathlib
import unittest

from modules.apk_signatures import analyze


class APKSignatureLineageTests(unittest.TestCase):
    def test_rotation_requires_the_ancestor_signature_and_terminal_signer(self):
        root = os.environ.get("GUARD_TEST_APKSIG_FIXTURES")
        if not root:
            if os.environ.get("GUARD_REQUIRE_APKSIG") == "1":
                self.fail("pinned AOSP APK vectors are required")
            self.skipTest("pinned AOSP APK vectors and crypto runtime required")
        apk = (pathlib.Path(root) / "golden-aligned-v2v3-lineage-out.apk").read_bytes()
        self.assertEqual(hashlib.sha256(apk).hexdigest(),
                         "7a0a34ab0c891245d5fc195490962d89301290ab3bbb7e542369b3cde4521f40")
        cd, _ = analyze.zip_bounds(apk)
        _, blocks = analyze.signing_block(io.BytesIO(apk), cd)
        wrapper = analyze.Cursor(blocks[analyze.V3])
        sequence = analyze.Cursor(wrapper.field(4 << 20))
        block = analyze.Cursor(sequence.field(512 << 10))
        signer = analyze.Cursor(block.field(384 << 10))
        signer.field(4 << 10)  # Content digests.
        certs = analyze.Cursor(signer.field(256 << 10))
        terminal_der = bytes(certs.field(32 << 10))
        signer.take(8)  # Signed SDK range.
        attributes = analyze.Cursor(signer.field(256 << 10))
        rotation = analyze.Cursor(attributes.field(192 << 10))
        self.assertEqual(rotation.number(), analyze.PROOF_OF_ROTATION)
        proof = bytes(rotation.data[rotation.offset:])
        actual = analyze.verify_lineage(proof, terminal_der)
        self.assertEqual([node["certificate_sha256"] for node in actual], [
            "fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8",
            "681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d",
        ])
        damaged = bytearray(proof)
        damaged[-1] ^= 1
        with self.assertRaisesRegex(analyze.InvalidAPK, "SIGNING_LINEAGE_SIGNATURE_MISMATCH"):
            analyze.verify_lineage(damaged, terminal_der)
        with self.assertRaisesRegex(analyze.InvalidAPK, "SIGNING_LINEAGE_TERMINAL_CERTIFICATE_MISMATCH"):
            analyze.verify_lineage(proof, b"an unrelated certificate")

    def test_verity_signer_and_changed_content(self):
        root = os.environ.get("GUARD_TEST_APKSIG_FIXTURES")
        if not root:
            self.skipTest("needs AOSP vectors")
        apk = (pathlib.Path(root) / "golden-rsa-verity-out.apk").read_bytes()
        self.assertEqual(hashlib.sha256(apk).hexdigest(),
                         "eb11cff7612213b97ec2a98ca1010adcc1470af20c268c66390f7cd6a585388e")
        row = analyze.analyze_apk(io.BytesIO(apk), len(apk))
        self.assertEqual(row[0], 'VERIFIED')
        self.assertIn(0x421, row[3][0]['algorithms'])
        altered = bytearray(apk)
        altered[80] ^= 1
        self.assertEqual(analyze.analyze_apk(io.BytesIO(altered), len(apk))[0], 'INVALID')
        with self.assertRaises(analyze.InvalidAPK):
            analyze.apk_verity_digest(io.BytesIO(apk), len(apk), 1, 4096, 8192)

    def test_missing_v2_declaration_requires_main_section(self):
        import zipfile
        for header, reason in ((b"X-Android-APK-Signed: 2, 3\r\n", "JAR_DECLARES_V2_BLOCK_MISSING"),
                               (b"\r\nName: sub\r\nX-Android-APK-Signed: 2\r\n", "V2_BLOCK_NOT_PRESENT"),
                               (b"X-Android-APK-Signed: 12\r\n", "V2_BLOCK_NOT_PRESENT")):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as out:
                out.writestr('META-INF/CERT.SF', b"Signature-Version: 1.0\r\n" + header)
            self.assertEqual(analyze.analyze_apk(stream, len(stream.getvalue()))[:2], ('NOT_PRESENT', reason))
