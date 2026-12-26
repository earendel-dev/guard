"""Check bounded binary manifest parsing with inert, independently encoded inputs."""
import io
import struct
import unittest
import warnings
import zipfile

from modules.apk_signatures import analyze as apk


NO_STRING = 0xFFFFFFFF


def chunk(kind, header, body):
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<HHI", kind, len(header) + 8, len(header) + 8 + len(body)) + header + body


def element(name, attrs=(), *, namespace=NO_STRING, children=b""):
    node_header = struct.pack("<II", 1, NO_STRING)
    location = struct.pack("<II", namespace, name)
    start = chunk(0x102, node_header, location + struct.pack("<6H", 20, 20, len(attrs), 0, 0, 0) +
                  b"".join(struct.pack("<IIIHBBI", *attr) for attr in attrs))
    return start + children + chunk(0x103, node_header, location)


def sdk_attribute(name, value, kind=0x10, namespace=5):
    return namespace, name, NO_STRING, 8, 0, kind, value


def document(*, utf8=True, duplicate_attr=False, version_id=0x0101021B,
             version_type=0x10, second_root=False, children=b"",
             sdk_ids=(0x0101020C, 0x01010270, 0x01010271)):
    strings = ("manifest", "package", "com.example.fixture", "split", "config.test",
               "http://schemas.android.com/apk/res/android", "versionCode", "versionCodeMajor",
               "uses-sdk", "minSdkVersion", "targetSdkVersion", "maxSdkVersion", "Preview", "application")
    offsets = []
    data = bytearray()
    for value in strings:
        offsets.append(len(data))
        if utf8:
            data += bytes((len(value), len(value))) + value.encode("ascii") + b"\0"
        else:
            data += struct.pack("<H", len(value)) + value.encode("utf-16-le") + b"\0\0"
    flags = 0x100 if utf8 else 0
    pool_header = struct.pack("<IIIII", len(strings), 0, flags, 28 + 4 * len(strings), 0)
    pool = chunk(1, pool_header, struct.pack(f"<{len(offsets)}I", *offsets) + data)
    resources = chunk(0x180, b"", struct.pack("<12I", 0, 0, 0, 0, 0, 0, version_id, 0x01010576, 0, *sdk_ids))
    attrs = [
        (NO_STRING, 1, 2, 8, 0, 3, 2),
        (NO_STRING, 3, 4, 8, 0, 3, 4),
        (5, 6, NO_STRING, 8, 0, version_type, 17),
        (5, 7, NO_STRING, 8, 0, 0x11, 3),
    ]
    if duplicate_attr:
        attrs.append(attrs[0])
    root = element(0, attrs, children=children)
    return chunk(3, b"", pool + resources + root * (2 if second_root else 1))


def archive(*members):
    stream = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as output:
        warnings.simplefilter("ignore", UserWarning)
        for name, data in members:
            output.writestr(name, data)
    return stream.getvalue()


class APKManifestTests(unittest.TestCase):
    def test_binary_root_literals_in_both_encodings(self):
        expected = {"package": "com.example.fixture", "split": "config.test",
                    "version_code": 17, "version_code_major": 3,
                    "sdk": {"status": "NOT_PRESENT", "reason": "USES_SDK_NOT_PRESENT"}}
        for utf8 in (True, False):
            with self.subTest(utf8=utf8):
                self.assertEqual(apk.manifest_root(document(utf8=utf8)), expected)
        expected.pop("version_code")
        expected["version_unresolved"] = True
        self.assertEqual(apk.manifest_root(document(version_type=1)), expected)

    def test_uses_sdk_reads_exact_literals_under_the_root(self):
        declaration = element(8, (sdk_attribute(9, 21), sdk_attribute(10, 33, 0x11), sdk_attribute(11, 36)))
        for utf8 in (True, False):
            with self.subTest(utf8=utf8):
                result = apk.manifest_root(document(utf8=utf8, children=declaration))
                self.assertEqual(result["sdk"], {"status": "READ", "reason": "USES_SDK_LITERALS_READ",
                                                 "min_sdk": 21, "target_sdk": 33, "max_sdk": 36})
        nested = apk.manifest_root(document(children=element(13, children=declaration)))
        self.assertEqual(nested["sdk"]["status"], "NOT_PRESENT")
        empty = apk.manifest_root(document(children=element(8)))
        self.assertEqual(empty["sdk"], {"status": "READ", "reason": "USES_SDK_LITERALS_READ"})

    def test_uses_sdk_reports_unresolved_fields_alongside_literals(self):
        declaration = element(8, (sdk_attribute(9, 12, 3), sdk_attribute(10, 34), sdk_attribute(11, 0x7F010001, 1)))
        result = apk.manifest_root(document(children=declaration))
        self.assertEqual(result["sdk"], {"status": "PARTIAL", "reason": "USES_SDK_FIELDS_UNRESOLVED",
                                         "target_sdk": 34, "unresolved_fields": ["max_sdk", "min_sdk"]})

    def test_ambiguous_uses_sdk_keeps_the_authenticated_root_identity(self):
        minimum = sdk_attribute(9, 21)
        declaration = element(8, (minimum,))
        for data, reason in (
            (document(children=declaration * 2), "DUPLICATE_USES_SDK"),
            (document(children=element(8, namespace=5)), "INVALID_USES_SDK_NAMESPACE"),
            (document(children=element(8, (minimum, minimum))), "INVALID_USES_SDK_ATTRIBUTES"),
            (document(children=element(8, (sdk_attribute(9, 999, 3),))), "INVALID_USES_SDK_ATTRIBUTES"),
            (document(children=element(8, (sdk_attribute(9, 21, namespace=NO_STRING),))), "SDK_RESOURCE_ID_MISMATCH"),
            (document(children=declaration, sdk_ids=(0x01010270, 0x01010270, 0x01010271)), "SDK_RESOURCE_ID_MISMATCH"),
        ):
            with self.subTest(reason=reason):
                result = apk.manifest_root(data)
                self.assertEqual(result["package"], "com.example.fixture")
                self.assertEqual(result["sdk"], {"status": "INVALID", "reason": reason})

    def test_ambiguous_binary_root_and_resource_ids_are_rejected(self):
        for data, reason in (
            (document(duplicate_attr=True), "AMBIGUOUS_MANIFEST_ATTRIBUTE"),
            (document(version_id=0), "MANIFEST_VERSION_RESOURCE_ID_MISMATCH"),
            (document(second_root=True), "UNEXPECTED_MANIFEST_ROOT"),
            (document()[:-4], "INVALID_XML_CHUNK"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(apk.InvalidAPK, reason):
                apk.manifest_root(data)

    def test_manifest_must_be_unique_and_entirely_in_signed_region(self):
        manifest = (apk.MANIFEST, document())
        data = archive(manifest)
        cd, eocd = apk.zip_bounds(data)
        self.assertEqual(apk.read_apk_manifest(io.BytesIO(data), cd, cd, eocd)["status"], "READ")
        self.assertEqual(apk.read_apk_manifest(io.BytesIO(data), cd - 1, cd, eocd)["reason"],
                         "MANIFEST_OUTSIDE_PROTECTED_APK_CONTENTS")
        data = archive(manifest, manifest)
        cd, eocd = apk.zip_bounds(data)
        self.assertEqual(apk.read_apk_manifest(io.BytesIO(data), cd, cd, eocd)["reason"], "DUPLICATE_MANIFEST_ENTRY")
