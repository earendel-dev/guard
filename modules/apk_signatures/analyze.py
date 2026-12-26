"""Verify APK Signature Schemes v2, v3.0 and v3.1 on sealed original bytes."""

import hashlib
import hmac
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import sys
import tarfile
import warnings
import zipfile
import zlib


MAX_APK = 128 << 20
MAX_SIGNERS = 10
SIGNING_MAGIC = b"APK Sig Block 42"
V2 = 0x7109871A
V3 = 0xF05368C0
V31 = 0x1B93AD61
STAMP_V1 = 0x2B09189E
STAMP_V2 = 0x6DFF800D
STAMP_TIME = 0xE43C5946
STAMP_ROTATION = 0x9D6303F7
STRIPPING_PROTECTION = 0xBEEFF00D
PROOF_OF_ROTATION = 0x3BA06F8C
ROTATION_MIN_SDK = 0x559F8B02
ROTATION_DEV_RELEASE = 0xC2A6B3BA
APK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}")
SHA256 = re.compile(r"[a-f0-9]{64}")
MANIFEST = "AndroidManifest.xml"
STAMP_CERT = "stamp-cert-sha256"
MAX_MANIFEST = 1 << 20
NO_STRING = 0xFFFFFFFF
ANDROID_NS = "http://schemas.android.com/apk/res/android"
PACKAGE_NAME = re.compile(r"android|[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+")
SPLIT_NAME = re.compile(r"[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*")
VERSION_IDS = {"versionCode": 0x0101021B, "versionCodeMajor": 0x01010576}
SDK_ATTRIBUTES = {
    "minSdkVersion": (0x0101020C, "min_sdk"),
    "targetSdkVersion": (0x01010270, "target_sdk"),
    "maxSdkVersion": (0x01010271, "max_sdk"),
}
SDK_IDS = {ident: name for name, (ident, _) in SDK_ATTRIBUTES.items()}
ALGORITHMS = {
    0x0101: ("rsa-pss", "sha256"), 0x0102: ("rsa-pss", "sha512"),
    0x0103: ("rsa-pkcs1", "sha256"), 0x0104: ("rsa-pkcs1", "sha512"),
    0x0201: ("ecdsa", "sha256"), 0x0202: ("ecdsa", "sha512"),
    0x0301: ("dsa", "sha256"),
    0x0421: ("rsa-pkcs1", "verity-sha256"),
}


class InvalidAPK(ValueError):
    pass


class UnsupportedAPK(ValueError):
    pass


class Cursor:
    def __init__(self, data):
        self.data = memoryview(data)
        self.offset = 0

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise InvalidAPK("TRUNCATED_SIGNING_FIELD")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, size=4):
        return int.from_bytes(self.take(size), "little")

    def field(self, maximum):
        size = self.number()
        if size > maximum:
            raise UnsupportedAPK("SIGNING_FIELD_LIMIT")
        return self.take(size)

    def end(self):
        return self.offset == len(self.data)

    def finish(self):
        if not self.end():
            raise InvalidAPK("TRAILING_SIGNING_DATA")


def entries(data, maximum_count, maximum_size):
    cursor = Cursor(data)
    items = []
    while not cursor.end():
        if len(items) >= maximum_count:
            raise UnsupportedAPK("SIGNING_RECORD_LIMIT")
        items.append(cursor.field(maximum_size))
    return items


def read_at(source, offset, size):
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise InvalidAPK("TRUNCATED_APK")
    return data


def zip_bounds(data):
    return zip_file_bounds(io.BytesIO(data), len(data))


def zip_file_bounds(source, length):
    magic = b"PK\x05\x06"
    lower = max(0, length - 22 - 65535)
    tail = read_at(source, lower, length - lower)
    candidates = []
    end = len(tail) - 18
    while end > 0:
        offset = tail.rfind(magic, 0, end)
        if offset < 0:
            break
        if offset + 22 <= len(tail):
            comment = struct.unpack_from("<H", tail, offset + 20)[0]
            if offset + 22 + comment == len(tail):
                candidates.append(offset)
                if len(candidates) > 1:
                    break
        end = offset
    if len(candidates) != 1:
        raise InvalidAPK("MISSING_OR_AMBIGUOUS_ZIP_END")
    eocd = lower + candidates[0]
    disk, cd_disk, disk_count, count, size, cd = struct.unpack_from("<HHHHII", tail, candidates[0] + 4)
    if disk or cd_disk or disk_count != count or count == 65535 or size == 0xFFFFFFFF or cd == 0xFFFFFFFF:
        raise UnsupportedAPK("ZIP64_OR_MULTIDISK")
    if eocd >= 20 and read_at(source, eocd - 20, 4) == b"PK\x06\x07":
        raise UnsupportedAPK("ZIP64_OR_MULTIDISK")
    if not count or cd < 4 or cd + size != eocd or read_at(source, cd, 4) != b"PK\x01\x02":
        raise InvalidAPK("INVALID_ZIP_CENTRAL_DIRECTORY")
    return cd, eocd


def signing_block(source, cd):
    if cd < 24:
        return cd, {}
    size, magic = struct.unpack("<Q16s", read_at(source, cd - 24, 24))
    if magic != SIGNING_MAGIC:
        return cd, {}
    if size < 24 or size + 8 > cd:
        raise InvalidAPK("INVALID_SIGNING_BLOCK_SIZE")
    if size > 4 << 20:
        raise UnsupportedAPK("SIGNING_BLOCK_LIMIT")
    start = cd - size - 8
    if struct.unpack("<Q", read_at(source, start, 8))[0] != size:
        raise InvalidAPK("SIGNING_BLOCK_SIZE_MISMATCH")
    cursor = Cursor(read_at(source, start + 8, size - 24))
    pairs = {}
    while not cursor.end():
        if len(pairs) >= 128:
            raise UnsupportedAPK("SIGNING_BLOCK_ENTRY_LIMIT")
        pair = Cursor(cursor.take(cursor.number(8)))
        identifier = pair.number()
        if identifier in pairs:
            raise InvalidAPK("DUPLICATE_SIGNING_BLOCK_ID")
        pairs[identifier] = pair.data[pair.offset:]
    return start, pairs


def apk_verity_digest(source, length, start, cd, eocd):
    """AOSP APK Verity with page-aligned signing block and an eight-byte zero salt."""
    if start % 4096 or cd <= start or (cd - start) % 4096:
        raise InvalidAPK("UNALIGNED_VERITY_SIGNING_BLOCK")
    patched = bytearray(read_at(source, eocd, length - eocd))
    struct.pack_into("<I", patched, 16, start)
    size = length - (cd - start)

    def content():
        for begin, end in ((0, start), (cd, eocd)):
            for offset in range(begin, end, 1 << 20):
                yield read_at(source, offset, min(end - offset, 1 << 20))
        yield patched

    def digest_pages(chunks):
        # The central directory and patched EOCD share their final page.
        tail = b""
        for chunk in chunks:
            block = tail + chunk
            used = len(block) // 4096 * 4096
            for i in range(0, used, 4096):
                yield hashlib.sha256(bytes(8) + block[i:i + 4096]).digest()
            tail = block[used:]
        if tail:
            yield hashlib.sha256(bytes(8) + tail.ljust(4096, b"\0")).digest()

    level = digest_pages(content())
    count = (size + 4095) // 4096
    while count > 128:
        level = digest_pages(level)
        count = (count + 127) // 128
    root, = digest_pages(level)
    return root + struct.pack("<Q", size)


def content_digest(source, length, start, cd, eocd, hash_name):
    if hash_name == "verity-sha256":
        return apk_verity_digest(source, length, start, cd, eocd)
    chunk_size = 1 << 20
    patched = bytearray(read_at(source, eocd, length - eocd))
    struct.pack_into("<I", patched, 16, start)
    sections = ((0, start), (cd, eocd))
    chunks = 1 + sum((end - begin + chunk_size - 1) // chunk_size for begin, end in sections)
    combined = hashlib.new(hash_name, struct.pack("<BI", 0x5A, chunks))

    def add(chunk):
        digest = hashlib.new(hash_name, struct.pack("<BI", 0xA5, len(chunk)))
        digest.update(chunk)
        combined.update(digest.digest())

    for begin, end in sections:
        for offset in range(begin, end, chunk_size):
            add(read_at(source, offset, min(chunk_size, end - offset)))
    add(patched)
    return combined.digest()


def algorithm_records(data, maximum):
    records = {}
    for item in entries(data, 16, maximum + 8):
        record = Cursor(item)
        algorithm = record.number()
        value = bytes(record.field(maximum))
        record.finish()
        if algorithm in records or not value:
            raise InvalidAPK("INVALID_OR_DUPLICATE_ALGORITHM")
        records[algorithm] = value
    if not records:
        raise InvalidAPK("EMPTY_ALGORITHM_LIST")
    return records


def verify_signature(public, algorithm, signature, signed):
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

    kind, hash_name = ALGORITHMS[algorithm]
    digest = hashes.SHA256() if hash_name in ("sha256", "verity-sha256") else hashes.SHA512()
    try:
        if kind.startswith("rsa") and isinstance(public, rsa.RSAPublicKey):
            if not 1024 <= public.key_size <= 16384:
                raise UnsupportedAPK("UNSUPPORTED_SIGNING_KEY")
            scheme = padding.PKCS1v15()
            if kind == "rsa-pss":
                scheme = padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
            public.verify(signature, signed, scheme, digest)
        elif kind == "ecdsa" and isinstance(public, ec.EllipticCurvePublicKey):
            if public.curve.name not in {"secp256r1", "secp384r1", "secp521r1"}:
                raise UnsupportedAPK("UNSUPPORTED_SIGNING_KEY")
            public.verify(signature, signed, ec.ECDSA(digest))
        elif kind == "dsa" and isinstance(public, dsa.DSAPublicKey):
            if public.key_size not in {1024, 2048, 3072}:
                raise UnsupportedAPK("UNSUPPORTED_SIGNING_KEY")
            public.verify(signature, signed, digest)
        else:
            raise InvalidAPK("SIGNATURE_KEY_TYPE_MISMATCH")
    except InvalidSignature as error:
        raise InvalidAPK("SIGNATURE_MISMATCH") from error
    except UnsupportedAlgorithm as error:
        raise UnsupportedAPK("CRYPTOGRAPHIC_ALGORITHM_UNAVAILABLE") from error


def certificate_key(der):
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        return x509.load_der_x509_certificate(der).public_key()
    except UnsupportedAlgorithm as error:
        raise UnsupportedAPK("UNSUPPORTED_SIGNER_CERTIFICATE") from error
    except ValueError as error:
        raise InvalidAPK("INVALID_SIGNER_CERTIFICATE") from error


def verify_lineage(contents, latest_der):
    levels = Cursor(contents)
    if levels.number() != 1:
        raise UnsupportedAPK("UNSUPPORTED_LINEAGE_VERSION")
    history = []
    seen = set()
    previous_key = None
    previous_algorithm = 0
    terminal_der = None
    while not levels.end():
        if len(history) >= 32:
            raise UnsupportedAPK("SIGNING_LINEAGE_LIMIT")
        node = Cursor(levels.field(48 << 10))
        signed = bytes(node.field(40 << 10))
        flags = node.number()
        next_algorithm = node.number()
        signature = bytes(node.field(8 << 10))
        node.finish()
        value = Cursor(signed)
        cert_der = bytes(value.field(32 << 10))
        parent_algorithm = value.number()
        value.finish()
        if previous_key is None:
            if parent_algorithm != 0 or signature:
                raise InvalidAPK("INVALID_SIGNING_LINEAGE_ROOT")
        else:
            if parent_algorithm != previous_algorithm or not signature:
                raise InvalidAPK("SIGNING_LINEAGE_ALGORITHM_MISMATCH")
            if previous_algorithm not in ALGORITHMS:
                raise UnsupportedAPK("UNREVIEWED_SIGNING_LINEAGE_ALGORITHM")
            try:
                verify_signature(previous_key, previous_algorithm, signature, signed)
            except InvalidAPK as error:
                raise InvalidAPK("SIGNING_LINEAGE_SIGNATURE_MISMATCH") from error
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        if fingerprint in seen:
            raise InvalidAPK("DUPLICATE_SIGNING_LINEAGE_CERTIFICATE")
        seen.add(fingerprint)
        history.append({"certificate_sha256": fingerprint, "flags": flags})
        terminal_der = cert_der
        previous_key = certificate_key(cert_der)
        previous_algorithm = next_algorithm
    if terminal_der is None or not hmac.compare_digest(terminal_der, latest_der):
        raise InvalidAPK("SIGNING_LINEAGE_TERMINAL_CERTIFICATE_MISMATCH")
    return history


def verify_signer(item, scheme, pairs, digest_for):
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

    signer = Cursor(item)
    signed = bytes(signer.field(384 << 10))
    bounds = (signer.number(), signer.number()) if scheme != V2 else None
    signatures = algorithm_records(signer.field(64 << 10), 8 << 10)
    key_data = bytes(signer.field(8 << 10))
    signer.finish()
    if any(algorithm not in ALGORITHMS for algorithm in signatures):
        raise UnsupportedAPK("UNREVIEWED_SIGNATURE_ALGORITHM")
    try:
        public = load_der_public_key(key_data)
    except UnsupportedAlgorithm as error:
        raise UnsupportedAPK("UNSUPPORTED_SIGNING_KEY") from error
    except ValueError as error:
        raise InvalidAPK("INVALID_SIGNING_PUBLIC_KEY") from error
    for algorithm, signature in signatures.items():
        verify_signature(public, algorithm, signature, signed)

    content = Cursor(signed)
    digests = algorithm_records(content.field(4 << 10), 64)
    cert_data = [bytes(cert) for cert in entries(content.field(256 << 10), 16, 32 << 10)]
    if bounds is not None:
        if bounds != (content.number(), content.number()) or not bounds[0] <= bounds[1] <= 0x7FFFFFFF:
            raise InvalidAPK("V3_SDK_RANGE_MISMATCH")
    attributes = entries(content.field(256 << 10), 128, 192 << 10)
    # The AOSP v2 signer emits an optional final zero-length field.
    if scheme == V2 and len(content.data) - content.offset == 4 and content.number() != 0:
        raise InvalidAPK("TRAILING_SIGNING_DATA")
    content.finish()
    if list(digests) != list(signatures):
        raise InvalidAPK("SIGNATURE_DIGEST_ALGORITHMS_DIFFER")
    if not cert_data:
        raise InvalidAPK("NO_SIGNER_CERTIFICATE")
    try:
        for cert in cert_data[1:]:
            x509.load_der_x509_certificate(cert)
        cert_key = certificate_key(cert_data[0]).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (InvalidAPK, UnsupportedAPK):
        raise
    except ValueError as error:
        raise InvalidAPK("INVALID_SIGNER_CERTIFICATE") from error
    if not hmac.compare_digest(cert_key, key_data):
        raise InvalidAPK("SIGNING_CERTIFICATE_KEY_MISMATCH")

    details = {
        "certificate_sha256": hashlib.sha256(cert_data[0]).hexdigest(),
        # Legacy indicator lookup only. Never use MD5 to authenticate a signer.
        "certificate_sha1": hashlib.sha1(cert_data[0], usedforsecurity=False).hexdigest(),
        "certificate_md5": hashlib.md5(cert_data[0], usedforsecurity=False).hexdigest(),
        "embedded_chain_sha256": [hashlib.sha256(cert).hexdigest() for cert in cert_data[1:]],
        "algorithms": list(signatures),
    }
    attr_ids = set()
    for record in attributes:
        attr = Cursor(record)
        identifier = attr.number()
        if identifier in attr_ids:
            raise InvalidAPK("DUPLICATE_SIGNED_ATTRIBUTE")
        attr_ids.add(identifier)
        if scheme == V2 and identifier == STRIPPING_PROTECTION:
            advertised = attr.number()
            attr.finish()
            if advertised == 3 and V3 not in pairs:
                raise InvalidAPK("ADVERTISED_V3_BLOCK_MISSING")
            if advertised != 3:
                raise UnsupportedAPK("UNREVIEWED_STRIPPING_PROTECTION_SCHEME")
        elif scheme != V2 and identifier == PROOF_OF_ROTATION:
            details["lineage"] = verify_lineage(attr.data[attr.offset:], cert_data[0])
        elif scheme == V3 and identifier == ROTATION_MIN_SDK:
            rotation_min = attr.number()
            attr.finish()
            if not 1 <= rotation_min <= 0x7FFFFFFF:
                raise InvalidAPK("INVALID_ADVERTISED_V31_SDK")
            if V31 not in pairs:
                raise InvalidAPK("ADVERTISED_V31_BLOCK_MISSING")
            details["advertised_v31_min_sdk"] = rotation_min
        elif scheme == V31 and identifier == ROTATION_DEV_RELEASE:
            attr.finish()
            details["targets_development_release"] = True
        elif scheme == V3 and identifier == ROTATION_DEV_RELEASE:
            raise UnsupportedAPK("DEVELOPMENT_RELEASE_ROTATION")
    for algorithm, claimed in digests.items():
        if not hmac.compare_digest(digest_for(ALGORITHMS[algorithm][1]), claimed):
            raise InvalidAPK("APK_CONTENT_DIGEST_MISMATCH")
    if bounds is not None:
        details["min_sdk"], details["max_sdk"] = bounds
    return details


def scheme_result(scheme, pairs, digest_for):
    name = {V2: "V2", V3: "V3", V31: "V31"}[scheme]
    try:
        outer = Cursor(pairs[scheme])
        inputs = entries(outer.field(4 << 20), MAX_SIGNERS, 512 << 10)
        outer.finish()
        if not inputs:
            raise InvalidAPK("NO_SIGNERS")
        verified = [verify_signer(item, scheme, pairs, digest_for) for item in inputs]
        if scheme == V2:
            if len({item["certificate_sha256"] for item in verified}) != len(verified):
                raise InvalidAPK("DUPLICATE_V2_SIGNER")
        else:
            verified.sort(key=lambda item: item["min_sdk"])
            upper = None
            previous = []
            for index, signer in enumerate(verified):
                if index > 0 and signer.get("targets_development_release"):
                    raise UnsupportedAPK("ADDITIONAL_DEVELOPMENT_SDK_TARGET")
                if upper is not None and signer["min_sdk"] != upper + 1:
                    raise InvalidAPK("V3_SDK_RANGES_NOT_CONTIGUOUS")
                upper = signer["max_sdk"]
                lineage = [node["certificate_sha256"] for node in signer.get("lineage", [])]
                lineage = lineage or [signer["certificate_sha256"]]
                if lineage[:len(previous)] != previous:
                    raise InvalidAPK("V3_SIGNER_LINEAGES_INCONSISTENT")
                previous = lineage
        return {"status": "VERIFIED", "reason": name + "_SIGNATURES_AND_CONTENT_MATCH", "signers": verified}
    except UnsupportedAPK as error:
        return {"status": "UNSUPPORTED", "reason": str(error), "signers": []}
    except InvalidAPK as error:
        return {"status": "INVALID", "reason": str(error), "signers": []}


def missing_v2_reason(source, start, cd, eocd):
    """A JAR declaration is a clue only. It is not an authenticated v1 result."""
    if eocd - cd > 32 << 20:
        return "V2_BLOCK_NOT_PRESENT"
    try:
        with zipfile.ZipFile(source) as archive:
            names = [name for name in archive.namelist()
                     if re.fullmatch(r'META-INF/[A-Za-z0-9_-]{1,64}\.[sS][fF]', name)]
        if len(names) > MAX_SIGNERS:
            return "V2_BLOCK_NOT_PRESENT"
        for name in names:
            data = protected_zip_member(source, start, cd, eocd, name, 4 << 20, "JAR_SF")
            if data is None:
                continue
            main = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n\n", 1)[0]
            for line in main.replace(b"\n ", b"").split(b"\n"):
                key, sep, value = line.partition(b": ")
                if sep and key.lower() == b"x-android-apk-signed" and any(v.strip() == b"2" for v in value.split(b",")):
                    return "JAR_DECLARES_V2_BLOCK_MISSING"
    except (UnsupportedAPK, InvalidAPK, zipfile.BadZipFile, ValueError, OSError,
            EOFError, RuntimeError, NotImplementedError, zlib.error, struct.error):
        return "V2_BLOCK_NOT_PRESENT"
    return "V2_BLOCK_NOT_PRESENT"


def analyze_apk(source, length):
    higher = []
    try:
        cd, eocd = zip_file_bounds(source, length)
        start, pairs = signing_block(source, cd)
        higher = [name for identifier, name in ((V3, "v3"), (V31, "v3.1")) if identifier in pairs]
    except UnsupportedAPK as error:
        return "UNSUPPORTED", str(error), higher, [], None, None, None, stamp_result("NOT_ASSESSED", "APK_LAYOUT_UNAVAILABLE")
    except InvalidAPK as error:
        return "INVALID", str(error), higher, [], None, None, None, stamp_result("NOT_ASSESSED", "APK_LAYOUT_UNAVAILABLE")
    digests = {}

    def digest_for(name):
        if name not in digests:
            digests[name] = content_digest(source, length, start, cd, eocd, name)
        return digests[name]

    v3 = scheme_result(V3, pairs, digest_for) if V3 in pairs else None
    v31 = scheme_result(V31, pairs, digest_for) if V31 in pairs else None
    v2 = scheme_result(V2, pairs, digest_for) if V2 in pairs else {
        "status": "NOT_PRESENT", "reason": "V2_BLOCK_NOT_PRESENT", "signers": [],
    }
    if V2 not in pairs:
        v2["reason"] = missing_v2_reason(source, start, cd, eocd)
    manifest = None
    if any(block is not None and block["status"] == "VERIFIED" for block in (v2, v3, v31)):
        manifest = read_apk_manifest(source, start, cd, eocd)
    stamp = check_source_stamp(source, start, cd, eocd, pairs, v2, v3, digest_for)
    return v2["status"], v2["reason"], higher, v2["signers"], v3, v31, manifest, stamp


def protected_zip_member(source, signed_end, cd, eocd, name, maximum, label):
    if eocd - cd > 32 << 20:
        raise UnsupportedAPK(f"{label}_ZIP_DIRECTORY_LIMIT")
    with zipfile.ZipFile(source) as archive:
        if archive.start_dir != cd:
            raise InvalidAPK(f"{label}_ZIP_DIRECTORY_MISMATCH")
        candidates = [entry for entry in archive.infolist() if entry.filename == name]
        if not candidates:
            return None
        if len(candidates) != 1:
            raise InvalidAPK(f"DUPLICATE_{label}_ENTRY")
        entry = candidates[0]
        if entry.orig_filename != name:
            raise InvalidAPK(f"AMBIGUOUS_{label}_ENTRY_NAME")
        if entry.file_size > maximum or entry.compress_size > maximum + (64 << 10):
            raise UnsupportedAPK(f"{label}_SIZE_LIMIT")
        if entry.flag_bits & 1 or entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise UnsupportedAPK(f"UNSUPPORTED_{label}_COMPRESSION")
        offset = entry.header_offset
        if not 0 <= offset <= signed_end - 30:
            raise InvalidAPK(f"{label}_OUTSIDE_PROTECTED_APK_CONTENTS")
        flags, method = struct.unpack("<HH", read_at(source, offset + 6, 4))
        name_size, extra_size = struct.unpack("<HH", read_at(source, offset + 26, 4))
        name_end = offset + 30 + name_size
        if name_end + extra_size + entry.compress_size > signed_end:
            raise InvalidAPK(f"{label}_OUTSIDE_PROTECTED_APK_CONTENTS")
        if (flags != entry.flag_bits or method != entry.compress_type
                or read_at(source, offset + 30, name_size) != name.encode("ascii")):
            raise InvalidAPK(f"{label}_ZIP_LOCAL_HEADER_MISMATCH")
        with archive.open(entry) as stream:
            member = stream.read(maximum + 1)
        if len(member) != entry.file_size:
            raise InvalidAPK(f"{label}_SIZE_MISMATCH")
        return member


def stamp_result(status, reason, **details):
    return {"status": status, "reason": reason, **details}


def verify_stamp_signatures(public, encoded_signatures, content):
    signatures = algorithm_records(encoded_signatures, 8 << 10)
    if any(algorithm not in ALGORITHMS for algorithm in signatures):
        raise UnsupportedAPK("UNREVIEWED_STAMP_SIGNATURE_ALGORITHM")
    for algorithm, signature in signatures.items():
        verify_signature(public, algorithm, signature, content)


def stamp_digest_records(signers, digest_for):
    hashes = {ALGORITHMS[algorithm][1] for signer in signers for algorithm in signer["algorithms"]}
    encoded = bytearray()
    for ident, name in ((1, "sha256"), (2, "sha512"), (3, "verity-sha256")):
        if name in hashes:
            digest = digest_for(name)
            encoded += struct.pack("<III", 8 + len(digest), ident, len(digest)) + digest
    return bytes(encoded)


def read_stamp_attributes(block, public, certificate):
    if block.end():
        return {}
    encoded = bytes(block.field(256 << 10))
    verify_stamp_signatures(public, block.field(128 << 10), encoded)
    outer = Cursor(encoded)
    attrs = entries(outer.field(256 << 10), 64, 192 << 10)
    outer.finish()
    details = {}
    seen = set()
    for value in attrs:
        field = Cursor(value)
        ident = field.number()
        if ident in seen:
            raise InvalidAPK("DUPLICATE_STAMP_ATTRIBUTE")
        seen.add(ident)
        if ident == STAMP_TIME:
            seconds = field.number(8)
            if not 0 < seconds <= 0x7FFFFFFFFFFFFFFF:
                raise InvalidAPK("INVALID_STAMP_TIMESTAMP")
            details["timestamp_epoch"] = str(seconds)
        elif ident == STAMP_ROTATION:
            details["lineage"] = verify_lineage(field.data[field.offset:], certificate)
        else:
            details["unassessed_attributes"] = True
    return details


def check_source_stamp(data, signed_end, cd, eocd, pairs, v2, v3, digest_for):
    try:
        marker = protected_zip_member(data, signed_end, cd, eocd, STAMP_CERT, 32, "STAMP_CERTIFICATE")
        if STAMP_V2 not in pairs:
            if STAMP_V1 in pairs:
                return stamp_result("UNSUPPORTED", "LEGACY_STAMP_BLOCK")
            if marker is not None:
                raise InvalidAPK("STAMP_BLOCK_MISSING")
            return stamp_result("NOT_PRESENT", "SOURCE_STAMP_NOT_PRESENT")
        if marker is None or len(marker) != 32:
            raise InvalidAPK("STAMP_CERTIFICATE_DIGEST_UNAVAILABLE")
        if STAMP_V1 in pairs:
            raise UnsupportedAPK("MULTIPLE_STAMP_BLOCK_VERSIONS")

        outer = Cursor(pairs[STAMP_V2])
        block = Cursor(outer.field(1 << 20))
        outer.finish()
        cert = bytes(block.field(32 << 10))
        fingerprint = hashlib.sha256(cert).digest()
        if not hmac.compare_digest(fingerprint, marker):
            raise InvalidAPK("STAMP_CERTIFICATE_DIGEST_MISMATCH")
        public = certificate_key(cert)
        signed = algorithm_records(block.field(512 << 10), 128 << 10)
        verified = []
        for ident, apk_block in ((2, v2), (3, v3)):
            if apk_block is None or apk_block["status"] != "VERIFIED":
                continue
            if ident not in signed:
                raise InvalidAPK("STAMP_SIGNATURE_FOR_VERIFIED_SCHEME_MISSING")
            verify_stamp_signatures(public, signed[ident], stamp_digest_records(apk_block["signers"], digest_for))
            verified.append(ident)
        if not verified:
            return stamp_result("UNSUPPORTED", "NO_VERIFIED_STAMP_CONTENT_SCHEME")
        attributes = read_stamp_attributes(block, public, cert)
        block.finish()
        present = {ident for ident, block_id in ((2, V2), (3, V3), (31, V31)) if block_id in pairs}
        unassessed = sorted((set(signed) | present) - set(verified))
        if len(unassessed) > 16:
            raise UnsupportedAPK("STAMP_SCHEME_LIMIT")
        details = {"certificate_sha256": fingerprint.hex(), "verified_schemes": verified, **attributes}
        if unassessed:
            details["unassessed_schemes"] = unassessed
        if unassessed or attributes.get("unassessed_attributes"):
            return stamp_result("PARTIAL", "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", **details)
        return stamp_result("VERIFIED", "STAMP_SIGNATURES_AND_CONTENT_MATCH", **details)
    except UnsupportedAPK as error:
        return stamp_result("UNSUPPORTED", str(error))
    except InvalidAPK as error:
        return stamp_result("INVALID", str(error))
    except (zipfile.BadZipFile, RuntimeError, UnicodeError, struct.error, ValueError, OverflowError, zlib.error):
        return stamp_result("INVALID", "INVALID_SOURCE_STAMP_FORMAT")


def read_apk_manifest(data, signed_end, cd, eocd):
    try:
        manifest = protected_zip_member(data, signed_end, cd, eocd, MANIFEST, MAX_MANIFEST, "MANIFEST")
        if manifest is None:
            return {"status": "NOT_PRESENT", "reason": "MANIFEST_ENTRY_MISSING"}
        return {"status": "READ", "reason": "BINARY_MANIFEST_ROOT_READ",
                "sha256": hashlib.sha256(manifest).hexdigest(), **manifest_root(manifest)}
    except UnsupportedAPK as error:
        return {"status": "UNSUPPORTED", "reason": str(error)}
    except InvalidAPK as error:
        return {"status": "INVALID", "reason": str(error)}
    except (zipfile.BadZipFile, RuntimeError, UnicodeError, struct.error, ValueError, OverflowError, zlib.error):
        return {"status": "INVALID", "reason": "INVALID_MANIFEST_FORMAT"}


def xml_chunk(data, offset):
    kind, header, size = struct.unpack_from("<HHI", data, offset)
    if not 8 <= header <= size or offset + size > len(data) or header % 4 or size % 4:
        raise InvalidAPK("INVALID_XML_CHUNK")
    return kind, header, data[offset:offset + size]


class XMLStrings:
    def __init__(self, chunk, header):
        if header < 28:
            raise InvalidAPK("INVALID_XML_STRING_POOL")
        count, styles, flags, start, style_start = struct.unpack_from("<IIIII", chunk, 8)
        if count > 16384 or styles > count or not header + (count + styles) * 4 <= start <= len(chunk):
            raise InvalidAPK("INVALID_XML_STRING_POOL")
        if bool(styles) != bool(style_start) or style_start and not start <= style_start <= len(chunk):
            raise InvalidAPK("INVALID_XML_STRING_POOL")
        self.offsets = chunk[header:header + count * 4]
        self.data = chunk[start:style_start or len(chunk)]
        self.utf8 = bool(flags & 0x100)

    def text(self, index):
        if index >= len(self.offsets) // 4:
            raise InvalidAPK("INVALID_XML_STRING_REFERENCE")
        offset = struct.unpack_from("<I", self.offsets, index * 4)[0]
        cursor = Cursor(self.data)
        cursor.take(offset)
        if self.utf8:
            def length():
                first = cursor.number(1)
                return ((first & 0x7F) << 8) | cursor.number(1) if first & 0x80 else first

            units, size = length(), length()
            if size > 4096:
                raise UnsupportedAPK("MANIFEST_STRING_LIMIT")
            value = bytes(cursor.take(size)).decode("utf-8")
            if cursor.number(1) or len(value.encode("utf-16-le")) != units * 2:
                raise InvalidAPK("INVALID_XML_STRING")
        else:
            units = cursor.number(2)
            if units & 0x8000:
                units = ((units & 0x7FFF) << 16) | cursor.number(2)
            if units > 4096:
                raise UnsupportedAPK("MANIFEST_STRING_LIMIT")
            value = bytes(cursor.take(units * 2)).decode("utf-16-le")
            if cursor.number(2):
                raise InvalidAPK("INVALID_XML_STRING")
        return value


def manifest_root(data):
    data = memoryview(data)
    kind, header, xml = xml_chunk(data, 0)
    if kind != 3:
        raise UnsupportedAPK("MANIFEST_NOT_BINARY_XML")
    if header != 8 or len(xml) != len(data):
        raise InvalidAPK("INVALID_XML_DOCUMENT")
    pool = resources = None
    elements = []
    namespaces = []
    result = None
    sdk = None
    offset = header
    while offset < len(xml):
        kind, header, chunk = xml_chunk(xml, offset)
        offset += len(chunk)
        if kind == 1 and pool is None:
            pool = XMLStrings(chunk, header)
        elif kind == 0x180 and pool is not None and resources is None and result is None and not namespaces:
            if header != 8 or (len(chunk) - header) // 4 > len(pool.offsets) // 4:
                raise InvalidAPK("INVALID_XML_RESOURCE_MAP")
            resources = chunk[header:]
        elif pool is not None and kind in {0x100, 0x101, 0x102, 0x103, 0x104}:
            if header < 16:
                raise InvalidAPK("INVALID_XML_NODE")
            if kind == 0x104:
                if not elements or len(chunk) - header < 12:
                    raise InvalidAPK("UNEXPECTED_XML_TEXT")
                continue
            node = struct.unpack_from("<II", chunk, header)
            if kind == 0x100:
                if len(namespaces) >= 256:
                    raise UnsupportedAPK("MANIFEST_XML_DEPTH_LIMIT")
                namespaces.append(node)
            elif kind == 0x101:
                if not namespaces or namespaces.pop() != node:
                    raise InvalidAPK("UNBALANCED_XML_NAMESPACES")
            elif kind == 0x102:
                if len(elements) >= 256:
                    raise UnsupportedAPK("MANIFEST_XML_DEPTH_LIMIT")
                if not elements:
                    if result is not None or node[0] != NO_STRING or pool.text(node[1]) != "manifest":
                        raise InvalidAPK("UNEXPECTED_MANIFEST_ROOT")
                    result = root_attributes(chunk, header, pool, resources or b"")
                elif len(elements) == 1 and pool.text(node[1]) == "uses-sdk":
                    if sdk is not None:
                        sdk = {"status": "INVALID", "reason": "DUPLICATE_USES_SDK"}
                    elif node[0] != NO_STRING:
                        sdk = {"status": "INVALID", "reason": "INVALID_USES_SDK_NAMESPACE"}
                    else:
                        sdk = uses_sdk_attributes(chunk, header, pool, resources or b"")
                elements.append(node)
            elif not elements or elements.pop() != node:
                raise InvalidAPK("UNBALANCED_XML_ELEMENTS")
        else:
            raise UnsupportedAPK("UNREVIEWED_MANIFEST_XML_CHUNK")
    if result is None or elements or namespaces:
        raise InvalidAPK("INCOMPLETE_MANIFEST_ROOT")
    result["sdk"] = sdk or {"status": "NOT_PRESENT", "reason": "USES_SDK_NOT_PRESENT"}
    return result


def xml_attributes(chunk, header, pool, resources):
    start, width, count = struct.unpack_from("<HHH", chunk, header + 8)
    if start < 20 or width != 20 or count > 256 or header + start + count * width > len(chunk):
        raise InvalidAPK("INVALID_MANIFEST_ATTRIBUTES")
    seen = set()
    for offset in range(header + start, header + start + count * width, width):
        ns_index, name_index, raw, size, reserved, value_type, value = struct.unpack_from("<IIIHBBI", chunk, offset)
        ns = None if ns_index == NO_STRING else pool.text(ns_index)
        name = pool.text(name_index)
        resource = struct.unpack_from("<I", resources, name_index * 4)[0] if name_index < len(resources) // 4 else 0
        qualified_name = (ns or "", name)
        if qualified_name in seen or size != 8 or reserved:
            raise InvalidAPK("AMBIGUOUS_MANIFEST_ATTRIBUTE")
        seen.add(qualified_name)
        yield ns, name, resource, raw, value_type, value


def root_attributes(chunk, header, pool, resources):
    result = {}
    for ns, name, resource, raw, value_type, value in xml_attributes(chunk, header, pool, resources):
        if resource in VERSION_IDS.values() and (ns != ANDROID_NS or VERSION_IDS.get(name) != resource):
            raise InvalidAPK("MANIFEST_VERSION_RESOURCE_ID_MISMATCH")
        if ns is None and name in {"package", "split"}:
            if value_type != 3 or resource:
                raise InvalidAPK("MANIFEST_IDENTITY_NOT_LITERAL")
            value = pool.text(value)
            pattern = PACKAGE_NAME if name == "package" else SPLIT_NAME
            if len(value) > 255 or not pattern.fullmatch(value) or raw != NO_STRING and pool.text(raw) != value:
                raise InvalidAPK("INVALID_MANIFEST_IDENTITY")
            result[name] = value
        elif ns == ANDROID_NS and name in VERSION_IDS:
            if resource != VERSION_IDS[name]:
                raise InvalidAPK("MANIFEST_VERSION_RESOURCE_ID_MISMATCH")
            if value_type not in {0x10, 0x11} or value > 0x7FFFFFFF:
                result["version_unresolved"] = True
                continue
            field = "version_code" if name == "versionCode" else "version_code_major"
            result[field] = value
    if "package" not in result:
        raise InvalidAPK("MANIFEST_PACKAGE_MISSING")
    return result


def uses_sdk_attributes(chunk, header, pool, resources):
    literals = {}
    unresolved = []
    try:
        for ns, name, resource, _, value_type, value in xml_attributes(chunk, header, pool, resources):
            if resource in SDK_IDS and (ns != ANDROID_NS or SDK_IDS[resource] != name):
                return {"status": "INVALID", "reason": "SDK_RESOURCE_ID_MISMATCH"}
            if ns != ANDROID_NS or name not in SDK_ATTRIBUTES:
                continue
            expected, field = SDK_ATTRIBUTES[name]
            if resource != expected:
                return {"status": "INVALID", "reason": "SDK_RESOURCE_ID_MISMATCH"}
            if value_type in {0x10, 0x11} and 0 < value <= 0x7FFFFFFF:
                literals[field] = value
            else:
                if value_type == 3:
                    pool.text(value)
                unresolved.append(field)
    except (ValueError, struct.error):
        return {"status": "INVALID", "reason": "INVALID_USES_SDK_ATTRIBUTES"}
    if unresolved:
        return {"status": "PARTIAL", "reason": "USES_SDK_FIELDS_UNRESOLVED", **literals,
                "unresolved_fields": sorted(unresolved)}
    return {"status": "READ", "reason": "USES_SDK_LITERALS_READ", **literals}


def load_runtime(expected_version):
    if expected_version not in ("50.0.0", "51.0.0", "51.0.1"):
        raise ValueError("Unreviewed cryptography runtime version")
    runtime = Path("/tmp/apk-runtime")
    runtime.mkdir()
    names = set()
    size = 0
    with tarfile.open("/work/runtime.tar", "r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if (not member.isreg() or name.is_absolute() or ".." in name.parts
                    or "\\" in member.name or name.as_posix() in names or not name.parts
                    or len(names) >= 2048 or member.size > 40 << 20):
                raise ValueError("Invalid verifier runtime member")
            names.add(name.as_posix())
            size += member.size
            if size > 64 << 20:
                raise ValueError("Verifier runtime expansion exceeds the bound")
            destination = runtime.joinpath(*name.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, destination.open("xb") as output:
                shutil.copyfileobj(source, output, length=64 << 10)
    sys.path.insert(0, str(runtime))
    import cryptography
    if cryptography.__version__ != expected_version:
        raise ValueError("Cryptography runtime does not match the enrolled version")
    return cryptography.__version__


def analyze_batch(request, runtime_version):
    if not isinstance(request, dict) or request.get("schema") != 1:
        raise ValueError("Invalid verifier request")
    expected = request.get("inputs")
    if not isinstance(expected, dict) or not 1 <= len(expected) <= 64:
        raise ValueError("Invalid APK inventory")
    if request.get("whole_apk") is True:
        return analyze_whole_apk(request, expected, runtime_version)
    seen = set()
    rows = []
    size = 0
    with open("/work/acquisition.tar", "rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != request.get("archive_sha256"):
            raise ValueError("APK snapshot hash mismatch")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:") as archive:
            for member in archive:
                name = member.name
                if (not member.isreg() or not APK_NAME.fullmatch(name) or name not in expected
                        or name in seen or member.size > MAX_APK
                        or not isinstance(expected[name], str) or not SHA256.fullmatch(expected[name])):
                    raise ValueError("Invalid sealed APK inventory member")
                seen.add(name)
                size += member.size
                if size > (MAX_APK if len(expected) == 1 else 64 << 20):
                    raise ValueError("Sealed APK byte budget exceeded")
                with archive.extractfile(member) as data_file:
                    data = data_file.read(MAX_APK + 1)
                digest = hashlib.sha256(data).hexdigest()
                if len(data) != member.size or digest != expected[name]:
                    raise ValueError("APK evidence hash mismatch")
                rows.append(apk_result(name, digest, io.BytesIO(data), len(data)))
    if seen != set(expected):
        raise ValueError("Sealed APK inventory incomplete")
    return {"schema": 1, "profile": "APK_SIGNATURE_V2_V3_V31_MANIFEST", "cryptography": runtime_version, "artifacts": rows}


def apk_result(name, digest, source, size):
    status, reason, higher, signers, v3, v31, manifest, stamp = analyze_apk(source, size)
    row = {"artifact": name, "sha256": digest, "status": status, "reason": reason,
           "higher_scheme_blocks": higher, "v2_signers": signers, "source_stamp": stamp}
    if v3 is not None:
        row["v3"] = v3
    if v31 is not None:
        row["v31"] = v31
    if manifest is not None:
        row["manifest"] = manifest
    return row


def analyze_whole_apk(request, expected, runtime_version):
    if len(expected) != 1:
        raise ValueError("Only one original APK is accepted in the whole-file profile")
    name, digest = next(iter(expected.items()))
    if not APK_NAME.fullmatch(name) or not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("Invalid whole APK inventory")
    with open("/work/acquisition.tar", "rb") as source:
        size = source.seek(0, io.SEEK_END)
        if size <= MAX_APK:
            raise ValueError("Whole APK is outside the reviewed profile")
        source.seek(0)
        actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != digest or actual != request.get("archive_sha256"):
            raise ValueError("Whole APK digest mismatch")
        row = apk_result(name, actual, source, size)
    return {"schema": 1, "profile": "APK_SIGNATURE_V2_V3_V31_MANIFEST", "cryptography": runtime_version, "artifacts": [row]}


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("Verifier arguments are fixed")
    request = json.load(sys.stdin)
    if not isinstance(request, dict):
        raise ValueError("Invalid verifier request")
    runtime_version = load_runtime(request.get("cryptography_version", "50.0.0"))
    from cryptography.utils import CryptographyDeprecationWarning
    with warnings.catch_warnings():
        # Historical DSA APK signatures are still verified. The sandbox merges
        # stderr into the worker's JSON channel, so omit this advisory there.
        warnings.filterwarnings("ignore", message=r"^DSA is deprecated and support will be removed",
                                category=CryptographyDeprecationWarning)
        response = analyze_batch(request, runtime_version)
    print(json.dumps(response, separators=(",", ":")))
