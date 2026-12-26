"""Extract only the reviewed Google Windows ADB bundle from a pinned ZIP."""

import hashlib
import io
import zipfile


BASE_EXE_SHA256 = "b4a6b455702684652cccf7b46258b29e653538904359a58fd4931cf3ef286b3f"
VERSION = "37.0.3"
URL = "https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip"
SIZE = 8188601
SHA256 = "89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d"
FILES = {
    "adb.exe": (8659608, "bae5ce98846b19caa74a34900850caa8b21d01976932b2ad83baeb5de5651aee"),
    "AdbWinApi.dll": (108184, "ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49"),
    "AdbWinUsbApi.dll": (73368, "ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f"),
    "NOTICE.txt": (1155305, "50ba5419a9e1f9e1236dec2aabb18c0a179d225e29155567c9b0baf2fc94a302"),
}


def prepare(payload, destination):
    if len(payload) != SIZE or hashlib.sha256(payload).hexdigest() != SHA256:
        raise ValueError("Windows Platform-Tools ZIP differs from the reviewed Google artifact")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        properties = archive.read("platform-tools/source.properties").splitlines()
        if f"Pkg.Revision={VERSION}".encode("ascii") not in properties:
            raise ValueError("Windows Platform-Tools ZIP carries a different version")
        for name, (size, digest) in FILES.items():
            member = archive.getinfo("platform-tools/" + name)
            if member.file_size != size:
                raise ValueError("Windows Platform-Tools member size changed")
            data = archive.read(member)
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("Windows Platform-Tools member checksum changed")
            with (destination / name).open("xb") as file:
                file.write(data)
