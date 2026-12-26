"""Choose an owner-only tmpfs workspace before the Live launcher writes case state."""
import ctypes
import os
from pathlib import Path
import stat
import sys


def require_no_swap(path=Path("/proc/swaps")):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    rows = raw.splitlines()
    if len(raw) > 65536 or not rows or rows[0].split() != [b"Filename", b"Type", b"Size", b"Used", b"Priority"] or any(row.strip() for row in rows[1:]):
        raise ValueError("Live workspace requires no active swap; no working files were created")


def require_tmpfs(fd):
    # fstatfs binds this check to the held directory, not a second path lookup.
    libc = ctypes.CDLL(None, use_errno=True)
    buffer = (ctypes.c_long * 32)()
    if libc.fstatfs(ctypes.c_int(fd), ctypes.byref(buffer)) != 0 or buffer[0] != 0x01021994:
        raise ValueError("Live runtime directory is not tmpfs; no working files were created")


def validate_owner(fd):
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Live runtime directory must be owned by this user with mode 0700")


def prepare_workspace(runtime):
    require_no_swap()
    runtime = Path(runtime)
    # Reject links in all ancestors, including a redirected /run/user.
    for path in (runtime, *runtime.parents):
        if path.is_symlink():
            raise ValueError("linked Live runtime directory is unsupported")
    fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        validate_owner(fd)
        require_tmpfs(fd)
        try:
            os.mkdir("workspace", mode=0o700, dir_fd=fd)
        except FileExistsError:
            pass
        child = os.open("workspace", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            validate_owner(child)
            require_tmpfs(child)
        finally:
            os.close(child)
    finally:
        os.close(fd)
    return runtime / "workspace"


def live_runtime(etc=Path("/etc"), run=Path("/run")):
    """Retain the RAM guard when a renamed launcher is used in an older image."""
    found = []
    for name, marker in (("guard", "GUARD_LIVE_VOLATILE_V1\n"), ("pressguard", "PRESSGUARD_LIVE_VOLATILE_V1\n")):
        path = etc / name / "live-session"
        if path.exists() or path.is_symlink():
            if any(p.is_symlink() for p in (path, *path.parents)) or path.read_text(encoding="ascii") != marker:
                raise ValueError("unrecognized or linked Live privacy profile")
            found.append(run / name)
    if len(found) != 1:
        raise ValueError("missing or ambiguous Live privacy profile")
    return found[0]


if __name__ == "__main__":
    try:
        if not sys.platform.startswith("linux"):
            raise ValueError("Live workspace requires Linux")
        print(prepare_workspace(live_runtime()))
    except (OSError, ValueError) as error:
        print("guard Live startup blocked: " + str(error), file=sys.stderr)
        raise SystemExit(1) from None
