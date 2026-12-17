# cut_marker.py|tests/integration/qemu/cut_marker.py|rev 4.2.0
"""Preserve the launcher's boot marker across an aborted preflight.

The exclusive lab controller verifies the current guest and underlying disk.
A retry also requires an independently reconciled prior attempt. This module
does not issue a power command or authorize a change of guest or disk.
"""
from pathlib import Path
from uuid import UUID
import hashlib
import os
import stat
import tempfile


def _read(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 128:
        raise ValueError("invalid boot marker")
    return path.read_bytes()


def _validate(identity):
    if set(identity) != {"boot", "pid", "dev", "inode"}:
        raise ValueError("incomplete guest identity")
    if str(UUID(identity["boot"])) != identity["boot"] or not UUID(identity["boot"]).int:
        raise ValueError("invalid boot UUID")
    for name in ("pid", "dev", "inode"):
        if type(identity[name]) is not int or identity[name] < {"pid": 2, "inode": 1, "dev": 0}[name]:
            raise ValueError("invalid guest identity")


def _sync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def commitment(path):
    try:
        return hashlib.sha256(_read(path)).hexdigest()
    except FileNotFoundError:
        return "absent"


def prepare(marker: Path, saved: Path, current: dict, *, retired_attempt=None):
    """Return True for a new marker and False for a verified same-boot retry."""
    _validate(current)
    expected = (current["boot"] + "\n").encode("ascii")
    try:
        existing = _read(marker)
    except FileNotFoundError:
        existing = None
    if retired_attempt is not None:
        if retired_attempt != dict(current, prior_marker=commitment(saved)) or existing != expected:
            raise ValueError("previous attempt and running guest do not match")
        return False
    if saved.exists() or saved.is_symlink():
        raise FileExistsError("prior boot evidence already exists")
    if existing is not None:
        with saved.open("xb") as out:
            out.write(existing)
            out.flush()
            os.fsync(out.fileno())
        _sync_parent(saved)
    with tempfile.NamedTemporaryFile(dir=marker.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(expected)
            out.flush()
            os.fsync(out.fileno())
            os.replace(temp, marker)
            _sync_parent(marker)
        finally:
            temp.unlink(missing_ok=True)
    return True
