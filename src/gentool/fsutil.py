"""Filesystem helpers shared by every mutating verb.

These tools edit files the user cannot recreate: vendor binaries, installer
cabinets, INI files that hold years of window state. A write that is interrupted
half way leaves a truncated file where a working one used to be, so every write
goes through :func:`atomic_write`.
"""

from __future__ import annotations

import os
import pathlib
import tempfile
from typing import Optional


def atomic_write(path: pathlib.Path, data: bytes, *, mode: Optional[int] = None) -> None:
    """Write ``data`` to ``path`` without ever exposing a partial file.

    The bytes are written to a temporary file in the *same directory* (so
    ``os.replace`` is a rename, not a cross-device copy), flushed and fsynced,
    then renamed over the target. A crash, a full disk or a power loss can
    therefore leave either the old file or the new one, never a half-written one.

    ``mode`` sets the permissions of the result; by default the existing file's
    permissions are preserved, and a new file gets the process default.
    """
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if mode is None:
        try:
            mode = path.stat().st_mode & 0o777
        except OSError:
            mode = None

    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".gtmp"
    )
    tmp = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def make_writable(path: pathlib.Path) -> None:
    """Clear a read-only attribute so a legacy file can be replaced.

    Legacy installers often ship read-only binaries; on Windows that blocks the
    rename inside :func:`atomic_write`.
    """
    try:
        os.chmod(path, os.stat(path).st_mode | 0o200)
    except OSError:
        pass
